import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { WORKBENCH_ROOT, getRepoStateDir, readJsonSafe, writeJsonAtomic } from './paths.mjs';
import { getHeadSha, getWorkingTreeDirtyCount } from './git.mjs';
import { runReviewPipeline } from './runner.mjs';
import { resolveEffectiveProfile } from './registry.mjs';
import { evaluatePrePushGate, loadToken, generateGerritSummary, loadDeployReceipt } from './state.mjs';
export { loadDeployReceipt };

const ALLOWED_GDEVICE_SUBCOMMANDS = new Set(['status', 'update', 'push', 'preflight', 'hotres']);
// Require leading alphanumeric to prevent flag injection (`--allow-tier2`, etc.) into downstream CLI parsers.
const SERIAL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const SAFE_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const SAFE_FLOW_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const SAFE_PUSH_REF_RE = /^refs\/(for|heads)\/[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;

function isExecutableFile(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return false;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findInPath(cmdName) {
  const dirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const cand = path.join(dir, cmdName);
    if (isExecutableFile(cand)) return cand;
  }
  return null;
}

/**
 * Resolves the `gdevice` binary in priority order (zero hardcoding):
 *   1. Explicit `--gdevice-bin` or `GDEVICE_BIN` env var
 *   2. `<repoRoot>/tools/gdevice/bin/gdevice` (embedded submodule convention)
 *   3. `~/.local/bin/gdevice` (official `install.sh` location)
 *   4. `gdevice` on `$PATH`
 */
export function resolveGdeviceBinary(repoRoot = null, explicitBin = null) {
  const fromArg = explicitBin || process.env.GDEVICE_BIN || null;
  if (fromArg) {
    const abs = path.resolve(fromArg);
    if (isExecutableFile(abs)) return { found: true, binPath: abs, source: explicitBin ? 'flag' : 'env' };
    return { found: false, binPath: abs, source: explicitBin ? 'flag' : 'env', error: `gdevice binary not executable: ${abs}` };
  }
  if (repoRoot) {
    const inRepo = path.join(path.resolve(repoRoot), 'tools', 'gdevice', 'bin', 'gdevice');
    if (isExecutableFile(inRepo)) return { found: true, binPath: inRepo, source: 'repo-tools' };
  }
  const localBin = path.join(os.homedir(), '.local', 'bin', 'gdevice');
  if (isExecutableFile(localBin)) return { found: true, binPath: localBin, source: 'local-bin' };
  const onPath = findInPath('gdevice');
  if (onPath) return { found: true, binPath: onPath, source: 'PATH' };
  return {
    found: false,
    binPath: null,
    source: null,
    error: 'gdevice CLI not found. Install via https://github.com/LeoCheung0221/gdevice or pass --gdevice-bin <path>.',
  };
}

/**
 * Resolves the `car-device-mcp` CLI binary in priority order:
 *   1. Explicit `--mcp-bin` or `CAR_DEVICE_MCP_BIN` env var
 *   2. Sibling repo `../car-device-mcp/bin/car-device-mcp.mjs`
 *   3. `car-device-mcp` on `$PATH`
 */
export function resolveCarDeviceMcpBinary(explicitBin = null) {
  const fromArg = explicitBin || process.env.CAR_DEVICE_MCP_BIN || null;
  if (fromArg) {
    const abs = path.resolve(fromArg);
    if (fs.existsSync(abs)) {
      return { found: true, binPath: abs, isNodeScript: abs.endsWith('.mjs') || abs.endsWith('.js'), source: explicitBin ? 'flag' : 'env' };
    }
    return { found: false, binPath: abs, isNodeScript: false, source: explicitBin ? 'flag' : 'env', error: `car-device-mcp not found: ${abs}` };
  }
  const sibling = path.resolve(WORKBENCH_ROOT, '..', 'car-device-mcp', 'bin', 'car-device-mcp.mjs');
  if (fs.existsSync(sibling)) return { found: true, binPath: sibling, isNodeScript: true, source: 'sibling-repo' };
  const onPath = findInPath('car-device-mcp');
  if (onPath) return { found: true, binPath: onPath, isNodeScript: false, source: 'PATH' };
  return {
    found: false,
    binPath: null,
    isNodeScript: false,
    source: null,
    error: 'car-device-mcp CLI not found. Clone car-device-mcp alongside critique-workbench or pass --mcp-bin <path>.',
  };
}

/**
 * Extracts the trailing JSON object from CLI stdout even if Gradle or wrapper scripts
 * emitted informational preamble lines prior to the structured `--json` payload.
 */
export function parseTrailingJson(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    // Scan backward for top-level JSON object start
  }
  const lastBrace = trimmed.lastIndexOf('}');
  if (lastBrace === -1) return null;
  for (let i = trimmed.lastIndexOf('{', lastBrace); i !== -1; i = trimmed.lastIndexOf('{', i - 1)) {
    const slice = trimmed.slice(i, lastBrace + 1);
    try {
      const parsed = JSON.parse(slice);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
    } catch {
      // keep walking backward to enclosing brace
    }
  }
  return null;
}

export function getDeployReceiptPath(repoRoot, commitSha) {
  const safeSha = String(commitSha || '').replace(/[^a-zA-Z0-9._-]/g, '_');
  return path.join(getRepoStateDir(repoRoot), `deploy-${safeSha}.json`);
}

export function saveDeployReceipt(repoRoot, commitSha, receipt) {
  if (!commitSha || String(commitSha).startsWith('WIP-')) return null;
  const target = getDeployReceiptPath(repoRoot, commitSha);
  writeJsonAtomic(target, receipt, { mode: 0o600 });
  return target;
}

export function clearDeployReceipt(repoRoot, commitSha) {
  if (!commitSha || String(commitSha).startsWith('WIP-')) return;
  const target = getDeployReceiptPath(repoRoot, commitSha);
  try {
    if (fs.existsSync(target)) fs.unlinkSync(target);
  } catch {
    // non-fatal cleanup
  }
}

export function runGdeviceCommand(
  repoRoot,
  subcommand,
  {
    gdeviceBin = null,
    serial = null,
    channel = null,
    buildType = null,
    config = null,
    restart = null,
    transfer = null,
    force = false,
    skipBuild = false,
    fromGit = false,
    timeoutMs = 300000,
  } = {}
) {
  if (!ALLOWED_GDEVICE_SUBCOMMANDS.has(subcommand)) {
    throw new Error(`Unsupported gdevice subcommand: ${subcommand}`);
  }
  const resolved = resolveGdeviceBinary(repoRoot, gdeviceBin);
  if (!resolved.found) {
    throw new Error(resolved.error);
  }
  const absRepo = path.resolve(repoRoot);
  const args = [subcommand, `--repo-root=${absRepo}`, '--json'];
  if (config) args.push(`--config=${path.resolve(config)}`);
  if (serial) {
    if (!SERIAL_RE.test(String(serial))) throw new Error(`Invalid ADB serial: ${serial}`);
    args.push(`--serial=${serial}`);
  }
  if (channel) {
    if (!SAFE_TOKEN_RE.test(String(channel))) throw new Error(`Invalid channel flavor: ${channel}`);
    args.push(`--channel=${channel}`);
  }
  if (buildType) {
    if (!SAFE_TOKEN_RE.test(String(buildType))) throw new Error(`Invalid build type: ${buildType}`);
    args.push(`--build-type=${buildType}`);
  }
  if (restart) {
    if (!['auto', 'none', 'process', 'soft', 'reboot'].includes(String(restart))) {
      throw new Error(`Invalid --restart mode: ${restart}`);
    }
    args.push(`--restart=${restart}`);
  }
  if (transfer) {
    if (!['auto', 'delta', 'compressed', 'raw'].includes(String(transfer))) {
      throw new Error(`Invalid --transfer mode: ${transfer}`);
    }
    args.push(`--transfer=${transfer}`);
  }
  if (force) args.push('--force');
  if (skipBuild && subcommand === 'update') args.push('--skip-build');
  if (fromGit && subcommand === 'hotres') args.push('--from-git');

  const started = Date.now();
  try {
    const stdout = execFileSync(resolved.binPath, args, {
      cwd: absRepo,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      timeout: timeoutMs,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const data = parseTrailingJson(stdout);
    const failedStatus = typeof data?.status === 'string' && /fail|roll|error/i.test(data.status);
    const ok = Boolean(data && data.ok === true && !failedStatus);
    return {
      ok,
      exitCode: ok ? 0 : 1,
      subcommand,
      binPath: resolved.binPath,
      durationMs: Date.now() - started,
      data,
      stdout,
      stderr: '',
      ...(ok ? {} : { error: data?.failureReason || `gdevice reported non-ok status: ${data?.status || 'missing ok:true'}` }),
    };
  } catch (err) {
    const stdout = String(err.stdout || '');
    const stderr = String(err.stderr || err.message || '');
    const data = parseTrailingJson(stdout);
    return {
      ok: false,
      exitCode: typeof err.status === 'number' ? err.status : 1,
      subcommand,
      binPath: resolved.binPath,
      durationMs: Date.now() - started,
      data,
      stdout,
      stderr,
      error: data?.failureReason || stderr.trim() || err.message,
    };
  }
}

export function runCarDeviceFlowCommand(
  repoRoot,
  flowTarget,
  {
    mcpBin = null,
    serial = null,
    expectApkPath = null,
    tierB = false,
    allowTier2 = false,
    dryRun = false,
    timeoutMs = 180000,
  } = {}
) {
  const resolved = resolveCarDeviceMcpBinary(mcpBin);
  if (!resolved.found) {
    throw new Error(resolved.error);
  }
  const absRepo = path.resolve(repoRoot);
  const flowName = String(flowTarget || 'driving-restriction-ux').trim();
  if (!SAFE_FLOW_RE.test(flowName) || flowName.includes('..')) {
    throw new Error(`Invalid flow target "${flowName}" (must not start with "-" or contain "..").`);
  }
  const cliArgs = ['flow', 'run', flowName, '--repo', absRepo, '--quiet'];
  if (serial) {
    if (!SERIAL_RE.test(String(serial))) throw new Error(`Invalid ADB serial: ${serial}`);
    cliArgs.push('--serial', String(serial));
  }
  if (expectApkPath) cliArgs.push('--expect-apk', path.resolve(expectApkPath));
  if (tierB) cliArgs.push('--tier-b');
  if (allowTier2) cliArgs.push('--allow-tier2');
  if (dryRun) cliArgs.push('--dry-run');

  const cmd = resolved.isNodeScript ? process.execPath : resolved.binPath;
  const argv = resolved.isNodeScript ? [resolved.binPath, ...cliArgs] : cliArgs;
  const started = Date.now();
  try {
    const stdout = execFileSync(cmd, argv, {
      cwd: absRepo,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      timeout: timeoutMs,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const data = dryRun ? { preview: stdout } : parseTrailingJson(stdout);
    const ok = dryRun ? true : Boolean(data && data.status === 'PASS');
    return {
      ok,
      exitCode: 0,
      binPath: resolved.binPath,
      durationMs: Date.now() - started,
      data,
      stdout,
      stderr: '',
    };
  } catch (err) {
    const stdout = String(err.stdout || '');
    const stderr = String(err.stderr || err.message || '');
    const data = parseTrailingJson(stdout);
    return {
      ok: false,
      exitCode: typeof err.status === 'number' ? err.status : 1,
      binPath: resolved.binPath,
      durationMs: Date.now() - started,
      data,
      stdout,
      stderr,
      error: data?.error || stderr.trim() || err.message,
    };
  }
}

/**
 * 3-Pillar Closed-Loop Orchestrator:
 *   Stage 1: `gdevice` (Gradle build + privapp preflight + FastCDC delta push + watchdog/auto-rollback + APK sha256)
 *   Stage 2: `car-device-mcp` v2 (AAOS multi-display flow verification with auto-wired `--expect-apk` -> VERIFIED_BOUND)
 *   Stage 3: `critique-workbench` v2 (L1 AST/SARIF + 2-Hop Codegraph + L2 LLM Funnel + Evidence v2 + optional Gerrit push)
 */
export async function runDeliverPipeline(
  repoRoot,
  {
    dryRun = false,
    wip = false,
    skipDeploy = false,
    skipBuild = false,
    skipDevice = false,
    hotres = false,
    flow = 'driving-restriction-ux',
    tierB = false,
    allowTier2 = false,
    serial = null,
    channel = null,
    buildType = null,
    gdeviceConfig = null,
    gdeviceBin = null,
    mcpBin = null,
    skipLlm = false,
    deep = false,
    passes = null,
    sarifPaths = [],
    pushRef = null,
    remote = 'origin',
  } = {}
) {
  const absRepo = path.resolve(repoRoot);
  const headSha = getHeadSha(absRepo);
  const workingTreeDirty = getWorkingTreeDirtyCount(absRepo) > 0;
  const report = {
    ok: true,
    dryRun: Boolean(dryRun),
    repoRoot: absRepo,
    headSha,
    shortSha: headSha.slice(0, 7),
    workingTreeDirty,
    stages: {
      deploy: { status: 'SKIPPED' },
      deviceVerify: { status: 'SKIPPED' },
      critique: { status: 'PENDING' },
      push: { status: 'SKIPPED' },
    },
  };

  let resolvedSerial = serial || null;
  let expectApkPath = null;
  let expectApkSha256 = null;

  // Stage 1: gdevice (Build / Preflight / FastCDC Delta Push / Hotres)
  if (!skipDeploy) {
    const sub = dryRun ? 'status' : hotres ? 'hotres' : skipBuild ? 'push' : 'update';
    const deployRes = runGdeviceCommand(absRepo, sub, {
      gdeviceBin,
      serial: resolvedSerial,
      channel,
      buildType,
      config: gdeviceConfig,
      skipBuild,
      fromGit: hotres,
    });

    if (!deployRes.ok) {
      // Clear any stale prior 'ok' receipt for this SHA when a redeploy fails or rolls back
      if (!dryRun && !wip) clearDeployReceipt(absRepo, headSha);
      report.ok = false;
      report.stages.deploy = {
        status: 'FAIL',
        subcommand: sub,
        exitCode: deployRes.exitCode,
        durationMs: deployRes.durationMs,
        error: deployRes.error,
        crashSnippet: deployRes.data?.crashSnippet || null,
        data: deployRes.data,
      };
      return report;
    }

    // Extract serial + exact local APK path & sha256 via `gdevice status --json`
    let statusData = sub === 'status' ? deployRes.data : null;
    if (!statusData) {
      const candidateSerial = deployRes.data?.serial || resolvedSerial;
      if (candidateSerial && !SERIAL_RE.test(String(candidateSerial))) {
        report.ok = false;
        report.stages.deploy = { status: 'FAIL', subcommand: sub, error: `Invalid serial returned by gdevice: ${candidateSerial}` };
        return report;
      }
      const stRes = runGdeviceCommand(absRepo, 'status', {
        gdeviceBin,
        serial: candidateSerial,
        channel,
        buildType,
        config: gdeviceConfig,
      });
      if (stRes.ok && stRes.data) statusData = stRes.data;
    }

    resolvedSerial = deployRes.data?.serial || statusData?.device?.serial || resolvedSerial;
    if (resolvedSerial && !SERIAL_RE.test(String(resolvedSerial))) {
      report.ok = false;
      report.stages.deploy = { status: 'FAIL', subcommand: sub, error: `Invalid serial returned by gdevice: ${resolvedSerial}` };
      return report;
    }
    const relApk = statusData?.localApk?.path || null;
    if (relApk) {
      const candidateApk = path.isAbsolute(relApk) ? relApk : path.resolve(absRepo, relApk);
      if (fs.existsSync(candidateApk)) expectApkPath = candidateApk;
    }
    expectApkSha256 = statusData?.localApk?.sha256 || null;

    // Re-check HEAD & dirty status right after build/deploy so uncommitted edits or mid-build commits are never stamped as clean HEAD!
    const postDeployHead = getHeadSha(absRepo);
    const postDeployDirty = getWorkingTreeDirtyCount(absRepo) > 0;
    const headDriftedDuringDeploy = postDeployHead !== headSha;

    const receipt = {
      tool: 'gdevice',
      commitSha: headSha,
      shortSha: headSha.slice(0, 7),
      workingTreeDirty: workingTreeDirty || postDeployDirty,
      headDriftedDuringDeploy,
      subcommand: sub,
      serial: resolvedSerial,
      status: deployRes.data?.status || (sub === 'status' ? (statusData?.upToDate ? 'up-to-date' : 'outdated') : 'ok'),
      targetPath: deployRes.data?.targetPath || statusData?.targetPath || null,
      localApkPath: expectApkPath,
      localApkSha256: expectApkSha256,
      strategy: deployRes.data?.strategy || (hotres ? 'hotres-rro' : null),
      reusedPct: deployRes.data?.reusedPct ?? null,
      pid: deployRes.data?.pid ?? null,
      pssKb: deployRes.data?.pssKb ?? null,
      pssDeltaKb: deployRes.data?.pssDeltaKb ?? null,
      totalMs: deployRes.data?.totalMs ?? deployRes.durationMs,
      deployedAt: new Date().toISOString(),
    };

    if (!dryRun && !wip && !workingTreeDirty && !postDeployDirty && !headDriftedDuringDeploy) {
      saveDeployReceipt(absRepo, headSha, receipt);
    }

    report.stages.deploy = {
      status: 'PASS',
      subcommand: sub,
      durationMs: deployRes.durationMs,
      serial: resolvedSerial,
      localApkPath: expectApkPath,
      localApkSha256: expectApkSha256,
      receiptSaved: Boolean(!dryRun && !wip && !workingTreeDirty && !postDeployDirty && !headDriftedDuringDeploy),
      receipt,
    };
  }

  // Stage 2: car-device-mcp v2 (Auto-wired `--expect-apk` from gdevice!)
  if (!skipDevice) {
    const flowRes = runCarDeviceFlowCommand(absRepo, flow, {
      mcpBin,
      serial: resolvedSerial,
      expectApkPath,
      tierB,
      allowTier2,
      dryRun,
    });
    if (!flowRes.ok) {
      report.ok = false;
      report.stages.deviceVerify = {
        status: 'FAIL',
        flow,
        serial: resolvedSerial,
        expectApkPath,
        durationMs: flowRes.durationMs,
        error: flowRes.error,
        data: flowRes.data,
      };
      return report;
    }
    report.stages.deviceVerify = {
      status: 'PASS',
      flow,
      serial: resolvedSerial,
      expectApkPath,
      durationMs: flowRes.durationMs,
      bindingStatus: flowRes.data?.binding?.bindingStatus || null,
      passedSteps: flowRes.data?.passedSteps ?? null,
      stepCount: flowRes.data?.stepCount ?? null,
      reportHtmlPath: flowRes.data?.htmlPath || null,
      evidenceJsonPath: flowRes.data?.jsonPath || null,
      ...(dryRun ? { preview: flowRes.data?.preview } : {}),
    };
  }

  // P1-3: Fail-closed if HEAD moved during Gradle build or device verification!
  if (!wip && getHeadSha(absRepo) !== headSha) {
    report.ok = false;
    report.stages.critique = {
      status: 'ABORTED',
      error: `Repository HEAD changed during deliver pipeline (started at ${headSha.slice(0, 7)}, now ${getHeadSha(absRepo).slice(0, 7)}). Re-run on stable HEAD.`,
    };
    return report;
  }

  // Stage 3: critique-workbench v2 (L1 AST/SARIF + 2-Hop Codegraph + L2 LLM Funnel + Evidence v2 + Deploy Receipt)
  const critiqueRes = await runReviewPipeline(absRepo, {
    wip: Boolean(wip),
    skipLlm: Boolean(skipLlm || dryRun),
    deep: Boolean(deep),
    passes,
    sarifPaths,
    noPersist: Boolean(dryRun),
    skipTelemetry: Boolean(dryRun),
  });
  const token = wip ? null : loadToken(absRepo, critiqueRes.session.commitSha);
  const summary = generateGerritSummary(
    critiqueRes.session,
    token?.status === 'BYPASSED'
      ? 'BYPASSED'
      : token?.status === 'REVIEW_READY' && critiqueRes.readiness.canSignReviewReady
        ? 'REVIEW_READY'
        : 'NOT_READY',
    token?.reason || null
  );

  report.stages.critique = {
    status: critiqueRes.session.layer1.passed ? 'PASS' : 'FAIL',
    commitSha: critiqueRes.session.commitSha,
    shortSha: critiqueRes.session.shortSha,
    layer1Passed: critiqueRes.session.layer1.passed,
    layer2Status: critiqueRes.session.layer2.status,
    dynamicEvidenceStatus: critiqueRes.session.dynamicEvidence?.bindingStatus || null,
    deviceArtifactVerified: Boolean(critiqueRes.session.dynamicEvidence?.deviceArtifactVerified),
    deployReceiptLinked: Boolean(critiqueRes.session.deployReceipt),
    canSignReviewReady: critiqueRes.readiness.canSignReviewReady,
    blockers: critiqueRes.readiness.blockers,
    gerritSummary: summary,
  };

  if (!critiqueRes.session.layer1.passed) {
    report.ok = false;
  }

  // Optional Stage 4: Gerrit / Git Push (ONLY when explicitly requested via --push-ref, NEVER in dryRun/wip)
  if (pushRef) {
    if (!SAFE_PUSH_REF_RE.test(String(pushRef)) || String(pushRef).includes('..')) {
      report.ok = false;
      report.stages.push = { status: 'BLOCKED', error: `Invalid push ref "${pushRef}". Expected refs/for/<branch> or refs/heads/<branch>.` };
      return report;
    }
    if (!SAFE_TOKEN_RE.test(String(remote))) {
      report.ok = false;
      report.stages.push = { status: 'BLOCKED', error: `Invalid git remote name "${remote}".` };
      return report;
    }
    if (dryRun || wip) {
      report.stages.push = { status: 'DRY_RUN_SKIPPED', remote, pushRef, note: 'Push skipped in --dry-run / --wip mode.' };
      return report;
    }
    // P1-2: Never push if any prior stage failed OR if current session has L1/readiness blockers!
    if (!report.ok || !critiqueRes.session.layer1.passed || !critiqueRes.readiness.canSignReviewReady) {
      report.ok = false;
      report.stages.push = {
        status: 'BLOCKED',
        remote,
        pushRef,
        reasons: [
          ...(!critiqueRes.session.layer1.passed ? ['Layer 1 deterministic redline check FAILED on this commit.'] : []),
          ...(critiqueRes.readiness.blockers || []),
        ],
        hint: 'Fix all Layer 1/2 blockers, complete AOSP 6Q, and run "critique sign" before pushing.',
      };
      return report;
    }
    // P1-3: Re-verify HEAD has not drifted right before push, and push exact `${headSha}:${pushRef}`!
    const prePushHead = getHeadSha(absRepo);
    if (prePushHead !== headSha) {
      report.ok = false;
      report.stages.push = {
        status: 'BLOCKED',
        remote,
        pushRef,
        reasons: [`HEAD changed before push (reviewed ${headSha.slice(0, 7)}, current ${prePushHead.slice(0, 7)}).`],
      };
      return report;
    }
    const profile = resolveEffectiveProfile(absRepo);
    const gate = evaluatePrePushGate(absRepo, profile, [`refs/heads/HEAD ${headSha} ${pushRef} ${'0'.repeat(40)}`]);
    if (!gate.allowed) {
      report.ok = false;
      report.stages.push = {
        status: 'BLOCKED',
        remote,
        pushRef,
        reasons: gate.failures.map((f) => f.reason),
        hint: 'Complete AOSP 6Q and run "critique sign" (or open "critique ui") before pushing.',
      };
      return report;
    }
    // Also require a valid REVIEW_READY or BYPASSED token even when pushing to non-protected refs via `deliver --push-ref`
    const pushToken = loadToken(absRepo, headSha);
    if (!pushToken || (pushToken.status !== 'REVIEW_READY' && pushToken.status !== 'BYPASSED')) {
      report.ok = false;
      report.stages.push = {
        status: 'BLOCKED',
        remote,
        pushRef,
        reasons: [`No valid review-ready/bypass token for commit ${headSha.slice(0, 7)}.`],
        hint: 'Run "critique sign" (or "critique bypass --reason ...") before pushing with --push-ref.',
      };
      return report;
    }
    try {
      const pushOut = execFileSync('git', ['push', remote, `${headSha}:${pushRef}`], {
        cwd: absRepo,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 60000,
      });
      report.stages.push = { status: 'PASS', remote, pushRef, pushedSha: headSha, output: pushOut.trim() };
    } catch (err) {
      report.ok = false;
      report.stages.push = {
        status: 'FAIL',
        remote,
        pushRef,
        error: String(err.stderr || err.message || '').trim(),
      };
    }
  }

  return report;
}
