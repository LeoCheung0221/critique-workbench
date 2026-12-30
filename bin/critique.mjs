#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { WORKBENCH_ROOT, getPresetsDir, getRepoKey, readJsonSafe } from '../src/paths.mjs';
import { resolveRepoRoot, getHeadSha, computeCurrentWipSha } from '../src/git.mjs';
import {
  listAvailablePacks,
  installPackForRepo,
  uninstallPackForRepo,
  loadRepoCustomOverlay,
  saveRepoCustomOverlay,
  resolveEffectiveProfile,
  setRemoteRegistry,
  syncRemoteRegistries,
  publishPackToRemote,
  loadGlobalConfig,
} from '../src/registry.mjs';
import { runReviewPipeline } from '../src/runner.mjs';
import {
  loadLlmConfig,
  saveLlmConfig,
  recordTricorderFeedback,
  computeTricorderGovernanceStats,
} from '../src/llm-critic.mjs';
import {
  loadSession,
  loadToken,
  evaluateReadiness,
  resolveFinding,
  updateManualChecklist,
  issueReviewReadyToken,
  issueBypassToken,
  evaluatePrePushGate,
  generateGerritSummary,
} from '../src/state.mjs';
import { verifyFixesInIsolatedWorktree, applyVerifiedFixesLocally } from '../src/worktree-fix.mjs';
import { planGerritStack } from '../src/plan-stack.mjs';
import { startWorkbenchServer } from '../src/server.mjs';
import { startCritiqueMcpStdioServer } from '../src/mcp-server.mjs';
import { runCarBugBench } from '../bench/car-bug-bench.mjs';
import { runDeliverPipeline } from '../src/gdevice.mjs';

const HOOK_MARKER = '# CRITIQUE-WORKBENCH-PRE-PUSH-GATE';

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else if (argv[i + 1] && !argv[i + 1].startsWith('--')) {
        flags[a.slice(2)] = argv[++i];
      } else {
        flags[a.slice(2)] = true;
      }
    } else {
      positionals.push(a);
    }
  }
  return { positionals, flags };
}

function getRepo(flags) {
  return resolveRepoRoot(flags.repo || process.cwd());
}

function printHelp() {
  console.log(`
Critique Workbench — Local Pre-Push Architecture Review Gate (review-ready / 对齐 Critique LGTM)

Core Review Flow (v2 — Bugbot + CodeRabbit + Critique + Tricorder):
  critique check [--repo <path>] [--range <a..b>] [--wip] [--no-llm] [--deep] [--passes <1|3>] [--sarif <f1,f2>] [--explain] [--json]
      Run Layer 1 (ast-grep AST + Dep/Dup + SARIF) + 2-Hop Codegraph + Layer 2 (Detective + Shuffled Majority Voting + Judge).
  critique explain [--repo <path>] [--wip] [--json]
      Print 100% white-box explain ledger (AST engine, triggered/skipped rubrics, 2-Hop blast radius, voting & judge funnel).
  critique fix [--repo <path>] [--wip] [--verify | --dry-run | --apply] [--verify-cmd "<cmd>"] [--allow-suggestion]
      Verify deterministic L1 fixes in memory (or isolated git worktree with --verify-cmd; apply ONLY with --apply).
  critique plan-stack [--repo <path>] [--wip] [--json]
      100% read-only Gerrit Relation Chain planner (word-boundary deps + topo sort + cycle merge; never touches Git history).
  critique stats [--repo <path>] [--all] [--json]
      Show Google Tricorder <10% Not-Useful circuit-breaker (min samples >= 20, repo+profile isolated).
  critique bench [--json]
      Run local CarBugBench evaluation suite (Precision / Recall / F1 / Majority-Voting & AST accuracy).
  critique ui [--repo <path>] [--wip] [--port 0] [--no-llm]
      Launch local Critique-style 2-pane review workbench on random localhost port (Host+Origin+CSRF protected).
  critique mcp [--repo <path>]
      Start strictly read-only MCP stdio server exposing critique_scan, critique_readiness, critique_plan_stack, and critique_deliver_dryrun.
  critique deliver [--repo <path>] [--dry-run] [--skip-build] [--skip-deploy] [--skip-device] [--hotres] [--flow <id>] [--tier-b] [--allow-tier2] [--serial <id>] [--channel <ch>] [--build-type <bt>] [--no-llm] [--push-ref <refs/for/branch>] [--json]
      3-Pillar closed-loop pipeline: gdevice (build + privapp preflight + FastCDC delta push + APK sha256) -> car-device-mcp (auto --expect-apk AAOS flow) -> critique check -> optional gated Gerrit push.
  critique resolve <findingId> --disagree --reason "<why>" [--category false_positive]
      Disagree & Resolve an LLM_L2 finding (Layer 1 P0 cannot be disagreed).
  critique sign [--q6-note "<risk/mitigation>"] [--check-all-6q]
      Verify all gates & issue SHA-bound "review-ready / 对齐 Critique LGTM" token.
  critique bypass --reason "<emergency justification>"
      Issue audited emergency bypass token for HEAD SHA.
  critique summary
      Print concise Gerrit Self-Review summary for HEAD SHA.

Rule Packs (L0 Default + L1 /install + L2 /custom + Remote /sync):
  critique /rules                    Show effective L0 + L1 + L2 rule stack & fingerprint
  critique /install <pack[@ver]> [--in-repo]   Install built-in/remote L1 pack (zero-intrusion Sidecar by default)
  critique /uninstall <pack>         Uninstall L1 pack from current repo
  critique /custom preset <name>     Apply a preset L2 overlay (e.g. oem-car-sysui) to Sidecar
  critique /custom add-pattern --id <ID> --pattern <REGEX> --message "<MSG>" [--severity P0_BLOCKER] [--ext .kt]
  critique /custom add-rubric --id <ID> --title "<TITLE>" --prompt "<PROMPT>" [--severity P1_QUESTION]
  critique /custom show              Print current repo L2 /custom JSON
  critique /sync                     Sync remote Git pack registries to local offline cache
  critique /publish <pack>           Explicitly publish L1 pack changes to remote registry
  critique remote set <git-url> [--name default]   Configure remote Git pack registry
  critique packs                     List all built-in and synced L1 domain packs

LLM & Git Pre-Push Hook:
  critique llm config [--provider openai|anthropic|gemini] --base-url <url> --allow-host <host1,host2> [--model <model>] [--api-key <key>]
  critique hook install [--repo <path>]     Install pre-push SHA gate hook into repo .git/hooks/pre-push
  critique hook status [--repo <path>]      Check pre-push hook status
  critique hook uninstall [--repo <path>]   Remove workbench pre-push hook
  critique pre-push                         Internal entrypoint invoked by git pre-push hook
`.trim());
}

async function readStdinLines() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = [];
  for await (const line of rl) lines.push(line);
  return lines;
}

function handleHookCommand(sub, repoRoot) {
  const hookPath = path.join(repoRoot, '.git', 'hooks', 'pre-push');
  const binPath = path.join(WORKBENCH_ROOT, 'bin', 'critique.mjs');

  if (sub === 'status') {
    if (!fs.existsSync(hookPath)) {
      console.log(`pre-push hook: NOT INSTALLED (${hookPath})`);
      return;
    }
    const content = fs.readFileSync(hookPath, 'utf8');
    const managed = content.includes(HOOK_MARKER);
    console.log(`pre-push hook: ${managed ? 'INSTALLED (Critique Workbench)' : 'EXISTS (custom non-workbench hook)'} at ${hookPath}`);
    return;
  }

  if (sub === 'install') {
    if (fs.existsSync(hookPath)) {
      const existing = fs.readFileSync(hookPath, 'utf8');
      if (!existing.includes(HOOK_MARKER)) {
        throw new Error(`Existing custom pre-push hook found at ${hookPath}. Please chain "${process.execPath} ${binPath} pre-push" manually.`);
      }
    }
    const script = [
      '#!/usr/bin/env bash',
      HOOK_MARKER,
      'set -euo pipefail',
      `exec "${process.execPath}" "${binPath}" pre-push "$@"`,
      '',
    ].join('\n');
    fs.mkdirSync(path.dirname(hookPath), { recursive: true });
    fs.writeFileSync(hookPath, script, { mode: 0o755 });
    console.log(`Installed pre-push SHA gate hook at ${hookPath}`);
    return;
  }

  if (sub === 'uninstall') {
    if (!fs.existsSync(hookPath)) {
      console.log('pre-push hook is not installed.');
      return;
    }
    const existing = fs.readFileSync(hookPath, 'utf8');
    if (!existing.includes(HOOK_MARKER)) {
      throw new Error(`Refusing to delete non-workbench pre-push hook at ${hookPath}`);
    }
    fs.unlinkSync(hookPath);
    console.log(`Removed Critique Workbench pre-push hook from ${hookPath}`);
    return;
  }

  throw new Error(`Unknown hook subcommand "${sub}". Use: install | status | uninstall`);
}

function handleCustomCommand(subArgs, flags, repoRoot) {
  const sub = subArgs[0] || 'show';

  if (sub === 'show') {
    const existing = loadRepoCustomOverlay(repoRoot);
    if (!existing) {
      console.log(`No /custom L2 overlay configured for ${repoRoot}.`);
      console.log(`Available presets: ${fs.readdirSync(getPresetsDir()).map((f) => f.replace(/\.custom\.json$/, '')).join(', ')}`);
      return;
    }
    console.log(`Source: ${existing.source} (${existing.path})`);
    console.log(JSON.stringify(existing.data, null, 2));
    return;
  }

  if (sub === 'preset') {
    const presetName = subArgs[1];
    if (!presetName) throw new Error('Specify a preset name, e.g.: critique /custom preset oem-car-sysui');
    const presetPath = path.join(getPresetsDir(), `${presetName}.custom.json`);
    const data = readJsonSafe(presetPath);
    if (!data) throw new Error(`Preset "${presetName}" not found at ${presetPath}`);
    const saved = saveRepoCustomOverlay(repoRoot, data, { inRepo: Boolean(flags['in-repo']) });
    console.log(`Applied preset "${presetName}" -> ${saved.source} (${saved.path})`);
    return;
  }

  // Load or initialize custom pack for repo
  const existing = loadRepoCustomOverlay(repoRoot);
  const customPack = existing?.data || {
    id: `${path.basename(repoRoot)}-custom`,
    layer: 'L2',
    version: '1.0.0',
    rules: [],
    overrides: [],
  };
  customPack.rules = customPack.rules || [];
  customPack.overrides = customPack.overrides || [];

  if (sub === 'add-pattern') {
    const id = flags.id;
    const pattern = flags.pattern;
    const message = flags.message || flags.title || `Pattern violation: ${pattern}`;
    if (!id || !pattern) throw new Error('Required: --id <ID> --pattern <REGEX> [--message "<MSG>"]');
    customPack.rules = customPack.rules.filter((r) => r.id !== id);
    customPack.rules.push({
      id,
      title: flags.title || message,
      executor: 'DIFF_PATTERN',
      severity: flags.severity || 'P0_BLOCKER',
      allow_disagree: false,
      scope: {
        ...(flags.ext ? { extensions: String(flags.ext).split(',') } : {}),
        ...(flags.zone ? { zones: String(flags.zone).split(',') } : {}),
        exclude_zones: ['TESTS'],
      },
      config: {
        patterns: [pattern],
        ignore_comments: !flags['comments-only'],
        ignore_strings: !flags['comments-only'],
        comments_only: Boolean(flags['comments-only']),
      },
      message,
    });
    const saved = saveRepoCustomOverlay(repoRoot, customPack, { inRepo: Boolean(flags['in-repo']) });
    console.log(`Added custom DIFF_PATTERN rule "${id}" (${saved.source}: ${saved.path})`);
    return;
  }

  if (sub === 'add-rubric') {
    const id = flags.id;
    const title = flags.title;
    const prompt = flags.prompt;
    if (!id || !title || !prompt) throw new Error('Required: --id <ID> --title "<TITLE>" --prompt "<PROMPT>"');
    customPack.rules = customPack.rules.filter((r) => r.id !== id);
    customPack.rules.push({
      id,
      title,
      executor: 'LLM_RUBRIC',
      severity: flags.severity || 'P1_QUESTION',
      allow_disagree: true,
      scope: {
        ...(flags.ext ? { extensions: String(flags.ext).split(',') } : {}),
        ...(flags.zone ? { zones: String(flags.zone).split(',') } : {}),
        ...(flags.trigger ? { content_triggers: String(flags.trigger).split(',') } : {}),
      },
      prompt,
    });
    const saved = saveRepoCustomOverlay(repoRoot, customPack, { inRepo: Boolean(flags['in-repo']) });
    console.log(`Added custom LLM_RUBRIC rule "${id}" (${saved.source}: ${saved.path})`);
    return;
  }

  if (sub === 'override') {
    const ruleId = flags.id;
    if (!ruleId) throw new Error('Required: --id <RULE_ID> [--disable] [--severity P1_QUESTION] --reason "<REASON>"');
    customPack.overrides = customPack.overrides.filter((o) => o.rule_id !== ruleId);
    customPack.overrides.push({
      rule_id: ruleId,
      ...(flags.disable ? { enabled: false } : {}),
      ...(flags.severity ? { severity: flags.severity } : {}),
      reason: flags.reason || '',
    });
    const saved = saveRepoCustomOverlay(repoRoot, customPack, { inRepo: Boolean(flags['in-repo']) });
    // Validate audit policy immediately via resolveEffectiveProfile
    resolveEffectiveProfile(repoRoot);
    console.log(`Saved /custom override for "${ruleId}" (${saved.source}: ${saved.path})`);
    return;
  }

  throw new Error(`Unknown /custom subcommand "${sub}". Use: show | preset <name> | add-pattern | add-rubric | override`);
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  const rawCmd = positionals[0];
  if (!rawCmd || rawCmd === 'help' || flags.help || flags.h) {
    printHelp();
    return;
  }
  const cmd = rawCmd.startsWith('/') ? rawCmd.slice(1) : rawCmd;

  if (cmd === 'packs') {
    const packs = listAvailablePacks();
    console.log('Available L1 Domain Packs:');
    for (const p of packs) {
      console.log(`  - ${p.id}@${p.version} [${p.source}] — ${p.description}`);
    }
    return;
  }

  if (cmd === 'remote') {
    const sub = positionals[1];
    if (sub === 'set') {
      const url = positionals[2];
      if (!url) throw new Error('Usage: critique remote set <git-url> [--name default]');
      const cfg = setRemoteRegistry(url, flags.name || 'default');
      console.log(`Configured remote pack registry (${flags.name || 'default'}): ${url}`);
      console.log(`Total remotes: ${cfg.remotes.length}`);
      return;
    }
    const cfg = loadGlobalConfig();
    console.log(JSON.stringify(cfg, null, 2));
    return;
  }

  if (cmd === 'sync') {
    const res = syncRemoteRegistries(flags.name || null);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'publish') {
    const packId = positionals[1];
    if (!packId) throw new Error('Usage: critique /publish <pack-id> [--remote default] [--message "..."]');
    const res = publishPackToRemote(packId, flags.remote || 'default', flags.message || null);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'llm') {
    const sub = positionals[1] || 'show';
    if (sub === 'config') {
      const cur = loadLlmConfig();
      const allowedHosts = flags['allow-host']
        ? String(flags['allow-host']).split(',').map((s) => s.trim()).filter(Boolean)
        : cur.allowedHosts;
      const next = {
        provider: flags.provider || cur.provider,
        base_url: flags['base-url'] || cur.baseUrl,
        allowed_hosts: allowedHosts,
        model: flags.model || cur.model,
        api_key: flags['api-key'] || cur.apiKey,
        timeout_ms: flags.timeout ? Number(flags.timeout) : cur.timeoutMs,
      };
      saveLlmConfig(next);
      console.log(`Saved LLM config (0600): provider=${next.provider}, model=${next.model}, base_url=${next.base_url || '(unset)'}, allowed_hosts=${JSON.stringify(next.allowed_hosts)}, api_key=${next.api_key ? '***set***' : '(empty)'}`);
      return;
    }
    const cur = loadLlmConfig();
    console.log(JSON.stringify({ ...cur, apiKey: cur.apiKey ? '***set***' : '(empty)' }, null, 2));
    return;
  }

  if (cmd === 'stats') {
    let repoKey = null;
    let profileName = null;
    if (!flags.all) {
      try {
        const rr = getRepo(flags);
        repoKey = getRepoKey(rr);
        profileName = resolveEffectiveProfile(rr).profileName;
      } catch {
        // outside git repo: fall back to all
      }
    }
    const gov = computeTricorderGovernanceStats({ repoKey, profileName, minSamples: 20 });
    if (flags.json) {
      console.log(JSON.stringify(gov, null, 2));
      return;
    }
    console.log(`\nTricorder Governance & Resolution Stats (scope=${gov.scope.repoKey}/${gov.scope.profileName}, threshold > ${gov.thresholdPct}, min samples >= ${gov.minSamples})`);
    console.log(`Overall L2: Samples=${gov.totalSamples} | Not-Useful=${gov.overallNotUsefulPct} | Resolution Rate=${gov.overallResolutionPct} | Alerts=${gov.alertCount}\n`);
    for (const r of gov.rules) {
      console.log(`  [${r.status.padEnd(21)}] ${r.rule_id.padEnd(14)} hits=${r.hits} disagree=${r.disagrees ?? '—'} fixed=${r.fixedInNewSha} notUseful=${r.notUsefulPct} res=${r.resolutionPct}`);
    }
    return;
  }

  if (cmd === 'bench') {
    const report = await runCarBugBench();
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log(`\n=== ${report.suite} (${report.passedCases}/${report.totalCases} PASS) ===`);
    console.log(`Precision: ${report.metrics.precision} | Recall: ${report.metrics.recall} | F1: ${report.metrics.f1} (TP=${report.metrics.tp}, FP=${report.metrics.fp}, FN=${report.metrics.fn}, TN=${report.metrics.tn})\n`);
    for (const c of report.cases) {
      console.log(`  ${c.pass ? '✓' : '✗'} [${c.id}] ${c.name}`);
      console.log(`      expected: ${c.expected} | actual: ${c.actual}`);
    }
    if (report.passedCases !== report.totalCases) process.exit(1);
    return;
  }

  if (cmd === 'mcp') {
    const defaultRepoRoot = flags.repo ? resolveRepoRoot(flags.repo) : null;
    startCritiqueMcpStdioServer({ defaultRepoRoot });
    return;
  }

  const repoRoot = getRepo(flags);

  if (cmd === 'install') {
    const spec = positionals[1];
    if (!spec) throw new Error('Usage: critique /install <pack[@version]> [--in-repo]');
    const res = installPackForRepo(repoRoot, spec, { inRepo: Boolean(flags['in-repo']) });
    console.log(`Installed L1 pack "${res.pack.id}@${res.pack.version}" (${res.storage}: ${res.path})`);
    return;
  }

  if (cmd === 'uninstall') {
    const packId = positionals[1];
    if (!packId) throw new Error('Usage: critique /uninstall <pack-id>');
    const res = uninstallPackForRepo(repoRoot, packId);
    console.log(res.removed ? `Uninstalled "${packId}".` : `Pack "${packId}" was not installed.`);
    return;
  }

  if (cmd === 'custom') {
    handleCustomCommand(positionals.slice(1), flags, repoRoot);
    return;
  }

  if (cmd === 'rules') {
    const profile = resolveEffectiveProfile(repoRoot);
    console.log(`Repo: ${repoRoot}`);
    console.log(`Profile: ${profile.profileName} | Fingerprint: ${profile.rulesFingerprint}`);
    console.log(`Stack: ${profile.stackSummary.join(' + ')}`);
    console.log(`Zones: ${profile.zones.map((z) => `${z.id}(${z.risk})`).join(', ')}`);
    console.log('\nEffective Rules:');
    for (const r of profile.rules) {
      const state = r.enabled ? 'ON ' : 'OFF';
      const ov = r._overridden ? ` [overridden: ${r._override_reason}]` : '';
      console.log(`  [${state}] [${r._layer}] ${r.id.padEnd(12)} ${r.severity.padEnd(11)} ${r.executor.padEnd(23)} ${r.title}${ov}`);
    }
    return;
  }

  if (cmd === 'hook') {
    handleHookCommand(positionals[1] || 'status', repoRoot);
    return;
  }

  if (cmd === 'pre-push') {
    const profile = resolveEffectiveProfile(repoRoot);
    const lines = await readStdinLines();
    const res = evaluatePrePushGate(repoRoot, profile, lines);
    if (!res.allowed) {
      console.error('\n[Critique Workbench] PUSH BLOCKED — Commit is not review-ready:\n');
      for (const f of res.failures) {
        console.error(`  ✗ ${f.remoteRef} (${f.localSha.slice(0, 7)}): ${f.reason}`);
      }
      console.error('\nRun "critique ui" (or "critique check" + "critique sign") to issue a SHA-bound review-ready token.');
      console.error('Emergency escape hatch: critique bypass --reason "<why>"\n');
      process.exit(1);
    }
    for (const c of res.checked) {
      if (c.action === 'ALLOW_REVIEW_READY') {
        console.log(`[Critique Workbench] PASS (${c.localSha.slice(0, 7)}): review-ready / 对齐 Critique LGTM -> ${c.remoteRef}`);
      } else if (c.action === 'ALLOW_BYPASSED') {
        console.log(`[Critique Workbench] BYPASSED (${c.localSha.slice(0, 7)}): ${c.token.reason} -> ${c.remoteRef}`);
      }
    }
    return;
  }

  if (cmd === 'check') {
    const sarifPaths = flags.sarif ? String(flags.sarif).split(',').map((s) => s.trim()).filter(Boolean) : [];
    const result = await runReviewPipeline(repoRoot, {
      range: flags.range || null,
      wip: Boolean(flags.wip),
      skipLlm: Boolean(flags['no-llm']),
      deep: Boolean(flags.deep),
      passes: flags.passes ? Number(flags.passes) : null,
      sarifPaths,
    });
    if (flags.json) {
      console.log(JSON.stringify({ session: result.session, readiness: result.readiness, explain: result.explain }, null, 2));
      return;
    }
    const { session, readiness, explain } = result;
    console.log(`\nRepo: ${session.repoName} | SHA: ${session.shortSha} | Profile: ${session.profileName} | CL: ${session.clSize.tier} (+${session.stats.additions}/-${session.stats.deletions}, ${session.stats.fileCount} files)`);
    console.log(`Rules Stack: ${session.stackSummary.join(' + ')} (fingerprint: ${session.rulesFingerprint})`);
    if (session.walkthrough?.headline) {
      console.log(`Walkthrough: ${session.walkthrough.headline}`);
    }
    if (session.clSize.warnSplit) {
      console.log('⚠ CL Size Warning: Consider running "critique plan-stack --wip" to split into a Gerrit Relation Chain.');
    }
    console.log(`\nLayer 1 Deterministic Gate [${explain?.astGrep?.available ? explain.astGrep.version : 'regex-fallback'}]: ${session.layer1.passed ? 'PASS' : `FAIL (${session.layer1.p0Count} P0_BLOCKER)`}`);
    for (const r of session.layer1.ruleResults) {
      console.log(`  ${r.status === 'PASS' ? '✓' : '✗'} [${r.id}] (${r.engine || r.executor}) ${r.title} (${r.hitCount} hits)`);
    }
    if (session.layer1.sarif?.tools?.length) {
      console.log(`  [SARIF] Tools: ${session.layer1.sarif.tools.join(', ')} — ${session.layer1.sarif.acceptedCount} diff-scoped hits (${session.layer1.sarif.skippedOutOfDiff} out-of-diff skipped)`);
    }
    console.log(`\nLayer 2 AI Critic: ${session.layer2.status} — ${session.layer2.message}`);
    if ((session.fixedFromPriorSha || []).length > 0) {
      console.log(`\nCross-SHA Auto-Resolved (${session.fixedFromPriorSha.length} FIXED_IN_NEW_SHA):`);
      for (const fx of session.fixedFromPriorSha) {
        console.log(`  ✓ [${fx.rule_id}] ${fx.anchor.file}:${fx.anchor.line} (fixed vs ${fx.priorSha})`);
      }
    }
    if (session.findings.length > 0) {
      console.log('\nFindings:');
      for (const f of session.findings) {
        const voteTag = f.votes && f.votes.total > 1 ? `[votes:${f.votes.count}/${f.votes.total}]` : '';
        console.log(`  [${f.source}][${f.severity}][${f.state}]${voteTag} (${f.id})`);
        console.log(`    ${f.anchor.file}:${f.anchor.line} — ${f.evidence}`);
      }
    }
    if (flags.explain && explain) {
      console.log('\n--- White-Box Explain Ledger ---');
      console.log(JSON.stringify(explain, null, 2));
    }
    console.log(`\nReadiness: ${readiness.canSignReviewReady ? 'READY TO SIGN (review-ready / 对齐 Critique LGTM)' : 'NOT READY'}`);
    for (const b of readiness.blockers) console.log(`  - ${b}`);
    return;
  }

  if (cmd === 'explain') {
    const sha = flags.wip ? computeCurrentWipSha(repoRoot).wipSha : getHeadSha(repoRoot);
    let session = loadSession(repoRoot, sha);
    if (!session) {
      const res = await runReviewPipeline(repoRoot, { wip: Boolean(flags.wip), skipLlm: true });
      session = res.session;
    }
    if (flags.json) {
      console.log(JSON.stringify({ explain: session.explain, walkthrough: session.walkthrough, blastRadius: session.blastRadius }, null, 2));
      return;
    }
    console.log(`\n=== White-Box Explain (${session.repoName} @ ${session.shortSha}) ===`);
    console.log(`AST Engine: ${session.explain?.astGrep?.available ? session.explain.astGrep.version : 'unavailable (regex fallback)'}`);
    console.log(`LLM Host: ${session.explain?.llmHost || 'unconfigured (fail-closed)'}`);
    console.log(`Walkthrough: ${session.walkthrough?.headline || 'N/A'}`);
    console.log(`Blast Radius Coverage: ${session.blastRadius?.expandedFileCount ?? 0}/${session.blastRadius?.totalFileCount ?? session.stats.fileCount} files (${session.blastRadius?.coveragePct ?? 100}%) | 1-Hop=${session.blastRadius?.hop1Count ?? 0}, 2-Hop=${session.blastRadius?.hop2Count ?? 0}, Dagger=${session.blastRadius?.daggerEdgeCount ?? 0}, XML=${session.blastRadius?.xmlEdgeCount ?? 0}`);
    console.log(`Layer 2 Triggered: ${(session.layer2?.triggeredIds || []).join(', ') || 'none'}`);
    if ((session.layer2?.skippedRubrics || []).length) {
      console.log('Layer 2 Skipped:');
      for (const s of session.layer2.skippedRubrics) console.log(`  - [${s.id}] ${s.reason}`);
    }
    const ps = session.layer2?.pipelineStats || {};
    console.log(`Bugbot Funnel: passes=${ps.passes ?? 0}, detectiveSteps=${ps.detectiveSteps ?? 0}, voteDropped=${(ps.droppedByVote || []).length}, judgeRejected=${(ps.judgeRejected || []).length}`);
    return;
  }

  if (cmd === 'fix') {
    const sha = flags.wip ? computeCurrentWipSha(repoRoot).wipSha : getHeadSha(repoRoot);
    const verifyCmd = flags['verify-cmd'] || null;
    const allowSuggestion = Boolean(flags['allow-suggestion']);
    const res = flags.apply
      ? applyVerifiedFixesLocally(repoRoot, sha, { dryRun: false, verifyCmd, allowSuggestion })
      : flags['dry-run']
        ? applyVerifiedFixesLocally(repoRoot, sha, { dryRun: true, verifyCmd, allowSuggestion })
        : verifyFixesInIsolatedWorktree(repoRoot, sha, { verifyCmd });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`\n[Fix Verify: ${res.verificationStatus}] ${res.message}`);
    if (res.patchDiff) {
      console.log('\n--- Fix-Only Unified Diff Preview ---');
      console.log(res.patchDiff);
    }
    if (!res.ok && res.candidateCount > 0) process.exit(1);
    return;
  }

  if (cmd === 'plan-stack') {
    const plan = planGerritStack(repoRoot, { wip: flags.wip !== false && !flags.commit, range: flags.range || null });
    if (flags.json) {
      console.log(JSON.stringify(plan, null, 2));
      return;
    }
    console.log(`\n=== Read-Only Gerrit Relation Chain Plan (${plan.repoName} @ ${plan.branch}) ===`);
    console.log(`Total: ${plan.totalFiles} files (+${plan.totalAdditions}/-${plan.totalDeletions}, overall CL ${plan.overallClSize.tier}) -> ${plan.clCount} ordered small CLs (cross-bucket deps: ${plan.crossBucketEdgeCount})\n`);
    for (const cl of plan.stack) {
      const deps = cl.dependsOn.length ? ` [depends on: ${cl.dependsOn.join(', ')}]` : '';
      console.log(`CL ${cl.clIndex}/${plan.clCount}: ${cl.title} (${cl.fileCount} files, +${cl.additions}/-${cl.deletions}, ${cl.clSize.tier})${deps}`);
      console.log(`  Rationale: ${cl.rationale}`);
      for (const f of cl.files.slice(0, 12)) console.log(`    - ${f}`);
      if (cl.files.length > 12) console.log(`    ... +${cl.files.length - 12} more`);
      console.log(`  Draft subject: ${cl.suggestedCommitSubject}`);
      console.log(`  Stage cmd: ${cl.gitAddCmd.slice(0, 180)}${cl.gitAddCmd.length > 180 ? ' ...' : ''}\n`);
    }
    console.log(`Note: ${plan.tip}`);
    return;
  }

  if (cmd === 'resolve') {
    const findingId = positionals[1];
    if (!findingId) throw new Error('Usage: critique resolve <findingId> --disagree --reason "<why>"');
    const sha = getHeadSha(repoRoot);
    const action = flags.disagree ? 'disagree' : flags.acknowledge ? 'acknowledge' : flags.reopen ? 'reopen' : null;
    if (!action) throw new Error('Specify --disagree, --acknowledge, or --reopen');
    const { session, finding } = resolveFinding(repoRoot, sha, findingId, {
      action,
      reason: flags.reason || '',
      category: flags.category || 'false_positive',
    });
    if (action === 'disagree' && !session.isWipPreview) {
      recordTricorderFeedback({
        repoKey: getRepoKey(repoRoot),
        profileName: session.profileName,
        commitSha: session.commitSha,
        fingerprint: finding.fingerprint || finding.id,
        ruleId: finding.rule_id,
        category: flags.category || 'false_positive',
        reason: flags.reason || '',
      });
    }
    console.log(`Updated finding ${findingId} -> ${finding.state}`);
    return;
  }

  if (cmd === 'sign') {
    const sha = getHeadSha(repoRoot);
    const profile = resolveEffectiveProfile(repoRoot);
    const session = loadSession(repoRoot, sha);
    if (!session) throw new Error(`No review session for HEAD ${sha.slice(0, 7)}. Run "critique check" first.`);
    if (flags['check-all-6q']) {
      const updates = session.manualChecklist.map((m) => ({
        id: m.id,
        checked: true,
        ...(m.id === 'Q6' && flags['q6-note'] ? { note: String(flags['q6-note']) } : {}),
      }));
      updateManualChecklist(repoRoot, sha, updates);
    } else if (flags['q6-note']) {
      updateManualChecklist(repoRoot, sha, [{ id: 'Q6', checked: true, note: String(flags['q6-note']) }]);
    }
    const token = issueReviewReadyToken(repoRoot, sha, profile.rulesFingerprint);
    console.log(`\n✓ Issued Token: ${token.label} (SHA: ${token.shortSha})\n`);
    console.log('--- Copy into Gerrit Commit Message / Review Note ---');
    console.log(token.summary);
    console.log('-----------------------------------------------------');
    return;
  }

  if (cmd === 'bypass') {
    const sha = getHeadSha(repoRoot);
    const profile = resolveEffectiveProfile(repoRoot);
    const token = issueBypassToken(repoRoot, sha, profile, flags.reason || '');
    console.log(`⚠ Issued audited BYPASSED token for ${token.shortSha}: ${token.reason}`);
    return;
  }

  if (cmd === 'summary') {
    const sha = getHeadSha(repoRoot);
    const token = loadToken(repoRoot, sha);
    if (token?.summary) {
      console.log(token.summary);
      return;
    }
    const session = loadSession(repoRoot, sha);
    if (!session) throw new Error(`No review session for ${sha.slice(0, 7)}. Run "critique check" first.`);
    console.log(generateGerritSummary(session, 'REVIEW_READY'));
    return;
  }

  if (cmd === 'deliver') {
    const sarifPaths = flags.sarif ? String(flags.sarif).split(',').map((s) => s.trim()).filter(Boolean) : [];
    const report = await runDeliverPipeline(repoRoot, {
      dryRun: Boolean(flags['dry-run']),
      wip: Boolean(flags.wip),
      skipDeploy: Boolean(flags['skip-deploy']),
      skipBuild: Boolean(flags['skip-build']),
      skipDevice: Boolean(flags['skip-device']),
      hotres: Boolean(flags.hotres),
      flow: flags.flow || 'driving-restriction-ux',
      tierB: Boolean(flags['tier-b']),
      allowTier2: Boolean(flags['allow-tier2']),
      serial: flags.serial || null,
      channel: flags.channel || null,
      buildType: flags['build-type'] || null,
      gdeviceConfig: flags['gdevice-config'] || null,
      gdeviceBin: flags['gdevice-bin'] || null,
      mcpBin: flags['mcp-bin'] || null,
      skipLlm: Boolean(flags['no-llm']),
      deep: Boolean(flags.deep),
      passes: flags.passes ? Number(flags.passes) : null,
      sarifPaths,
      pushRef: flags['push-ref'] || null,
      remote: flags.remote || 'origin',
    });
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\n=== 3-Pillar Closed-Loop Deliver (${report.shortSha}${report.dryRun ? ' · DRY-RUN' : ''}) ===`);
      console.log(`  1. gdevice Deploy   : ${report.stages.deploy.status}${report.stages.deploy.localApkSha256 ? ` (apk:${report.stages.deploy.localApkSha256.slice(0, 12)}, serial:${report.stages.deploy.serial || 'auto'})` : ''}${report.stages.deploy.error ? ` — ${report.stages.deploy.error}` : ''}`);
      console.log(`  2. car-device-mcp   : ${report.stages.deviceVerify.status}${report.stages.deviceVerify.bindingStatus ? ` (${report.stages.deviceVerify.bindingStatus}, ${report.stages.deviceVerify.passedSteps}/${report.stages.deviceVerify.stepCount})` : ''}${report.stages.deviceVerify.error ? ` — ${report.stages.deviceVerify.error}` : ''}`);
      console.log(`  3. Critique Review  : ${report.stages.critique.status}${report.stages.critique.dynamicEvidenceStatus ? ` (evidence:${report.stages.critique.dynamicEvidenceStatus}${report.stages.critique.deviceArtifactVerified ? ' · APK-VERIFIED' : ''})` : ''}`);
      console.log(`  4. Gerrit Push Gate : ${report.stages.push.status}${report.stages.push.pushRef ? ` -> ${report.stages.push.pushRef}` : ''}${report.stages.push.error ? ` — ${report.stages.push.error}` : ''}`);
      if (report.stages.push.reasons?.length) {
        for (const r of report.stages.push.reasons) console.log(`     ✗ ${r}`);
      }
      if (report.stages.critique.gerritSummary) {
        console.log('\n--- Gerrit Summary ---');
        console.log(report.stages.critique.gerritSummary);
        console.log('----------------------');
      }
    }
    if (!report.ok) process.exit(1);
    return;
  }

  if (cmd === 'ui') {
    const port = flags.port !== undefined ? Number(flags.port) : 0;
    const srv = await startWorkbenchServer(repoRoot, {
      port,
      wip: Boolean(flags.wip),
      skipLlm: Boolean(flags['no-llm']),
      range: flags.range || null,
    });
    console.log(`\nCritique Workbench UI running at: ${srv.url}`);
    console.log(`Repository: ${repoRoot} (mode: ${flags.wip ? 'wip' : 'head'})`);
    console.log(`Security: Host allowlist + Origin + CSRF token + random port (${srv.port})`);
    console.log('Press Ctrl+C to stop.\n');
    return;
  }

  throw new Error(`Unknown command "${rawCmd}". Run "critique --help".`);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
