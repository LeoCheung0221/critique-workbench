import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  CRITIQUE_MCP_TOOLS,
  validateCritiqueToolArgs,
  handleCritiqueMcpRequest,
} from '../src/mcp-server.mjs';
import { getHeadSha } from '../src/git.mjs';
import { saveSession, loadSession } from '../src/state.mjs';

function initTempGitRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'critique-mcp-test-'));
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir });
  fs.writeFileSync(path.join(dir, 'App.kt'), 'class App {\n    fun ok() = 1\n}\n');
  execFileSync('git', ['add', '.'], { cwd: dir });
  execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
  return dir;
}

test('critique MCP server exposes read-only tools, enforces schema/type/null checks, and blocks range option injection', async () => {
  const nullResp = await handleCritiqueMcpRequest(null);
  assert.equal(nullResp.error.code, -32600);

  const initResp = await handleCritiqueMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(initResp.result.serverInfo.name, 'critique-workbench-mcp');

  const listResp = await handleCritiqueMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const names = listResp.result.tools.map((t) => t.name);
  assert.deepEqual(names, CRITIQUE_MCP_TOOLS.map((t) => t.name));

  // Rejects unknown arguments, internal `_`-prefixed arguments, and wrong types
  assert.throws(
    () => validateCritiqueToolArgs('critique_deliver_dryrun', { pushRef: 'refs/for/main' }),
    /Unexpected argument "pushRef"/
  );
  assert.throws(
    () => validateCritiqueToolArgs('critique_scan', { _internal: true }),
    /Security policy rejected internal argument/
  );
  assert.throws(
    () => validateCritiqueToolArgs('critique_scan', { wip: 'yes' }),
    /Argument "wip" must be a boolean/
  );
  assert.throws(
    () => validateCritiqueToolArgs('critique_scan', { repo_path: 123 }),
    /Argument "repo_path" must be a string/
  );

  // P0-1 regression: git option injection via `range` (`--output=...`) MUST be blocked without touching disk
  const repo = initTempGitRepo();
  const victim = path.join(repo, 'victim.txt');
  fs.writeFileSync(victim, 'DO_NOT_TRUNCATE');
  try {
    const evilResp = await handleCritiqueMcpRequest(
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'critique_scan',
          arguments: { repo_path: repo, wip: false, skip_llm: true, range: `--output=${victim}` },
        },
      },
      { defaultRepoRoot: repo }
    );
    assert.equal(evilResp.result.isError, true);
    assert.match(evilResp.result.content[0].text, /Invalid git range/);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'DO_NOT_TRUNCATE');
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('critique MCP scan and deliver dry-run are strictly non-persisting and never clear existing L2 blockers', async () => {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const isolatedHome = fs.mkdtempSync(path.join(os.tmpdir(), 'critique-mcp-home-'));
  process.env.CRITIQUE_WORKBENCH_HOME = isolatedHome;
  const repo = initTempGitRepo();
  try {
    const headSha = getHeadSha(repo);
    // Seed an existing persisted HEAD session with an unresolved LLM_L2 P0 blocker
    saveSession(repo, {
      commitSha: headSha,
      shortSha: headSha.slice(0, 7),
      branch: 'main',
      rulesFingerprint: 'fp-seed',
      layer1: { ran: true, passed: true, p0Count: 0, ruleResults: [] },
      layer2: { status: 'COMPLETED', model: 'seed-model' },
      findings: [
        {
          id: 'L2-SEED-1',
          source: 'LLM_L2',
          severity: 'P0_BLOCKER',
          ruleId: 'R-SEED',
          title: 'Seeded L2 Blocker',
          state: 'OPEN',
        },
      ],
      manualChecklist: [],
      files: [],
    });

    // Running MCP scan (skip_llm: true) and deliver dry-run MUST NOT overwrite the seeded HEAD session
    const scanResp = await handleCritiqueMcpRequest(
      {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'critique_scan',
          arguments: { repo_path: repo, wip: false, skip_llm: true },
        },
      },
      { defaultRepoRoot: repo }
    );
    assert.equal(scanResp.result.isError, false);
    const payload = JSON.parse(scanResp.result.content[0].text);
    assert.equal(payload.layer1.passed, true);

    const dryResp = await handleCritiqueMcpRequest(
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'critique_deliver_dryrun',
          arguments: {
            repo_path: repo,
            skip_build: true,
            skip_deploy: true,
            skip_device: true,
            skip_llm: true,
          },
        },
      },
      { defaultRepoRoot: repo }
    );
    assert.equal(dryResp.result.isError, false);
    const dryData = JSON.parse(dryResp.result.content[0].text);
    assert.equal(dryData.dryRun, true);

    // Persisted session MUST still have the original L2 COMPLETED blocker intact!
    const persisted = loadSession(repo, headSha);
    assert.equal(persisted.layer2.status, 'COMPLETED');
    assert.equal(persisted.findings.length, 1);
    assert.equal(persisted.findings[0].id, 'L2-SEED-1');

    const readyResp = await handleCritiqueMcpRequest(
      {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'critique_readiness',
          arguments: { repo_path: repo, wip: false },
        },
      },
      { defaultRepoRoot: repo }
    );
    assert.equal(readyResp.result.isError, false);
    const readyData = JSON.parse(readyResp.result.content[0].text);
    assert.equal(readyData.hasSession, true);
    assert.equal(readyData.targetSha, headSha);
  } finally {
    if (prevHome === undefined) delete process.env.CRITIQUE_WORKBENCH_HOME;
    else process.env.CRITIQUE_WORKBENCH_HOME = prevHome;
    fs.rmSync(isolatedHome, { recursive: true, force: true });
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
