import readline from 'node:readline';
import { resolveRepoRoot, getHeadSha, computeCurrentWipSha } from './git.mjs';
import { runReviewPipeline } from './runner.mjs';
import { resolveEffectiveProfile } from './registry.mjs';
import { loadSession, loadToken, evaluateReadiness, loadDeployReceipt } from './state.mjs';
import { planGerritStack } from './plan-stack.mjs';
import { runDeliverPipeline } from './gdevice.mjs';

/**
 * Thin, strictly read-only / dry-run MCP stdio server for Critique Workbench.
 *
 * Security invariants:
 * - Zero mutations to target Git repositories (never applies fixes, never modifies hooks, never pushes to Gerrit).
 * - `critique_deliver_dryrun` unconditionally forces `dryRun: true` and `pushRef: null`.
 * - Strict runtime JSON-Schema validation (`additionalProperties: false`, blocks `_`-prefixed keys).
 */
export const CRITIQUE_MCP_TOOLS = [
  {
    name: 'critique_scan',
    description:
      'Run Critique Workbench Layer 1 (ast-grep AST + cross-module dep + SARIF) + 2-Hop Codegraph + optional Layer 2 LLM Critic on a Git repository (read-only analysis).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repo_path: { type: 'string', description: 'Absolute path to target Git repository (defaults to server repo).' },
        wip: { type: 'boolean', description: 'Review uncommitted working-tree changes instead of HEAD commit (default: true).' },
        skip_llm: { type: 'boolean', description: 'Skip Layer 2 LLM critic for fast deterministic L1-only scan (default: false).' },
        range: { type: 'string', description: 'Optional git commit range (e.g. HEAD~1..HEAD) when wip is false.' },
        deep: { type: 'boolean', description: 'Enable deep multi-pass majority voting for Layer 2 (default: false).' },
      },
    },
  },
  {
    name: 'critique_readiness',
    description:
      'Inspect current review-ready gate status, SHA-bound token, deploy receipt, and Evidence v2 dynamic device verification binding for a repository (zero LLM calls).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repo_path: { type: 'string' },
        wip: { type: 'boolean', description: 'Inspect WIP preview SHA instead of HEAD commit (default: false).' },
      },
    },
  },
  {
    name: 'critique_plan_stack',
    description:
      'Run 100% read-only Gerrit Relation Chain CL stack planner over current changes to suggest clean split boundaries (never modifies Git history).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repo_path: { type: 'string' },
        wip: { type: 'boolean', description: 'Analyze uncommitted working-tree changes (default: true).' },
      },
    },
  },
  {
    name: 'critique_deliver_dryrun',
    description:
      'Run a strictly read-only dry-run preflight of the 3-pillar delivery pipeline (gdevice binary + car-device-mcp binary + critique rules & gate status). Never builds, deploys, or pushes.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repo_path: { type: 'string' },
        flow: { type: 'string', description: 'Optional car-device-mcp YAML flow template or path.' },
        serial: { type: 'string', description: 'Optional target ADB device serial.' },
        skip_build: { type: 'boolean', description: 'Skip gdevice build preflight stage.' },
        skip_deploy: { type: 'boolean', description: 'Skip gdevice deploy preflight stage.' },
        skip_device: { type: 'boolean', description: 'Skip car-device-mcp verification preflight stage.' },
        skip_llm: { type: 'boolean', description: 'Skip Layer 2 LLM check during dry-run (default: true).' },
      },
    },
  },
];

const TOOL_BY_NAME = new Map(CRITIQUE_MCP_TOOLS.map((t) => [t.name, t]));

const SAFE_RANGE_RE = /^([A-Za-z0-9_./~^@{}-]+)(\.\.\.?)([A-Za-z0-9_./~^@{}-]+)$/;

export function validateSafeGitRange(range) {
  const s = String(range || '').trim();
  const m = s.match(SAFE_RANGE_RE);
  if (!m || s.startsWith('-') || m[1].startsWith('-') || m[3].startsWith('-')) {
    throw new Error(`Invalid git range "${s}": expected <revA>..<revB> or <revA>...<revB> (options not allowed).`);
  }
  return s;
}

export function validateCritiqueToolArgs(toolName, rawArgs) {
  const def = TOOL_BY_NAME.get(toolName);
  if (!def) {
    throw new Error(`Unknown MCP tool "${toolName}".`);
  }
  if (rawArgs === undefined || rawArgs === null) return {};
  if (typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    throw new Error(`Tool "${toolName}" arguments must be a JSON object.`);
  }
  const schema = def.inputSchema || {};
  const props = schema.properties || {};

  for (const key of Object.keys(rawArgs)) {
    if (key.startsWith('_')) {
      throw new Error(`Security policy rejected internal argument "${key}".`);
    }
    if (schema.additionalProperties === false && !Object.prototype.hasOwnProperty.call(props, key)) {
      throw new Error(`Unexpected argument "${key}" for tool "${toolName}".`);
    }
  }

  const clean = {};
  for (const [key, val] of Object.entries(rawArgs)) {
    if (val === undefined) continue;
    const prop = props[key];
    if (prop) {
      if (prop.type === 'string' && typeof val !== 'string') {
        throw new Error(`Argument "${key}" must be a string.`);
      }
      if (prop.type === 'boolean' && typeof val !== 'boolean') {
        throw new Error(`Argument "${key}" must be a boolean.`);
      }
    }
    clean[key] = val;
  }
  return clean;
}

async function executeCritiqueTool(toolName, args, defaultRepoRoot) {
  const repoRoot = resolveRepoRoot(args.repo_path || defaultRepoRoot || process.cwd());

  if (toolName === 'critique_scan') {
    const wip = args.wip !== undefined ? Boolean(args.wip) : true;
    const safeRange = !wip && args.range ? validateSafeGitRange(args.range) : null;
    const res = await runReviewPipeline(repoRoot, {
      wip,
      skipLlm: Boolean(args.skip_llm),
      range: safeRange,
      deep: Boolean(args.deep),
      noPersist: true,
      skipTelemetry: true,
    });
    const ses = res.session;
    return {
      repoRoot,
      commitSha: ses.commitSha,
      isWipPreview: Boolean(ses.isWipPreview),
      branch: ses.branch,
      clSize: ses.clSize,
      readiness: res.readiness,
      layer1: {
        passed: ses.layer1?.passed,
        p0Count: ses.layer1?.p0Count ?? 0,
        p1Count: ses.layer1?.p1Count ?? 0,
      },
      layer2: {
        status: ses.layer2?.status,
        model: ses.layer2?.model || null,
        message: ses.layer2?.message || null,
      },
      blastRadius: ses.explain?.blastRadius || null,
      dynamicEvidence: ses.explain?.dynamicEvidenceBinding || null,
      findings: (ses.findings || []).map((f) => ({
        id: f.id,
        source: f.source,
        severity: f.severity,
        ruleId: f.ruleId,
        title: f.title,
        status: f.status,
        file: f.anchor?.file || null,
        line: f.anchor?.line || null,
        message: f.message,
      })),
    };
  }

  if (toolName === 'critique_readiness') {
    const wip = Boolean(args.wip);
    const sha = wip ? computeCurrentWipSha(repoRoot).wipSha : getHeadSha(repoRoot);
    const profile = resolveEffectiveProfile(repoRoot);
    const session = loadSession(repoRoot, sha);
    const token = wip ? null : loadToken(repoRoot, sha);
    const deployReceipt = loadDeployReceipt(repoRoot, sha);
    const headSha = getHeadSha(repoRoot);
    const readiness = session
      ? evaluateReadiness(session, {
          currentHeadSha: headSha,
          currentRulesFingerprint: profile.rulesFingerprint,
        })
      : null;
    return {
      repoRoot,
      targetSha: sha,
      isWipPreview: wip,
      profileName: profile.profileName,
      rulesFingerprint: profile.rulesFingerprint,
      hasSession: Boolean(session),
      readiness,
      token: token
        ? { type: token.type, commitSha: token.commitSha, issuedAt: token.issuedAt }
        : null,
      deployReceipt: deployReceipt
        ? {
            apkSha256: deployReceipt.apkSha256 || null,
            serial: deployReceipt.serial || null,
            deployedAt: deployReceipt.deployedAt || null,
          }
        : null,
      dynamicEvidence: session?.dynamicEvidence
        ? {
            status: session.dynamicEvidence.status,
            bindingStatus: session.dynamicEvidence.bindingStatus,
            playbookId: session.dynamicEvidence.playbookId,
          }
        : null,
    };
  }

  if (toolName === 'critique_plan_stack') {
    const wip = args.wip !== undefined ? Boolean(args.wip) : true;
    return planGerritStack(repoRoot, { wip });
  }

  if (toolName === 'critique_deliver_dryrun') {
    // Hard-lock dryRun: true and pushRef: null so MCP never executes unsupervised deploys/pushes.
    return runDeliverPipeline(repoRoot, {
      dryRun: true,
      pushRef: null,
      flow: args.flow || null,
      serial: args.serial || null,
      skipBuild: Boolean(args.skip_build),
      skipDeploy: Boolean(args.skip_deploy),
      skipDevice: Boolean(args.skip_device),
      skipLlm: args.skip_llm !== undefined ? Boolean(args.skip_llm) : true,
    });
  }

  throw new Error(`Unhandled MCP tool "${toolName}".`);
}

export async function handleCritiqueMcpRequest(msg, { defaultRepoRoot = process.cwd() } = {}) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request: expected JSON-RPC object' },
    };
  }
  const id = msg.id;
  const method = msg.method;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'critique-workbench-mcp', version: '0.1.0' },
      },
    };
  }

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: CRITIQUE_MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const params = msg.params || {};
    const toolName = params.name;
    try {
      const cleanArgs = validateCritiqueToolArgs(toolName, params.arguments || {});
      const data = await executeCritiqueTool(toolName, cleanArgs, defaultRepoRoot);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${err.message}` }],
          isError: true,
        },
      };
    }
  }

  if (id === undefined) return null;
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startCritiqueMcpStdioServer({ defaultRepoRoot = process.cwd() } = {}) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let chain = Promise.resolve();

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n'
      );
      return;
    }

    chain = chain
      .then(async () => {
        const resp = await handleCritiqueMcpRequest(msg, { defaultRepoRoot });
        if (resp) {
          process.stdout.write(JSON.stringify(resp) + '\n');
        }
      })
      .catch((err) => {
        process.stderr.write(`[critique-mcp] internal RPC error: ${err.message}\n`);
      });
  });
}
