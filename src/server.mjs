import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { WORKBENCH_ROOT, getRepoKey } from './paths.mjs';
import {
  getHeadSha,
  computeCurrentWipSha,
  getCommitAuthorEmail,
  getLocalGitUserEmail,
  readRepoFileLines,
} from './git.mjs';
import {
  resolveEffectiveProfile,
  listAvailablePacks,
  installPackForRepo,
  uninstallPackForRepo,
  syncRemoteRegistries,
} from './registry.mjs';
import { runReviewPipeline } from './runner.mjs';
import {
  loadLlmConfig,
  recordTricorderFeedback,
  computeTricorderGovernanceStats,
  runFindingFollowUpReply,
} from './llm-critic.mjs';
import { planGerritStack } from './plan-stack.mjs';
import { verifyFixesInIsolatedWorktree } from './worktree-fix.mjs';
import {
  loadSession,
  loadSessionDiff,
  loadToken,
  evaluateReadiness,
  resolveFinding,
  appendFindingThread,
  updateManualChecklist,
  updateReviewedFiles,
  issueReviewReadyToken,
  issueBypassToken,
  generateGerritSummary,
  computeWipBaselineNote,
} from './state.mjs';

const MAX_BODY_BYTES = 1024 * 1024; // 1MB strict limit
const ALLOWED_IMAGE_EXTS = new Map([
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.webp', 'image/webp'],
]);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sendJson(res, status, payload, { close = false } = {}) {
  const body = JSON.stringify(payload);
  const headers = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
  };
  if (close) headers.connection = 'close';
  res.writeHead(status, headers);
  res.end(body);
}

function safeTokenEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isAllowedHost(hostHeader, port) {
  if (!hostHeader || typeof hostHeader !== 'string') return false;
  const lower = hostHeader.trim().toLowerCase();
  return (
    lower === `127.0.0.1:${port}` ||
    lower === `localhost:${port}` ||
    lower === `[::1]:${port}`
  );
}

function isAllowedOrigin(originHeader, port) {
  if (!originHeader || typeof originHeader !== 'string') return false;
  const lower = originHeader.trim().toLowerCase();
  return (
    lower === `http://127.0.0.1:${port}` ||
    lower === `http://localhost:${port}` ||
    lower === `http://[::1]:${port}`
  );
}

function enforceGetApiSecurity(req, csrfToken) {
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    throw new HttpError(403, `Forbidden cross-site fetch (${secFetchSite})`);
  }
  const tokenHeader = req.headers['x-critique-token'];
  if (!safeTokenEqual(Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader, csrfToken)) {
    throw new HttpError(403, 'Invalid or missing X-Critique-Token header');
  }
}

function enforcePostSecurity(req, port, csrfToken) {
  const origin = req.headers.origin;
  if (origin !== undefined && !isAllowedOrigin(origin, port)) {
    throw new HttpError(403, `Forbidden Origin header: ${origin}`);
  }
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    throw new HttpError(403, `Forbidden cross-site fetch (${secFetchSite})`);
  }
  const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (ct !== 'application/json') {
    throw new HttpError(415, 'Content-Type must be application/json');
  }
  const tokenHeader = req.headers['x-critique-token'];
  if (!safeTokenEqual(Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader, csrfToken)) {
    throw new HttpError(403, 'Invalid or missing X-Critique-Token CSRF header');
  }
}

async function readBody(req) {
  const cl = Number(req.headers['content-length'] || 0);
  if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) {
    throw new HttpError(413, 'Request body exceeds 1MB limit');
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, 'Request body exceeds 1MB limit');
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('JSON body must be an object');
    }
    return parsed;
  } catch (err) {
    throw new HttpError(400, `Invalid JSON body: ${err.message}`);
  }
}

function buildBootstrapHtml(uiTemplate, bootstrapData, cspNonce) {
  const safeJson = JSON.stringify(bootstrapData).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');
  const nonceAttr = cspNonce ? ` nonce="${cspNonce}"` : '';
  const scriptTag = `<script${nonceAttr}>window.__CRITIQUE_BOOTSTRAP__ = ${safeJson};</script>`;
  let html = uiTemplate.includes('<!--__CRITIQUE_BOOTSTRAP__-->')
    ? uiTemplate.replace('<!--__CRITIQUE_BOOTSTRAP__-->', scriptTag)
    : uiTemplate.replace('</head>', `${scriptTag}\n</head>`);
  if (cspNonce) {
    html = html.replace(/<script>(?!window\.__CRITIQUE_BOOTSTRAP__)/, `<script nonce="${cspNonce}">`);
  }
  return html;
}

function hydrateSessionFiles(repoRoot, session, { includeDiff = true } = {}) {
  if (!includeDiff) return session;
  const diffData = loadSessionDiff(repoRoot, session.commitSha);
  const diffMap = diffData?.files || {};
  return {
    ...session,
    files: (session.files || []).map((f) => ({
      ...f,
      hunks: diffMap[f.path]?.hunks || f.hunks || [],
      addedLines: diffMap[f.path]?.addedLines || f.addedLines || [],
      skeleton: diffMap[f.path]?.skeleton || f.skeleton || '',
    })),
  };
}

export async function startWorkbenchServer(
  repoRoot,
  { port = 0, skipLlm = false, range = null, wip = false, initialView = null } = {}
) {
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const defaultMode = wip ? 'wip' : 'head';
  const repoKey = getRepoKey(repoRoot);

  // Track active session SHA per mode independently (wip vs head)
  const modeShas = { wip: null, head: null };
  const planCache = new Map();
  let recheckInFlight = false;
  let fixVerifyInFlight = false;
  const replyInFlight = new Set();

  async function ensureModeSession(mode, { force = false, deep = false, passes = null, customSkipLlm = skipLlm, customRange = range } = {}) {
    const isWip = mode === 'wip';
    const profile = resolveEffectiveProfile(repoRoot);
    const liveHeadSha = getHeadSha(repoRoot);
    const targetSha = isWip ? computeCurrentWipSha(repoRoot).wipSha : liveHeadSha;

    const cached = !force ? loadSession(repoRoot, targetSha) : null;
    const hasDiffCache =
      !cached || !(cached.files || []).length || Boolean(loadSessionDiff(repoRoot, cached.commitSha));
    if (cached && cached.rulesFingerprint === profile.rulesFingerprint && hasDiffCache) {
      modeShas[mode] = cached.commitSha;
      return cached;
    }

    const res = await runReviewPipeline(repoRoot, {
      wip: isWip,
      skipLlm: customSkipLlm,
      range: isWip ? null : customRange,
      deep,
      passes,
    });
    modeShas[mode] = res.session.commitSha;
    return res.session;
  }

  // Bootstrap initial mode session before listening
  await ensureModeSession(defaultMode);

  const uiPath = path.join(WORKBENCH_ROOT, 'ui', 'index.html');
  let actualPort = port;

  const server = http.createServer(async (req, res) => {
    try {
      // 1. Host allowlist FIRST on EVERY route (including GET / & GET /stats) to block DNS Rebinding!
      if (!isAllowedHost(req.headers.host, actualPort)) {
        sendJson(res, 403, { error: 'Forbidden Host header (DNS rebinding protection)' });
        return;
      }

      const url = new URL(req.url || '/', `http://127.0.0.1:${actualPort}`);
      const pathname = url.pathname;

      if (req.method === 'GET' && (pathname === '/' || pathname === '/stats' || pathname === '/rules')) {
        const uiTemplate = fs.readFileSync(uiPath, 'utf8');
        const llmCfg = loadLlmConfig();
        const cspNonce = crypto.randomBytes(16).toString('base64');
        const html = buildBootstrapHtml(
          uiTemplate,
          {
            csrfToken,
            initialMode: defaultMode,
            initialView:
              pathname === '/stats'
                ? 'stats'
                : pathname === '/rules'
                  ? 'rules'
                  : initialView || 'overview',
            llmHost: llmCfg.host || null,
            llmConfigured: llmCfg.configured,
            repoKey,
          },
          cspNonce
        );
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'x-frame-options': 'DENY',
          'content-security-policy':
            `default-src 'self'; script-src 'self' 'nonce-${cspNonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`,
        });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/evidence-image') {
        const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
        if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
          sendJson(res, 403, { error: 'Forbidden cross-site image request' });
          return;
        }
        const reqPath = url.searchParams.get('path') || '';
        const mcpHome = process.env.CAR_DEVICE_MCP_HOME || path.join(os.homedir(), '.car-device-mcp');
        const evidenceRootRaw = path.join(mcpHome, 'evidence');
        if (!fs.existsSync(evidenceRootRaw)) {
          sendJson(res, 404, { error: 'Evidence directory not found' });
          return;
        }
        let realRoot;
        let realTarget;
        try {
          realRoot = fs.realpathSync(evidenceRootRaw);
          realTarget = fs.realpathSync(path.resolve(reqPath));
        } catch {
          sendJson(res, 404, { error: 'Evidence image not found or unresolvable symlink' });
          return;
        }
        if (!realTarget.startsWith(realRoot + path.sep)) {
          sendJson(res, 403, { error: 'Evidence image outside sandbox' });
          return;
        }
        const ext = path.extname(realTarget).toLowerCase();
        const mime = ALLOWED_IMAGE_EXTS.get(ext);
        if (!mime) {
          sendJson(res, 403, { error: `Unsupported evidence image extension: ${ext}` });
          return;
        }
        const stat = fs.statSync(realTarget);
        if (!stat.isFile() || stat.size > 25 * 1024 * 1024) {
          sendJson(res, 404, { error: 'Invalid evidence image file' });
          return;
        }
        res.writeHead(200, {
          'content-type': mime,
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        res.end(fs.readFileSync(realTarget));
        return;
      }

      // N1: Enforce Sec-Fetch-Site + X-Critique-Token on ALL JSON /api/* GET endpoints (blocks cross-site <img> DoS!)
      if (req.method === 'GET' && pathname.startsWith('/api/')) {
        enforceGetApiSecurity(req, csrfToken);
      }

      if (req.method === 'GET' && pathname === '/api/plan-stack') {
        const modeParam = url.searchParams.get('mode');
        const wipFlag = modeParam ? modeParam === 'wip' : url.searchParams.get('wip') !== '0';
        const cacheKey = `${wipFlag ? 'wip' : 'head'}:${modeShas[wipFlag ? 'wip' : 'head'] || getHeadSha(repoRoot)}`;
        if (planCache.has(cacheKey)) {
          sendJson(res, 200, planCache.get(cacheKey));
          return;
        }
        const plan = planGerritStack(repoRoot, { wip: wipFlag });
        planCache.set(cacheKey, plan);
        sendJson(res, 200, plan);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/stats') {
        const scope = url.searchParams.get('scope') || 'repo';
        const liveProfile = resolveEffectiveProfile(repoRoot);
        const llmCfg = loadLlmConfig();
        const gov =
          scope === 'all'
            ? computeTricorderGovernanceStats({ minSamples: 20 })
            : computeTricorderGovernanceStats({
                repoKey,
                profileName: liveProfile.profileName,
                minSamples: 20,
              });
        sendJson(res, 200, {
          repoName: path.basename(repoRoot),
          repoKey,
          profileName: liveProfile.profileName,
          llmHost: llmCfg.host || null,
          llmConfigured: llmCfg.configured,
          governance: gov,
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/file-lines') {
        const mode = url.searchParams.get('mode') === 'head' ? 'head' : 'wip';
        const relFile = String(url.searchParams.get('file') || '').trim().replace(/\\/g, '/').replace(/^\.\//, '');
        const start = Math.max(1, parseInt(url.searchParams.get('start') || '1', 10) || 1);
        const end = Math.max(start, parseInt(url.searchParams.get('end') || String(start + 40), 10) || start + 40);

        if (!relFile || relFile.includes('\0') || relFile.split('/').includes('..') || path.isAbsolute(relFile)) {
          sendJson(res, 400, { error: `Invalid relative file path: ${relFile}` });
          return;
        }
        const { isSensitiveRepoPath } = await import('./paths.mjs');
        if (isSensitiveRepoPath(relFile)) {
          sendJson(res, 403, { error: `Sensitive file redacted by security policy: ${relFile}`, redactedSensitive: true });
          return;
        }

        const activeSha = modeShas[mode] || (mode === 'head' ? getHeadSha(repoRoot) : null);
        const activeSession = activeSha ? loadSession(repoRoot, activeSha) : null;
        if (!activeSession) {
          sendJson(res, 404, { error: `No active session for mode "${mode}"` });
          return;
        }
        // P2-2: Restrict readable files strictly to this session's changedFiles or trace-referenced files
        const allowedFiles = new Set(activeSession.changedFiles || (activeSession.files || []).map((f) => f.path));
        for (const f of activeSession.findings || []) {
          if (f.anchor?.file) allowedFiles.add(f.anchor.file);
          for (const tr of f.detectiveTrace || []) {
            if (tr.args?.file) allowedFiles.add(tr.args.file);
            if (tr.resultSummary?.file) allowedFiles.add(tr.resultSummary.file);
          }
        }
        if (!allowedFiles.has(relFile)) {
          sendJson(res, 403, { error: `File "${relFile}" is outside this review session scope.` });
          return;
        }
        const pinnedSha = mode === 'head' ? activeSession.commitSha : null;
        const result = readRepoFileLines(repoRoot, relFile, { start, end, mode, sha: pinnedSha });
        if (!result.ok) {
          sendJson(res, result.status || 400, {
            error: result.error,
            redactedSensitive: Boolean(result.redactedSensitive),
          });
          return;
        }
        sendJson(res, 200, result);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/file-diff') {
        const mode = url.searchParams.get('mode') === 'wip' ? 'wip' : url.searchParams.get('mode') === 'head' ? 'head' : defaultMode;
        const relFile = url.searchParams.get('file') || '';
        const sha = modeShas[mode];
        if (!sha) {
          sendJson(res, 404, { error: `No session loaded for mode "${mode}"` });
          return;
        }
        const diffData = loadSessionDiff(repoRoot, sha);
        const entry = diffData?.files?.[relFile];
        if (!entry) {
          sendJson(res, 404, { error: `Diff not found for file "${relFile}"` });
          return;
        }
        sendJson(res, 200, { file: relFile, ...entry });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/state') {
        const reqMode = url.searchParams.get('mode');
        const mode = reqMode === 'wip' ? 'wip' : reqMode === 'head' ? 'head' : defaultMode;
        const includeDiff = url.searchParams.get('includeDiff') !== '0';

        const liveHeadSha = getHeadSha(repoRoot);
        const liveProfile = resolveEffectiveProfile(repoRoot);
        const llmCfg = loadLlmConfig();

        let session = null;
        if (modeShas[mode]) {
          session = loadSession(repoRoot, modeShas[mode]);
        }
        if (!session) {
          const fallbackSha = mode === 'wip' ? null : liveHeadSha;
          if (fallbackSha) session = loadSession(repoRoot, fallbackSha);
        }
        // N1: GET /api/state MUST stay strictly read-only — never trigger review pipeline or LLM calls!
        if (!session) {
          sendJson(res, 404, {
            error: `No review session initialized for mode "${mode}". Trigger POST /api/recheck.`,
            needsInit: true,
            mode,
          });
          return;
        }

        // Check WIP freshness against live working tree hash
        let wipStale = false;
        if (mode === 'wip' && session.commitSha.startsWith('WIP-')) {
          const liveWip = computeCurrentWipSha(repoRoot);
          wipStale = liveWip.wipSha !== session.commitSha;
        }

        const readiness = evaluateReadiness(session, {
          currentHeadSha: liveHeadSha,
          currentRulesFingerprint: liveProfile.rulesFingerprint,
        });
        const token = session.isWipPreview ? null : loadToken(repoRoot, session.commitSha);
        const summaryPreview = generateGerritSummary(
          session,
          token?.status === 'BYPASSED'
            ? 'BYPASSED'
            : token?.status === 'REVIEW_READY' && readiness.canSignReviewReady
              ? 'REVIEW_READY'
              : 'NOT_READY',
          token?.reason || null
        );
        const wipBaseline = session.isWipPreview ? computeWipBaselineNote(repoRoot, session) : null;
        const hydrated = hydrateSessionFiles(repoRoot, session, { includeDiff });
        const authorEmail = session.authorEmail || getCommitAuthorEmail(repoRoot, 'HEAD');
        const localUserEmail = session.localUserEmail || getLocalGitUserEmail(repoRoot);
        const reviewPerspective =
          !session.isWipPreview &&
          authorEmail &&
          localUserEmail &&
          authorEmail.toLowerCase() !== localUserEmail.toLowerCase()
            ? 'peer'
            : 'self';

        sendJson(res, 200, {
          mode,
          repoKey,
          wipStale,
          wipBaseline,
          authorEmail,
          localUserEmail,
          reviewPerspective,
          session: hydrated,
          readiness,
          token,
          liveHeadSha,
          liveShortSha: liveHeadSha.slice(0, 7),
          llm: {
            provider: llmCfg.provider,
            host: llmCfg.host || null,
            configured: llmCfg.configured,
            model: llmCfg.model,
            failClosedReason: llmCfg.failClosedReason,
          },
          profile: {
            profileName: liveProfile.profileName,
            stackSummary: liveProfile.stackSummary,
            rulesFingerprint: liveProfile.rulesFingerprint,
            installedPacks: liveProfile.installedPacks,
            custom: liveProfile.custom,
            auditOverrides: liveProfile.auditOverrides,
            manualChecklistCount: (liveProfile.manualChecklist || []).length,
            rules: liveProfile.rules.map((r) => ({
              id: r.id,
              title: r.title,
              executor: r.executor,
              kind: r.executor === 'LLM_RUBRIC' ? 'LLM_RUBRIC' : 'L1_DETERMINISTIC',
              severity: r.severity,
              layer: r._layer,
              pack: r._pack,
              enabled: r.enabled,
              overridden: Boolean(r._overridden),
              overrideReason: r._override_reason || null,
            })),
          },
          availablePacks: listAvailablePacks().map((p) => ({
            id: p.id,
            name: p.name,
            version: p.version,
            source: p.source,
            description: p.description,
          })),
          governance: computeTricorderGovernanceStats({
            repoKey,
            profileName: liveProfile.profileName,
            minSamples: 20,
          }),
          summaryPreview,
        });
        return;
      }

      // Enforce Origin + Sec-Fetch-Site + Content-Type: application/json + X-Critique-Token on ALL POST routes!
      if (req.method === 'POST') {
        enforcePostSecurity(req, actualPort, csrfToken);
      }

      if (req.method === 'POST' && pathname === '/api/recheck') {
        const body = await readBody(req);
        if (recheckInFlight) {
          throw new HttpError(409, 'Recheck already in progress. Please wait for it to finish.');
        }
        const mode = body.mode === 'wip' || body.wip === true ? 'wip' : body.mode === 'head' || body.wip === false ? 'head' : defaultMode;
        recheckInFlight = true;
        try {
          const result = await runReviewPipeline(repoRoot, {
            wip: mode === 'wip',
            skipLlm: body.skipLlm ?? skipLlm,
            range: mode === 'wip' ? null : (body.range ?? range),
            deep: Boolean(body.deep),
            passes: typeof body.passes === 'number' ? body.passes : null,
          });
          modeShas[mode] = result.session.commitSha;
          planCache.clear();
          sendJson(res, 200, { ok: true, mode, commitSha: result.session.commitSha, readiness: result.readiness });
        } finally {
          recheckInFlight = false;
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/fix/verify') {
        const body = await readBody(req);
        // SECURITY INVARIANT (#4): HTTP endpoint STRICTLY FORBIDS `verifyCmd` (command injection surface)!
        if (
          'verifyCmd' in body ||
          'verify_cmd' in body ||
          'cmd' in body ||
          'command' in body
        ) {
          throw new HttpError(
            400,
            'Security policy: verifyCmd is strictly forbidden on HTTP /api/fix/verify. Use CLI "critique fix --verify-cmd ..." locally.'
          );
        }
        if (fixVerifyInFlight) {
          throw new HttpError(409, 'Fix verification already running. Please wait.');
        }
        const mode = body.mode === 'wip' ? 'wip' : body.mode === 'head' ? 'head' : defaultMode;
        const sha = modeShas[mode];
        if (!sha) {
          throw new HttpError(404, `No active session for mode "${mode}"`);
        }
        const session = loadSession(repoRoot, sha);
        if (body.findingId) {
          const target = (session?.findings || []).find((f) => f.id === body.findingId);
          if (!target) throw new HttpError(404, `Finding "${body.findingId}" not found.`);
          if (target.source !== 'RULE_L1') {
            throw new HttpError(400, 'Automated patch verification is strictly restricted to deterministic Layer 1 findings.');
          }
        }
        fixVerifyInFlight = true;
        try {
          const result = verifyFixesInIsolatedWorktree(repoRoot, sha, {
            verifyCmd: null, // ALWAYS null from HTTP!
            findingId: body.findingId || null,
          });
          sendJson(res, 200, result);
        } finally {
          fixVerifyInFlight = false;
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/finding/reply') {
        const body = await readBody(req);
        const mode = body.mode === 'wip' ? 'wip' : body.mode === 'head' ? 'head' : defaultMode;
        const sha = modeShas[mode];
        if (!sha) throw new HttpError(404, `No active session for mode "${mode}"`);
        const session = loadSession(repoRoot, sha);
        const finding = (session?.findings || []).find((f) => f.id === body.findingId);
        if (!finding) throw new HttpError(404, `Finding "${body.findingId}" not found.`);
        if (finding.source !== 'LLM_L2') {
          throw new HttpError(400, 'Threaded AI reply is only supported on Layer 2 AI findings.');
        }
        const msg = String(body.message || '').trim().slice(0, 2000);
        if (!msg) throw new HttpError(400, 'Reply message cannot be empty.');
        if (replyInFlight.has(body.findingId)) {
          throw new HttpError(409, 'A reply is already running for this finding. Please wait.');
        }

        replyInFlight.add(body.findingId);
        try {
          appendFindingThread(repoRoot, sha, body.findingId, {
            role: 'user',
            attribution: '你',
            content: msg,
          });

          const reply = await runFindingFollowUpReply({
            repoRoot,
            finding,
            userMessage: msg,
            maxSteps: 2,
          });
          const updated = appendFindingThread(repoRoot, sha, body.findingId, reply);
          sendJson(res, 200, { ok: true, finding: updated.finding, reply });
        } finally {
          replyInFlight.delete(body.findingId);
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/finding/resolve') {
        const body = await readBody(req);
        const mode = body.mode === 'wip' ? 'wip' : body.mode === 'head' ? 'head' : defaultMode;
        const sha = modeShas[mode];
        if (!sha) throw new HttpError(404, `No active session for mode "${mode}"`);
        const { session, finding } = resolveFinding(repoRoot, sha, body.findingId, {
          action: body.action,
          reason: body.reason || '',
          category: body.category || (body.action === 'premise_reject' ? 'premise_rejected' : 'false_positive'),
        });
        if ((body.action === 'disagree' || body.action === 'premise_reject') && !session.isWipPreview) {
          recordTricorderFeedback({
            repoKey,
            profileName: session.profileName,
            commitSha: session.commitSha,
            fingerprint: finding.fingerprint || finding.id,
            ruleId: finding.rule_id,
            category: body.action === 'premise_reject' ? 'premise_rejected' : body.category || 'false_positive',
            reason: body.reason || finding.resolution?.reason || '',
          });
        }
        sendJson(res, 200, { ok: true, finding });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/file/reviewed') {
        const body = await readBody(req);
        const mode = body.mode === 'wip' ? 'wip' : body.mode === 'head' ? 'head' : defaultMode;
        const sha = modeShas[mode];
        if (!sha) throw new HttpError(404, `No active session for mode "${mode}"`);
        const updates = Array.isArray(body.updates)
          ? body.updates
          : body.file
            ? [{ file: body.file, reviewed: Boolean(body.reviewed) }]
            : [];
        const session = updateReviewedFiles(repoRoot, sha, updates);
        sendJson(res, 200, { ok: true, reviewedFiles: session.reviewedFiles || {} });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/checklist') {
        const body = await readBody(req);
        const mode = body.mode === 'wip' ? 'wip' : 'head';
        const sha = modeShas[mode] || (mode === 'head' ? modeShas[defaultMode] : null);
        if (!sha) throw new HttpError(404, `No active session for mode "${mode}"`);
        const session = updateManualChecklist(repoRoot, sha, body.updates || []);
        sendJson(res, 200, { ok: true, manualChecklist: session.manualChecklist });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sign') {
        const body = await readBody(req);
        const mode = body.mode === 'wip' ? 'wip' : 'head';
        const sha = modeShas[mode] || modeShas[defaultMode];
        if (!sha || sha.startsWith('WIP-')) {
          throw new HttpError(400, 'WIP working-tree preview cannot be signed. Switch to HEAD commit mode.');
        }
        const liveProfile = resolveEffectiveProfile(repoRoot);
        const token = issueReviewReadyToken(repoRoot, sha, liveProfile.rulesFingerprint);
        sendJson(res, 200, { ok: true, token });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/bypass') {
        const body = await readBody(req);
        const liveProfile = resolveEffectiveProfile(repoRoot);
        const liveSha = getHeadSha(repoRoot);
        const token = issueBypassToken(repoRoot, liveSha, liveProfile, body.reason || '');
        sendJson(res, 200, { ok: true, token });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/pack/install') {
        const body = await readBody(req);
        const resInstall = installPackForRepo(repoRoot, body.packSpec);
        sendJson(res, 200, { ok: true, installed: resInstall.pack.id, storage: resInstall.storage });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/pack/uninstall') {
        const body = await readBody(req);
        const resUninstall = uninstallPackForRepo(repoRoot, body.packId);
        sendJson(res, 200, { ok: true, ...resUninstall });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sync') {
        const result = syncRemoteRegistries();
        sendJson(res, 200, { ok: true, result });
        return;
      }

      sendJson(res, 404, { error: `Unknown route: ${req.method} ${pathname}` });
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 400;
      const isTooLarge = status === 413;
      sendJson(res, status, { error: err.message || String(err) }, { close: isTooLarge });
      if (isTooLarge) {
        req.resume();
        res.once('finish', () => req.destroy());
      }
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });

  const addr = server.address();
  actualPort = addr.port;
  return {
    server,
    port: actualPort,
    csrfToken,
    url: `http://127.0.0.1:${actualPort}`,
  };
}
