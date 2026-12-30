import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { isSensitiveRepoPath, resolveRealPathInRoot } from './paths.mjs';

function git(args, cwd, { allowFail = false } = {}) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    if (allowFail) return null;
    const stderr = err.stderr ? String(err.stderr).trim() : err.message;
    throw new Error(`git ${args.join(' ')} failed: ${stderr}`);
  }
}

export function resolveRepoRoot(cwd = process.cwd()) {
  const out = git(['rev-parse', '--show-toplevel'], cwd);
  return out.trim();
}

export function getHeadSha(repoRoot) {
  return git(['rev-parse', 'HEAD'], repoRoot).trim();
}

export function getHeadShortSha(repoRoot) {
  return git(['rev-parse', '--short', 'HEAD'], repoRoot).trim();
}

export function getCurrentBranch(repoRoot) {
  return git(['rev-parse', '--abbrev-ref', 'HEAD'], repoRoot).trim();
}

export function getCommitMessage(repoRoot, rev = 'HEAD') {
  return git(['log', '-1', '--pretty=%B', rev], repoRoot).trim();
}

export function getCommitAuthorEmail(repoRoot, rev = 'HEAD') {
  return (git(['log', '-1', '--format=%ae', rev], repoRoot, { allowFail: true }) || '').trim();
}

export function getLocalGitUserEmail(repoRoot) {
  return (git(['config', '--get', 'user.email'], repoRoot, { allowFail: true }) || '').trim();
}

/**
 * Safely reads a bounded range of lines (max 120 lines) from a repository file.
 * - Strictly blocks path traversal, symlink escapes, and sensitive paths.
 * - In `head` mode, reads from the specified commit SHA via `git show <sha>:<file>`.
 * - In `wip` mode, reads from the working tree via `resolveRealPathInRoot`.
 */
export function readRepoFileLines(repoRoot, relPath, { start = 1, end = 60, mode = 'wip', sha = null } = {}) {
  const rel = String(relPath || '').trim().replace(/\\/g, '/').replace(/^\.\//, '');
  if (!rel || rel.includes('\0') || path.isAbsolute(rel) || rel.split('/').includes('..')) {
    return { ok: false, status: 400, error: `Invalid relative file path: ${rel}` };
  }
  if (isSensitiveRepoPath(rel)) {
    return { ok: false, status: 403, error: `Sensitive file redacted by security policy: ${rel}`, redactedSensitive: true };
  }

  const sLine = Math.max(1, Math.floor(Number(start) || 1));
  const eLine = Math.min(sLine + 119, Math.max(sLine, Math.floor(Number(end) || sLine + 40)));

  let rawText = null;
  if (mode === 'head') {
    const cleanSha = String(sha || '').trim();
    if (!/^[0-9a-f]{7,40}$/i.test(cleanSha)) {
      return { ok: false, status: 400, error: 'Invalid commit SHA for HEAD file read.' };
    }
    rawText = git(['show', `${cleanSha}:${rel}`], repoRoot, { allowFail: true });
    if (rawText === null) {
      return { ok: false, status: 404, error: `File not found in commit ${cleanSha.slice(0, 7)}: ${rel}` };
    }
    if (Buffer.byteLength(rawText, 'utf8') > 4 * 1024 * 1024) {
      return { ok: false, status: 400, error: `Refusing to read oversized file (>4MB): ${rel}` };
    }
    if (rawText.includes('\0')) {
      return { ok: false, status: 400, error: 'Binary file cannot be displayed as text.' };
    }
  } else {
    const checked = resolveRealPathInRoot(repoRoot, rel, { blockSensitive: true });
    if (!checked.ok) {
      const code = checked.error.toLowerCase().includes('not found') ? 404 : 403;
      return { ok: false, status: code, error: checked.error };
    }
    const stat = fs.statSync(checked.realPath);
    if (!stat.isFile() || stat.size > 4 * 1024 * 1024) {
      return { ok: false, status: 400, error: `Refusing to read non-file or oversized file: ${rel}` };
    }
    const buf = fs.readFileSync(checked.realPath);
    if (buf.includes(0)) {
      return { ok: false, status: 400, error: 'Binary file cannot be displayed as text.' };
    }
    rawText = buf.toString('utf8');
  }

  const allLines = rawText.split('\n');
  const clampedEnd = Math.min(eLine, allLines.length);
  const lines = [];
  for (let ln = sLine; ln <= clampedEnd; ln++) {
    lines.push({ line: ln, text: allLines[ln - 1] ?? '' });
  }
  return {
    ok: true,
    file: rel,
    startLine: sLine,
    endLine: clampedEnd,
    totalLines: allLines.length,
    lines,
  };
}

export function getWorkingTreeDirtyCount(repoRoot) {
  const out = git(['status', '--porcelain'], repoRoot);
  if (!out.trim()) return 0;
  return out.trim().split('\n').length;
}

export function classifyZone(filePath, zones) {
  for (const z of zones || []) {
    for (const pat of z.patterns || []) {
      if (new RegExp(pat).test(filePath)) {
        return { id: z.id, label: z.label || z.id, risk: z.risk || 'medium' };
      }
    }
  }
  return { id: 'SOURCE', label: 'Source', risk: 'medium' };
}

export function computeClSizeTier(totalChangedLines, thresholds = {}) {
  const xs = thresholds.XS ?? 40;
  const s = thresholds.S ?? 150;
  const m = thresholds.M ?? 400;
  const l = thresholds.L ?? 800;
  const warnAbove = thresholds.warn_above || 'M';
  const order = ['XS', 'S', 'M', 'L', 'XL'];

  let tier = 'XL';
  if (totalChangedLines <= xs) tier = 'XS';
  else if (totalChangedLines <= s) tier = 'S';
  else if (totalChangedLines <= m) tier = 'M';
  else if (totalChangedLines <= l) tier = 'L';

  const warnSplit = order.indexOf(tier) > order.indexOf(warnAbove);
  return { tier, totalChangedLines, warnSplit };
}

export function extractChangeId(commitMessage) {
  const m = /^Change-Id:\s*(I[0-9a-f]{40})\s*$/mi.exec(String(commitMessage || ''));
  return m ? m[1] : null;
}

/**
 * Parses `git diff -U3` output into structured files, hunks, and exact new-file line mappings.
 * Strictly counts hunk remaining lines (`oldRemaining` / `newRemaining`) so diff content lines
 * starting with `--- `, `+++ b/`, or `index ` are NEVER misinterpreted as file headers.
 */
export function parseUnifiedDiff(diffText) {
  const files = [];
  if (!diffText || !diffText.trim()) return files;

  const lines = diffText.split('\n');
  let current = null;
  let currentHunk = null;
  let oldLine = 0;
  let newLine = 0;
  let oldRemaining = 0;
  let newRemaining = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // Inside a hunk, consume strictly according to hunk header line counts
    if (currentHunk && (oldRemaining > 0 || newRemaining > 0)) {
      if (line.startsWith('\\ No newline at end of file')) {
        continue;
      }
      if (line.startsWith('+')) {
        const text = line.slice(1);
        currentHunk.lines.push({ type: 'add', oldLine: null, newLine, text });
        current.addedLines.push({ line: newLine, text });
        current.additions++;
        newLine++;
        if (newRemaining > 0) newRemaining--;
        continue;
      }
      if (line.startsWith('-')) {
        const text = line.slice(1);
        currentHunk.lines.push({ type: 'del', oldLine, newLine: null, text });
        current.deletions++;
        oldLine++;
        if (oldRemaining > 0) oldRemaining--;
        continue;
      }
      if (line.startsWith(' ')) {
        const text = line.slice(1);
        currentHunk.lines.push({ type: 'ctx', oldLine, newLine, text });
        oldLine++;
        newLine++;
        if (oldRemaining > 0) oldRemaining--;
        if (newRemaining > 0) newRemaining--;
        continue;
      }
      // Unexpected header/EOF before counts hit zero: close current hunk and fall through
      currentHunk = null;
      oldRemaining = 0;
      newRemaining = 0;
    } else if (currentHunk && line.startsWith('\\ No newline at end of file')) {
      continue;
    }

    if (line.startsWith('diff --git ')) {
      if (current) files.push(current);
      const match = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      current = {
        oldPath: match ? match[1] : null,
        path: match ? match[2] : '',
        status: 'M',
        binary: false,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLines: [],
      };
      currentHunk = null;
      oldRemaining = 0;
      newRemaining = 0;
      continue;
    }

    if (!current) continue;

    if (line.startsWith('new file mode ')) {
      current.status = 'A';
      continue;
    }
    if (line.startsWith('deleted file mode ')) {
      current.status = 'D';
      continue;
    }
    if (line.startsWith('rename from ')) {
      current.status = 'R';
      current.oldPath = line.slice('rename from '.length).trim();
      continue;
    }
    if (line.startsWith('rename to ')) {
      current.status = 'R';
      current.path = line.slice('rename to '.length).trim();
      continue;
    }
    if (line.startsWith('Binary files ') || line.startsWith('GIT binary patch')) {
      current.binary = true;
      continue;
    }
    if (line.startsWith('+++ b/')) {
      current.path = line.slice('+++ b/'.length).trim();
      continue;
    }
    if (line.startsWith('--- a/')) {
      current.oldPath = line.slice('--- a/'.length).trim();
      continue;
    }
    if (line.startsWith('--- ') || line.startsWith('+++ ') || line.startsWith('index ')) {
      continue;
    }

    const hunkMatch = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/.exec(line);
    if (hunkMatch) {
      oldLine = Number(hunkMatch[1]);
      oldRemaining = hunkMatch[2] !== undefined ? Number(hunkMatch[2]) : 1;
      newLine = Number(hunkMatch[3]);
      newRemaining = hunkMatch[4] !== undefined ? Number(hunkMatch[4]) : 1;
      currentHunk = {
        header: line,
        oldStart: oldLine,
        newStart: newLine,
        lines: [],
      };
      current.hunks.push(currentHunk);
      continue;
    }
  }

  if (current) files.push(current);
  return files;
}

/**
 * Extracts a compact, read-only class skeleton for Kotlin/Java files so Layer 2 LLM
 * sees inheritance (Dumpable, CoreStartable), constructor DI (@Inject, @Main),
 * package/imports, and key method signatures without stuffing whole-repo noise.
 */
export function extractMinimalSkeleton(fileContent, maxLines = 80) {
  if (!fileContent) return '';
  const srcLines = fileContent.split('\n');
  const out = [];
  let inClassHeader = false;

  // Omit noisy `import` lines so class annotations (@SysUISingleton/@Singleton), superclasses, and method signatures fit cleanly.
  const isHeaderLike = (trimmed) =>
    trimmed.startsWith('package ') ||
    trimmed.startsWith('@') ||
    /^(public|private|protected|internal|abstract|final|open|sealed|data|override|suspend|static|\s)*(class|interface|object|enum|record)\s+/.test(trimmed) ||
    /^(public|private|protected|internal|override|suspend|open|final|abstract|static|\s)*(fun|void|constructor)\s+/.test(trimmed) ||
    /^(public|private|protected|static|final)\s+[\w<>?\[\],\s]+\s+\w+\s*\(/.test(trimmed) ||
    /\b(companion object|registerNormalDumpable|Dumpable|CoreStartable|UserTracker|CarPropertyManager)\b/.test(trimmed);

  for (let i = 0; i < srcLines.length; i++) {
    const raw = srcLines[i];
    const trimmed = raw.trim();
    if (!trimmed) continue;

    if (inClassHeader) {
      out.push(`${i + 1}: ${raw}`);
      if (trimmed.includes('{') || trimmed.endsWith(')')) inClassHeader = false;
    } else if (isHeaderLike(trimmed)) {
      out.push(`${i + 1}: ${raw}`);
      if (/\b(class|interface|object|constructor)\b/.test(trimmed) && !trimmed.includes('{') && !trimmed.endsWith(';')) {
        inClassHeader = true;
      }
    }
    if (out.length >= maxLines) {
      out.push(`... (skeleton truncated at ${maxLines} lines)`);
      break;
    }
  }
  return out.join('\n');
}

/**
 * Probes external test result artifacts (strictly read-only, never invokes Gradle/build).
 */
export function probeExternalEvidence(repoRoot, evidenceSpec, touchedZones) {
  if (!evidenceSpec) return null;
  const sharedZones = new Set(evidenceSpec.shared_zones || []);
  const touchedShared = touchedZones.some((z) => sharedZones.has(z));
  const flavors = [];

  for (const fl of evidenceSpec.flavors || []) {
    let foundPath = null;
    let latestMtime = null;
    let xmlCount = 0;
    for (const rel of fl.report_paths || []) {
      const full = path.join(repoRoot, rel);
      if (fs.existsSync(full)) {
        foundPath = rel;
        try {
          const stat = fs.statSync(full);
          latestMtime = stat.mtime.toISOString();
          if (stat.isDirectory()) {
            const entries = fs.readdirSync(full);
            xmlCount = entries.filter((e) => e.endsWith('.xml') || e.endsWith('.html')).length;
          }
        } catch {
          // ignore read error
        }
        break;
      }
    }
    flavors.push({
      id: fl.id,
      label: fl.label || fl.id,
      status: foundPath ? 'FOUND' : 'MISSING',
      reportPath: foundPath,
      artifactCount: xmlCount,
      updatedAt: latestMtime,
    });
  }

  return {
    touchedShared,
    allFound: flavors.every((f) => f.status === 'FOUND'),
    flavors,
  };
}

/**
 * Unified Static + Dynamic Verification Contract (v2 — Strict Repo & Commit SHA Binding):
 * Probes Dynamic Device Evidence Bundles produced by `car-device-mcp`
 * (under ~/.car-device-mcp/evidence/<bundle>/evidence.json).
 *
 * Anti-Blackbox Rule:
 * - Strictly prefers a bundle whose `binding.repoRoot === repoRoot && binding.commitSha === commitSha` (BOUND).
 * - If only an older SHA for the SAME repo exists, marks `bindingStatus = 'STALE_SHA'` (warning, not endorsed).
 * - If a bundle belongs to a DIFFERENT repo, IGNORES it completely (prevents cross-repo green-badge leakage!).
 * - Legacy v1 bundles lacking `binding` metadata are labeled `UNBOUND_LEGACY` (informational only, never auto-endorsed).
 */
export function probeDynamicDeviceEvidence(repoRoot = null, commitSha = null) {
  const mcpHome = process.env.CAR_DEVICE_MCP_HOME || path.join(os.homedir(), '.car-device-mcp');
  const evidenceRoot = path.join(mcpHome, 'evidence');
  if (!fs.existsSync(evidenceRoot)) return null;

  let realEvidenceRoot;
  try {
    realEvidenceRoot = fs.realpathSync(evidenceRoot);
  } catch {
    return null;
  }

  let normRepo = null;
  if (repoRoot) {
    try {
      normRepo = fs.realpathSync(repoRoot);
    } catch {
      normRepo = path.resolve(repoRoot);
    }
  }
  const isWip = Boolean(commitSha && commitSha.startsWith('WIP-'));

  const candidates = [];
  try {
    for (const entry of fs.readdirSync(evidenceRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === 'captures') continue;
      const evPath = path.join(evidenceRoot, entry.name, 'evidence.json');
      if (!fs.existsSync(evPath)) continue;
      const stat = fs.statSync(evPath);
      try {
        const parsed = JSON.parse(fs.readFileSync(evPath, 'utf8'));
        const isV2 = parsed.schemaVersion === '2.0';
        const b = parsed.binding || null;
        let bRepo = null;
        if (b?.repoRoot) {
          try {
            bRepo = fs.realpathSync(b.repoRoot);
          } catch {
            bRepo = path.resolve(b.repoRoot);
          }
        }
        const bSha = b?.commitSha || null;

        let bindingStatus = 'UNBOUND_LEGACY';
        let priority = 1;
        if (bRepo && normRepo) {
          if (bRepo !== normRepo) {
            continue; // Strictly reject evidence belonging to another repository!
          }
          if (isWip) {
            // WIP working tree NEVER binds to HEAD device evidence!
            bindingStatus = 'UNBOUND_WIP';
            priority = 2;
          } else if (!bSha) {
            bindingStatus = 'UNBOUND';
            priority = 2;
          } else if (commitSha && bSha === commitSha) {
            // Evidence v2 fail-closed checks: dirty tree, mid-run HEAD switch, mismatched APK, or unverified device APK NEVER bind as BOUND!
            if (b?.headChangedDuringRun === true) {
              bindingStatus = 'STALE_HEAD_CHANGED';
              priority = 2;
            } else if (b?.workingTreeDirty === true) {
              bindingStatus = 'DIRTY_WORKTREE';
              priority = 2;
            } else if (b?.deviceArtifactMatched === false) {
              bindingStatus = 'STALE_APK';
              priority = 2;
            } else if (isV2) {
              if (
                b?.workingTreeDirty === false &&
                b?.headChangedDuringRun === false &&
                b?.deviceArtifactMatched === true &&
                b?.bindingStatus === 'VERIFIED_BOUND'
              ) {
                bindingStatus = 'BOUND';
                priority = 3;
              } else {
                // Aligns strictly with car-device-mcp producer contract: never endorse without --expect-apk proof!
                bindingStatus = 'UNVERIFIED_DEVICE';
                priority = 2;
              }
            } else {
              bindingStatus = 'BOUND';
              priority = 3;
            }
          } else {
            bindingStatus = 'STALE_SHA';
            priority = 2;
          }
        } else if (isWip) {
          bindingStatus = 'UNBOUND_WIP';
        }
        candidates.push({ evPath, mtimeMs: stat.mtimeMs, parsed, bindingStatus, priority });
      } catch {
        // skip unreadable evidence bundle
      }
    }
  } catch {
    return null;
  }

  if (!candidates.length) return null;
  candidates.sort((a, b) => (b.priority - a.priority) || (b.mtimeMs - a.mtimeMs));
  const chosen = candidates[0];
  const { parsed, evPath: latest, bindingStatus } = chosen;

  const ALLOWED_SHOT_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp']);
  const screenshots = [];
  const seenShotPaths = new Set();
  const pushShot = (entry) => {
    if (!entry?.savedPath) return;
    let realTarget;
    try {
      realTarget = fs.realpathSync(path.resolve(entry.savedPath));
    } catch {
      return;
    }
    // Mirror /api/evidence-image sandbox strictly at ingest so out-of-sandbox paths are never counted or rendered.
    if (!realTarget.startsWith(realEvidenceRoot + path.sep)) return;
    if (!ALLOWED_SHOT_EXTS.has(path.extname(realTarget).toLowerCase())) return;
    try {
      if (!fs.statSync(realTarget).isFile()) return;
    } catch {
      return;
    }
    if (seenShotPaths.has(realTarget)) return;
    seenShotPaths.add(realTarget);
    screenshots.push({ ...entry, savedPath: realTarget });
  };

  for (const s of parsed.steps || []) {
    if (Array.isArray(s.data?.displays)) {
      for (const d of s.data.displays) {
        if (d.savedPath) {
          pushShot({
            displayId: d.displayId,
            occupantZone: d.occupantZone || null,
            width: d.width,
            height: d.height,
            savedPath: d.savedPath,
          });
        }
      }
    } else if (s.data?.savedPath) {
      pushShot({
        displayId: s.data.displayId ?? 0,
        occupantZone: null,
        width: s.data.width ?? null,
        height: s.data.height ?? null,
        savedPath: s.data.savedPath,
      });
    }
  }
  // Evidence v2 canonical screenshotManifest fallback (ensures single/before/after captures are never missed)
  if (Array.isArray(parsed.screenshotManifest)) {
    for (const m of parsed.screenshotManifest) {
      if (m?.path) {
        pushShot({
          displayId: null,
          occupantZone: null,
          width: null,
          height: null,
          savedPath: m.path,
          sha256: m.sha256 || null,
        });
      }
    }
  }

  const reportHtmlCandidate = path.join(path.dirname(latest), 'report.html');
  const schemaVersion = parsed.schemaVersion || '1.0';
  const deviceArtifactVerified = parsed.binding?.deviceArtifactMatched === true;

  return {
    schemaVersion,
    status: parsed.status || 'UNKNOWN',
    bindingStatus,
    v2BindingStatus: parsed.binding?.bindingStatus || null,
    deviceArtifactVerified,
    boundCommitSha: parsed.binding?.commitSha || null,
    boundRepoRoot: parsed.binding?.repoRoot || null,
    playbookId: parsed.playbookId || 'unknown',
    playbookName: parsed.playbookName || '',
    executedAt: parsed.executedAt || null,
    totalDurationMs: parsed.totalDurationMs ?? null,
    passedSteps: parsed.passedSteps ?? 0,
    stepCount: parsed.stepCount ?? 0,
    bundleDir: parsed.bundleDir || path.dirname(latest),
    evidencePath: latest,
    reportHtmlPath: fs.existsSync(reportHtmlCandidate) ? reportHtmlCandidate : null,
    device: parsed.device
      ? {
          serial: parsed.device.serial || null,
          model: parsed.device.model || null,
          androidVersion: parsed.device.androidVersion || null,
          buildType: parsed.device.buildType || null,
          rendererTag: parsed.device.rendererTag || null,
          sysuiArtifact: parsed.device.sysuiArtifact || null,
        }
      : null,
    capabilities: parsed.capabilities || null,
    observerEffects: parsed.observerEffects || parsed.capabilities?.observerEffects || null,
    tierBAgent: parsed.tierBAgent || parsed.capabilities?.tierBAgent || null,
    tool: parsed.tool || null,
    primaryCrashCulprit: parsed.metrics?.primaryCrashCulprit || null,
    screenshots: screenshots.slice(0, 6),
  };
}

function collectUntrackedForWip(repoRoot, seenPaths = new Set()) {
  const untrackedRaw =
    git(['-c', 'core.quotePath=false', 'ls-files', '--others', '--exclude-standard'], repoRoot, { allowFail: true }) || '';
  const allowedUntrackedExts = new Set(['.kt', '.java', '.xml', '.gradle', '.kts', '.json', '.properties', '.cpp', '.h']);
  const rels = untrackedRaw
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
    .sort();
  const entries = [];
  for (const rel of rels) {
    if (seenPaths.has(rel)) continue;
    if (isSensitiveRepoPath(rel)) continue;
    const ext = path.extname(rel);
    if (!allowedUntrackedExts.has(ext)) continue;
    const abs = path.join(repoRoot, rel);
    try {
      const stat = fs.lstatSync(abs);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 512 * 1024) continue;
      const buf = fs.readFileSync(abs);
      if (buf.includes(0)) continue;
      const text = buf.toString('utf8');
      const fileHash = crypto.createHash('sha256').update(buf).digest('hex').slice(0, 12);
      entries.push({ rel, text, fileHash });
    } catch {
      // ignore unreadable untracked file
    }
  }
  return entries;
}

/**
 * Computes the deterministic content-hashed WIP session ID (`WIP-<headSha>-<hash12>`).
 */
export function computeCurrentWipSha(repoRoot) {
  const headSha = getHeadSha(repoRoot);
  const rawDiff = git(['-c', 'core.quotePath=false', 'diff', '-U3', '--no-color', 'HEAD'], repoRoot);
  const parsedPaths = new Set(parseUnifiedDiff(rawDiff).map((f) => f.path));
  const untracked = collectUntrackedForWip(repoRoot, parsedPaths);
  const hasher = crypto.createHash('sha256');
  hasher.update(rawDiff);
  for (const u of untracked) {
    hasher.update(`\0${u.rel}:${u.fileHash}`);
  }
  const wipHash = hasher.digest('hex').slice(0, 12);
  return { headSha, wipHash, wipSha: `WIP-${headSha}-${wipHash}`, rawDiff, untracked };
}

/**
 * Builds the immutable Context Snapshot (Contract 1) bound to HEAD Commit SHA (or content-hashed WIP ID).
 * When `wip: true` is passed, builds a read-only preview snapshot of working-tree changes
 * (staged + unstaged + untracked source files) for pre-commit self-checking; WIP snapshots
 * can NEVER be signed into a pre-push token.
 */
export function buildContextSnapshot(repoRoot, profile, { range = null, wip = false } = {}) {
  const headSha = getHeadSha(repoRoot);
  const shortSha = getHeadShortSha(repoRoot);
  const branch = getCurrentBranch(repoRoot);
  const authorEmail = getCommitAuthorEmail(repoRoot, 'HEAD');
  const localUserEmail = getLocalGitUserEmail(repoRoot);
  const commitMessage = wip ? `[WIP working-tree preview on ${shortSha}]` : getCommitMessage(repoRoot, 'HEAD');
  const changeId = wip ? null : extractChangeId(commitMessage);
  const dirtyCount = getWorkingTreeDirtyCount(repoRoot);

  let diffRange = range;
  let baseRef = null;
  let rawDiff = '';
  let commitSha = headSha;
  let wipHash = null;
  let untrackedEntries = [];

  if (wip) {
    baseRef = headSha;
    diffRange = 'HEAD..WORKING_TREE';
    const wipInfo = computeCurrentWipSha(repoRoot);
    rawDiff = wipInfo.rawDiff;
    wipHash = wipInfo.wipHash;
    commitSha = wipInfo.wipSha;
    untrackedEntries = wipInfo.untracked;
  } else if (!diffRange) {
    const parent = git(['rev-parse', '--verify', 'HEAD~1'], repoRoot, { allowFail: true });
    if (parent && parent.trim()) {
      baseRef = parent.trim();
      diffRange = `${baseRef}..${headSha}`;
    } else {
      baseRef = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'; // git empty tree
      diffRange = `${baseRef}..${headSha}`;
    }
    rawDiff = git(['-c', 'core.quotePath=false', 'diff', '-U3', '--no-color', diffRange, '--'], repoRoot);
  } else {
    const rangeStr = String(diffRange).trim();
    const rangeMatch = rangeStr.match(/^([A-Za-z0-9_./~^@{}-]+)(\.\.\.?)([A-Za-z0-9_./~^@{}-]+)$/);
    if (
      !rangeMatch ||
      rangeStr.startsWith('-') ||
      rangeMatch[1].startsWith('-') ||
      rangeMatch[3].startsWith('-')
    ) {
      throw new Error(`Invalid git diff range "${rangeStr}": expected <revA>..<revB> or <revA>...<revB>.`);
    }
    const leftSha = git(['rev-parse', '--verify', '--end-of-options', `${rangeMatch[1]}^{commit}`], repoRoot).trim();
    const rightSha = git(['rev-parse', '--verify', '--end-of-options', `${rangeMatch[3]}^{commit}`], repoRoot).trim();
    baseRef = leftSha;
    diffRange = `${leftSha}${rangeMatch[2]}${rightSha}`;
    rawDiff = git(['-c', 'core.quotePath=false', 'diff', '-U3', '--no-color', diffRange, '--'], repoRoot);
  }

  const parsedFiles = parseUnifiedDiff(rawDiff);

  // In WIP mode, include untracked non-ignored source/config files
  if (wip) {
    for (const u of untrackedEntries) {
      const lines = u.text.split('\n');
      const addedLines = lines.map((lineText, idx) => ({ line: idx + 1, text: lineText }));
      parsedFiles.push({
        oldPath: null,
        path: u.rel,
        status: 'A',
        binary: false,
        additions: lines.length,
        deletions: 0,
        hunks: [
          {
            header: `@@ -0,0 +1,${lines.length} @@ (untracked)`,
            oldStart: 0,
            newStart: 1,
            lines: lines.map((lineText, idx) => ({ type: 'add', oldLine: null, newLine: idx + 1, text: lineText })),
          },
        ],
        addedLines,
      });
    }
  }

  const skeletonExts = new Set(profile.contextHint?.extract_skeleton_extensions || ['.kt', '.java']);
  const maxSkeleton = profile.contextHint?.max_skeleton_lines_per_file || 80;

  let totalAdditions = 0;
  let totalDeletions = 0;
  const touchedZoneSet = new Set();

  const files = parsedFiles.map((f) => {
    const zone = classifyZone(f.path, profile.zones);
    touchedZoneSet.add(zone.id);
    const sensitive = isSensitiveRepoPath(f.path);
    if (!sensitive) {
      totalAdditions += f.additions;
      totalDeletions += f.deletions;
    }

    const ext = path.extname(f.path);
    if (sensitive) {
      // N5: Strictly strip content/hunks/skeleton of tracked sensitive files so secrets never reach LLM or diff cache
      return {
        oldPath: f.oldPath,
        path: f.path,
        status: f.status,
        binary: false,
        redactedSensitive: true,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLines: [],
        ext,
        zone,
        skeleton: '',
      };
    }

    let skeleton = '';
    if (f.status !== 'D' && !f.binary && skeletonExts.has(ext)) {
      let content = null;
      if (wip) {
        try {
          content = fs.readFileSync(path.join(repoRoot, f.path), 'utf8');
        } catch {
          content = null;
        }
      } else {
        content = git(['show', `${headSha}:${f.path}`], repoRoot, { allowFail: true });
      }
      if (content) {
        skeleton = extractMinimalSkeleton(content, maxSkeleton);
      }
    }

    return {
      ...f,
      redactedSensitive: false,
      ext,
      zone,
      skeleton,
    };
  });

  const clSize = computeClSizeTier(totalAdditions + totalDeletions, profile.clSizeThresholds);
  const touchedZones = Array.from(touchedZoneSet);
  const evidence = probeExternalEvidence(repoRoot, profile.evidenceSpec, touchedZones);
  const dynamicEvidence = probeDynamicDeviceEvidence(repoRoot, commitSha);

  return {
    repoRoot,
    repoName: path.basename(repoRoot),
    commitSha,
    headSha,
    wipHash,
    changeId,
    shortSha: wip ? `WIP(${shortSha}-${wipHash.slice(0, 6)})` : shortSha,
    isWipPreview: Boolean(wip),
    branch,
    authorEmail,
    localUserEmail,
    baseRef,
    diffRange,
    commitMessage,
    dirtyCount,
    createdAt: new Date().toISOString(),
    stats: {
      fileCount: files.length,
      additions: totalAdditions,
      deletions: totalDeletions,
    },
    clSize,
    touchedZones,
    evidence,
    dynamicEvidence,
    files,
  };
}
