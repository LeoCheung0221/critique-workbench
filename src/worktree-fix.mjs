import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, execSync } from 'node:child_process';
import { getRepoStateDir, ensureDir, isSensitiveRepoPath } from './paths.mjs';
import { runAstPatternOnSource, getLanguageForExtension, resolveAstGrepBinary } from './ast-engine.mjs';
import { resolveEffectiveProfile } from './registry.mjs';
import { parseUnifiedDiff, classifyZone } from './git.mjs';
import { runLayer1Rules } from './rules-l1.mjs';
import { loadSession, saveSession } from './state.mjs';

/**
 * Fix Verification Engine (P0-1 ~ P0-4 Remediated):
 *   - Reads candidate bytes strictly from the target commit (`git show <sha>:<file>`) in HEAD mode
 *     (or current working tree in WIP mode) with SHA-256 TOCTOU guard.
 *   - M8-BANG (`$EXPR!!.$MEMBER -> $EXPR?.$MEMBER`) changes nullability type and can break compilation:
 *     WITHOUT compile verification (`verifyCmd` via CLI ONLY), it is ALWAYS downgraded to `SUGGESTION_ONLY`
 *     (`verifiedInWorktree: false`).
 *   - Without `verifyCmd`: performs fast **in-memory L1 verification** (zero `.git/worktrees/*` writes,
 *     zero `post-checkout` hook execution!) comparing against `session.baseRef` (HEAD mode) so
 *     regression checks cover the ENTIRE commit + fix, never an empty hunk.
 *   - With `verifyCmd` (CLI ONLY — HTTP strictly forbids `verifyCmd`!): uses disposable
 *     `git worktree add --no-checkout --detach`, mirrors deletions & renames (`oldPath`) in WIP mode,
 *     exports a **fix-only** unified patch (never polluted with unrelated WIP edits), and runs
 *     `git worktree prune` on exit/failure.
 */

const activeWorktrees = new Set();

function cleanupWorktreeSafe(repoRoot, worktreeDir) {
  try {
    execFileSync('git', ['worktree', 'remove', '--force', worktreeDir], {
      cwd: repoRoot,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
  } catch {
    try {
      fs.rmSync(worktreeDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
  try {
    execFileSync('git', ['worktree', 'prune'], {
      cwd: repoRoot,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
  } catch {
    // ignore
  }
  activeWorktrees.delete(worktreeDir);
}

process.once('exit', () => {
  for (const wt of Array.from(activeWorktrees)) {
    try {
      fs.rmSync(wt, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
});

function gitExec(args, cwd, { allowFail = false } = {}) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    if (allowFail) return null;
    throw err;
  }
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function readTargetBuffer(repoRoot, session, relFile) {
  if (isSensitiveRepoPath(relFile)) return null;
  if (session.commitSha.startsWith('WIP-')) {
    const abs = path.join(repoRoot, relFile);
    if (!fs.existsSync(abs)) return null;
    return fs.readFileSync(abs);
  }
  try {
    return execFileSync('git', ['show', `${session.commitSha}:${relFile}`], {
      cwd: repoRoot,
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return null;
  }
}

function buildFixOnlyUnifiedDiff(relFile, beforeText, afterText) {
  if (beforeText === afterText) return '';
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-diff-'));
  try {
    const aPath = path.join(tmpDir, 'a');
    const bPath = path.join(tmpDir, 'b');
    fs.writeFileSync(aPath, beforeText, 'utf8');
    fs.writeFileSync(bPath, afterText, 'utf8');
    let raw = '';
    try {
      raw = execFileSync('git', ['diff', '--no-index', '--no-color', '-U3', aPath, bPath], {
        encoding: 'utf8',
        maxBuffer: 8 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      raw = err.stdout || '';
    }
    return raw
      .replace(/^diff --git .*$/m, `diff --git a/${relFile} b/${relFile}`)
      .replace(/^--- .*$/m, `--- a/${relFile}`)
      .replace(/^\+\+\+ .*$/m, `+++ b/${relFile}`);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

/**
 * Generates deterministic candidate edits strictly from target snapshot contents
 * (L1 deterministic rules ONLY — LLM suggestions never enter worktree/fix verification).
 */
export function collectCandidateFixes(repoRoot, session) {
  const candidates = [];
  const astStatus = resolveAstGrepBinary();

  for (const f of session.findings || []) {
    if (f.state !== 'UNRESOLVED') continue;
    // Only L1 findings are eligible for automated patch verification
    if (f.source !== 'RULE_L1') continue;

    const targetBuf = readTargetBuffer(repoRoot, session, f.anchor.file);
    if (!targetBuf) continue;
    const source = targetBuf.toString('utf8');
    const sourceSha256 = sha256Hex(targetBuf);
    const isM8Bang = f.rule_id === 'M8-BANG';

    // 1. Pre-attached AST replacement from Layer 1
    if (f.suggestedFix?.type === 'AST_REPLACE' && typeof f.suggestedFix.replacementText === 'string') {
      const sliceOk =
        typeof f.suggestedFix.byteStart === 'number' &&
        typeof f.suggestedFix.byteEnd === 'number' &&
        targetBuf.subarray(f.suggestedFix.byteStart, f.suggestedFix.byteEnd).toString('utf8') === f.suggestedFix.originalText;
      if (sliceOk) {
        candidates.push({
          findingId: f.id,
          ruleId: f.rule_id,
          file: f.anchor.file,
          line: f.anchor.line,
          kind: 'AST_REPLACE',
          requiresCompileCheck: isM8Bang,
          compileWarning: isM8Bang ? '可空类型可能导致编译失败，需人工改写并本地编译验证' : null,
          sourceSha256,
          originalText: f.suggestedFix.originalText,
          replacementText: f.suggestedFix.replacementText,
          byteStart: f.suggestedFix.byteStart,
          byteEnd: f.suggestedFix.byteEnd,
          description: `Apply AST rewrite for ${f.rule_id} at ${f.anchor.file}:${f.anchor.line}`,
        });
        continue;
      }
    }

    // 2. Kotlin M8-BANG (`$EXPR!!.$MEMBER` -> `$EXPR?.$MEMBER`, ALWAYS tagged SUGGESTION_ONLY without compile verify!)
    if (isM8Bang && f.anchor.file.endsWith('.kt') && astStatus.available) {
      const res = runAstPatternOnSource({
        source,
        lang: getLanguageForExtension('.kt'),
        pattern: '$EXPR!!.$MEMBER',
        rewrite: '$EXPR?.$MEMBER',
      });
      const hit = res.matches.find((m) => m.startLine === f.anchor.line);
      if (hit && hit.replacement !== null) {
        candidates.push({
          findingId: f.id,
          ruleId: f.rule_id,
          file: f.anchor.file,
          line: f.anchor.line,
          kind: 'AST_REPLACE',
          requiresCompileCheck: true,
          compileWarning: '可空类型可能导致编译失败，需人工改写并本地编译验证',
          sourceSha256,
          originalText: hit.text,
          replacementText: hit.replacement,
          byteStart: hit.byteStart,
          byteEnd: hit.byteEnd,
          description: `Suggested Kotlin rewrite "${hit.text}" -> "${hit.replacement}" (requires compile check)`,
        });
      }
    }
  }

  return candidates;
}

function applyCandidatesToBuffer(buf, list) {
  let updated = buf;
  const sorted = [...list].sort((a, b) => (b.byteStart ?? 0) - (a.byteStart ?? 0));
  let changed = false;
  for (const c of sorted) {
    if (c.kind === 'AST_REPLACE' && typeof c.byteStart === 'number' && typeof c.byteEnd === 'number') {
      const curSlice = updated.subarray(c.byteStart, c.byteEnd).toString('utf8');
      if (curSlice === c.originalText) {
        updated = Buffer.concat([
          updated.subarray(0, c.byteStart),
          Buffer.from(c.replacementText, 'utf8'),
          updated.subarray(c.byteEnd),
        ]);
        changed = true;
      }
    }
  }
  return { buf: updated, changed };
}

function buildPatchedInMemorySnapshot(repoRoot, session, profile, beforeBuffers, afterBuffers) {
  const baseRef = session.baseRef || (session.commitSha.startsWith('WIP-') ? 'HEAD' : `${session.commitSha}~1`);
  const inMemorySources = new Map();
  for (const [rel, buf] of afterBuffers.entries()) {
    inMemorySources.set(rel, buf.toString('utf8'));
  }

  // N3: In WIP mode, baseRef equals HEAD so `diff HEAD..HEAD` is empty! Use `git diff HEAD` (working tree) instead!
  const isWip = session.commitSha.startsWith('WIP-');
  const rawBaseDiff = isWip
    ? (gitExec(['-c', 'core.quotePath=false', 'diff', '-U3', '--no-color', 'HEAD'], repoRoot, { allowFail: true }) || '')
    : (gitExec(['-c', 'core.quotePath=false', 'diff', '-U3', '--no-color', `${baseRef}..${session.commitSha}`], repoRoot, { allowFail: true }) || '');
  const baseFiles = parseUnifiedDiff(rawBaseDiff);
  const patchedFiles = [];

  for (const f of session.files || []) {
    if (f.redactedSensitive || isSensitiveRepoPath(f.path)) continue;
    if (afterBuffers.has(f.path)) {
      const beforeBaseText = isWip
        ? (gitExec(['show', `HEAD:${f.path}`], repoRoot, { allowFail: true }) ?? '')
        : (gitExec(['show', `${baseRef}:${f.path}`], repoRoot, { allowFail: true }) ?? '');
      const afterText = afterBuffers.get(f.path).toString('utf8');
      const diffTxt = buildFixOnlyUnifiedDiff(f.path, beforeBaseText, afterText);
      const parsed = parseUnifiedDiff(diffTxt)[0] || {
        oldPath: f.oldPath,
        path: f.path,
        status: f.status,
        binary: false,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLines: [],
      };
      patchedFiles.push({
        ...parsed,
        ext: path.extname(f.path),
        zone: classifyZone(f.path, profile.zones),
        skeleton: '',
      });
    } else {
      const origParsed = baseFiles.find((bf) => bf.path === f.path);
      if (origParsed) {
        patchedFiles.push({
          ...origParsed,
          ext: path.extname(f.path),
          zone: classifyZone(f.path, profile.zones),
          skeleton: '',
        });
      } else {
        // Untracked WIP file
        const uBuf = readTargetBuffer(repoRoot, session, f.path);
        if (uBuf) {
          const lines = uBuf.toString('utf8').split('\n');
          patchedFiles.push({
            oldPath: null,
            path: f.path,
            status: 'A',
            binary: false,
            additions: lines.length,
            deletions: 0,
            hunks: [{ header: `@@ -0,0 +1,${lines.length} @@`, oldStart: 0, newStart: 1, lines: lines.map((t, i) => ({ type: 'add', oldLine: null, newLine: i + 1, text: t })) }],
            addedLines: lines.map((t, i) => ({ line: i + 1, text: t })),
            ext: path.extname(f.path),
            zone: classifyZone(f.path, profile.zones),
            skeleton: '',
          });
        }
      }
    }
  }

  return {
    repoRoot,
    commitSha: session.commitSha,
    shortSha: session.shortSha,
    isWipPreview: session.commitSha.startsWith('WIP-'),
    inMemorySources,
    files: patchedFiles,
  };
}

/**
 * Verifies L1 candidate patches:
 *   - Default (no `verifyCmd`): fast in-memory L1 verification (zero `.git/worktrees/*` writes!)
 *   - With `verifyCmd` (CLI only): isolated `git worktree add --no-checkout --detach` + prune on exit
 */
export function verifyFixesInIsolatedWorktree(repoRoot, sha, { verifyCmd = null, findingId = null } = {}) {
  const session = loadSession(repoRoot, sha);
  if (!session) throw new Error(`No review session found for SHA ${sha}. Run "critique check" first.`);

  let candidates = collectCandidateFixes(repoRoot, session);
  if (findingId) {
    candidates = candidates.filter((c) => c.findingId === findingId);
  }
  if (candidates.length === 0) {
    return {
      ok: true,
      candidateCount: 0,
      verified: false,
      verificationStatus: 'NO_CANDIDATES',
      patchPath: null,
      patchDiff: '',
      message: 'No deterministic L1 auto-fixable findings available in current session.',
    };
  }

  // Group candidates by file & compute clean fix-only buffers
  const byFile = new Map();
  for (const c of candidates) {
    if (!byFile.has(c.file)) byFile.set(c.file, []);
    byFile.get(c.file).push(c);
  }

  const beforeBuffers = new Map();
  const afterBuffers = new Map();
  const patchChunks = [];
  const touchedFiles = [];

  for (const [relFile, list] of byFile.entries()) {
    const beforeBuf = readTargetBuffer(repoRoot, session, relFile);
    if (!beforeBuf) continue;
    if (sha256Hex(beforeBuf) !== list[0].sourceSha256) {
      throw new Error(`TOCTOU guard: target file ${relFile} changed since candidate generation.`);
    }
    const { buf: afterBuf, changed } = applyCandidatesToBuffer(beforeBuf, list);
    if (!changed) continue;
    beforeBuffers.set(relFile, beforeBuf);
    afterBuffers.set(relFile, afterBuf);
    touchedFiles.push(relFile);
    patchChunks.push(buildFixOnlyUnifiedDiff(relFile, beforeBuf.toString('utf8'), afterBuf.toString('utf8')));
  }

  const patchDiff = patchChunks.filter(Boolean).join('\n');
  if (touchedFiles.length === 0 || !patchDiff.trim()) {
    return {
      ok: false,
      candidateCount: candidates.length,
      verified: false,
      verificationStatus: 'OFFSET_MISMATCH',
      patchPath: null,
      patchDiff: '',
      message: 'Candidate byte offsets did not match target snapshot files.',
    };
  }

  const profile = resolveEffectiveProfile(repoRoot);
  const patchedSnap = buildPatchedInMemorySnapshot(repoRoot, session, profile, beforeBuffers, afterBuffers);
  const l1After = runLayer1Rules(patchedSnap, profile);

  const fixedFindingIds = new Set(candidates.map((c) => c.findingId));
  // P2 fix: check both finding ID AND same rule_id+file+line (because rewriting code changes the hash ID!)
  const remainingTargetHits = l1After.findings.filter(
    (f) =>
      fixedFindingIds.has(f.id) ||
      candidates.some(
        (c) =>
          c.ruleId === f.rule_id &&
          c.file === f.anchor?.file &&
          c.line === f.anchor?.line
      )
  );
  const beforeP0 = session.layer1?.p0Count ?? 0;
  const afterP0 = l1After.p0Count;

  let l1Passed = false;
  let failReason = null;
  if (remainingTargetHits.length > 0) {
    failReason = `Target finding(s) still triggered after fix: ${remainingTargetHits.map((f) => f.id).join(', ')}`;
  } else if (afterP0 > beforeP0) {
    failReason = `Fix introduced new Layer 1 P0 regressions (${beforeP0} -> ${afterP0}).`;
  } else {
    l1Passed = true;
  }

  const needsCompile = candidates.some((c) => c.requiresCompileCheck);
  let customCmdResult = null;
  let mode = 'IN_MEMORY_L1';

  // Optional compile/test verification via disposable isolated git worktree (CLI ONLY)
  if (l1Passed && verifyCmd) {
    mode = 'ISOLATED_WORKTREE';
    const worktreeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-wt-'));
    const targetRef = session.commitSha.startsWith('WIP-') ? 'HEAD' : session.commitSha;
    try {
      gitExec(['worktree', 'add', '--no-checkout', '--detach', worktreeDir, targetRef], repoRoot);
      activeWorktrees.add(worktreeDir);
      gitExec(['checkout', targetRef, '--', '.'], worktreeDir);

      // In WIP mode, faithfully mirror additions, modifications, deletions, AND renamed oldPaths!
      if (session.commitSha.startsWith('WIP-')) {
        for (const f of session.files || []) {
          if (f.status === 'D') {
            fs.rmSync(path.join(worktreeDir, f.path), { force: true });
            continue;
          }
          if (f.status === 'R' && f.oldPath) {
            fs.rmSync(path.join(worktreeDir, f.oldPath), { force: true });
          }
          const src = path.join(repoRoot, f.path);
          const dst = path.join(worktreeDir, f.path);
          if (fs.existsSync(src) && !isSensitiveRepoPath(f.path)) {
            fs.mkdirSync(path.dirname(dst), { recursive: true });
            fs.copyFileSync(src, dst);
          }
        }
      }

      // Apply fix-only patched buffers
      for (const [relFile, afterBuf] of afterBuffers.entries()) {
        const dst = path.join(worktreeDir, relFile);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.writeFileSync(dst, afterBuf);
      }

      try {
        const out = execSync(verifyCmd, {
          cwd: worktreeDir,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 120000,
        });
        customCmdResult = { ok: true, command: verifyCmd, output: out.slice(-800) };
      } catch (err) {
        failReason = `Custom verification command failed: ${verifyCmd}`;
        customCmdResult = {
          ok: false,
          command: verifyCmd,
          output: ((err.stderr || '') + '\n' + (err.stdout || '')).slice(-800),
        };
      }
    } finally {
      cleanupWorktreeSafe(repoRoot, worktreeDir);
    }
  }

  // Honest verification classification:
  // M8-BANG (`!! -> ?.`) WITHOUT passing compile command is ALWAYS SUGGESTION_ONLY!
  const compileVerified = Boolean(customCmdResult?.ok);
  const verified = Boolean(l1Passed && (!needsCompile || compileVerified) && (!verifyCmd || compileVerified));
  const verificationStatus = verified
    ? compileVerified
      ? 'VERIFIED_IN_WORKTREE'
      : 'L1_VERIFIED_IN_MEMORY'
    : l1Passed && needsCompile && !verifyCmd
      ? 'SUGGESTION_ONLY'
      : 'FAILED';

  let patchPath = null;
  if (l1Passed && patchDiff.trim()) {
    const patchDir = ensureDir(path.join(getRepoStateDir(repoRoot), 'patches'));
    patchPath = path.join(patchDir, `${session.commitSha}.patch`);
    fs.writeFileSync(patchPath, patchDiff, 'utf8');

    const candidateById = new Map(candidates.map((c) => [c.findingId, c]));
    for (const f of session.findings || []) {
      const c = candidateById.get(f.id);
      if (c) {
        f.suggestedFix = {
          ...(f.suggestedFix || {}),
          type: c.kind,
          file: c.file,
          startLine: c.line,
          endLine: c.line,
          originalText: c.originalText,
          replacementText: c.replacementText,
          byteStart: c.byteStart,
          byteEnd: c.byteEnd,
          sourceSha256: c.sourceSha256,
          diffPreview: patchDiff,
          requiresCompileCheck: c.requiresCompileCheck,
          compileWarning: c.compileWarning,
          verificationStatus,
          verifiedInWorktree: verified && compileVerified,
          verifiedAt: new Date().toISOString(),
          patchPath,
        };
      }
    }
    session.verifiedFixBundle = {
      verified,
      verificationStatus,
      mode,
      patchPath,
      candidateCount: candidates.length,
      beforeP0,
      afterP0,
      customCmdResult,
      verifiedAt: new Date().toISOString(),
    };
    saveSession(repoRoot, session);
  }

  return {
    ok: verified || verificationStatus === 'SUGGESTION_ONLY',
    verified,
    verificationStatus,
    mode,
    candidateCount: candidates.length,
    candidates,
    touchedFiles,
    patchPath,
    patchDiff,
    beforeP0,
    afterP0,
    customCmdResult,
    failReason,
    warning: needsCompile && !compileVerified ? '可空类型可能导致编译失败，需人工改写并本地编译验证' : null,
    message: verified
      ? `Verified ${candidates.length} fix(es) via ${mode} (L1 P0: ${beforeP0} -> ${afterP0}).`
      : verificationStatus === 'SUGGESTION_ONLY'
        ? `L1 check passed in memory (P0: ${beforeP0} -> ${afterP0}), downgraded to SUGGESTION_ONLY: 可空类型可能导致编译失败，需人工改写并本地编译验证（或通过 CLI 传入 --verify-cmd）。`
        : `Fix verification failed: ${failReason}`,
  };
}

/**
 * Explicit local terminal application (NEVER called by HTTP UI server).
 * Guarded by SHA-256 TOCTOU check; refuses uncompiled `SUGGESTION_ONLY` unless `allowSuggestion: true`.
 */
export function applyVerifiedFixesLocally(
  repoRoot,
  sha,
  { dryRun = false, verifyCmd = null, allowSuggestion = false } = {}
) {
  const verification = verifyFixesInIsolatedWorktree(repoRoot, sha, { verifyCmd });
  if (!verification.candidateCount || verification.verificationStatus === 'FAILED') {
    return { applied: false, dryRun, ...verification };
  }
  if (!verification.verified && !(allowSuggestion && verification.verificationStatus === 'SUGGESTION_ONLY')) {
    return {
      applied: false,
      dryRun,
      ...verification,
      message: `Refusing to auto-apply ${verification.verificationStatus} patch without --verify-cmd or explicit --allow-suggestion.`,
    };
  }
  if (dryRun) {
    return { applied: false, dryRun: true, ...verification };
  }

  const byFile = new Map();
  for (const c of verification.candidates) {
    if (!byFile.has(c.file)) byFile.set(c.file, []);
    byFile.get(c.file).push(c);
  }
  const touched = [];
  for (const [relFile, list] of byFile.entries()) {
    const abs = path.join(repoRoot, relFile);
    if (!fs.existsSync(abs) || isSensitiveRepoPath(relFile)) continue;
    const curBuf = fs.readFileSync(abs);
    if (sha256Hex(curBuf) !== list[0].sourceSha256) {
      throw new Error(`TOCTOU guard: workspace file ${relFile} differs from verified snapshot.`);
    }
    const { buf: nextBuf, changed } = applyCandidatesToBuffer(curBuf, list);
    if (changed) {
      fs.writeFileSync(abs, nextBuf);
      touched.push(relFile);
    }
  }
  return {
    applied: touched.length > 0,
    dryRun: false,
    touchedFiles: touched,
    ...verification,
    message: `Applied ${verification.candidateCount} patch(es) (${verification.verificationStatus}) to ${touched.length} file(s): ${touched.join(', ')}.`,
  };
}
