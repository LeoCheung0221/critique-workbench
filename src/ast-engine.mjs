import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

/**
 * Industrial-grade Tree-sitter AST Engine backed by `ast-grep`.
 * - Resolves the genuine `ast-grep` binary (never confuses Linux `/usr/bin/sg` setgid).
 * - Supports Kotlin, Java, XML, JS/TS, C/C++ structural pattern matching via `--stdin`
 *   so it works identically on historical commits, ranges, and WIP working trees.
 * - Generates exact byte-offset replacement previews when a rule provides a `rewrite` template.
 */

const EXT_TO_LANG = {
  '.kt': 'kotlin',
  '.kts': 'kotlin',
  '.java': 'java',
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'tsx',
  '.cpp': 'cpp',
  '.cc': 'cpp',
  '.h': 'cpp',
  '.c': 'c',
  '.py': 'python',
  '.go': 'go',
  '.rs': 'rust',
};

let cachedBinary = undefined;

export function resolveAstGrepBinary() {
  if (cachedBinary !== undefined) return cachedBinary;

  const candidates = [
    process.env.CRITIQUE_AST_GREP_BIN,
    path.join(os.homedir(), '.local', 'bin', 'ast-grep'),
    '/usr/local/bin/ast-grep',
    'ast-grep',
  ].filter(Boolean);

  for (const bin of candidates) {
    try {
      const out = execFileSync(bin, ['--version'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 4000,
      }).trim();
      if (/ast-grep/i.test(out)) {
        cachedBinary = { available: true, bin, version: out };
        return cachedBinary;
      }
    } catch {
      // try next candidate
    }
  }

  cachedBinary = { available: false, bin: null, version: null };
  return cachedBinary;
}

export function getLanguageForExtension(ext) {
  return EXT_TO_LANG[String(ext || '').toLowerCase()] || null;
}

/**
 * Executes a single structural `ast-grep run` query over source code text.
 * Returns normalized 1-based matches with exact start/end line, column, byteOffset, and metavariables.
 */
export function runAstPatternOnSource({ source, lang, pattern, rewrite = null }) {
  const status = resolveAstGrepBinary();
  if (!status.available) {
    return { available: false, matches: [] };
  }

  const args = ['run', '--lang', lang, '--pattern', pattern, '--json=compact', '--stdin'];
  if (rewrite) {
    args.push('--rewrite', rewrite);
  }

  let stdout = '';
  try {
    stdout = execFileSync(status.bin, args, {
      input: source,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 15000,
    });
  } catch (err) {
    // ast-grep exits non-zero only on real errors; empty matches return [] with exit 0
    stdout = err.stdout || '';
    if (!stdout.trim().startsWith('[')) {
      return { available: true, matches: [], error: (err.stderr || err.message || '').trim() };
    }
  }

  let rawMatches = [];
  try {
    rawMatches = stdout.trim() ? JSON.parse(stdout) : [];
  } catch {
    rawMatches = [];
  }

  const matches = rawMatches.map((m) => ({
    text: m.text || '',
    lines: m.lines || '',
    startLine: (m.range?.start?.line ?? 0) + 1,
    endLine: (m.range?.end?.line ?? 0) + 1,
    startCol: m.range?.start?.column ?? 0,
    endCol: m.range?.end?.column ?? 0,
    byteStart: m.range?.byteOffset?.start ?? null,
    byteEnd: m.range?.byteOffset?.end ?? null,
    replacement: typeof m.replacement === 'string' ? m.replacement : null,
    metaVariables: m.metaVariables?.single || {},
  }));

  return { available: true, matches };
}

/**
 * Executes a batch of structural `ast-grep scan` rules over multiple files in a single subprocess
 * per language, avoiding `files x patterns` process spawning on large CLs.
 */
export function runAstPatternsBatchOnFiles({ files, lang, ruleSpecs }) {
  const status = resolveAstGrepBinary();
  if (!status.available || !files.length || !ruleSpecs.length) {
    return { available: status.available, matchesByFile: new Map() };
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-ag-batch-'));
  const matchesByFile = new Map();
  const tmpToRel = new Map();

  try {
    const absPaths = [];
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const ext = path.extname(f.path) || (lang === 'kotlin' ? '.kt' : '.java');
      const tmpFile = path.join(tmpRoot, `f_${i}${ext}`);
      fs.writeFileSync(tmpFile, f.source, 'utf8');
      tmpToRel.set(tmpFile, f.path);
      absPaths.push(tmpFile);
    }

    // YAML allows JSON-encoded string scalars safely (handles quotes, backslashes, multiline).
    const rulesYaml = ruleSpecs
      .map((spec, idx) => {
        const id = `cw_rule_${idx}`;
        const lines = [
          `id: ${id}`,
          `language: ${lang}`,
          `rule:`,
          `  pattern: ${JSON.stringify(String(spec.pattern))}`,
        ];
        if (spec.rewrite) {
          lines.push(`fix: ${JSON.stringify(String(spec.rewrite))}`);
        }
        return lines.join('\n');
      })
      .join('\n---\n');

    const args = ['scan', '--inline-rules', rulesYaml, '--json=compact', ...absPaths];
    let stdout = '';
    try {
      stdout = execFileSync(status.bin, args, {
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 30000,
      });
    } catch (err) {
      stdout = err.stdout || '';
      if (!stdout.trim().startsWith('[')) {
        return { available: true, matchesByFile, error: (err.stderr || err.message || '').trim() };
      }
    }

    let rawMatches = [];
    try {
      rawMatches = stdout.trim() ? JSON.parse(stdout) : [];
    } catch {
      rawMatches = [];
    }

    for (const m of rawMatches) {
      const rel = tmpToRel.get(m.file) || tmpToRel.get(path.resolve(m.file));
      if (!rel) continue;
      if (!matchesByFile.has(rel)) matchesByFile.set(rel, []);
      matchesByFile.get(rel).push({
        ruleIdx: Number(String(m.ruleId || '').replace('cw_rule_', '')) || 0,
        text: m.text || '',
        lines: m.lines || '',
        startLine: (m.range?.start?.line ?? 0) + 1,
        endLine: (m.range?.end?.line ?? 0) + 1,
        startCol: m.range?.start?.column ?? 0,
        endCol: m.range?.end?.column ?? 0,
        byteStart: m.range?.byteOffset?.start ?? null,
        byteEnd: m.range?.byteOffset?.end ?? null,
        replacement: typeof m.replacement === 'string' ? m.replacement : null,
        metaVariables: m.metaVariables?.single || {},
      });
    }
  } finally {
    try {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
      // ignore cleanup failure
    }
  }

  return { available: true, matchesByFile };
}

/**
 * Builds a minimal unified-style line patch preview from an AST match replacement.
 */
export function buildSuggestedPatchFromMatch(filePath, source, match) {
  if (match.replacement === null || match.byteStart === null || match.byteEnd === null) {
    return null;
  }
  const buf = Buffer.from(source, 'utf8');
  const updatedBuf = Buffer.concat([
    buf.subarray(0, match.byteStart),
    Buffer.from(match.replacement, 'utf8'),
    buf.subarray(match.byteEnd),
  ]);
  const updatedSource = updatedBuf.toString('utf8');

  const oldLines = source.split('\n');
  const newLines = updatedSource.split('\n');
  const startIdx = Math.max(0, match.startLine - 1);
  const oldSpan = Math.max(1, match.endLine - match.startLine + 1);
  const newLineDelta = newLines.length - oldLines.length;
  const newSpan = Math.max(1, oldSpan + newLineDelta);

  const removed = oldLines.slice(startIdx, startIdx + oldSpan);
  const added = newLines.slice(startIdx, startIdx + newSpan);

  const diffPreview = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${match.startLine},${oldSpan} +${match.startLine},${newSpan} @@`,
    ...removed.map((l) => `-${l}`),
    ...added.map((l) => `+${l}`),
  ].join('\n');

  return {
    type: 'AST_REPLACE',
    file: filePath,
    startLine: match.startLine,
    endLine: match.endLine,
    originalText: match.text,
    replacementText: match.replacement,
    byteStart: match.byteStart,
    byteEnd: match.byteEnd,
    diffPreview,
    verifiedInWorktree: false,
  };
}
