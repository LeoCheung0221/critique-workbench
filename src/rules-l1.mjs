import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  resolveAstGrepBinary,
  getLanguageForExtension,
  runAstPatternsBatchOnFiles,
  buildSuggestedPatchFromMatch,
} from './ast-engine.mjs';
import { ingestSarifReports } from './sarif.mjs';
import { computeFindingFingerprint, makeFindingId } from './paths.mjs';

/**
 * Layer 1 Deterministic Hard-Gate Engine (CodeRabbit `ast-grep` + Google Tricorder SARIF).
 * Executes zero/near-zero false positive declarative primitives:
 *   1. DEPENDENCY_OR_DUPLICATE (forbid_reverse_dep, forbid_duplicate_classes)
 *   2. AST_GREP (Tree-sitter structural matching via `ast-grep`, multiline-aware, comment/string immune, with automatic regex fallback)
 *   3. DIFF_PATTERN (lexical/comment-only scans such as M8 English-only comments)
 *   4. SARIF 2.1.0 external analyzer ingestion (detekt, ktlint, Android Lint)
 */

function loadFileSourceForSnapshot(snapshot, file) {
  if (file.status === 'D' || file.binary) return null;
  if (snapshot.inMemorySources && snapshot.inMemorySources.has(file.path)) {
    return snapshot.inMemorySources.get(file.path);
  }
  if (snapshot.isWipPreview) {
    try {
      return fs.readFileSync(path.join(snapshot.repoRoot, file.path), 'utf8');
    } catch {
      return null;
    }
  }
  // HEAD mode: strictly read from the immutable commit snapshot (NO disk fallback!)
  try {
    return execFileSync('git', ['show', `${snapshot.commitSha}:${file.path}`], {
      cwd: snapshot.repoRoot,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return null;
  }
}

function listFilesInSnapshotRoot(snapshot, relRoot, exts = ['.kt', '.java']) {
  if (snapshot.isWipPreview) {
    return walkSourceFiles(path.join(snapshot.repoRoot, relRoot), exts).map((abs) =>
      path.relative(snapshot.repoRoot, abs).replace(/\\/g, '/')
    );
  }
  // HEAD mode: strictly enumerate files inside the immutable commit tree
  try {
    const cleanRoot = relRoot.replace(/\\/g, '/').replace(/\/+$/, '');
    const out = execFileSync(
      'git',
      ['-c', 'core.quotePath=false', 'ls-tree', '-r', '--name-only', snapshot.commitSha, '--', cleanRoot],
      {
        cwd: snapshot.repoRoot,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
    return out
      .split('\n')
      .map((s) => s.trim())
      .filter((rel) => rel && exts.includes(path.extname(rel)) && !rel.split('/').some((p) => p.startsWith('.') || p === 'build'));
  } catch {
    return [];
  }
}

function readSnapshotText(snapshot, relPath) {
  if (snapshot.inMemorySources && snapshot.inMemorySources.has(relPath)) {
    return snapshot.inMemorySources.get(relPath);
  }
  if (snapshot.isWipPreview) {
    try {
      return fs.readFileSync(path.join(snapshot.repoRoot, relPath), 'utf8');
    } catch {
      return '';
    }
  }
  try {
    return execFileSync('git', ['show', `${snapshot.commitSha}:${relPath}`], {
      cwd: snapshot.repoRoot,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return '';
  }
}

function matchesRuleScope(file, scope = {}) {
  if (!scope) return true;
  if (scope.zones && scope.zones.length && !scope.zones.includes(file.zone.id)) {
    return false;
  }
  if (scope.exclude_zones && scope.exclude_zones.includes(file.zone.id)) {
    return false;
  }
  if (scope.extensions && scope.extensions.length && !scope.extensions.includes(file.ext)) {
    return false;
  }
  if (scope.path_patterns && scope.path_patterns.length) {
    const matched = scope.path_patterns.some((p) => new RegExp(p).test(file.path));
    if (!matched) return false;
  }
  return true;
}

function walkSourceFiles(rootDir, exts = ['.kt', '.java']) {
  const results = [];
  if (!fs.existsSync(rootDir)) return results;
  const stack = [rootDir];
  while (stack.length) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (e.name.startsWith('.') || e.name === 'build') continue;
      const full = path.join(cur, e.name);
      if (e.isDirectory()) {
        stack.push(full);
      } else if (exts.includes(path.extname(e.name))) {
        results.push(full);
      }
    }
  }
  return results;
}

function extractDeclaredSymbolsFromText(text, relFilePath) {
  if (!text) return { pkg: '', classes: [] };
  const pkgMatch = /^\s*package\s+([\w.]+)/m.exec(text);
  const pkg = pkgMatch ? pkgMatch[1] : '';
  const classes = new Set();

  // Top-level / named declarations
  const declRe = /\b(?:class|interface|object|enum\s+class|enum|record)\s+([A-Z][A-Za-z0-9_]*)/g;
  let m;
  while ((m = declRe.exec(text)) !== null) {
    classes.add(m[1]);
  }
  const base = path.basename(relFilePath, path.extname(relFilePath));
  if (/^[A-Z]/.test(base)) classes.add(base);
  return { pkg, classes: Array.from(classes) };
}

/**
 * Builds the set of symbols (FQNs and pkg+Class) defined EXCLUSIVELY in forbiddenTargetRoots
 * and NOT declared in sourceRoots — strictly respecting snapshot mode (commit tree vs WIP).
 */
function buildOverrideOnlyIndex(snapshot, sourceRoots, forbiddenTargetRoots) {
  const sourceFqns = new Set();
  for (const relRoot of sourceRoots || []) {
    for (const relFile of listFilesInSnapshotRoot(snapshot, relRoot)) {
      const { pkg, classes } = extractDeclaredSymbolsFromText(readSnapshotText(snapshot, relFile), relFile);
      for (const cls of classes) {
        sourceFqns.add(pkg ? `${pkg}.${cls}` : cls);
      }
    }
  }

  const overrideOnlyFqns = new Map(); // fqn -> relFilePath
  const overrideOnlyByPkg = new Map(); // pkg -> Map(cls -> relFilePath)

  for (const relRoot of forbiddenTargetRoots || []) {
    for (const relFile of listFilesInSnapshotRoot(snapshot, relRoot)) {
      const { pkg, classes } = extractDeclaredSymbolsFromText(readSnapshotText(snapshot, relFile), relFile);
      for (const cls of classes) {
        const fqn = pkg ? `${pkg}.${cls}` : cls;
        if (!sourceFqns.has(fqn)) {
          overrideOnlyFqns.set(fqn, relFile);
          if (!overrideOnlyByPkg.has(pkg)) overrideOnlyByPkg.set(pkg, new Map());
          overrideOnlyByPkg.get(pkg).set(cls, relFile);
        }
      }
    }
  }

  return { overrideOnlyFqns, overrideOnlyByPkg };
}

function runForbidReverseDep(rule, snapshot, seenFp) {
  const findings = [];
  const cfg = rule.config || {};
  const targetFiles = snapshot.files.filter(
    (f) => f.status !== 'D' && !f.binary && matchesRuleScope(f, rule.scope)
  );
  if (!targetFiles.length) return findings;

  const { overrideOnlyFqns, overrideOnlyByPkg } = buildOverrideOnlyIndex(
    snapshot,
    cfg.source_roots,
    cfg.forbidden_target_roots
  );
  const explicitImportRegexes = (cfg.forbidden_import_patterns || []).map((p) => new RegExp(p));

  for (const file of targetFiles) {
    let filePkg = '';
    const pkgMatch = /^\d+:\s*package\s+([\w.]+)/m.exec(file.skeleton || '');
    if (pkgMatch) filePkg = pkgMatch[1];
    const samePkgOverrideClasses = overrideOnlyByPkg.get(filePkg) || new Map();

    for (const added of file.addedLines) {
      const code = stripStringsAndComments(added.text, { stripStrings: true, stripComments: true }).trim();
      if (!code) continue;

      const importMatch = /^\s*import\s+([\w.*]+)/.exec(code);
      if (importMatch) {
        const imported = importMatch[1];
        if (explicitImportRegexes.some((re) => re.test(imported))) {
          findings.push(makeL1Finding(rule, file.path, added.line, `Forbidden reverse import "${imported}" in ${file.zone.id}. ${rule.message}`, { codeLine: added.text, seenFp }));
          continue;
        }
        if (overrideOnlyFqns.has(imported)) {
          const origin = overrideOnlyFqns.get(imported);
          findings.push(
            makeL1Finding(
              rule,
              file.path,
              added.line,
              `Reverse dependency detected: imports override-only symbol "${imported}" (defined in ${origin}). ${rule.message}`,
              { codeLine: added.text, seenFp }
            )
          );
          continue;
        }
      }

      if (samePkgOverrideClasses.size > 0 && !code.startsWith('package ')) {
        for (const [cls, origin] of samePkgOverrideClasses.entries()) {
          const symRe = new RegExp(`\\b${cls}\\b`);
          if (symRe.test(code)) {
            findings.push(
              makeL1Finding(
                rule,
                file.path,
                added.line,
                `Same-package reverse dependency on override-only symbol "${cls}" (defined in ${origin}). ${rule.message}`,
                { codeLine: added.text, seenFp }
              )
            );
            break;
          }
        }
      }
    }
  }
  return findings;
}

function runForbidDuplicateClasses(rule, snapshot, seenFp) {
  const findings = [];
  const cfg = rule.config || {};
  const peerRoots = (cfg.peer_roots || []).map((r) => r.replace(/\/+$/, ''));
  if (peerRoots.length < 2) return findings;

  const allowRegexes = (cfg.allow_file_patterns || []).map((p) => new RegExp(p));
  const touchedPeerFiles = snapshot.files.filter(
    (f) =>
      f.status !== 'D' &&
      !f.binary &&
      matchesRuleScope(f, rule.scope) &&
      peerRoots.some((root) => f.path.startsWith(`${root}/`))
  );
  if (!touchedPeerFiles.length) return findings;

  const classIndex = new Map();
  for (const root of peerRoots) {
    for (const relFile of listFilesInSnapshotRoot(snapshot, root)) {
      const relWithinRoot = relFile.slice(root.length + 1).replace(/\.(kt|java)$/, '');
      if (!classIndex.has(relWithinRoot)) classIndex.set(relWithinRoot, new Set());
      classIndex.get(relWithinRoot).add(root);
    }
  }

  for (const file of touchedPeerFiles) {
    if (allowRegexes.some((re) => re.test(file.path))) continue;
    const myRoot = peerRoots.find((r) => file.path.startsWith(`${r}/`));
    if (!myRoot) continue;
    const relNoExt = file.path.slice(myRoot.length + 1).replace(/\.(kt|java)$/, '');
    const rootsHoldingClass = classIndex.get(relNoExt);
    if (rootsHoldingClass && rootsHoldingClass.size > 1) {
      const peers = Array.from(rootsHoldingClass).filter((r) => r !== myRoot);
      const anchorLine = file.addedLines[0]?.line || 1;
      const codeLine = file.addedLines[0]?.text || relNoExt;
      findings.push(
        makeL1Finding(
          rule,
          file.path,
          anchorLine,
          `Duplicate channel class "${relNoExt}" also exists in peer flavor root(s): ${peers.join(', ')}. ${rule.message}`,
          { codeLine, seenFp }
        )
      );
    }
  }
  return findings;
}

/**
 * Strips quoted string literals and single-line/inline comments for clean code-line matching.
 */
function stripStringsAndComments(line, { stripStrings = true, stripComments = true } = {}) {
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    const next = line[i + 1];

    if (escaped) {
      escaped = false;
      if (!stripStrings || (!inSingle && !inDouble)) out += ch;
      continue;
    }

    if ((inSingle || inDouble) && ch === '\\') {
      escaped = true;
      if (!stripStrings) out += ch;
      continue;
    }

    if (!inSingle && !inDouble && stripComments) {
      if (ch === '/' && next === '/') {
        break; // rest of line is comment
      }
      if (ch === '/' && next === '*') {
        const end = line.indexOf('*/', i + 2);
        if (end === -1) break;
        i = end + 1;
        out += ' ';
        continue;
      }
    }

    if (!inDouble && ch === "'") {
      inSingle = !inSingle;
      if (!stripStrings) out += ch;
      else out += ' ';
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      if (!stripStrings) out += ch;
      else out += ' ';
      continue;
    }

    if ((inSingle || inDouble) && stripStrings) {
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * Extracts only the comment text on a given line (handles //, /* ... * /, and leading * in block comments).
 */
function extractCommentPortion(line) {
  const trimmed = line.trim();
  if (trimmed.startsWith('//')) return trimmed.slice(2);
  if (trimmed.startsWith('*') && !trimmed.startsWith('*/')) return trimmed.slice(1);
  if (trimmed.startsWith('/*')) return trimmed.slice(2);

  // Look for trailing // or inline /* outside strings
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    const next = line[i + 1];
    if (escaped) {
      escaped = false;
      continue;
    }
    if ((inSingle || inDouble) && ch === '\\') {
      escaped = true;
      continue;
    }
    if (!inDouble && ch === "'") inSingle = !inSingle;
    else if (!inSingle && ch === '"') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '/' && next === '/') return line.slice(i + 2);
      if (ch === '/' && next === '*') return line.slice(i + 2);
    }
  }
  return '';
}

function runDiffPattern(rule, snapshot, seenFp) {
  const findings = [];
  const cfg = rule.config || {};
  const patterns = (cfg.patterns || []).map((p) => new RegExp(p));
  if (!patterns.length) return findings;

  const targetFiles = snapshot.files.filter(
    (f) => f.status !== 'D' && !f.binary && matchesRuleScope(f, rule.scope)
  );

  for (const file of targetFiles) {
    for (const added of file.addedLines) {
      let targetText = added.text;
      if (cfg.comments_only) {
        targetText = extractCommentPortion(added.text);
        if (!targetText) continue;
      } else if (cfg.ignore_comments || cfg.ignore_strings) {
        const trimmed = added.text.trim();
        if (cfg.ignore_comments && (trimmed.startsWith('*') || trimmed.startsWith('//') || trimmed.startsWith('/*'))) {
          continue;
        }
        targetText = stripStringsAndComments(added.text, {
          stripStrings: Boolean(cfg.ignore_strings),
          stripComments: Boolean(cfg.ignore_comments),
        });
      }

      for (const re of patterns) {
        const match = re.exec(targetText);
        if (match) {
          findings.push(
            makeL1Finding(
              rule,
              file.path,
              added.line,
              `${rule.message || rule.title} (matched: "${match[0].slice(0, 60)}")`,
              { codeLine: added.text, seenFp }
            )
          );
          break;
        }
      }
    }
  }
  return findings;
}

function runAstGrepRule(rule, snapshot, seenFp) {
  const astStatus = resolveAstGrepBinary();
  const cfg = rule.config || {};
  const astPatterns = Array.isArray(cfg.ast_patterns) ? cfg.ast_patterns : [];

  if (!astStatus.available || astPatterns.length === 0) {
    return {
      engine: 'regex-fallback',
      findings: runDiffPattern(rule, snapshot, seenFp),
    };
  }

  const findings = [];
  const targetFiles = snapshot.files.filter(
    (f) => f.status !== 'D' && !f.binary && matchesRuleScope(f, rule.scope)
  );

  // Group files by language and run ONE batched `ast-grep scan --inline-rules` per language
  const byLang = new Map();
  for (const file of targetFiles) {
    const fileLang = getLanguageForExtension(file.ext);
    if (!fileLang) continue;
    const applicable = astPatterns.filter((p) => String(p.lang || '').toLowerCase() === fileLang);
    if (!applicable.length) continue;
    const source = loadFileSourceForSnapshot(snapshot, file);
    if (!source) continue;
    if (!byLang.has(fileLang)) byLang.set(fileLang, { specs: applicable, files: [] });
    byLang.get(fileLang).files.push({ file, source });
  }

  for (const [lang, bucket] of byLang.entries()) {
    const batchRes = runAstPatternsBatchOnFiles({
      files: bucket.files.map((x) => ({ path: x.file.path, source: x.source })),
      lang,
      ruleSpecs: bucket.specs,
    });

    for (const { file, source } of bucket.files) {
      const matches = batchRes.matchesByFile.get(file.path) || [];
      if (!matches.length) continue;
      const addedLineSet = new Set(file.addedLines.map((l) => l.line));
      const seenKey = new Set();

      for (const m of matches) {
        let touchesAdded = false;
        for (let ln = m.startLine; ln <= m.endLine; ln++) {
          if (addedLineSet.has(ln)) {
            touchesAdded = true;
            break;
          }
        }
        if (!touchesAdded) continue;

        const key = `${file.path}:${m.startLine}:${m.startCol}`;
        if (seenKey.has(key)) continue;
        seenKey.add(key);

        const snippet = m.text.replace(/\s+/g, ' ').slice(0, 72);
        const finding = makeL1Finding(
          rule,
          file.path,
          m.startLine,
          `${rule.message || rule.title} (AST matched: "${snippet}")`,
          { endLine: m.endLine, engine: 'ast-grep', codeLine: m.lines || m.text, seenFp }
        );

        const patch = buildSuggestedPatchFromMatch(file.path, source, m);
        if (patch) {
          finding.suggestedFix = patch;
        }
        findings.push(finding);
      }
    }
  }

  return { engine: 'ast-grep', findings };
}

function makeL1Finding(rule, file, line, evidence, opts = {}) {
  const codeLine = opts.codeLine ?? evidence;
  const fp = computeFindingFingerprint(rule.id, file, codeLine);
  const seenFp = opts.seenFp || new Map();
  const occ = seenFp.get(fp) || 0;
  seenFp.set(fp, occ + 1);
  return {
    id: makeFindingId('L1', { ruleId: rule.id, file, codeLine, occurrence: occ }),
    fingerprint: fp,
    source: 'RULE_L1',
    engine: opts.engine || rule.executor,
    rule_id: rule.id,
    rule_title: rule.title,
    severity: rule.severity || 'P0_BLOCKER',
    allow_disagree: false,
    anchor: { file, line, endLine: opts.endLine || line },
    evidence,
    state: 'UNRESOLVED',
    resolution: null,
  };
}

/**
 * Runs all enabled Layer 1 deterministic rules (DEPENDENCY_OR_DUPLICATE, AST_GREP, DIFF_PATTERN)
 * plus optional external SARIF 2.1.0 reports (detekt, ktlint, Android Lint).
 */
export function runLayer1Rules(snapshot, profile, { sarifPaths = [] } = {}) {
  const l1Rules = profile.rules.filter(
    (r) =>
      r.enabled !== false &&
      (r.executor === 'DEPENDENCY_OR_DUPLICATE' ||
        r.executor === 'AST_GREP' ||
        r.executor === 'DIFF_PATTERN')
  );

  const astStatus = resolveAstGrepBinary();
  const findings = [];
  const ruleResults = [];
  const seenFp = new Map();

  for (const rule of l1Rules) {
    let hits = [];
    let engine = rule.executor;

    if (rule.executor === 'DEPENDENCY_OR_DUPLICATE') {
      const mode = rule.config?.mode;
      if (mode === 'forbid_reverse_dep') {
        hits = runForbidReverseDep(rule, snapshot, seenFp);
      } else if (mode === 'forbid_duplicate_classes') {
        hits = runForbidDuplicateClasses(rule, snapshot, seenFp);
      }
    } else if (rule.executor === 'AST_GREP') {
      const astRes = runAstGrepRule(rule, snapshot, seenFp);
      hits = astRes.findings;
      engine = astRes.engine;
    } else if (rule.executor === 'DIFF_PATTERN') {
      hits = runDiffPattern(rule, snapshot, seenFp);
      engine = 'diff-pattern';
    }

    findings.push(...hits);
    ruleResults.push({
      id: rule.id,
      title: rule.title,
      layer: rule._layer,
      executor: rule.executor,
      engine,
      severity: rule.severity,
      status: hits.length === 0 ? 'PASS' : 'FAIL',
      hitCount: hits.length,
    });
  }

  // Ingest external SARIF 2.1.0 analyzer reports (detekt / ktlint / Android Lint)
  const sarif = ingestSarifReports(snapshot, profile, sarifPaths);
  if (sarif.findings.length > 0) {
    findings.push(...sarif.findings);
  }

  const p0Count = findings.filter((f) => f.severity === 'P0_BLOCKER').length;
  return {
    passed: p0Count === 0,
    ran: true,
    p0Count,
    totalFindings: findings.length,
    astGrep: astStatus,
    sarif: {
      files: sarif.files,
      tools: sarif.tools,
      totalRawResults: sarif.totalRawResults,
      skippedOutOfDiff: sarif.skippedOutOfDiff,
      staleSkipped: sarif.staleSkipped || 0,
      warnings: sarif.warnings || [],
      acceptedCount: sarif.acceptedCount,
    },
    ruleResults,
    findings,
  };
}
