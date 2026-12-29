import fs from 'node:fs';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { SAFE_SYMBOL_RE, isSensitiveRepoPath } from './paths.mjs';

const execFileAsync = promisify(execFile);

/**
 * Greptile / CodeRabbit 2-Hop Local Codebase Blast-Radius & Walkthrough Engine.
 * - Zero heavy background database: uses fast `rg --json` (ripgrep) on-demand for changed symbols.
 * - Tracks 3 AOSP/Android-critical edge types:
 *     1. Code Callers / Implementations (1-Hop & 2-Hop)
 *     2. Dagger Wiring Edges (@Binds / @Provides / @Component / ChannelFeatureModule)
 *     3. XML Layout & Resource Reference Edges (R.layout.*, R.drawable.*, custom View FQN in XML)
 * - Generates a CodeRabbit-style Walkthrough summary + Mermaid architecture impact diagram.
 */

const SKIP_SYMBOLS = new Set([
  'String', 'Int', 'Long', 'Boolean', 'Unit', 'Any', 'List', 'Map', 'Set',
  'View', 'Context', 'Bundle', 'Intent', 'Object', 'Override', 'Builder',
  'Companion', 'Default', 'Impl', 'Factory', 'Module', 'Test', 'Main',
]);

function hasRipgrep() {
  if (hasRipgrep._cached !== undefined) return hasRipgrep._cached;
  try {
    execFileSync('rg', ['--version'], { stdio: ['ignore', 'ignore', 'ignore'], timeout: 2000 });
    hasRipgrep._cached = true;
  } catch {
    hasRipgrep._cached = false;
  }
  return hasRipgrep._cached;
}

function buildSafeRgArgs(symbol) {
  return [
    '--json',
    '--fixed-strings',
    '--word-regexp',
    '--max-count', '4',
    '--glob', '*.{kt,java,xml}',
    '--glob', '!build/**',
    '--glob', '!.git/**',
    '--glob', '!.git.*/**',
    '--glob', '!**/build/**',
    '--glob', '!node_modules/**',
    '--glob', '!*.jks',
    '--glob', '!*.keystore',
    '--glob', '!local.properties',
    '--glob', '!gradle.properties',
    '--glob', '!.env',
    '--glob', '!.env.*',
    '-e', symbol,
    '--',
    '.',
  ];
}

function parseRgJsonMatches(repoRoot, stdout, { maxMatches = 25, excludeFile = null } = {}) {
  let realRoot;
  try {
    realRoot = fs.realpathSync(repoRoot);
  } catch {
    return [];
  }
  const hits = [];
  for (const line of String(stdout || '').split('\n')) {
    if (!line.trim()) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }
    if (obj.type !== 'match') continue;
    const relPath = (obj.data?.path?.text || '').replace(/^\.\//, '').replace(/\\/g, '/');
    if (!relPath || relPath === excludeFile || isSensitiveRepoPath(relPath)) continue;
    try {
      const realTarget = fs.realpathSync(path.resolve(realRoot, relPath));
      if (!realTarget.startsWith(realRoot + path.sep)) continue;
      const realRel = path.relative(realRoot, realTarget).replace(/\\/g, '/');
      if (isSensitiveRepoPath(realRel)) continue;
    } catch {
      continue;
    }
    const lineNum = obj.data?.line_number || 1;
    const text = (obj.data?.lines?.text || '').trim().slice(0, 160);
    hits.push({ file: relPath, line: lineNum, text });
    if (hits.length >= maxMatches) break;
  }
  return hits;
}

/**
 * Runs bounded, injection-safe `rg --json` literal word search inside repoRoot.
 * NOTE: Custom `glob` from untrusted callers / LLMs is strictly ignored/disallowed.
 */
export function searchSymbolReferences(repoRoot, symbol, { maxMatches = 25, excludeFile = null } = {}) {
  const sym = String(symbol || '').trim();
  if (!sym || !SAFE_SYMBOL_RE.test(sym) || SKIP_SYMBOLS.has(sym)) return [];
  if (!hasRipgrep()) return [];

  const args = buildSafeRgArgs(sym);
  let stdout = '';
  try {
    stdout = execFileSync('rg', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 4 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5000,
    });
  } catch (err) {
    stdout = err.stdout || '';
    if (!stdout) return [];
  }
  return parseRgJsonMatches(repoRoot, stdout, { maxMatches, excludeFile });
}

/**
 * Non-blocking async version of searchSymbolReferences for runner & UI server.
 */
export async function searchSymbolReferencesAsync(repoRoot, symbol, { maxMatches = 25, excludeFile = null } = {}) {
  const sym = String(symbol || '').trim();
  if (!sym || !SAFE_SYMBOL_RE.test(sym) || SKIP_SYMBOLS.has(sym)) return [];
  if (!hasRipgrep()) return [];

  const args = buildSafeRgArgs(sym);
  let stdout = '';
  try {
    const res = await execFileAsync('rg', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 4 * 1024 * 1024,
      timeout: 5000,
    });
    stdout = res.stdout || '';
  } catch (err) {
    stdout = err.stdout || '';
    if (!stdout) return [];
  }
  return parseRgJsonMatches(repoRoot, stdout, { maxMatches, excludeFile });
}

async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (nextIdx < items.length) {
      const i = nextIdx++;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * Extracts key symbols & resource tokens declared or modified in a diff file.
 */
export function extractChangedSymbolsForFile(file) {
  const symbols = new Set();
  const xmlResources = new Set();
  const baseName = path.basename(file.path, file.ext || path.extname(file.path));

  if (file.ext === '.kt' || file.ext === '.java') {
    if (/^[A-Z][A-Za-z0-9_]{2,}$/.test(baseName) && !SKIP_SYMBOLS.has(baseName)) {
      symbols.add(baseName);
    }
    const addedCorpus = (file.addedLines || []).map((l) => l.text).join('\n');
    const corpus = `${file.skeleton || ''}\n${addedCorpus}`;
    const typeRe = /\b(?:class|interface|object|enum\s+class|enum|record)\s+([A-Z][A-Za-z0-9_]{2,})/g;
    let m;
    while ((m = typeRe.exec(corpus)) !== null) {
      if (!SKIP_SYMBOLS.has(m[1]) && SAFE_SYMBOL_RE.test(m[1])) symbols.add(m[1]);
    }
    // Also extract newly declared/changed method names for finer-grained blast radius
    const methodRe = /\b(?:fun|void)\s+([a-zA-Z_][A-Za-z0-9_]{3,})\s*\(/g;
    const SKIP_METHODS = new Set(['init', 'main', 'toString', 'hashCode', 'equals', 'onCreate', 'onDestroy', 'onStart', 'onStop', 'onResume', 'onPause', 'build', 'apply', 'dump', 'start', 'close', 'reset', 'clear']);
    while ((m = methodRe.exec(addedCorpus)) !== null) {
      if (!SKIP_METHODS.has(m[1]) && SAFE_SYMBOL_RE.test(m[1])) symbols.add(m[1]);
    }
  } else if (file.ext === '.xml') {
    const norm = file.path.replace(/\\/g, '/');
    if (norm.includes('/res/layout/')) {
      xmlResources.add(`R.layout.${baseName}`);
    } else if (norm.includes('/res/drawable')) {
      xmlResources.add(`R.drawable.${baseName}`);
    } else if (norm.includes('/res/xml/')) {
      xmlResources.add(`R.xml.${baseName}`);
    }
  }

  return {
    symbols: Array.from(symbols).filter((s) => SAFE_SYMBOL_RE.test(s)).slice(0, 6),
    xmlResources: Array.from(xmlResources).filter((s) => SAFE_SYMBOL_RE.test(s)).slice(0, 3),
  };
}

function classifyEdgeKind(ref) {
  const f = ref.file;
  const t = ref.text;
  if (
    /Module\.(kt|java)$/.test(f) ||
    /Component\.(kt|java)$/.test(f) ||
    /@(Binds|Provides|IntoMap|Contributes|Component|Subcomponent)\b/.test(t)
  ) {
    return 'DAGGER_WIRING';
  }
  if (f.endsWith('.xml')) {
    return 'XML_LAYOUT_REF';
  }
  if (/Test\.(kt|java)$/.test(f) || f.includes('/test/')) {
    return 'UNIT_TEST_REF';
  }
  return 'CODE_CALLER';
}

/**
 * Computes bounded 1-Hop & 2-Hop Blast Radius across the repository for all files in the snapshot.
 */
export function buildBlastRadiusGraph(snapshot, { maxFilesToExpand = 18, enableTwoHop = true } = {}) {
  const repoRoot = snapshot.repoRoot;
  const activeFiles = snapshot.files.filter((f) => f.status !== 'D' && !f.binary);
  const diffPathSet = new Set(activeFiles.map((f) => f.path));

  // Prioritize critical/high-risk code files first so huge CLs stay fast
  const riskRank = { critical: 0, high: 1, medium: 2, low: 3 };
  const sorted = [...activeFiles].sort(
    (a, b) => (riskRank[a.zone?.risk] ?? 2) - (riskRank[b.zone?.risk] ?? 2)
  );

  const fileImpacts = [];
  const allEdges = [];
  const daggerEdges = [];
  const xmlEdges = [];
  const secondHopNodes = new Map(); // file -> { viaSymbol, fromFile, callers[] }

  const expandedFiles = sorted.slice(0, maxFilesToExpand);

  for (const file of expandedFiles) {
    const { symbols, xmlResources } = extractChangedSymbolsForFile(file);
    const hop1Refs = [];
    const seenRef = new Set();
    let capped = false;

    for (const sym of symbols) {
      const refs = searchSymbolReferences(repoRoot, sym, {
        maxMatches: 12,
        excludeFile: file.path,
      });
      if (refs.length >= 12) capped = true;
      for (const r of refs) {
        const key = `${r.file}:${r.line}`;
        if (seenRef.has(key)) continue;
        seenRef.add(key);
        const kind = classifyEdgeKind(r);
        const edge = {
          hop: 1,
          fromFile: file.path,
          symbol: sym,
          toFile: r.file,
          line: r.line,
          kind,
          inDiff: diffPathSet.has(r.file),
          snippet: r.text,
        };
        hop1Refs.push(edge);
        allEdges.push(edge);
        if (kind === 'DAGGER_WIRING') daggerEdges.push(edge);
        if (kind === 'XML_LAYOUT_REF') xmlEdges.push(edge);
      }
    }

    for (const resToken of xmlResources) {
      const refs = searchSymbolReferences(repoRoot, resToken, {
        maxMatches: 8,
        excludeFile: file.path,
      });
      if (refs.length >= 8) capped = true;
      for (const r of refs) {
        const key = `${r.file}:${r.line}`;
        if (seenRef.has(key)) continue;
        seenRef.add(key);
        const edge = {
          hop: 1,
          fromFile: file.path,
          symbol: resToken,
          toFile: r.file,
          line: r.line,
          kind: 'XML_RESOURCE_CONSUMER',
          inDiff: diffPathSet.has(r.file),
          snippet: r.text,
        };
        hop1Refs.push(edge);
        allEdges.push(edge);
        xmlEdges.push(edge);
      }
    }

    // 2-Hop expansion for top external non-test callers of high/critical files
    const hop2Refs = [];
    if (enableTwoHop && (file.zone?.risk === 'critical' || file.zone?.risk === 'high')) {
      const externalCodeCallers = hop1Refs
        .filter((e) => !e.inDiff && (e.kind === 'CODE_CALLER' || e.kind === 'DAGGER_WIRING'))
        .slice(0, 3);
      for (const caller of externalCodeCallers) {
        const callerSym = path.basename(caller.toFile, path.extname(caller.toFile));
        if (!/^[A-Z][A-Za-z0-9_]{2,}$/.test(callerSym) || SKIP_SYMBOLS.has(callerSym)) continue;
        if (secondHopNodes.has(caller.toFile)) continue;

        const hop2Hits = searchSymbolReferences(repoRoot, callerSym, {
          maxMatches: 5,
          excludeFile: caller.toFile,
        });
        secondHopNodes.set(caller.toFile, true);
        for (const h2 of hop2Hits) {
          if (h2.file === file.path) continue;
          const edge2 = {
            hop: 2,
            fromFile: caller.toFile,
            viaFile: file.path,
            symbol: callerSym,
            toFile: h2.file,
            line: h2.line,
            kind: classifyEdgeKind(h2),
            inDiff: diffPathSet.has(h2.file),
            snippet: h2.text,
          };
          hop2Refs.push(edge2);
          allEdges.push(edge2);
        }
      }
    }

    const externalCallerFiles = new Set(hop1Refs.filter((e) => !e.inDiff).map((e) => e.toFile));
    if (hop1Refs.length > 12 || hop2Refs.length > 8) capped = true;
    fileImpacts.push({
      file: file.path,
      zone: file.zone?.id || 'SOURCE',
      risk: file.zone?.risk || 'medium',
      symbols,
      xmlResources,
      externalCallerCount: externalCallerFiles.size,
      capped,
      daggerEdgeCount: hop1Refs.filter((e) => e.kind === 'DAGGER_WIRING').length,
      xmlEdgeCount: hop1Refs.filter((e) => e.kind === 'XML_LAYOUT_REF' || e.kind === 'XML_RESOURCE_CONSUMER').length,
      hop1: hop1Refs.slice(0, 12),
      hop2: hop2Refs.slice(0, 8),
    });
  }

  const externalImpactedFiles = new Set(
    allEdges.filter((e) => !e.inDiff).map((e) => e.toFile)
  );

  const walkthrough = buildWalkthrough(snapshot, fileImpacts, {
    daggerEdges,
    xmlEdges,
    externalImpactedCount: externalImpactedFiles.size,
  });

  return {
    ripgrepAvailable: hasRipgrep(),
    expandedFileCount: expandedFiles.length,
    totalFileCount: activeFiles.length,
    sampled: expandedFiles.length < activeFiles.length,
    coveragePct: activeFiles.length > 0 ? Math.round((expandedFiles.length / activeFiles.length) * 100) : 100,
    totalEdges: allEdges.length,
    hop1Count: allEdges.filter((e) => e.hop === 1).length,
    hop2Count: allEdges.filter((e) => e.hop === 2).length,
    daggerEdgeCount: daggerEdges.length,
    xmlEdgeCount: xmlEdges.length,
    externalImpactedCount: externalImpactedFiles.size,
    capped: fileImpacts.some((fi) => fi.capped),
    fileImpacts,
    walkthrough,
  };
}

/**
 * Non-blocking async 2-Hop Blast Radius builder (prevents freezing UI event loop on XL repos).
 */
export async function buildBlastRadiusGraphAsync(snapshot, { maxFilesToExpand = 18, enableTwoHop = true, concurrency = 6 } = {}) {
  const repoRoot = snapshot.repoRoot;
  const activeFiles = snapshot.files.filter((f) => f.status !== 'D' && !f.binary);
  const diffPathSet = new Set(activeFiles.map((f) => f.path));

  const riskRank = { critical: 0, high: 1, medium: 2, low: 3 };
  const sorted = [...activeFiles].sort(
    (a, b) => (riskRank[a.zone?.risk] ?? 2) - (riskRank[b.zone?.risk] ?? 2)
  );
  const expandedFiles = sorted.slice(0, maxFilesToExpand);
  const allEdges = [];
  const daggerEdges = [];
  const xmlEdges = [];
  const seenSecondHop = new Set();

  const fileImpacts = await mapWithConcurrency(expandedFiles, concurrency, async (file) => {
    const { symbols, xmlResources } = extractChangedSymbolsForFile(file);
    const hop1Refs = [];
    const seenRef = new Set();
    let capped = false;

    const symResults = await Promise.all(
      symbols.map((sym) =>
        searchSymbolReferencesAsync(repoRoot, sym, { maxMatches: 12, excludeFile: file.path }).then((refs) => ({ sym, refs }))
      )
    );
    for (const { sym, refs } of symResults) {
      if (refs.length >= 12) capped = true;
      for (const r of refs) {
        const key = `${r.file}:${r.line}`;
        if (seenRef.has(key)) continue;
        seenRef.add(key);
        const kind = classifyEdgeKind(r);
        const edge = {
          hop: 1,
          fromFile: file.path,
          symbol: sym,
          toFile: r.file,
          line: r.line,
          kind,
          inDiff: diffPathSet.has(r.file),
          snippet: r.text,
        };
        hop1Refs.push(edge);
        allEdges.push(edge);
        if (kind === 'DAGGER_WIRING') daggerEdges.push(edge);
        if (kind === 'XML_LAYOUT_REF') xmlEdges.push(edge);
      }
    }

    const xmlResults = await Promise.all(
      xmlResources.map((resToken) =>
        searchSymbolReferencesAsync(repoRoot, resToken, { maxMatches: 8, excludeFile: file.path }).then((refs) => ({ resToken, refs }))
      )
    );
    for (const { resToken, refs } of xmlResults) {
      if (refs.length >= 8) capped = true;
      for (const r of refs) {
        const key = `${r.file}:${r.line}`;
        if (seenRef.has(key)) continue;
        seenRef.add(key);
        const edge = {
          hop: 1,
          fromFile: file.path,
          symbol: resToken,
          toFile: r.file,
          line: r.line,
          kind: 'XML_RESOURCE_CONSUMER',
          inDiff: diffPathSet.has(r.file),
          snippet: r.text,
        };
        hop1Refs.push(edge);
        allEdges.push(edge);
        xmlEdges.push(edge);
      }
    }

    const hop2Refs = [];
    if (enableTwoHop && (file.zone?.risk === 'critical' || file.zone?.risk === 'high')) {
      const externalCodeCallers = hop1Refs
        .filter((e) => !e.inDiff && (e.kind === 'CODE_CALLER' || e.kind === 'DAGGER_WIRING'))
        .slice(0, 3);
      for (const caller of externalCodeCallers) {
        const callerSym = path.basename(caller.toFile, path.extname(caller.toFile));
        if (!SAFE_SYMBOL_RE.test(callerSym) || SKIP_SYMBOLS.has(callerSym)) continue;
        if (seenSecondHop.has(caller.toFile)) continue;
        seenSecondHop.add(caller.toFile);

        const hop2Hits = await searchSymbolReferencesAsync(repoRoot, callerSym, {
          maxMatches: 5,
          excludeFile: caller.toFile,
        });
        for (const h2 of hop2Hits) {
          if (h2.file === file.path) continue;
          const edge2 = {
            hop: 2,
            fromFile: caller.toFile,
            viaFile: file.path,
            symbol: callerSym,
            toFile: h2.file,
            line: h2.line,
            kind: classifyEdgeKind(h2),
            inDiff: diffPathSet.has(h2.file),
            snippet: h2.text,
          };
          hop2Refs.push(edge2);
          allEdges.push(edge2);
        }
      }
    }

    const externalCallerFiles = new Set(hop1Refs.filter((e) => !e.inDiff).map((e) => e.toFile));
    if (hop1Refs.length > 12 || hop2Refs.length > 8) capped = true;
    return {
      file: file.path,
      zone: file.zone?.id || 'SOURCE',
      risk: file.zone?.risk || 'medium',
      symbols,
      xmlResources,
      externalCallerCount: externalCallerFiles.size,
      capped,
      daggerEdgeCount: hop1Refs.filter((e) => e.kind === 'DAGGER_WIRING').length,
      xmlEdgeCount: hop1Refs.filter((e) => e.kind === 'XML_LAYOUT_REF' || e.kind === 'XML_RESOURCE_CONSUMER').length,
      hop1: hop1Refs.slice(0, 12),
      hop2: hop2Refs.slice(0, 8),
    };
  });

  const externalImpactedFiles = new Set(
    allEdges.filter((e) => !e.inDiff).map((e) => e.toFile)
  );
  const walkthrough = buildWalkthrough(snapshot, fileImpacts, {
    daggerEdges,
    xmlEdges,
    externalImpactedCount: externalImpactedFiles.size,
  });

  return {
    ripgrepAvailable: hasRipgrep(),
    expandedFileCount: expandedFiles.length,
    totalFileCount: activeFiles.length,
    sampled: expandedFiles.length < activeFiles.length,
    coveragePct: activeFiles.length > 0 ? Math.round((expandedFiles.length / activeFiles.length) * 100) : 100,
    totalEdges: allEdges.length,
    hop1Count: allEdges.filter((e) => e.hop === 1).length,
    hop2Count: allEdges.filter((e) => e.hop === 2).length,
    daggerEdgeCount: daggerEdges.length,
    xmlEdgeCount: xmlEdges.length,
    externalImpactedCount: externalImpactedFiles.size,
    capped: fileImpacts.some((fi) => fi.capped),
    fileImpacts,
    walkthrough,
  };
}

function sanitizeMermaidId(str, idx) {
  return `N${idx}_${String(str).replace(/[^a-zA-Z0-9]/g, '_').slice(0, 20)}`;
}

/**
 * Generates CodeRabbit-style Walkthrough summary + Mermaid `flowchart LR` architecture diagram.
 */
function buildWalkthrough(snapshot, fileImpacts, { daggerEdges, xmlEdges, externalImpactedCount }) {
  const zoneCounts = new Map();
  for (const f of snapshot.files) {
    const z = f.zone?.id || 'SOURCE';
    if (!zoneCounts.has(z)) zoneCounts.set(z, { zone: z, risk: f.zone?.risk || 'medium', files: 0, additions: 0, deletions: 0 });
    const entry = zoneCounts.get(z);
    entry.files += 1;
    entry.additions += f.additions || 0;
    entry.deletions += f.deletions || 0;
  }

  const zoneSummary = Array.from(zoneCounts.values());

  // Build concise Mermaid flowchart LR of highest-signal cross-file edges (max 14 edges for readability)
  const mermaidLines = ['flowchart LR'];
  const nodeIds = new Map();
  let nextIdx = 0;

  function ensureNode(filePath, isInDiff) {
    if (!nodeIds.has(filePath)) {
      const id = sanitizeMermaidId(path.basename(filePath), nextIdx++);
      const shortLabel = path.basename(filePath);
      const tag = isInDiff ? `${shortLabel} (Changed)` : shortLabel;
      mermaidLines.push(`    ${id}["${tag.replace(/"/g, "'")}"]`);
      nodeIds.set(filePath, id);
    }
    return nodeIds.get(filePath);
  }

  let edgeBudget = 14;
  const seenPairs = new Set();
  for (const fi of fileImpacts) {
    if (edgeBudget <= 0) break;
    for (const e of fi.hop1) {
      if (edgeBudget <= 0) break;
      const pair = `${e.fromFile}->${e.toFile}:${e.kind}`;
      if (seenPairs.has(pair)) continue;
      seenPairs.add(pair);
      const fromId = ensureNode(e.fromFile, true);
      const toId = ensureNode(e.toFile, e.inDiff);
      const label = e.kind === 'DAGGER_WIRING' ? 'Dagger' : e.kind === 'XML_LAYOUT_REF' || e.kind === 'XML_RESOURCE_CONSUMER' ? 'XML' : e.symbol;
      mermaidLines.push(`    ${fromId} -->|"${String(label).replace(/"/g, "'")}"| ${toId}`);
      edgeBudget--;
    }
  }

  if (nextIdx === 0) {
    for (const z of zoneSummary.slice(0, 6)) {
      const id = sanitizeMermaidId(z.zone, nextIdx++);
      mermaidLines.push(`    ${id}["${z.zone} (${z.files} files, +${z.additions}/-${z.deletions})"]`);
    }
  }

  const topImpacted = [...fileImpacts]
    .sort((a, b) => b.externalCallerCount - a.externalCallerCount)
    .slice(0, 5)
    .filter((f) => f.externalCallerCount > 0 || f.daggerEdgeCount > 0);

  const headline = [
    `CL ${snapshot.clSize.tier} (${snapshot.stats.fileCount} files, +${snapshot.stats.additions}/-${snapshot.stats.deletions})`,
    `touches ${zoneSummary.map((z) => `${z.zone}(${z.files})`).join(', ')}`,
    `with ${externalImpactedCount} external impacted files (${daggerEdges.length} Dagger edges, ${xmlEdges.length} XML/resource edges).`,
  ].join(' ');

  return {
    headline,
    zoneSummary,
    topImpacted: topImpacted.map((t) => ({
      file: t.file,
      zone: t.zone,
      externalCallerCount: t.externalCallerCount,
      daggerEdgeCount: t.daggerEdgeCount,
      xmlEdgeCount: t.xmlEdgeCount,
    })),
    mermaid: mermaidLines.join('\n'),
  };
}

/**
 * Formats compact 2-Hop blast radius snippets for injection into Layer 2 Critic prompt.
 */
export function formatBlastRadiusForPrompt(codegraph, maxLines = 60) {
  if (!codegraph || !codegraph.fileImpacts?.length) return '(no cross-file blast radius detected)';
  const out = [];
  out.push(`Walkthrough: ${codegraph.walkthrough.headline}`);
  for (const fi of codegraph.fileImpacts) {
    const ext = fi.hop1.filter((e) => !e.inDiff).slice(0, 4);
    if (!ext.length && !fi.hop2.length) continue;
    out.push(`- ${fi.file} [${fi.zone}] external callers=${fi.externalCallerCount}, dagger=${fi.daggerEdgeCount}, xml=${fi.xmlEdgeCount}:`);
    for (const e of ext) {
      out.push(`    [1-Hop ${e.kind}] ${e.toFile}:${e.line} | ${e.snippet}`);
    }
    for (const e2 of fi.hop2.slice(0, 2)) {
      out.push(`    [2-Hop ${e2.kind} via ${path.basename(e2.fromFile)}] ${e2.toFile}:${e2.line} | ${e2.snippet}`);
    }
    if (out.length >= maxLines) break;
  }
  return out.slice(0, maxLines).join('\n');
}
