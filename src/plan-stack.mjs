import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { resolveEffectiveProfile } from './registry.mjs';
import { buildContextSnapshot, computeClSizeTier } from './git.mjs';
import { extractChangedSymbolsForFile } from './codegraph.mjs';
import { isSensitiveRepoPath, shellQuoteSingle } from './paths.mjs';

/**
 * 100% Read-Only Gerrit Stacked CL Planner (`critique plan-stack`).
 * - NEVER modifies Git HEAD, index, branches, or working tree!
 * - Uses Architecture Zones + word-boundary cross-file symbol/Dagger/XML edges,
 *   Tarjan SCC cycle merging, and Kahn topological sorting to order draft CL buckets.
 * - Does NOT claim guaranteed compilability; warns on L/XL buckets and detected cycles.
 */

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function containsWholeSymbol(content, symbol) {
  if (!symbol || !content) return false;
  const re = new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(symbol)}(?![A-Za-z0-9_])`);
  return re.test(content);
}

function readFileForPlan(repoRoot, file, wip, headSha) {
  if (isSensitiveRepoPath(file.path)) return '';
  if (wip) {
    try {
      return fs.readFileSync(path.join(repoRoot, file.path), 'utf8');
    } catch {
      return '';
    }
  }
  try {
    return execFileSync('git', ['show', `${headSha}:${file.path}`], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return '';
  }
}

function classifyStackBucket(file) {
  const p = file.path.replace(/\\/g, '/');
  const zoneId = file.zone?.id || 'SOURCE';
  const base = path.basename(p);

  if (zoneId === 'TESTS' || /Test\.(kt|java)$/.test(base) || p.includes('/test/')) {
    return { key: 'TESTS', order: 50, title: '单元测试', rationale: '在实现变更之后单独提交测试回归验证。' };
  }
  if (zoneId === 'MAIN_CORE') {
    return { key: 'MAIN_CORE', order: 10, title: 'AOSP 构建边界', rationale: '位于底层共享边界，建议先提交并核对编译边界。' };
  }
  if (zoneId === 'CHANNEL_MODULE') {
    return { key: 'CHANNEL_WIRING', order: 40, title: 'Channel Flavor 绑定', rationale: '将渠道差异收敛于 ChannelFeatureModule。' };
  }
  if (
    /(Component|Module|Initializer|AppComponentFactory)\.(kt|java)$/.test(base) ||
    base === 'AndroidManifest.xml'
  ) {
    return { key: 'DI_BOOTSTRAP', order: 15, title: 'OEM DI 入口与 Manifest', rationale: '提供 Controller 所需的 Dagger 入口与清单声明。' };
  }
  if (
    zoneId === 'CONFIG_RES' ||
    p.includes('/res/') ||
    /(View|Layout|Overlay|Bar|Panel|Button|Slider)\.(kt|java)$/.test(base)
  ) {
    return { key: 'UI_AND_RES', order: 30, title: 'Views 与资源文件', rationale: '将视图与 XML 资源从 Controller 状态逻辑中拆开。' };
  }
  return { key: 'DOMAIN_CONTROLLERS', order: 20, title: 'Controllers 与状态机', rationale: '核心状态机、IPC/VHAL 与控制器实现。' };
}

/**
 * Tarjan Strongly Connected Components + Kahn Topological Sort over bucket dependencies.
 * If bucket A depends on B and B depends on A, merges them into a single node and flags cycleWarning.
 */
function topoSortWithCycleMerge(bucketsMap) {
  const keys = Array.from(bucketsMap.keys());
  let index = 0;
  const indices = new Map();
  const lowlinks = new Map();
  const onStack = new Set();
  const stack = [];
  const sccs = [];

  function strongConnect(v) {
    indices.set(v, index);
    lowlinks.set(v, index);
    index++;
    stack.push(v);
    onStack.add(v);

    const deps = Array.from(bucketsMap.get(v).dependsOn).filter((d) => bucketsMap.has(d));
    for (const w of deps) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlinks.set(v, Math.min(lowlinks.get(v), lowlinks.get(w)));
      } else if (onStack.has(w)) {
        lowlinks.set(v, Math.min(lowlinks.get(v), indices.get(w)));
      }
    }

    if (lowlinks.get(v) === indices.get(v)) {
      const comp = [];
      let w;
      do {
        w = stack.pop();
        onStack.delete(w);
        comp.push(w);
      } while (w !== v);
      sccs.push(comp);
    }
  }

  for (const k of keys) {
    if (!indices.has(k)) strongConnect(k);
  }

  const keyToNode = new Map();
  const nodes = [];
  const mergedCycles = [];

  for (const comp of sccs) {
    comp.sort((a, b) => bucketsMap.get(a).order - bucketsMap.get(b).order);
    const id = comp.join('+');
    const items = comp.map((k) => bucketsMap.get(k));
    const isCycle = comp.length > 1;
    if (isCycle) mergedCycles.push(comp);

    const node = {
      id,
      memberKeys: comp,
      order: Math.min(...items.map((x) => x.order)),
      title: isCycle ? `循环依赖合并（${items.map((x) => x.title).join(' + ')}）` : items[0].title,
      rationale: isCycle
        ? `检测到交叉引用环 (${comp.join(' ↔ ')})，已合并为同一候选 CL；请人工解耦或一并提交。`
        : items[0].rationale,
      files: items.flatMap((x) => x.files),
      additions: items.reduce((s, x) => s + x.additions, 0),
      deletions: items.reduce((s, x) => s + x.deletions, 0),
      rawDeps: new Set(items.flatMap((x) => Array.from(x.dependsOn))),
      cycleMerged: isCycle,
    };
    nodes.push(node);
    for (const k of comp) keyToNode.set(k, node.id);
  }

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const inDegree = new Map(nodes.map((n) => [n.id, 0]));
  const dependents = new Map(nodes.map((n) => [n.id, new Set()]));

  for (const n of nodes) {
    const depNodeIds = new Set();
    for (const rawDep of n.rawDeps) {
      const targetId = keyToNode.get(rawDep);
      if (targetId && targetId !== n.id) depNodeIds.add(targetId);
    }
    n.dependsOn = Array.from(depNodeIds);
    inDegree.set(n.id, n.dependsOn.length);
    for (const provId of n.dependsOn) {
      dependents.get(provId).add(n.id);
    }
  }

  // Kahn's algorithm, tie-breaking by static layer order
  const ready = nodes.filter((n) => inDegree.get(n.id) === 0).sort((a, b) => a.order - b.order);
  const ordered = [];
  while (ready.length) {
    const cur = ready.shift();
    ordered.push(cur);
    for (const nextId of dependents.get(cur.id)) {
      const nextDeg = inDegree.get(nextId) - 1;
      inDegree.set(nextId, nextDeg);
      if (nextDeg === 0) {
        ready.push(nodeMap.get(nextId));
        ready.sort((a, b) => a.order - b.order);
      }
    }
  }

  return { ordered, mergedCycles };
}

function buildSafePathspecCmd(paths) {
  let delim = 'CRITIQUE_PATHSPEC_EOF';
  const joined = paths.join('\n');
  while (joined.includes(delim)) {
    delim += '_X';
  }
  return `git add --pathspec-from-file=- <<'${delim}'\n${joined}\n${delim}`;
}

export function planGerritStack(repoRoot, { wip = true, range = null } = {}) {
  const profile = resolveEffectiveProfile(repoRoot);
  const snapshot = buildContextSnapshot(repoRoot, profile, { wip, range });

  const buckets = new Map();
  const fileToBucket = new Map();
  const fileContents = new Map();
  const providerSymbols = [];

  for (const f of snapshot.files) {
    const b = classifyStackBucket(f);
    if (!buckets.has(b.key)) {
      buckets.set(b.key, {
        ...b,
        files: [],
        additions: 0,
        deletions: 0,
        dependsOn: new Set(),
      });
    }
    const entry = buckets.get(b.key);
    entry.files.push(f);
    entry.additions += f.additions || 0;
    entry.deletions += f.deletions || 0;
    fileToBucket.set(f.path, b.key);

    if (f.status !== 'D' && !f.binary) {
      const { symbols, xmlResources } = extractChangedSymbolsForFile(f);
      for (const s of [...symbols, ...xmlResources]) {
        providerSymbols.push({ symbol: s, file: f.path, bucket: b.key });
      }
      if (['.kt', '.java', '.xml'].includes(f.ext)) {
        const text = readFileForPlan(repoRoot, f, wip, snapshot.headSha);
        if (text) fileContents.set(f.path, text);
      }
    }
  }

  // Word-boundary cross-bucket dependency scan (avoids CarSystemBar matching CarSystemBarController)
  const crossBucketEdges = [];
  const seenEdge = new Set();
  for (const [consumerFile, content] of fileContents.entries()) {
    const consumerBucket = fileToBucket.get(consumerFile);
    if (!consumerBucket) continue;
    for (const prov of providerSymbols) {
      if (prov.file === consumerFile || prov.bucket === consumerBucket) continue;
      if (containsWholeSymbol(content, prov.symbol)) {
        const key = `${consumerBucket}->${prov.bucket}:${prov.symbol}`;
        if (seenEdge.has(key)) continue;
        seenEdge.add(key);
        buckets.get(consumerBucket)?.dependsOn.add(prov.bucket);
        crossBucketEdges.push({
          consumerBucket,
          providerBucket: prov.bucket,
          consumerFile,
          providerFile: prov.file,
          symbol: prov.symbol,
        });
      }
    }
  }

  const { ordered, mergedCycles } = topoSortWithCycleMerge(buckets);

  const stack = ordered.map((b, idx) => {
    const totalLines = b.additions + b.deletions;
    const size = computeClSizeTier(totalLines, profile.clSizeThresholds);
    const paths = b.files.map((f) => f.path);
    const gitAddCmd = `git add -- ${paths.map((p) => shellQuoteSingle(p)).join(' ')}`;
    const pathspecCmd = buildSafePathspecCmd(paths);
    const needsSubSplit = size.tier === 'XL' || size.tier === 'L';
    const splitWarning =
      size.tier === 'XL'
        ? b.id.includes('UI_AND_RES')
          ? '建议随对应 Controller 分批提交'
          : '建议按子功能继续拆分'
        : size.tier === 'L'
          ? '体积偏大，建议酌情拆分'
          : null;
    return {
      clIndex: idx + 1,
      id: b.id,
      title: b.title,
      rationale: b.rationale,
      dependsOn: b.dependsOn,
      cycleMerged: Boolean(b.cycleMerged),
      fileCount: paths.length,
      additions: b.additions,
      deletions: b.deletions,
      clSize: size,
      needsSubSplit,
      splitWarning,
      files: paths,
      pathspecLines: paths.join('\n'),
      gitAddCmd,
      pathspecCmd,
      suggestedCommitSubject: `[Dev] ${b.title} (CL ${idx + 1}/${ordered.length})`,
    };
  });

  return {
    readOnly: true,
    mode: wip ? 'WORKING_TREE_WIP' : `COMMIT_${snapshot.shortSha}`,
    repoName: snapshot.repoName,
    branch: snapshot.branch,
    totalFiles: snapshot.stats.fileCount,
    totalAdditions: snapshot.stats.additions,
    totalDeletions: snapshot.stats.deletions,
    overallClSize: snapshot.clSize,
    clCount: stack.length,
    crossBucketEdgeCount: crossBucketEdges.length,
    cycleWarning: mergedCycles.length > 0,
    mergedCycles,
    stack,
    tip: '按分区粗分 · 请人工核对编译边界（100% 只读，未修改 Git 历史）。若存在 L/XL 分桶或依赖环，请人工拆分子功能后再逐笔提交。',
  };
}
