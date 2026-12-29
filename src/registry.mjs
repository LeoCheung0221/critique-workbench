import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  getBuiltinL0Path,
  getBuiltinL1Dir,
  getRemoteRegistryDir,
  getConfigPath,
  getRepoManifestPath,
  getRepoCustomPath,
  getInRepoConfigPath,
  ensureDir,
  readJsonSafe,
  writeJsonAtomic,
} from './paths.mjs';
import { validatePack } from './schema.mjs';

function runGit(args, cwd) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

export function loadGlobalConfig() {
  return readJsonSafe(getConfigPath(), {
    remotes: [],
    last_sync_at: null,
  });
}

export function saveGlobalConfig(cfg) {
  writeJsonAtomic(getConfigPath(), cfg);
}

export function setRemoteRegistry(url, name = 'default') {
  const cfg = loadGlobalConfig();
  const existing = cfg.remotes.find((r) => r.name === name);
  if (existing) {
    existing.url = url;
  } else {
    cfg.remotes.push({ name, url });
  }
  saveGlobalConfig(cfg);
  return cfg;
}

/**
 * Offline-first Git registry sync (/sync).
 * Clones or pulls declarative packs into ~/.critique-workbench/cache/registry/<name>
 * and validates every JSON pack strictly (zero RCE).
 */
export function syncRemoteRegistries(targetName = null) {
  const cfg = loadGlobalConfig();
  const remotes = targetName ? cfg.remotes.filter((r) => r.name === targetName) : cfg.remotes;
  if (!remotes.length) {
    return {
      synced: [],
      message: 'No remote pack registry configured. Using local built-in packs (offline-first). Configure with: critique remote set <git-url>',
    };
  }

  const results = [];
  for (const remote of remotes) {
    const dest = path.join(getRemoteRegistryDir(), remote.name);
    let prevHead = null;
    if (fs.existsSync(path.join(dest, '.git'))) {
      prevHead = runGit(['rev-parse', '--short', 'HEAD'], dest);
      runGit(['fetch', '--tags', '--prune', 'origin'], dest);
      runGit(['pull', '--ff-only'], dest);
    } else {
      ensureDir(path.dirname(dest));
      execFileSync('git', ['clone', '--depth', '20', remote.url, dest], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    }
    const newHead = runGit(['rev-parse', '--short', 'HEAD'], dest);

    // Security audit every pack in synced registry immediately
    const packFiles = collectJsonFiles(dest);
    const rejected = [];
    const accepted = [];
    for (const file of packFiles) {
      const data = readJsonSafe(file);
      const errs = validatePack(data, path.relative(dest, file));
      if (errs.length) {
        rejected.push({ file: path.relative(dest, file), errors: errs });
      } else {
        accepted.push({ id: data.id, layer: data.layer, version: data.version || newHead });
      }
    }

    results.push({
      name: remote.name,
      url: remote.url,
      prevHead,
      newHead,
      changed: prevHead !== newHead,
      accepted,
      rejected,
    });
  }

  cfg.last_sync_at = new Date().toISOString();
  saveGlobalConfig(cfg);
  return { synced: results };
}

/**
 * Explicit publish of an L1 pack back to the configured remote Git registry (/publish).
 * Refuses to publish L2 repo-local custom rules to prevent OEM/customer leakage.
 */
export function publishPackToRemote(packId, remoteName = 'default', commitMessage = null) {
  const cfg = loadGlobalConfig();
  const remote = cfg.remotes.find((r) => r.name === remoteName);
  if (!remote) {
    throw new Error(`Remote registry "${remoteName}" not configured. Run: critique remote set <git-url>`);
  }
  const dest = path.join(getRemoteRegistryDir(), remote.name);
  if (!fs.existsSync(path.join(dest, '.git'))) {
    syncRemoteRegistries(remote.name);
  }

  const localPack = loadPackById(packId, { preferLocal: true });
  if (!localPack) {
    throw new Error(`Pack "${packId}" not found.`);
  }
  if (localPack.data.layer === 'L2') {
    throw new Error(`Security policy: L2 project custom rules ("${packId}") cannot be published to shared L1 registry to prevent OEM/repo leakage.`);
  }

  const errs = validatePack(localPack.data, packId);
  if (errs.length) {
    throw new Error(`Cannot publish invalid pack:\n- ${errs.join('\n- ')}`);
  }

  const targetRel = localPack.data.layer === 'L0' ? 'l0-universal.json' : path.join('l1', `${packId}.json`);
  const targetPath = path.join(dest, targetRel);
  writeJsonAtomic(targetPath, localPack.data);

  const status = runGit(['status', '--porcelain'], dest);
  if (!status) {
    return { published: false, message: `Pack "${packId}" has no changes to publish.` };
  }

  runGit(['add', targetRel], dest);
  runGit(['commit', '-m', commitMessage || `Update declarative pack ${packId}@${localPack.data.version || 'latest'}`], dest);
  runGit(['push', 'origin', 'HEAD'], dest);
  const sha = runGit(['rev-parse', '--short', 'HEAD'], dest);
  return { published: true, packId, remote: remote.name, sha };
}

function collectJsonFiles(rootDir) {
  const files = [];
  if (!fs.existsSync(rootDir)) return files;
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name.startsWith('.')) continue;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectJsonFiles(full));
    } else if (entry.name.endsWith('.json')) {
      files.push(full);
    }
  }
  return files;
}

/**
 * Lists all available L1 packs from built-in directory + synced remote caches.
 */
export function listAvailablePacks() {
  const packs = new Map();

  // 1. Built-in L1 packs
  const builtinDir = getBuiltinL1Dir();
  if (fs.existsSync(builtinDir)) {
    for (const file of fs.readdirSync(builtinDir)) {
      if (!file.endsWith('.json')) continue;
      const full = path.join(builtinDir, file);
      const data = readJsonSafe(full);
      if (!data) continue;
      const errs = validatePack(data, file);
      if (errs.length) continue;
      packs.set(data.id, {
        id: data.id,
        name: data.name || data.id,
        version: data.version || '1.0.0',
        description: data.description || '',
        source: 'builtin',
        path: full,
        data,
      });
    }
  }

  // 2. Synced remote registries (override built-in if newer/synced)
  const remoteRoot = getRemoteRegistryDir();
  if (fs.existsSync(remoteRoot)) {
    for (const remoteDirName of fs.readdirSync(remoteRoot)) {
      const l1Dir = path.join(remoteRoot, remoteDirName, 'l1');
      if (!fs.existsSync(l1Dir)) continue;
      for (const file of fs.readdirSync(l1Dir)) {
        if (!file.endsWith('.json')) continue;
        const full = path.join(l1Dir, file);
        const data = readJsonSafe(full);
        if (!data) continue;
        const errs = validatePack(data, `${remoteDirName}/${file}`);
        if (errs.length) continue;
        packs.set(data.id, {
          id: data.id,
          name: data.name || data.id,
          version: data.version || 'remote',
          description: data.description || '',
          source: `remote:${remoteDirName}`,
          path: full,
          data,
        });
      }
    }
  }

  return Array.from(packs.values()).sort((a, b) => a.id.localeCompare(b.id));
}

export function loadPackById(spec, opts = {}) {
  // Supports "car-sysui", "car-sysui@1.0.0", "remoteName/car-sysui"
  const [rawName, pinnedVersion] = spec.split('@');
  const parts = rawName.split('/');
  const remoteFilter = parts.length > 1 ? parts[0] : null;
  const packId = parts.length > 1 ? parts[1] : parts[0];

  if (packId === 'l0-universal') {
    const p = getBuiltinL0Path();
    const data = readJsonSafe(p);
    return data ? { id: data.id, version: data.version, source: 'builtin', path: p, data } : null;
  }

  if (remoteFilter) {
    const candidate = path.join(getRemoteRegistryDir(), remoteFilter, 'l1', `${packId}.json`);
    const data = readJsonSafe(candidate);
    if (!data) return null;
    const errs = validatePack(data, candidate);
    if (errs.length) throw new Error(`Pack "${spec}" failed security validation:\n- ${errs.join('\n- ')}`);
    return { id: data.id, version: data.version, source: `remote:${remoteFilter}`, path: candidate, data, pinnedVersion };
  }

  if (opts.preferLocal) {
    const builtinPath = path.join(getBuiltinL1Dir(), `${packId}.json`);
    const data = readJsonSafe(builtinPath);
    if (data) return { id: data.id, version: data.version, source: 'builtin', path: builtinPath, data, pinnedVersion };
  }

  const all = listAvailablePacks();
  const found = all.find((p) => p.id === packId);
  if (!found) return null;
  if (pinnedVersion && found.version !== pinnedVersion) {
    // Try git show from remote registry tag if pinned version differs
    const remoteTagData = tryLoadRemoteTaggedPack(packId, pinnedVersion);
    if (remoteTagData) return remoteTagData;
  }
  return { ...found, pinnedVersion: pinnedVersion || null };
}

function tryLoadRemoteTaggedPack(packId, tag) {
  const remoteRoot = getRemoteRegistryDir();
  if (!fs.existsSync(remoteRoot)) return null;
  for (const remoteDirName of fs.readdirSync(remoteRoot)) {
    const repoDir = path.join(remoteRoot, remoteDirName);
    if (!fs.existsSync(path.join(repoDir, '.git'))) continue;
    try {
      const content = runGit(['show', `${tag}:l1/${packId}.json`], repoDir);
      const data = JSON.parse(content);
      const errs = validatePack(data, `${remoteDirName}@${tag}`);
      if (!errs.length) {
        return {
          id: data.id,
          version: tag,
          source: `remote:${remoteDirName}@${tag}`,
          path: null,
          data,
          pinnedVersion: tag,
        };
      }
    } catch {
      // Tag not in this remote; continue
    }
  }
  return null;
}

export function loadRepoManifest(repoRoot) {
  return readJsonSafe(getRepoManifestPath(repoRoot), {
    repo_root: path.resolve(repoRoot),
    installed_packs: [],
    updated_at: null,
  });
}

export function saveRepoManifest(repoRoot, manifest) {
  manifest.repo_root = path.resolve(repoRoot);
  manifest.updated_at = new Date().toISOString();
  writeJsonAtomic(getRepoManifestPath(repoRoot), manifest);
  return manifest;
}

export function installPackForRepo(repoRoot, packSpec, { inRepo = false } = {}) {
  const pack = loadPackById(packSpec);
  if (!pack) {
    const available = listAvailablePacks().map((p) => p.id).join(', ');
    throw new Error(`Unknown pack "${packSpec}". Available packs: ${available}`);
  }

  if (inRepo) {
    const inRepoPath = getInRepoConfigPath(repoRoot);
    const existing = readJsonSafe(inRepoPath, {
      id: path.basename(repoRoot),
      layer: 'L2',
      version: '1.0.0',
      installed_packs: [],
      rules: [],
    });
    existing.installed_packs = existing.installed_packs || [];
    const baseId = pack.id;
    existing.installed_packs = existing.installed_packs.filter((s) => s.split('@')[0].split('/').pop() !== baseId);
    existing.installed_packs.push(packSpec);
    writeJsonAtomic(inRepoPath, existing);
    return { pack, storage: 'in-repo', path: inRepoPath };
  }

  const manifest = loadRepoManifest(repoRoot);
  manifest.installed_packs = (manifest.installed_packs || []).filter(
    (s) => s.split('@')[0].split('/').pop() !== pack.id
  );
  manifest.installed_packs.push(packSpec);
  saveRepoManifest(repoRoot, manifest);
  return { pack, storage: 'sidecar', path: getRepoManifestPath(repoRoot) };
}

export function uninstallPackForRepo(repoRoot, packId) {
  const manifest = loadRepoManifest(repoRoot);
  const before = (manifest.installed_packs || []).length;
  manifest.installed_packs = (manifest.installed_packs || []).filter(
    (s) => s.split('@')[0].split('/').pop() !== packId
  );
  saveRepoManifest(repoRoot, manifest);

  // Also check custom overlay installed_packs if present
  const custom = loadRepoCustomOverlay(repoRoot);
  let removedFromCustom = false;
  if (custom && Array.isArray(custom.data.installed_packs)) {
    const next = custom.data.installed_packs.filter(
      (s) => s.split('@')[0].split('/').pop() !== packId
    );
    if (next.length !== custom.data.installed_packs.length) {
      custom.data.installed_packs = next;
      writeJsonAtomic(custom.path, custom.data);
      removedFromCustom = true;
    }
  }
  return {
    removed: manifest.installed_packs.length < before || removedFromCustom,
    remaining: manifest.installed_packs,
  };
}

export function loadRepoCustomOverlay(repoRoot) {
  // Prefer in-repo config if explicitly present; otherwise zero-intrusion Sidecar custom.json
  const inRepoPath = getInRepoConfigPath(repoRoot);
  if (fs.existsSync(inRepoPath)) {
    const data = readJsonSafe(inRepoPath);
    if (data) return { source: 'in-repo', path: inRepoPath, data };
  }
  const sidecarPath = getRepoCustomPath(repoRoot);
  if (fs.existsSync(sidecarPath)) {
    const data = readJsonSafe(sidecarPath);
    if (data) return { source: 'sidecar', path: sidecarPath, data };
  }
  return null;
}

export function saveRepoCustomOverlay(repoRoot, customPack, { inRepo = false } = {}) {
  const errs = validatePack(customPack, 'custom');
  if (errs.length) {
    throw new Error(`Invalid /custom pack:\n- ${errs.join('\n- ')}`);
  }
  const target = inRepo ? getInRepoConfigPath(repoRoot) : getRepoCustomPath(repoRoot);
  writeJsonAtomic(target, customPack);
  return { source: inRepo ? 'in-repo' : 'sidecar', path: target };
}

/**
 * Resolves the effective merged rule stack for a repository:
 *   Priority: L2 (/custom) > L1 (/install, later overrides earlier) > L0 (default universal)
 * Tracks transparent audit trail for any disabled or downgraded locked rules.
 */
export function resolveEffectiveProfile(repoRoot) {
  const l0Path = getBuiltinL0Path();
  const l0 = readJsonSafe(l0Path);
  if (!l0) throw new Error(`Missing built-in L0 universal pack at ${l0Path}`);
  const l0Errs = validatePack(l0, 'L0');
  if (l0Errs.length) throw new Error(`Invalid L0 pack:\n- ${l0Errs.join('\n- ')}`);

  // If remote registry has a synced l0-universal.json, prefer it only if valid
  let effectiveL0 = l0;
  let l0Source = 'builtin';
  const remoteRoot = getRemoteRegistryDir();
  if (fs.existsSync(remoteRoot)) {
    for (const remoteDirName of fs.readdirSync(remoteRoot)) {
      const candidate = path.join(remoteRoot, remoteDirName, 'l0-universal.json');
      const data = readJsonSafe(candidate);
      if (data && validatePack(data, candidate).length === 0) {
        effectiveL0 = data;
        l0Source = `remote:${remoteDirName}`;
        break;
      }
    }
  }

  const manifest = loadRepoManifest(repoRoot);
  const customEntry = loadRepoCustomOverlay(repoRoot);

  // Merge installed_packs list from both manifest and custom overlay (preserving order, deduped)
  const rawPackSpecs = [
    ...(customEntry?.data?.installed_packs || []),
    ...(manifest.installed_packs || []),
  ];
  const seenSpecIds = new Set();
  const packSpecs = [];
  for (const spec of rawPackSpecs) {
    const id = spec.split('@')[0].split('/').pop();
    if (!seenSpecIds.has(id)) {
      seenSpecIds.add(id);
      packSpecs.push(spec);
    }
  }

  const loadedL1 = [];
  for (const spec of packSpecs) {
    const loaded = loadPackById(spec);
    if (!loaded) {
      throw new Error(`Installed pack "${spec}" not found locally. Run "critique /sync" or "critique /uninstall ${spec}".`);
    }
    loadedL1.push(loaded);
  }

  // Merge rules by ID with layer priority
  const rulesById = new Map();
  const addLayerRules = (layerTag, packId, rules = []) => {
    for (const r of rules) {
      rulesById.set(r.id, {
        ...r,
        _layer: layerTag,
        _pack: packId,
        enabled: r.enabled !== false,
      });
    }
  };

  addLayerRules('L0', effectiveL0.id, effectiveL0.rules);
  for (const p of loadedL1) {
    addLayerRules('L1', `${p.id}@${p.version}`, p.data.rules);
  }
  if (customEntry?.data?.rules) {
    addLayerRules('L2', customEntry.data.id, customEntry.data.rules);
  }

  // Apply explicit L2 overrides with transparent audit for locked/disabled rules
  const auditOverrides = [];
  for (const ov of customEntry?.data?.overrides || []) {
    const target = rulesById.get(ov.rule_id);
    if (!target) continue;
    const isDisabling = ov.enabled === false;
    const isDowngrading =
      target.severity === 'P0_BLOCKER' && ov.severity && ov.severity !== 'P0_BLOCKER';
    if ((isDisabling || isDowngrading) && !ov.reason) {
      throw new Error(
        `Audit policy violation: /custom override on rule "${ov.rule_id}" disables or downgrades a P0 rule without a mandatory "reason".`
      );
    }
    if (isDisabling) target.enabled = false;
    if (ov.severity) target.severity = ov.severity;
    if (ov.scope) target.scope = { ...(target.scope || {}), ...ov.scope };
    target._overridden = true;
    target._override_reason = ov.reason || null;
    auditOverrides.push({
      rule_id: ov.rule_id,
      action: isDisabling ? 'disabled' : isDowngrading ? `downgraded->${ov.severity}` : 'tuned',
      reason: ov.reason || 'custom tuning',
    });
  }

  // Zones: L2 custom zones override L0 defaults if provided
  const zones = customEntry?.data?.zones || effectiveL0.zones;
  const pushGate = {
    protected_ref_patterns:
      customEntry?.data?.push_gate?.protected_ref_patterns || effectiveL0.push_gate.protected_ref_patterns,
    exempt_ref_patterns:
      customEntry?.data?.push_gate?.exempt_ref_patterns || effectiveL0.push_gate.exempt_ref_patterns,
  };
  const clSizeThresholds = {
    ...effectiveL0.cl_size_thresholds,
    ...(customEntry?.data?.cl_size_thresholds || {}),
  };
  const contextHint = {
    ...effectiveL0.context_hint,
    ...Object.assign({}, ...loadedL1.map((p) => p.data.context_hint || {})),
    ...(customEntry?.data?.context_hint || {}),
  };
  const manualChecklist = [
    ...(effectiveL0.manual_checklist || []),
    ...loadedL1.flatMap((p) => p.data.manual_checklist || []),
    ...(customEntry?.data?.manual_checklist || []),
  ];
  const evidenceSpec = customEntry?.data?.evidence_spec || null;

  const rules = Array.from(rulesById.values());
  const stackSummary = [
    `L0:${effectiveL0.id}@${effectiveL0.version}`,
    ...loadedL1.map((p) => `${p.id}@${p.version}`),
    ...(customEntry ? [`custom:${customEntry.data.id}(${(customEntry.data.rules || []).length})`] : []),
  ];

  // Deterministic fingerprint over effective merged policy (binds SHA token)
  const fingerprintPayload = JSON.stringify({
    stackSummary,
    zones,
    pushGate,
    rules: rules.map((r) => ({
      id: r.id,
      executor: r.executor,
      severity: r.severity,
      enabled: r.enabled,
      scope: r.scope,
      config: r.config,
      prompt: r.prompt,
      _override_reason: r._override_reason || null,
    })),
    manualChecklist,
  });
  const rulesFingerprint = crypto.createHash('sha256').update(fingerprintPayload).digest('hex').slice(0, 16);

  return {
    profileName: customEntry?.data?.id || (loadedL1[0]?.id || effectiveL0.id),
    l0: { id: effectiveL0.id, version: effectiveL0.version, source: l0Source },
    installedPacks: loadedL1.map((p) => ({
      id: p.id,
      version: p.version,
      source: p.source,
      pinned: Boolean(p.pinnedVersion),
    })),
    custom: customEntry
      ? {
          id: customEntry.data.id,
          source: customEntry.source,
          path: customEntry.path,
          ruleCount: (customEntry.data.rules || []).length,
        }
      : null,
    stackSummary,
    rulesFingerprint,
    zones,
    pushGate,
    clSizeThresholds,
    contextHint,
    evidenceSpec,
    manualChecklist,
    rules,
    auditOverrides,
  };
}
