import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const WORKBENCH_ROOT = path.resolve(__dirname, '..');

export function getHomeDir() {
  return process.env.CRITIQUE_WORKBENCH_HOME || path.join(os.homedir(), '.critique-workbench');
}

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function getBuiltinL0Path() {
  return path.join(WORKBENCH_ROOT, 'packs', 'l0-universal.json');
}

export function getBuiltinL1Dir() {
  return path.join(WORKBENCH_ROOT, 'packs', 'l1');
}

export function getPresetsDir() {
  return path.join(WORKBENCH_ROOT, 'presets');
}

export function getCacheDir() {
  return ensureDir(path.join(getHomeDir(), 'cache'));
}

export function getRemoteRegistryDir() {
  return path.join(getCacheDir(), 'registry');
}

export function getConfigPath() {
  return path.join(ensureDir(getHomeDir()), 'config.json');
}

export function getLlmConfigPath() {
  return path.join(ensureDir(getHomeDir()), 'llm.json');
}

export function getFeedbackPath() {
  return path.join(ensureDir(getHomeDir()), 'tricorder-feedback.jsonl');
}

export function getRepoKey(repoRoot) {
  const resolved = fs.existsSync(repoRoot) ? fs.realpathSync(repoRoot) : path.resolve(repoRoot);
  const hash = crypto.createHash('sha256').update(resolved).digest('hex').slice(0, 12);
  const base = path.basename(resolved).replace(/[^a-zA-Z0-9._-]/g, '_');
  return `${base}-${hash}`;
}

export function getRepoSidecarDir(repoRoot) {
  return ensureDir(path.join(getHomeDir(), 'sidecar', getRepoKey(repoRoot)));
}

export function getRepoStateDir(repoRoot) {
  return ensureDir(path.join(getHomeDir(), 'state', getRepoKey(repoRoot)));
}

export function getRepoManifestPath(repoRoot) {
  return path.join(getRepoSidecarDir(repoRoot), 'repo.json');
}

export function getRepoCustomPath(repoRoot) {
  return path.join(getRepoSidecarDir(repoRoot), 'custom.json');
}

export function getInRepoConfigPath(repoRoot) {
  return path.join(repoRoot, '.critique-workbench.json');
}

export function readJsonSafe(filePath, fallback = null) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

export function writeJsonAtomic(filePath, data, { mode = null } = {}) {
  ensureDir(path.dirname(filePath));
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const opts = mode != null ? { encoding: 'utf8', mode } : { encoding: 'utf8' };
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', opts);
  if (mode != null) {
    fs.chmodSync(tmp, mode);
  }
  fs.renameSync(tmp, filePath);
}

/**
 * Shared security & content-fingerprint helpers.
 */
export const SAFE_SYMBOL_RE = /^[A-Za-z_][\w.]{2,80}$/;

const SENSITIVE_BASENAMES = new Set([
  'local.properties',
  'gradle.properties',
  'keystore.properties',
  'signing.properties',
  '.env',
  '.netrc',
  '.npmrc',
  '.pypirc',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
]);

const SENSITIVE_EXTS = new Set([
  '.jks',
  '.keystore',
  '.p12',
  '.pfx',
  '.pem',
  '.key',
]);

export function isSensitiveRepoPath(relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm || norm.startsWith('/') || norm.includes('\0')) return true;
  const parts = norm.split('/');
  for (const part of parts) {
    if (part === '..' || part === '.git' || part.startsWith('.git.') || part === '.ssh') {
      return true;
    }
  }
  const base = parts[parts.length - 1].toLowerCase();
  if (SENSITIVE_BASENAMES.has(base)) return true;
  if (base.startsWith('.env.')) return true;
  if (base.startsWith('id_rsa') || base.startsWith('id_ed25519') || base.startsWith('id_ecdsa')) return true;
  if (base.startsWith('credentials') && base.endsWith('.json')) return true;
  const ext = path.extname(base);
  if (SENSITIVE_EXTS.has(ext)) return true;
  return false;
}

/**
 * Resolves a relative path inside repoRoot using realpathSync to prevent symlink escapes
 * and blocks access to sensitive files/directories (.git/, keystores, local.properties, .env, etc.).
 */
export function resolveRealPathInRoot(rootDir, relPath, { blockSensitive = true } = {}) {
  const rel = String(relPath || '').trim();
  if (!rel || rel.includes('\0') || path.isAbsolute(rel)) {
    return { ok: false, error: `Invalid relative path: ${rel}` };
  }
  if (blockSensitive && isSensitiveRepoPath(rel)) {
    return { ok: false, error: `Access denied to sensitive path: ${rel}` };
  }
  let realRoot;
  try {
    realRoot = fs.realpathSync(rootDir);
  } catch {
    return { ok: false, error: 'Repository root does not exist' };
  }
  const candidate = path.resolve(realRoot, rel);
  if (!candidate.startsWith(realRoot + path.sep)) {
    return { ok: false, error: `Path escapes repository sandbox: ${rel}` };
  }
  if (!fs.existsSync(candidate)) {
    return { ok: false, error: `File not found: ${rel}` };
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(candidate);
  } catch {
    return { ok: false, error: `Unresolvable symlink: ${rel}` };
  }
  if (!realTarget.startsWith(realRoot + path.sep)) {
    return { ok: false, error: `Symlink escapes repository sandbox: ${rel}` };
  }
  const realRel = path.relative(realRoot, realTarget).replace(/\\/g, '/');
  if (blockSensitive && isSensitiveRepoPath(realRel)) {
    return { ok: false, error: `Symlink resolves to sensitive path: ${realRel}` };
  }
  return { ok: true, realRoot, realPath: realTarget, relPath: realRel };
}

export function hashText(text, len = 12) {
  return crypto.createHash('sha256').update(String(text ?? '')).digest('hex').slice(0, len);
}

export function normalizeCodeLine(text) {
  return String(text ?? '').trim().replace(/\s+/g, ' ');
}

/**
 * Computes a stable, array-index-free content-fingerprint finding ID:
 *   <prefix>:<ruleId>:<file>:<normalizedCodeHash>[~<dup>]
 */
export function computeFindingFingerprint(ruleId, file, codeLine = '') {
  const norm = normalizeCodeLine(codeLine);
  const codeHash = hashText(norm || `${ruleId}:${file}`, 10);
  return `${ruleId}:${file}:${codeHash}`;
}

export function makeFindingId(prefix, { ruleId, file, codeLine = '', occurrence = 0 }) {
  const base = `${prefix}:${computeFindingFingerprint(ruleId, file, codeLine)}`;
  return occurrence > 0 ? `${base}~${occurrence}` : base;
}

export function shellQuoteSingle(value) {
  return `'${String(value ?? '').replace(/'/g, "'\\''")}'`;
}
