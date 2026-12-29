/**
 * Strict declarative schema & security validator for L0/L1/L2 packs.
 * Enforces read-only declarative primitives and rejects executable/script fields
 * so remote Git-synced packs can never execute arbitrary code (zero RCE surface).
 */

export const ALLOWED_EXECUTORS = new Set([
  'DEPENDENCY_OR_DUPLICATE',
  'AST_GREP',
  'DIFF_PATTERN',
  'LLM_RUBRIC',
  'MANUAL_CHECK',
]);

export const ALLOWED_SEVERITIES = new Set([
  'P0_BLOCKER',
  'P1_QUESTION',
  'NIT',
]);

const FORBIDDEN_KEYS = new Set([
  'command',
  'cmd',
  'exec',
  'shell',
  'script',
  'scripts',
  'eval',
  'hook',
  'run',
  'spawn',
  'executable',
  'binary',
]);

const FORBIDDEN_STATUS_TERMS = [
  '已通过 critique',
  '已通过critique',
  'approved by critique',
  'critique approved',
];

function scanForbiddenKeys(obj, trail = '') {
  if (!obj || typeof obj !== 'object') return [];
  const errors = [];
  if (Array.isArray(obj)) {
    obj.forEach((item, i) => errors.push(...scanForbiddenKeys(item, `${trail}[${i}]`)));
    return errors;
  }
  for (const [k, v] of Object.entries(obj)) {
    const keyPath = trail ? `${trail}.${k}` : k;
    if (FORBIDDEN_KEYS.has(k.toLowerCase())) {
      errors.push(`Security violation: forbidden executable field "${keyPath}" in declarative pack`);
    }
    if (v && typeof v === 'object') {
      errors.push(...scanForbiddenKeys(v, keyPath));
    }
  }
  return errors;
}

function validateRegexList(list, label) {
  const errors = [];
  if (!Array.isArray(list)) return errors;
  for (const pattern of list) {
    if (typeof pattern !== 'string') {
      errors.push(`${label}: regex pattern must be string`);
      continue;
    }
    try {
      new RegExp(pattern);
    } catch (err) {
      errors.push(`${label}: invalid regex "${pattern}" (${err.message})`);
    }
  }
  return errors;
}

export function validatePack(pack, sourceLabel = 'pack') {
  const errors = [];
  if (!pack || typeof pack !== 'object' || Array.isArray(pack)) {
    return [`${sourceLabel}: pack must be a JSON object`];
  }

  errors.push(...scanForbiddenKeys(pack));

  if (typeof pack.id !== 'string' || !/^[a-zA-Z0-9._-]+$/.test(pack.id)) {
    errors.push(`${sourceLabel}: invalid or missing pack id`);
  }
  if (!['L0', 'L1', 'L2'].includes(pack.layer)) {
    errors.push(`${sourceLabel}: layer must be L0, L1, or L2`);
  }

  if (pack.zones) {
    if (!Array.isArray(pack.zones)) {
      errors.push(`${sourceLabel}: zones must be an array`);
    } else {
      for (const z of pack.zones) {
        if (!z.id || !Array.isArray(z.patterns)) {
          errors.push(`${sourceLabel}: each zone requires id and patterns[]`);
        } else {
          errors.push(...validateRegexList(z.patterns, `${sourceLabel}.zone(${z.id})`));
        }
      }
    }
  }

  if (pack.rules) {
    if (!Array.isArray(pack.rules)) {
      errors.push(`${sourceLabel}: rules must be an array`);
    } else {
      for (const rule of pack.rules) {
        if (!rule.id || typeof rule.id !== 'string') {
          errors.push(`${sourceLabel}: rule missing string id`);
          continue;
        }
        if (!ALLOWED_EXECUTORS.has(rule.executor)) {
          errors.push(`${sourceLabel}.rule(${rule.id}): unsupported executor "${rule.executor}"`);
        }
        if (!ALLOWED_SEVERITIES.has(rule.severity)) {
          errors.push(`${sourceLabel}.rule(${rule.id}): unsupported severity "${rule.severity}"`);
        }
        if (rule.scope) {
          errors.push(...validateRegexList(rule.scope.path_patterns, `${rule.id}.scope.path_patterns`));
          errors.push(...validateRegexList(rule.scope.content_triggers, `${rule.id}.scope.content_triggers`));
        }
        if (rule.config) {
          errors.push(...validateRegexList(rule.config.patterns, `${rule.id}.config.patterns`));
          errors.push(...validateRegexList(rule.config.forbidden_import_patterns, `${rule.id}.config.forbidden_import_patterns`));
          errors.push(...validateRegexList(rule.config.allow_file_patterns, `${rule.id}.config.allow_file_patterns`));
        }
      }
    }
  }

  if (pack.overrides && !Array.isArray(pack.overrides)) {
    errors.push(`${sourceLabel}: overrides must be an array`);
  }

  return errors;
}

export function assertTerminologyCompliance(text) {
  const lower = String(text || '').toLowerCase();
  for (const forbidden of FORBIDDEN_STATUS_TERMS) {
    if (lower.includes(forbidden)) {
      throw new Error(`Terminology policy violation: output must never contain "${forbidden}". Use "review-ready / 对齐 Critique LGTM" instead.`);
    }
  }
}
