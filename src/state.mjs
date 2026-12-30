import fs from 'node:fs';
import path from 'node:path';
import { getRepoStateDir, ensureDir, readJsonSafe, writeJsonAtomic } from './paths.mjs';
import { assertTerminologyCompliance } from './schema.mjs';
import { getHeadSha } from './git.mjs';

/**
 * Contract 3 & 4: SHA-Bound Review Session, Token Issuer, Pre-Push Gatekeeper,
 * and Gerrit Self-Review Summary Exporter.
 *
 * Allowed token statuses ONLY:
 *   - REVIEW_READY  ("review-ready / 对齐 Critique LGTM")
 *   - NOT_READY
 *   - BYPASSED      (audited emergency bypass)
 */

export const VALID_TOKEN_STATUSES = new Set(['REVIEW_READY', 'NOT_READY', 'BYPASSED']);

function getSessionPath(repoRoot, sha) {
  return path.join(ensureDir(path.join(getRepoStateDir(repoRoot), 'sessions')), `${sha}.json`);
}

function getDiffPath(repoRoot, sha) {
  return path.join(ensureDir(path.join(getRepoStateDir(repoRoot), 'diffs')), `${sha}.json`);
}

function getTokenPath(repoRoot, sha) {
  return path.join(ensureDir(path.join(getRepoStateDir(repoRoot), 'tokens')), `${sha}.json`);
}

function getBypassLogPath(repoRoot) {
  return path.join(getRepoStateDir(repoRoot), 'bypass-audit.jsonl');
}

export function loadSession(repoRoot, sha) {
  return readJsonSafe(getSessionPath(repoRoot, sha), null);
}

export function loadSessionDiff(repoRoot, sha) {
  return readJsonSafe(getDiffPath(repoRoot, sha), null);
}

export function loadDeployReceipt(repoRoot, commitSha) {
  if (!repoRoot || !commitSha || String(commitSha).startsWith('WIP-')) return null;
  const safeSha = String(commitSha).replace(/[^a-zA-Z0-9._-]/g, '_');
  const receipt = readJsonSafe(path.join(getRepoStateDir(repoRoot), `deploy-${safeSha}.json`), null);
  if (!receipt || receipt.commitSha !== commitSha) return null;
  return receipt;
}

export function loadLatestWipSession(repoRoot, headSha) {
  const dir = path.join(getRepoStateDir(repoRoot), 'sessions');
  if (!fs.existsSync(dir)) return null;
  const prefix = `WIP-${headSha}-`;
  let best = null;
  let bestTime = 0;
  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith('.json') || !file.startsWith(prefix)) continue;
    const parsed = readJsonSafe(path.join(dir, file), null);
    if (!parsed) continue;
    const t = Date.parse(parsed.updatedAt || parsed.createdAt || 0) || 0;
    if (t > bestTime) {
      bestTime = t;
      best = parsed;
    }
  }
  return best;
}

/**
 * Finds the most recent prior non-WIP review session matching the EXACT same Change-Id
 * (different SHA) to compute Cross-Patchset comparison (`FIXED_IN_NEW_SHA` vs `NOT_REPRODUCED`).
 * Returns null if `changeId` is missing — preventing false cross-CL "fixed" claims!
 */
export function loadLatestPriorSession(repoRoot, currentSha, { branch = null, changeId = null } = {}) {
  if (!changeId) return null;
  const dir = path.join(getRepoStateDir(repoRoot), 'sessions');
  if (!fs.existsSync(dir)) return null;
  let best = null;
  let bestTime = 0;

  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith('.json')) continue;
    const sha = file.slice(0, -5);
    if (sha === currentSha || sha.startsWith('WIP-')) continue;
    const full = path.join(dir, file);
    const parsed = readJsonSafe(full, null);
    if (!parsed) continue;
    if (parsed.changeId !== changeId) continue;
    if (branch && parsed.branch && parsed.branch !== branch) continue;
    const t = Date.parse(parsed.updatedAt || parsed.createdAt || 0) || 0;
    if (t > bestTime) {
      bestTime = t;
      best = parsed;
    }
  }
  return best;
}

export function saveSession(repoRoot, session) {
  session.updatedAt = new Date().toISOString();
  writeJsonAtomic(getSessionPath(repoRoot, session.commitSha), session);
  return session;
}

export function loadToken(repoRoot, sha) {
  return readJsonSafe(getTokenPath(repoRoot, sha), null);
}

/**
 * Computes honest cross-patchset diff between two sessions of the SAME Change-Id:
 *   - Only on overlapping changed files present in BOTH diffs
 *   - Only when that exact layer actually ran in BOTH sessions (never short-circuited / --no-llm)
 *   - Matches by content-fingerprint ID (NOT ±8 line heuristic)
 *   - Deterministic L1 absence => `FIXED_IN_NEW_SHA`
 *   - Probabilistic L2 absence => `NOT_REPRODUCED` (kept separate so Resolution Rate is never inflated!)
 */
function computePatchsetDelta(priorSession, currentSnapshot, layer1, layer2, combinedFindings) {
  if (!priorSession || !Array.isArray(priorSession.findings)) {
    return { fixed: [], notReproduced: [], comparisonNote: null };
  }
  if (!currentSnapshot.changeId || priorSession.changeId !== currentSnapshot.changeId) {
    return { fixed: [], notReproduced: [], comparisonNote: null };
  }

  const currentFiles = new Set((currentSnapshot.files || []).map((f) => f.path));
  const priorFiles = new Set(
    Array.isArray(priorSession.changedFiles)
      ? priorSession.changedFiles
      : (priorSession.files || []).map((f) => f.path)
  );
  const overlappingFiles = new Set([...currentFiles].filter((p) => priorFiles.has(p)));

  const l1RanBoth = priorSession.layer1?.ran !== false && layer1?.ran !== false;
  const l2RanBoth = priorSession.layer2?.status === 'COMPLETED' && layer2?.status === 'COMPLETED';
  const priorSarifTools = new Set(priorSession.layer1?.sarif?.tools || []);
  const curSarifTools = new Set(layer1?.sarif?.tools || []);

  const currentIds = new Set(combinedFindings.map((cf) => cf.id));
  const currentFingerprints = new Set(
    combinedFindings.map((cf) => cf.fingerprint || `${cf.rule_id}:${cf.anchor?.file}`)
  );

  const priorOpen = priorSession.findings.filter(
    (f) => f.severity !== 'NIT' && f.state === 'UNRESOLVED'
  );

  const fixed = [];
  const notReproduced = [];

  for (const pf of priorOpen) {
    const file = pf.anchor?.file;
    if (!file || !overlappingFiles.has(file)) continue;

    const isL2 = pf.source === 'LLM_L2';
    const isSarif = pf.source === 'SARIF_L1';

    if (isL2 && !l2RanBoth) continue;
    if (!isL2 && !l1RanBoth) continue;
    if (isSarif && pf.engine && (!priorSarifTools.size || !curSarifTools.size || ![...curSarifTools].some((t) => t.startsWith(pf.engine)))) {
      continue;
    }

    const stillPresent =
      currentIds.has(pf.id) ||
      (pf.fingerprint && currentFingerprints.has(pf.fingerprint)) ||
      // N4: Proximity same-rule guard prevents `target!!.x` -> `t!!.x` from inflating Resolution Rate!
      combinedFindings.some(
        (cf) =>
          cf.rule_id === pf.rule_id &&
          cf.anchor?.file === file &&
          Math.abs((cf.anchor?.line || 0) - (pf.anchor?.line || 0)) <= 8
      );
    if (stillPresent) continue;

    const baseItem = {
      priorFindingId: pf.id,
      fingerprint: pf.fingerprint || pf.id,
      source: pf.source,
      rule_id: pf.rule_id,
      rule_title: pf.rule_title,
      severity: pf.severity,
      anchor: pf.anchor,
      evidence: pf.evidence,
      priorSha: priorSession.shortSha,
      comparedInSha: currentSnapshot.shortSha,
      changeId: currentSnapshot.changeId,
    };

    if (isL2) {
      notReproduced.push({
        ...baseItem,
        id: `NOT_REPRODUCED:${pf.id}`,
        state: 'NOT_REPRODUCED',
      });
    } else {
      fixed.push({
        ...baseItem,
        id: `FIXED:${pf.id}`,
        state: 'FIXED_IN_NEW_SHA',
        fixedInSha: currentSnapshot.shortSha,
      });
    }
  }

  let comparisonNote = `对比同 Change-Id 基线 (${priorSession.shortSha}) · 重叠文件 ${overlappingFiles.size} 个`;
  if (!l2RanBoth) {
    comparisonNote += '；因 L2 未在双轮同时完成运行，本轮不计算 L2 消项';
  }
  return { fixed, notReproduced, comparisonNote };
}

/**
 * Informational-only comparison between WIP preview and HEAD session.
 * N2: Strictly intersects overlapping changed files and checks same-rule proximity —
 * never claims files untouched by WIP are "fixed"!
 */
export function computeWipBaselineNote(repoRoot, wipSession) {
  if (!wipSession?.headSha) return null;
  const headSession = loadSession(repoRoot, wipSession.headSha);
  if (!headSession) return null;
  const wipFiles = new Set(Array.isArray(wipSession.changedFiles) ? wipSession.changedFiles : (wipSession.files || []).map((f) => f.path));
  const headFiles = new Set(Array.isArray(headSession.changedFiles) ? headSession.changedFiles : (headSession.files || []).map((f) => f.path));
  const overlapping = new Set([...wipFiles].filter((p) => headFiles.has(p)));

  const priorL1InOverlap = (headSession.findings || []).filter(
    (f) => f.source === 'RULE_L1' && f.severity === 'P0_BLOCKER' && overlapping.has(f.anchor?.file)
  );
  const curL1 = (wipSession.findings || []).filter((f) => f.source === 'RULE_L1');
  const curL1Ids = new Set(curL1.map((f) => f.id));
  const l1AbsentInOverlap = priorL1InOverlap.filter(
    (pf) =>
      !curL1Ids.has(pf.id) &&
      !curL1.some(
        (cf) =>
          cf.rule_id === pf.rule_id &&
          cf.anchor?.file === pf.anchor?.file &&
          Math.abs((cf.anchor?.line || 0) - (pf.anchor?.line || 0)) <= 8
      )
  );
  const l2Short = wipSession.layer2?.status === 'SHORT_CIRCUITED_L1_FAIL';
  return {
    baseShortSha: headSession.shortSha,
    overlapFileCount: overlapping.size,
    l1AbsentCount: l1AbsentInOverlap.length,
    l1AbsentRuleIds: Array.from(new Set(l1AbsentInOverlap.map((x) => x.rule_id))),
    l2ShortCircuited: l2Short,
  };
}

export function createReviewSession({
  snapshot,
  profile,
  layer1,
  layer2,
  codegraph = null,
  explain = null,
  existingSession = null,
  priorSession = null,
  noPersist = false,
}) {
  // Preserve prior author manual checklist, reviewed files & matching disagree notes / reply threads if re-running same session ID
  const prevChecklist = existingSession?.commitSha === snapshot.commitSha ? existingSession.manualChecklist : null;
  const prevReviewedFiles =
    existingSession?.commitSha === snapshot.commitSha && existingSession.reviewedFiles
      ? { ...existingSession.reviewedFiles }
      : {};
  const prevFindingsMap = new Map(
    (existingSession?.commitSha === snapshot.commitSha ? existingSession.findings || [] : []).map((f) => [f.id, f])
  );

  const combinedFindings = [...layer1.findings, ...layer2.findings].map((f) => {
    const prev = prevFindingsMap.get(f.id);
    if (!prev) return f;
    const next = { ...f };
    if (Array.isArray(prev.thread) && prev.thread.length) {
      next.thread = prev.thread;
    }
    if (prev.premiseStatus) {
      next.premiseStatus = prev.premiseStatus;
    }
    if (prev.source === 'LLM_L2' && prev.state === 'DISAGREE_RESOLVED') {
      next.state = prev.state;
      next.resolution = prev.resolution;
    } else if (prev.resolution?.type === 'ACKNOWLEDGE_TO_FIX') {
      next.resolution = prev.resolution;
    }
    return next;
  });

  const delta = computePatchsetDelta(priorSession, snapshot, layer1, layer2, combinedFindings);

  const manualChecklist = (profile.manualChecklist || []).map((item) => {
    const prev = prevChecklist?.find((p) => p.id === item.id);
    return {
      id: item.id,
      label: item.label,
      require_note: Boolean(item.require_note),
      checked: prev ? Boolean(prev.checked) : false,
      note: prev?.note || '',
      aiNote: layer2.sixQuestionsNotes?.[item.id] || '',
    };
  });

  // Persist heavy diff hunks separately so UI actions (resolve/reply/checklist) never rewrite MBs!
  const diffByFile = {};
  for (const f of snapshot.files || []) {
    diffByFile[f.path] = {
      hunks: f.hunks || [],
      addedLines: f.addedLines || [],
      skeleton: f.skeleton || '',
    };
  }
  if (!noPersist) {
    writeJsonAtomic(
      getDiffPath(snapshot.repoRoot, snapshot.commitSha),
      {
        commitSha: snapshot.commitSha,
        files: diffByFile,
      },
      { mode: 0o600 }
    );
  }

  const lightFiles = (snapshot.files || []).map((f) => ({
    path: f.path,
    oldPath: f.oldPath || null,
    status: f.status,
    binary: Boolean(f.binary),
    redactedSensitive: Boolean(f.redactedSensitive),
    additions: f.additions || 0,
    deletions: f.deletions || 0,
    ext: f.ext || path.extname(f.path),
    zone: f.zone,
  }));

  const session = {
    commitSha: snapshot.commitSha,
    headSha: snapshot.headSha || (snapshot.commitSha.startsWith('WIP-') ? null : snapshot.commitSha),
    wipHash: snapshot.wipHash || null,
    changeId: snapshot.changeId || null,
    baseRef: snapshot.baseRef || null,
    diffRange: snapshot.diffRange || null,
    isWipPreview: Boolean(snapshot.isWipPreview || snapshot.commitSha.startsWith('WIP-')),
    shortSha: snapshot.shortSha,
    branch: snapshot.branch,
    authorEmail: snapshot.authorEmail || '',
    localUserEmail: snapshot.localUserEmail || '',
    repoRoot: snapshot.repoRoot,
    repoName: snapshot.repoName,
    profileName: profile.profileName,
    stackSummary: profile.stackSummary,
    rulesFingerprint: profile.rulesFingerprint,
    auditOverrides: profile.auditOverrides || [],
    clSize: snapshot.clSize,
    stats: snapshot.stats,
    touchedZones: snapshot.touchedZones,
    changedFiles: lightFiles.map((f) => f.path),
    evidence: snapshot.evidence,
    dynamicEvidence: snapshot.dynamicEvidence || null,
    deployReceipt: loadDeployReceipt(snapshot.repoRoot, snapshot.commitSha),
    commitMessage: snapshot.commitMessage,
    walkthrough: codegraph?.walkthrough || null,
    blastRadius: codegraph
      ? {
          expandedFileCount: codegraph.expandedFileCount,
          totalFileCount: codegraph.totalFileCount ?? lightFiles.length,
          sampled: Boolean(codegraph.sampled),
          coveragePct: codegraph.coveragePct ?? 100,
          totalEdges: codegraph.totalEdges,
          hop1Count: codegraph.hop1Count,
          hop2Count: codegraph.hop2Count,
          daggerEdgeCount: codegraph.daggerEdgeCount,
          xmlEdgeCount: codegraph.xmlEdgeCount,
          externalImpactedCount: codegraph.externalImpactedCount,
          capped: Boolean(codegraph.capped),
          fileImpacts: codegraph.fileImpacts,
        }
      : null,
    explain: explain || null,
    layer1: {
      ran: layer1.ran !== false,
      passed: layer1.passed,
      p0Count: layer1.p0Count,
      astGrep: layer1.astGrep || null,
      sarif: layer1.sarif || null,
      ruleResults: layer1.ruleResults,
    },
    layer2: {
      status: layer2.status,
      provider: layer2.provider,
      providerHost: layer2.providerHost || null,
      model: layer2.model,
      totalLlmRules: layer2.totalLlmRules,
      triggeredCount: layer2.triggeredCount,
      triggeredIds: layer2.triggeredIds,
      skippedRubrics: layer2.skippedRubrics || [],
      droppedCount: (layer2.dropped || []).length,
      pipelineStats: layer2.pipelineStats || {},
      message: layer2.message,
    },
    findings: combinedFindings,
    fixedFromPriorSha: delta.fixed,
    notReproducedFromPriorSha: delta.notReproduced,
    patchsetComparisonNote: delta.comparisonNote,
    manualChecklist,
    reviewedFiles: prevReviewedFiles,
    files: lightFiles,
    createdAt: existingSession?.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  return noPersist ? session : saveSession(snapshot.repoRoot, session);
}

/**
 * Computes exact readiness gates for a session (also checks HEAD SHA & rules fingerprint freshness).
 */
export function evaluateReadiness(session, { currentHeadSha = null, currentRulesFingerprint = null } = {}) {
  const blockers = [];

  if (session.commitSha.startsWith('WIP-')) {
    blockers.push('WIP working-tree preview cannot be signed; run git commit first, then re-run critique check.');
  }

  const shaStale = Boolean(!session.commitSha.startsWith('WIP-') && currentHeadSha && currentHeadSha !== session.commitSha);
  if (shaStale) {
    blockers.push(`HEAD SHA changed (${session.shortSha} -> ${currentHeadSha.slice(0, 7)}); re-run check.`);
  }

  const rulesStale = Boolean(currentRulesFingerprint && currentRulesFingerprint !== session.rulesFingerprint);
  if (rulesStale) {
    blockers.push('Rule stack changed since last check; re-run check.');
  }

  const l1Unresolved = (session.findings || []).filter(
    (f) => (f.source === 'RULE_L1' || f.source === 'SARIF_L1') && f.severity === 'P0_BLOCKER'
  );
  if (l1Unresolved.length > 0) {
    blockers.push(`Layer 1 hard redlines failed (${l1Unresolved.length} P0_BLOCKER; fix code and re-commit).`);
  }

  const l2UnresolvedP0 = (session.findings || []).filter(
    (f) => f.source === 'LLM_L2' && f.severity === 'P0_BLOCKER' && f.state === 'UNRESOLVED'
  );
  const l2UnresolvedP1 = (session.findings || []).filter(
    (f) => f.source === 'LLM_L2' && f.severity === 'P1_QUESTION' && f.state === 'UNRESOLVED'
  );
  const unresolvedCount = l1Unresolved.length + l2UnresolvedP0.length + l2UnresolvedP1.length;

  if (l2UnresolvedP0.length > 0) {
    blockers.push(`Unresolved Layer 2 P0 findings: ${l2UnresolvedP0.length}`);
  }
  if (l2UnresolvedP1.length > 0) {
    blockers.push(`Unresolved Layer 2 P1 questions: ${l2UnresolvedP1.length}`);
  }

  const uncheckedManual = (session.manualChecklist || []).filter((item) => !item.checked);
  if (uncheckedManual.length > 0) {
    blockers.push(`Manual checklist incomplete: ${uncheckedManual.map((i) => i.id).join(', ')}`);
  }

  const missingRequiredNotes = (session.manualChecklist || []).filter(
    (item) => item.require_note && (!item.note || !item.note.trim())
  );
  if (missingRequiredNotes.length > 0) {
    blockers.push(`Required risk/mitigation note missing for: ${missingRequiredNotes.map((i) => i.id).join(', ')}`);
  }

  return {
    canSignReviewReady: blockers.length === 0,
    shaStale,
    rulesStale,
    l1P0Count: l1Unresolved.length,
    l2UnresolvedP0Count: l2UnresolvedP0.length,
    l2UnresolvedP1Count: l2UnresolvedP1.length,
    unresolvedCount,
    nitCount: (session.findings || []).filter((f) => f.severity === 'NIT').length,
    disagreedCount: (session.findings || []).filter((f) => f.state === 'DISAGREE_RESOLVED').length,
    blockers,
  };
}

export function resolveFinding(repoRoot, sha, findingId, { action, reason = '', category = 'false_positive' }) {
  const session = loadSession(repoRoot, sha);
  if (!session) throw new Error(`No review session found for SHA ${sha}`);

  const finding = session.findings.find((f) => f.id === findingId);
  if (!finding) throw new Error(`Finding "${findingId}" not found.`);

  if (action === 'disagree') {
    if (finding.source === 'RULE_L1' || !finding.allow_disagree) {
      throw new Error(`Policy violation: Layer 1 hard redline "${finding.rule_id}" cannot be disagreed/bypassed. Fix code and re-commit.`);
    }
    if (!reason || !reason.trim()) {
      throw new Error('Disagree & Resolve requires a concise technical justification.');
    }
    finding.state = 'DISAGREE_RESOLVED';
    finding.resolution = {
      type: 'DISAGREE',
      reason: reason.trim(),
      category,
      at: new Date().toISOString(),
    };
  } else if (action === 'acknowledge') {
    // Keeps UNRESOLVED (author intends to fix in IDE and re-commit)
    finding.state = 'UNRESOLVED';
    finding.resolution = {
      type: 'ACKNOWLEDGE_TO_FIX',
      reason: reason.trim() || 'Will fix in IDE and re-commit',
      at: new Date().toISOString(),
    };
  } else if (action === 'premise_confirm') {
    if (finding.source !== 'LLM_L2' || !finding.premise) {
      throw new Error('Premise confirmation is only supported on Layer 2 AI findings with an explicit premise.');
    }
    finding.premiseStatus = 'CONFIRMED';
  } else if (action === 'premise_reject') {
    if (finding.source !== 'LLM_L2' || !finding.allow_disagree) {
      throw new Error(`Policy violation: only Layer 2 AI findings can be dismissed by premise rejection.`);
    }
    if (!finding.premise || !String(finding.premise).trim()) {
      throw new Error('Policy violation: premise_reject requires an explicit premise on the finding.');
    }
    if (!reason || !reason.trim()) {
      throw new Error('Premise rejection requires a concise technical justification explaining why the premise is false.');
    }
    finding.premiseStatus = 'REJECTED';
    finding.state = 'DISAGREE_RESOLVED';
    finding.resolution = {
      type: 'PREMISE_REJECTED',
      reason: reason.trim(),
      category: 'premise_rejected',
      at: new Date().toISOString(),
    };
  } else if (action === 'reopen') {
    finding.state = 'UNRESOLVED';
    finding.resolution = null;
    if (finding.premise) finding.premiseStatus = 'UNVERIFIED';
  } else if (action === 'dismiss_nit' && finding.severity === 'NIT') {
    finding.state = 'RESOLVED_NIT';
    finding.resolution = { type: 'DISMISS_NIT', at: new Date().toISOString() };
  } else {
    throw new Error(`Unsupported finding action: "${action}"`);
  }

  saveSession(repoRoot, session);
  return { session, finding };
}

export function appendFindingThread(repoRoot, sha, findingId, entry) {
  const session = loadSession(repoRoot, sha);
  if (!session) throw new Error(`No review session found for SHA ${sha}`);
  const finding = session.findings.find((f) => f.id === findingId);
  if (!finding) throw new Error(`Finding "${findingId}" not found.`);
  if (!Array.isArray(finding.thread)) finding.thread = [];
  finding.thread.push({
    ...entry,
    at: entry.at || new Date().toISOString(),
  });
  saveSession(repoRoot, session);
  return { session, finding };
}

export function updateManualChecklist(repoRoot, sha, updates = []) {
  const session = loadSession(repoRoot, sha);
  if (!session) throw new Error(`No review session found for SHA ${sha}`);

  for (const u of updates) {
    const item = session.manualChecklist.find((m) => m.id === u.id);
    if (!item) continue;
    if (typeof u.checked === 'boolean') item.checked = u.checked;
    if (typeof u.note === 'string') item.note = u.note;
  }

  return saveSession(repoRoot, session);
}

export function updateReviewedFiles(repoRoot, sha, updates = []) {
  const session = loadSession(repoRoot, sha);
  if (!session) throw new Error(`No review session found for SHA ${sha}`);
  if (!session.reviewedFiles || typeof session.reviewedFiles !== 'object') {
    session.reviewedFiles = {};
  }
  const knownFiles = new Set((session.files || []).map((f) => f.path));
  const now = new Date().toISOString();
  for (const u of updates) {
    const file = String(u?.file || '').trim();
    if (!file || !knownFiles.has(file)) continue;
    if (u.reviewed) {
      session.reviewedFiles[file] = { reviewed: true, at: now };
    } else {
      delete session.reviewedFiles[file];
    }
  }
  return saveSession(repoRoot, session);
}

/**
 * Contract 4: Generates concise Gerrit Self-Review Summary (strictly terminology-checked).
 */
export function generateGerritSummary(session, status = 'REVIEW_READY', bypassReason = null) {
  const l1RuleIds = (session.layer1?.ruleResults || []).map((r) => r.id).join('/') || 'none';
  const l1Status = session.layer1?.passed ? 'PASS' : 'FAIL';
  const disagreed = (session.findings || []).filter((f) => f.state === 'DISAGREE_RESOLVED');
  const scopeStr = (session.touchedZones || []).join(', ') || 'SOURCE';

  let evidenceStr = 'N/A';
  if (session.evidence) {
    if (!session.evidence.touchedShared) {
      evidenceStr = 'N/A (shared code untouched)';
    } else {
      evidenceStr = session.evidence.flavors.map((f) => `${f.id}:${f.status}`).join(', ');
    }
  }

  const q6Item = (session.manualChecklist || []).find((m) => m.id === 'Q6');
  const q6Note = q6Item?.note?.trim() || 'None reported';
  const statusLabel =
    status === 'BYPASSED'
      ? `BYPASSED (emergency: ${bypassReason})`
      : status === 'NOT_READY'
        ? `NOT_READY`
        : 'review-ready (对齐 Critique LGTM)';

  const disabledNote =
    session.auditOverrides && session.auditOverrides.length > 0
      ? ` | Overrides: ${session.auditOverrides.map((o) => `${o.rule_id}(${o.action}:${o.reason})`).join('; ')}`
      : '';

  const fixedCount = (session.fixedFromPriorSha || []).length;
  const votingMeta = session.layer2?.pipelineStats?.passes
    ? `, Passes: ${session.layer2.pipelineStats.passes}x`
    : '';
  const fixedMeta = fixedCount > 0 ? `, FixedInNewSHA: ${fixedCount}` : '';

  const dynamicLine = (() => {
    const de = session.dynamicEvidence;
    if (!de) return [];
    const renderer = de.device?.rendererTag ? `, ${de.device.rendererTag}` : '';
    const tierNote = de.observerEffects?.tierBUsed ? ', Tier-B(observerEffects)' : '';
    const apkNote =
      de.schemaVersion === '2.0'
        ? de.deviceArtifactVerified
          ? ' · APK-VERIFIED'
          : ' · APK-UNVERIFIED'
        : '';
    if (de.bindingStatus === 'BOUND' && de.status === 'PASS' && !session.isWipPreview) {
      return [
        `Device Dynamic Verify [BOUND${apkNote}]: ${de.status} (${de.playbookId}, ${de.passedSteps}/${de.stepCount} steps, ${de.screenshots?.length || 0} screens${renderer}${tierNote})`,
      ];
    }
    if (de.bindingStatus === 'BOUND' && de.status !== 'PASS') {
      return [
        `Device Dynamic Verify [BOUND · ${de.status} - NOT ENDORSED]: ${de.playbookId} (${de.passedSteps}/${de.stepCount} steps${renderer}${tierNote})`,
      ];
    }
    if (de.bindingStatus === 'UNVERIFIED_DEVICE') {
      return [
        `Device Dynamic Verify [UNVERIFIED_DEVICE - NOT ENDORSED]: ${de.status} (${de.playbookId}, ${de.passedSteps}/${de.stepCount} steps${renderer}${tierNote}; re-run with --expect-apk to verify on-device SystemUI APK)`,
      ];
    }
    return [
      `Device Dynamic Verify [${de.bindingStatus || 'UNBOUND'} - NOT ENDORSED]: ${de.status} (${de.playbookId}; re-run on clean HEAD ${session.shortSha} to bind)`,
    ];
  })();

  const deployLine = (() => {
    const dr = session.deployReceipt;
    if (!dr || session.isWipPreview || dr.commitSha !== session.commitSha) return [];
    const parts = [];
    if (dr.strategy) parts.push(dr.strategy);
    if (typeof dr.reusedPct === 'number') parts.push(`reused ${dr.reusedPct.toFixed(1)}%`);
    if (typeof dr.totalMs === 'number') parts.push(`${dr.totalMs}ms`);
    if (typeof dr.pssKb === 'number') {
      const delta = typeof dr.pssDeltaKb === 'number' ? ` (${dr.pssDeltaKb >= 0 ? '+' : ''}${dr.pssDeltaKb}KB)` : '';
      parts.push(`PSS ${dr.pssKb}KB${delta}`);
    }
    if (dr.localApkSha256) parts.push(`apk:${String(dr.localApkSha256).slice(0, 12)}`);
    return [`Device Deploy (gdevice): ${dr.status || 'ok'}${parts.length ? ` (${parts.join(', ')})` : ''}`];
  })();

  const headerLine =
    status === 'NOT_READY'
      ? `[DRAFT — NOT_READY · 尚未签发]\nSelf-Review: NOT_READY | Profile: ${session.profileName} | SHA: ${session.shortSha} | CL: ${session.clSize.tier} (+${session.stats?.additions ?? 0}/-${session.stats?.deletions ?? 0}, ${session.stats?.fileCount ?? 0} files)`
      : `Self-Review: ${statusLabel} | Profile: ${session.profileName} | SHA: ${session.shortSha} | CL: ${session.clSize.tier}`;

  const lines = [
    headerLine,
    `Rules(L1): ${l1Status} (${l1RuleIds}) | AI Pre-Review(L2): ${session.layer2.status} (Triggered: ${session.layer2.triggeredCount}/${session.layer2.totalLlmRules}${votingMeta}, Disagreed: ${disagreed.length}${fixedMeta})${disabledNote}`,
    `Scope: ${scopeStr} | External Test Evidence: ${evidenceStr}`,
    ...(session.walkthrough?.headline ? [`Walkthrough: ${session.walkthrough.headline}`] : []),
    ...deployLine,
    ...dynamicLine,
    `AOSP 6Q: ${status === 'NOT_READY' ? 'incomplete' : 'Q1-Q6 checked'}; Risk(Q6): ${q6Note}`,
  ];

  if (disagreed.length > 0) {
    lines.push('AI Disagreements (for Reviewer):');
    for (const d of disagreed) {
      lines.push(`- [${d.rule_id}/${d.anchor.file}:${d.anchor.line}] ${d.resolution?.reason || ''}`);
    }
  }

  const summary = lines.join('\n');
  assertTerminologyCompliance(summary);
  return summary;
}

/**
 * Signs and persists a SHA-bound REVIEW_READY token.
 */
export function issueReviewReadyToken(repoRoot, sha, currentRulesFingerprint) {
  const session = loadSession(repoRoot, sha);
  if (!session) throw new Error(`No review session found for SHA ${sha}. Run "critique check" first.`);

  const currentHeadSha = getHeadSha(repoRoot);
  const readiness = evaluateReadiness(session, { currentHeadSha, currentRulesFingerprint });
  if (!readiness.canSignReviewReady) {
    throw new Error(`Cannot issue review-ready token:\n- ${readiness.blockers.join('\n- ')}`);
  }

  const summary = generateGerritSummary(session, 'REVIEW_READY');
  const token = {
    status: 'REVIEW_READY',
    label: 'review-ready / 对齐 Critique LGTM',
    commitSha: session.commitSha,
    shortSha: session.shortSha,
    profileName: session.profileName,
    stackSummary: session.stackSummary,
    rulesFingerprint: session.rulesFingerprint,
    issuedAt: new Date().toISOString(),
    summary,
  };

  writeJsonAtomic(getTokenPath(repoRoot, session.commitSha), token);
  return token;
}

/**
 * Audited emergency bypass token (explicit escape hatch).
 */
export function issueBypassToken(repoRoot, sha, profile, reason) {
  if (!reason || reason.trim().length < 4) {
    throw new Error('Emergency bypass requires a clear non-empty reason (at least 4 chars).');
  }
  const cleanReason = reason.trim();
  const session = loadSession(repoRoot, sha);
  const summary = session
    ? generateGerritSummary(session, 'BYPASSED', cleanReason)
    : `Self-Review: BYPASSED (emergency: ${cleanReason}) | Profile: ${profile.profileName} | SHA: ${sha.slice(0, 7)}`;
  assertTerminologyCompliance(summary);

  const token = {
    status: 'BYPASSED',
    label: 'self-check: bypassed',
    commitSha: sha,
    shortSha: sha.slice(0, 7),
    profileName: profile.profileName,
    rulesFingerprint: profile.rulesFingerprint,
    reason: cleanReason,
    issuedAt: new Date().toISOString(),
    summary,
  };

  writeJsonAtomic(getTokenPath(repoRoot, sha), token);
  fs.appendFileSync(getBypassLogPath(repoRoot), JSON.stringify(token) + '\n', 'utf8');
  return token;
}

/**
 * Evaluates Git pre-push ref lines against push_gate policy & SHA-bound tokens.
 * Exempts personal WIP/backup refs; blocks protected refs (refs/for/*, main, master) unless valid SHA token exists.
 */
export function evaluatePrePushGate(repoRoot, profile, pushRefLines = []) {
  const protectedRegexes = (profile.pushGate?.protected_ref_patterns || ['^refs/for/']).map((p) => new RegExp(p));
  const exemptRegexes = (profile.pushGate?.exempt_ref_patterns || ['^refs/heads/wip/']).map((p) => new RegExp(p));

  const checked = [];
  const failures = [];

  for (const rawLine of pushRefLines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const [localRef, localSha, remoteRef, remoteSha] = trimmed.split(/\s+/);
    if (!localSha || /^0+$/.test(localSha)) {
      checked.push({ localRef, remoteRef, action: 'ALLOW_DELETE' });
      continue;
    }

    if (exemptRegexes.some((re) => re.test(remoteRef) || re.test(localRef))) {
      checked.push({ localRef, remoteRef, localSha, action: 'ALLOW_EXEMPT' });
      continue;
    }

    const isProtected = protectedRegexes.some((re) => re.test(remoteRef));
    if (!isProtected) {
      checked.push({ localRef, remoteRef, localSha, action: 'ALLOW_NON_PROTECTED' });
      continue;
    }

    const token = loadToken(repoRoot, localSha);
    if (!token || !VALID_TOKEN_STATUSES.has(token.status) || token.status === 'NOT_READY') {
      failures.push({
        remoteRef,
        localSha,
        reason: `No valid review-ready token for commit ${localSha.slice(0, 7)}. Run "critique ui" or "critique check" & sign before pushing to ${remoteRef}.`,
      });
      continue;
    }

    if (token.rulesFingerprint !== profile.rulesFingerprint) {
      failures.push({
        remoteRef,
        localSha,
        reason: `Token for ${localSha.slice(0, 7)} was issued under an older rule stack (${token.rulesFingerprint} != ${profile.rulesFingerprint}). Re-run "critique check".`,
      });
      continue;
    }

    checked.push({
      localRef,
      remoteRef,
      localSha,
      action: token.status === 'BYPASSED' ? 'ALLOW_BYPASSED' : 'ALLOW_REVIEW_READY',
      token,
    });
  }

  return {
    allowed: failures.length === 0,
    checked,
    failures,
  };
}
