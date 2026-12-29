import fs from 'node:fs';
import path from 'node:path';
import { computeFindingFingerprint, makeFindingId } from './paths.mjs';

/**
 * Standard SARIF 2.1.0 Ingestion Engine (Google Tricorder / CodeRabbit Multi-Analyzer Adapter).
 * Imports external compiler-level static analysis reports (detekt, ktlint, Android Lint, ErrorProne)
 * and maps findings strictly onto files/lines touched in the current Context Snapshot.
 */

function normalizeUriToRepoRel(uri, repoRoot) {
  if (!uri) return '';
  let clean = String(uri).trim();
  if (clean.startsWith('file://')) {
    clean = decodeURIComponent(clean.replace(/^file:\/\//, ''));
  }
  clean = clean.replace(/\\/g, '/');
  const normRoot = repoRoot.replace(/\\/g, '/').replace(/\/+$/, '');
  if (clean.startsWith(normRoot + '/')) {
    clean = clean.slice(normRoot.length + 1);
  }
  return clean.replace(/^\.\//, '');
}

function mapSarifLevelToSeverity(level) {
  const lv = String(level || 'warning').toLowerCase();
  if (lv === 'error') return 'P0_BLOCKER';
  if (lv === 'warning') return 'P1_QUESTION';
  return 'NIT';
}

function resolveSarifCandidates(repoRoot, profile, explicitPaths = []) {
  const set = new Set();
  for (const p of explicitPaths || []) {
    if (!p) continue;
    const abs = path.isAbsolute(p) ? p : path.join(repoRoot, p);
    if (fs.existsSync(abs)) set.add(abs);
  }
  for (const p of profile.sarifPaths || []) {
    const abs = path.isAbsolute(p) ? p : path.join(repoRoot, p);
    if (fs.existsSync(abs)) set.add(abs);
  }
  return Array.from(set);
}

/**
 * Parses SARIF 2.1.0 JSON reports and returns diff-scoped Critique findings + ingestion telemetry.
 */
export function ingestSarifReports(snapshot, profile, explicitSarifPaths = []) {
  const filesToRead = resolveSarifCandidates(snapshot.repoRoot, profile, explicitSarifPaths);
  const diffFileMap = new Map(snapshot.files.map((f) => [f.path, f]));

  const findings = [];
  const ingestedFiles = [];
  const tools = new Set();
  let totalRawResults = 0;
  let skippedOutOfDiff = 0;

  const seenFingerprints = new Map();
  const warnings = [];
  let staleSkipped = 0;

  for (const sarifFile of filesToRead) {
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
    } catch (err) {
      ingestedFiles.push({ path: sarifFile, status: 'PARSE_ERROR', error: err.message });
      continue;
    }

    const runs = Array.isArray(parsed.runs) ? parsed.runs : [];
    let fileAccepted = 0;

    for (const run of runs) {
      const driverName = run?.tool?.driver?.name || 'external-sarif';
      const driverVersion = run?.tool?.driver?.version || '';
      tools.add(driverVersion ? `${driverName}@${driverVersion}` : driverName);

      // Optional SARIF SHA freshness check (versionControlProvenance)
      const provRev = run?.versionControlProvenance?.[0]?.revisionId || null;
      if (
        provRev &&
        snapshot.commitSha &&
        !snapshot.commitSha.startsWith('WIP-') &&
        !snapshot.commitSha.startsWith(provRev) &&
        !provRev.startsWith(snapshot.commitSha)
      ) {
        staleSkipped++;
        warnings.push(`Skipped stale SARIF run from ${driverName} (revision ${provRev.slice(0, 8)} != ${snapshot.shortSha})`);
        continue;
      }

      const ruleTitleMap = new Map();
      for (const r of run?.tool?.driver?.rules || []) {
        if (r?.id) {
          ruleTitleMap.set(
            r.id,
            r.shortDescription?.text || r.name || r.id
          );
        }
      }

      for (const result of run?.results || []) {
        totalRawResults++;
        const loc = result?.locations?.[0]?.physicalLocation;
        const uri = loc?.artifactLocation?.uri || '';
        const relPath = normalizeUriToRepoRel(uri, snapshot.repoRoot);
        const diffFile = diffFileMap.get(relPath);
        if (!diffFile || diffFile.status === 'D') {
          skippedOutOfDiff++;
          continue;
        }

        const startLine = Number(loc?.region?.startLine || 1);
        const endLine = Number(loc?.region?.endLine || startLine);

        // Only surface SARIF findings anchored on or immediately adjacent (±1) to added diff lines
        const addedSet = new Set(diffFile.addedLines.map((l) => l.line));
        let overlapsDiff = false;
        for (let ln = startLine; ln <= endLine; ln++) {
          if (addedSet.has(ln)) {
            overlapsDiff = true;
            break;
          }
        }
        if (!overlapsDiff && diffFile.addedLines.length > 0) {
          skippedOutOfDiff++;
          continue;
        }

        const ruleId = result.ruleId || 'SARIF_RULE';
        const severity = mapSarifLevelToSeverity(result.level);
        const message = result.message?.text || result.message?.markdown || ruleTitleMap.get(ruleId) || ruleId;
        const fullRuleId = `${driverName}:${ruleId}`;
        const codeLine = diffFile.addedLines.find((l) => l.line === startLine)?.text || message;
        const fp = computeFindingFingerprint(fullRuleId, relPath, codeLine);
        const occ = seenFingerprints.get(fp) || 0;
        seenFingerprints.set(fp, occ + 1);

        findings.push({
          id: makeFindingId('SARIF', { ruleId: fullRuleId, file: relPath, codeLine, occurrence: occ }),
          fingerprint: fp,
          source: 'SARIF_L1',
          engine: driverName,
          rule_id: fullRuleId,
          rule_title: ruleTitleMap.get(ruleId) || ruleId,
          severity,
          allow_disagree: severity !== 'P0_BLOCKER',
          anchor: { file: relPath, line: startLine, endLine },
          evidence: `[${driverName}] ${message}`,
          state: severity === 'NIT' ? 'RESOLVED_NIT' : 'UNRESOLVED',
          resolution: null,
        });
        fileAccepted++;
      }
    }

    ingestedFiles.push({
      path: sarifFile,
      status: 'OK',
      accepted: fileAccepted,
    });
  }

  return {
    files: ingestedFiles,
    tools: Array.from(tools),
    totalRawResults,
    skippedOutOfDiff,
    staleSkipped,
    warnings,
    acceptedCount: findings.length,
    findings,
  };
}
