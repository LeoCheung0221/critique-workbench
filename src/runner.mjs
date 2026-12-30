import { resolveEffectiveProfile } from './registry.mjs';
import { getRepoKey } from './paths.mjs';
import { buildContextSnapshot, getHeadSha } from './git.mjs';
import { buildBlastRadiusGraphAsync } from './codegraph.mjs';
import { runLayer1Rules } from './rules-l1.mjs';
import {
  runLayer2Critic,
  recordRuleTelemetry,
  selectTriggeredRubrics,
  loadLlmConfig,
} from './llm-critic.mjs';
import {
  createReviewSession,
  evaluateReadiness,
  loadSession,
  loadLatestPriorSession,
  loadToken,
} from './state.mjs';

/**
 * Shared headless review orchestrator used by both CLI and local UI server.
 * 1:1 Industrial Pipeline:
 *   1. Immutable Context Snapshot (content-hashed WIP ID) + Strict SHA-bound Dynamic Device Evidence
 *   2. Non-blocking 2-Hop Codegraph Blast Radius + Walkthrough
 *   3. Layer 1 Deterministic Hard Gates (batched `ast-grep` + immutable-SHA Dep/Dup + SARIF 2.1.0)
 *   4. Short-Circuit on Layer 1 P0 fail (still computes local `selectTriggeredRubrics()` with 0 LLM calls!)
 *   5. Layer 2 Fail-Closed Chunked Critic (Incremental Detective + Majority Voting + Context-Aware Judge)
 *   6. Honest Cross-Patchset Comparison (`FIXED_IN_NEW_SHA` vs `NOT_REPRODUCED`) + Deduplicated Telemetry
 */
export async function runReviewPipeline(repoRoot, opts = {}) {
  const profile = resolveEffectiveProfile(repoRoot);
  const snapshot = buildContextSnapshot(repoRoot, profile, {
    range: opts.range || null,
    wip: Boolean(opts.wip),
  });
  const existingSession = loadSession(repoRoot, snapshot.commitSha);
  const priorSession = snapshot.isWipPreview
    ? null
    : loadLatestPriorSession(repoRoot, snapshot.commitSha, {
        branch: snapshot.branch,
        changeId: snapshot.changeId,
      });

  // Stage 0: Non-blocking 2-Hop Codegraph & Walkthrough
  const codegraph = await buildBlastRadiusGraphAsync(snapshot, {
    maxFilesToExpand: opts.maxBlastFiles ?? 18,
    enableTwoHop: opts.enableTwoHop !== false,
  });

  // Stage 1: Layer 1 AST + Dep + SARIF
  const layer1 = runLayer1Rules(snapshot, profile, {
    sarifPaths: opts.sarifPaths || [],
  });

  // Stage 2-3: Layer 2 Critic (short-circuits on L1 P0, but runs pure-local trigger estimation!)
  const llmCfg = loadLlmConfig();
  let layer2;
  if (!layer1.passed && !opts.forceLlmOnL1Fail) {
    const est = selectTriggeredRubrics(snapshot, profile);
    layer2 = {
      status: 'SHORT_CIRCUITED_L1_FAIL',
      provider: null,
      providerHost: llmCfg.host || null,
      model: null,
      totalLlmRules: est.totalLlmRules,
      triggeredCount: est.triggered.length,
      triggeredIds: est.triggered.map((r) => r.id),
      skippedRubrics: est.skipped,
      findings: [],
      dropped: [],
      sixQuestionsNotes: {},
      pipelineStats: { passes: 0, detectiveSteps: 0, droppedByVote: [], judgeRejected: [] },
      message: `Layer 1 存在 ${layer1.p0Count} 条 P0 红线，修复后自动运行（0 LLM 调用${llmCfg.host ? ` · 提供方: ${llmCfg.host}` : ' · LLM 未配置 fail-closed'}）。`,
    };
  } else {
    layer2 = await runLayer2Critic(snapshot, profile, {
      skipLlm: Boolean(opts.skipLlm),
      codegraph,
      passes: opts.passes ?? null,
      deep: Boolean(opts.deep),
      enableJudge: opts.enableJudge !== false,
      maxDetectiveSteps: opts.maxDetectiveSteps ?? 4,
      mockResponse: opts.mockLlmResponse ?? null,
      mockPassResponses: opts.mockPassResponses ?? null,
      mockJudgeResponse: opts.mockJudgeResponse ?? null,
      customCaller: opts.customLlmCaller ?? null,
    });
  }

  const explain = {
    generatedAt: new Date().toISOString(),
    astGrep: layer1.astGrep,
    sarif: layer1.sarif,
    llmHost: layer2.providerHost || llmCfg.host || null,
    llmConfigured: llmCfg.configured,
    touchedZones: snapshot.touchedZones,
    clSize: snapshot.clSize,
    layer1Rules: layer1.ruleResults,
    layer2Triggered: layer2.triggeredIds || [],
    layer2Skipped: layer2.skippedRubrics || [],
    blastRadius: {
      expandedFiles: codegraph.expandedFileCount,
      totalFiles: codegraph.totalFileCount,
      sampled: Boolean(codegraph.sampled),
      coveragePct: codegraph.coveragePct ?? 100,
      hop1Edges: codegraph.hop1Count,
      hop2Edges: codegraph.hop2Count,
      daggerEdges: codegraph.daggerEdgeCount,
      xmlEdges: codegraph.xmlEdgeCount,
      externalImpactedFiles: codegraph.externalImpactedCount,
      capped: Boolean(codegraph.capped),
    },
    pipelineStats: layer2.pipelineStats || {},
    dynamicEvidenceBinding: snapshot.dynamicEvidence
      ? {
          status: snapshot.dynamicEvidence.status,
          bindingStatus: snapshot.dynamicEvidence.bindingStatus,
          playbookId: snapshot.dynamicEvidence.playbookId,
        }
      : null,
  };

  const session = createReviewSession({
    snapshot,
    profile,
    layer1,
    layer2,
    codegraph,
    explain,
    existingSession,
    priorSession,
    noPersist: Boolean(opts.noPersist),
  });

  // Record deduplicated Tricorder telemetry strictly for real non-WIP persisted commits
  if (!opts.skipTelemetry && !opts.noPersist && !snapshot.isWipPreview) {
    try {
      recordRuleTelemetry(profile.profileName, session.findings, session.fixedFromPriorSha || [], {
        repoKey: getRepoKey(repoRoot),
        commitSha: session.commitSha,
      });
    } catch {
      // non-fatal telemetry write
    }
  }

  const currentHeadSha = getHeadSha(repoRoot);
  const readiness = evaluateReadiness(session, {
    currentHeadSha,
    currentRulesFingerprint: profile.rulesFingerprint,
  });
  const token = loadToken(repoRoot, session.commitSha);

  return { profile, snapshot, codegraph, layer1, layer2, explain, session, readiness, token };
}
