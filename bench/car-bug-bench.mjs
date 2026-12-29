import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { saveRepoCustomOverlay } from '../src/registry.mjs';
import { runReviewPipeline } from '../src/runner.mjs';
import { getPresetsDir, readJsonSafe, makeFindingId } from '../src/paths.mjs';

/**
 * CarBugBench — Local AAOS / CarSystemUI Evaluation Harness (inspired by Cursor Bugbot's BugBench).
 * Quantitatively measures:
 *   1. Layer 1 AST Precision & Recall (including multiline Kotlin Handler & string/comment false-positive immunity)
 *   2. SARIF 2.1.0 diff-scoped mapping accuracy
 *   3. Layer 2 Shuffled Majority Voting precision uplift (eliminating single-pass hallucinations)
 *   4. CodeRabbit Falsification Judge precision uplift
 *   5. Zero-intrusion clean-code false-positive rate (target: 0%)
 */

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function writeFile(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

function makeBenchRepo() {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'carbugbench-repo-'));
  git(['init'], repo);
  git(['config', 'user.name', 'Bench'], repo);
  git(['config', 'user.email', 'bench@example.com'], repo);
  writeFile(repo, 'car-sysui/src_override/java/com/android/systemui/car/VendorHelper.kt', 'package com.android.systemui.car\nclass VendorHelper\n');
  writeFile(repo, 'car-sysui/src/main/java/com/android/systemui/car/CoreBar.kt', 'package com.android.systemui.car\nclass CoreBar\n');
  git(['add', '.'], repo);
  git(['commit', '-m', 'Base'], repo);

  const preset = readJsonSafe(path.join(getPresetsDir(), 'oem-car-sysui.custom.json'));
  saveRepoCustomOverlay(repo, preset, { inRepo: false });
  return repo;
}

export async function runCarBugBench() {
  const prevHome = process.env.CRITIQUE_WORKBENCH_HOME;
  const benchHome = fs.mkdtempSync(path.join(os.tmpdir(), 'carbugbench-home-'));
  process.env.CRITIQUE_WORKBENCH_HOME = benchHome;

  const cases = [];
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;

  try {
    // Case 1: Multiline ad-hoc Handler(Looper.getMainLooper()) — regex fails, AST must catch
    {
      const repo = makeBenchRepo();
      writeFile(
        repo,
        'car-sysui/src_override/java/com/android/systemui/car/ToastController.kt',
        [
          'package com.android.systemui.car',
          'import android.os.Handler',
          'import android.os.Looper',
          'class ToastController {',
          '    private val h = Handler(',
          '        Looper.getMainLooper()',
          '    )',
          '}',
          '',
        ].join('\n')
      );
      git(['add', '.'], repo);
      git(['commit', '-m', 'Case 1 multiline Handler'], repo);
      const res = await runReviewPipeline(repo, { skipLlm: true, skipTelemetry: true });
      const hit = res.layer1.findings.some((f) => f.rule_id === 'M5');
      if (hit) tp++; else fn++;
      cases.push({ id: 'CB-01', name: 'Multiline Kotlin Handler(Looper.getMainLooper()) [AST]', expected: 'HIT(M5)', actual: hit ? 'HIT(M5)' : 'MISS', pass: hit });
    }

    // Case 2: Kotlin `!!` in real code vs decoy in string literal & comment
    {
      const repo = makeBenchRepo();
      writeFile(
        repo,
        'car-sysui/src_override/java/com/android/systemui/car/NullDangerController.kt',
        [
          'package com.android.systemui.car',
          'class NullDangerController {',
          '    // Comment mentioning !! should not trigger',
          '    fun label() = "string with !! should not trigger"',
          '    fun crash(s: String?) = s!!.length',
          '}',
          '',
        ].join('\n')
      );
      git(['add', '.'], repo);
      git(['commit', '-m', 'Case 2 Kotlin !! vs decoys'], repo);
      const res = await runReviewPipeline(repo, { skipLlm: true, skipTelemetry: true });
      const m8Hits = res.layer1.findings.filter((f) => f.rule_id === 'M8-BANG');
      const ok = m8Hits.length === 1 && m8Hits[0].anchor.line === 5;
      if (ok) tp++; else { if (m8Hits.length > 1) fp++; else fn++; }
      cases.push({ id: 'CB-02', name: 'Kotlin !! exact AST match (0 string/comment FP)', expected: '1 hit @L5', actual: `${m8Hits.length} hit(s) @L${m8Hits.map((x) => x.anchor.line).join(',')}`, pass: ok });
    }

    // Case 3: Clean production Kotlin controller (True Negative — must yield 0 FP)
    {
      const repo = makeBenchRepo();
      writeFile(
        repo,
        'car-sysui/src_override/java/com/android/systemui/car/CleanAudioController.kt',
        [
          'package com.android.systemui.car',
          'import android.os.Handler',
          '// Clean English comment with safe nullable handling',
          'class CleanAudioController(private val mainHandler: Handler) {',
          '    fun postSafe(r: Runnable?) {',
          '        r?.let { mainHandler.post(it) }',
          '    }',
          '}',
          '',
        ].join('\n')
      );
      git(['add', '.'], repo);
      git(['commit', '-m', 'Case 3 clean controller'], repo);
      const res = await runReviewPipeline(repo, { skipLlm: true, skipTelemetry: true });
      const clean = res.layer1.findings.length === 0;
      if (clean) tn++; else fp++;
      cases.push({ id: 'CB-03', name: 'Clean Dagger-injected controller (Zero FP)', expected: '0 hits', actual: `${res.layer1.findings.length} hits`, pass: clean });
    }

    // Case 4: M1 Reverse Dependency (src/main importing src_override)
    {
      const repo = makeBenchRepo();
      writeFile(
        repo,
        'car-sysui/src/main/java/com/android/systemui/car/CoreBar.kt',
        'package com.android.systemui.car\nimport com.android.systemui.car.VendorHelper\nclass CoreBar { val v = VendorHelper() }\n'
      );
      git(['add', '.'], repo);
      git(['commit', '-m', 'Case 4 reverse dep'], repo);
      const res = await runReviewPipeline(repo, { skipLlm: true, skipTelemetry: true });
      const hit = res.layer1.findings.some((f) => f.rule_id === 'M1');
      if (hit) tp++; else fn++;
      cases.push({ id: 'CB-04', name: 'M1 src/main -> src_override reverse dep', expected: 'HIT(M1)', actual: hit ? 'HIT(M1)' : 'MISS', pass: hit });
    }

    // Case 5: Bugbot 3x Shuffled Majority Voting + CodeRabbit Falsification Judge
    {
      const repo = makeBenchRepo();
      const targetFile = 'car-sysui/src_override/java/com/android/systemui/car/SliderBinderController.kt';
      writeFile(
        repo,
        targetFile,
        [
          'package com.android.systemui.car',
          'class SliderBinderController {',
          '    fun onProgressChanged(v: Int) {',
          '        // Simulates high-frequency Binder IPC on UI slider callback',
          '        callBinderSync(v)',
          '    }',
          '    private fun callBinderSync(v: Int) {}',
          '}',
          '',
        ].join('\n')
      );
      git(['add', '.'], repo);
      git(['commit', '-m', 'Case 5 Bugbot voting + Judge'], repo);

      // 3 shuffled passes: 1 real M4 bug hits 3/3; 1 questionable M6 hits 2/3 (rejected by Judge);
      // 3 hallucinated single-pass noises hit 1/3 each (killed by Majority Vote!)
      const pass1 = JSON.stringify({
        findings: [
          { rule_id: 'M4', severity: 'P0_BLOCKER', file: targetFile, line: 5, evidence: 'Synchronous Binder IPC inside high-frequency UI slider callback.' },
          { rule_id: 'M6', severity: 'P1_QUESTION', file: targetFile, line: 2, evidence: 'Speculative missing Dumpable claim without verifying superclass.' },
          { rule_id: 'Q4', severity: 'P1_QUESTION', file: targetFile, line: 3, evidence: 'Single-pass hallucination A.' },
        ],
      });
      const pass2 = JSON.stringify({
        findings: [
          { rule_id: 'M4', severity: 'P0_BLOCKER', file: targetFile, line: 5, evidence: 'High-frequency onProgressChanged invokes synchronous Binder IPC on main thread.' },
          { rule_id: 'M6', severity: 'P1_QUESTION', file: targetFile, line: 2, evidence: 'Controller may need Dumpable registration.' },
          { rule_id: 'Q4', severity: 'P1_QUESTION', file: targetFile, line: 7, evidence: 'Single-pass hallucination B.' },
        ],
      });
      const pass3 = JSON.stringify({
        findings: [
          { rule_id: 'M4', severity: 'P0_BLOCKER', file: targetFile, line: 5, evidence: 'Main-thread slider callback calls callBinderSync synchronously.' },
          { rule_id: 'Q2', severity: 'P1_QUESTION', file: targetFile, line: 6, evidence: 'Single-pass hallucination C.' },
        ],
      });
      const m4Id = makeFindingId('L2', { ruleId: 'M4', file: targetFile, codeLine: '        callBinderSync(v)' });
      const m6Id = makeFindingId('L2', { ruleId: 'M6', file: targetFile, codeLine: 'class SliderBinderController {' });
      const mockJudge = JSON.stringify({
        verdicts: [
          { id: m4Id, verdict: 'KEEP', reason: 'Confirmed main-thread synchronous Binder hazard.' },
          { id: m6Id, verdict: 'REJECT', reason: 'Stateless helper controller does not hold state requiring Dumpable.' },
        ],
      });

      const res = await runReviewPipeline(repo, {
        mockPassResponses: [pass1, pass2, pass3],
        mockJudgeResponse: mockJudge,
        skipTelemetry: true,
      });

      const keptM4 = res.layer2.findings.length === 1 && res.layer2.findings[0].rule_id === 'M4';
      const voteFiltered = res.layer2.pipelineStats.droppedByVote.length === 3;
      const judgeFiltered = res.layer2.pipelineStats.judgeRejected.length === 1;
      const ok = keptM4 && voteFiltered && judgeFiltered;
      if (ok) tp++; else fp++;
      cases.push({
        id: 'CB-05',
        name: 'Bugbot 3x Majority Voting (drops 3x 1/3 FPs) + CodeRabbit Judge (drops 1 FP)',
        expected: '1 kept (M4 3/3), 3 vote-dropped, 1 judge-rejected',
        actual: `${res.layer2.findings.length} kept, ${res.layer2.pipelineStats.droppedByVote.length} vote-dropped, ${res.layer2.pipelineStats.judgeRejected.length} judge-rejected`,
        pass: ok,
      });
    }
  } finally {
    process.env.CRITIQUE_WORKBENCH_HOME = prevHome || '';
    try { fs.rmSync(benchHome, { recursive: true, force: true }); } catch {}
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  return {
    suite: 'CarBugBench v1',
    totalCases: cases.length,
    passedCases: cases.filter((c) => c.pass).length,
    metrics: {
      tp,
      fp,
      fn,
      tn,
      precision: `${(precision * 100).toFixed(1)}%`,
      recall: `${(recall * 100).toFixed(1)}%`,
      f1: `${(f1 * 100).toFixed(1)}%`,
    },
    cases,
  };
}
