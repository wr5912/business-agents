import assert from 'node:assert/strict'
import test from 'node:test'
import { requiredThreatReplayArtifacts } from '../dsh/managed/threat-analysis/replay-artifacts.mjs'

test('快判完成的历史 Run 需要快判证据及已完成交付的固定制品', () => {
  assert.deepEqual(requiredThreatReplayArtifacts({
    result: { route: 'fast_classification', status: 'completed' },
    phases: { infer: 'skipped', writeback: 'completed', report: 'completed' },
  }), ['result.json', 'fusion/fast-classification-output.json', 'report.html', 'storage.json', 'summary.json', 'summary.md'])
})

test('完整研判只在推理完成时要求推理制品，其他未完成阶段不扩大校验范围', () => {
  assert.deepEqual(requiredThreatReplayArtifacts({
    result: { route: 'five_source', status: 'failed' },
    phases: { infer: 'completed', writeback: 'completed', report: 'failed' },
  }), ['result.json', 'model/model-analysis-output.json', 'model/validation.json'])
  assert.deepEqual(requiredThreatReplayArtifacts({
    result: { route: 'five_source', status: 'evidence_ready' },
    phases: { infer: 'unknown' },
  }), ['result.json'])
  assert.deepEqual(requiredThreatReplayArtifacts({ result: { status: 'claim_failed' }, phases: {} }), ['result.json'])
})
