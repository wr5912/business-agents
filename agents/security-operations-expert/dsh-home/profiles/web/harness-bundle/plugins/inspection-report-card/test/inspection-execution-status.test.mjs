import test from 'node:test'
import assert from 'node:assert/strict'
import { applicableRule, checkComplete, classifyStatus, matches, summary } from '../inspection-operations.mjs'
import { renderInspectionChatMarkdown } from '../inspection-report.mjs'

const context = () => ({ runId: 'run-44444444-4444-4444-8444-444444444444', shared: { scope: { all: true, count: 1 }, connection_fingerprints: { master: 'fp' } } })

test('执行completed业务complete明确传递completed，不写unverified', () => {
  const result = summary('routine', [], context(), 'completed')
  assert.equal(result.execution_status, 'completed')
  assert.equal(result.status, 'completed')
  assert.equal(result.complete, true)
  const text = renderInspectionChatMarkdown(result)
  assert.match(text, /completed（已完成）/)
  assert.doesNotMatch(text, /unverified（未核验）/)
})

test('执行completed但业务incomplete仍分开呈现', () => {
  const result = summary('routine', [{ complete: false, status: 'unknown', assetId: 1 }], context(), 'completed')
  assert.equal(result.execution_status, 'completed')
  assert.equal(result.status, 'incomplete')
  assert.equal(result.complete, false)
  const text = renderInspectionChatMarkdown(result)
  assert.match(text, /执行状态：completed（已完成）/)
  assert.match(text, /整体结论：incomplete（检查不完整）/)
})

test('缺少执行元数据时诚实unknown，不硬编码completed', () => {
  const result = summary('routine', [], context())
  assert.equal(result.execution_status, 'unknown')
  const text = renderInspectionChatMarkdown(result)
  assert.match(text, /unknown（未知）/)
  assert.doesNotMatch(text, /执行状态：completed（已完成）/)
})

test('明确未采集的 SOC 状态完成，缺失或非法的状态字段仍不完整', () => {
  const item = classifyStatus({ online: 'unknown' })
  const result = summary('status', [item], context())
  assert.equal(result.status, 'completed')
  assert.equal(result.complete, true)
  assert.deepEqual(result.counts, { normal: 0, abnormal: 0, unknown: 1, not_applicable: 0, failed: 0 })
  assert.equal(result.items[0].message, 'SOC未采集到状态数据')
  assert.equal(result.items[0].reasonCode, 'SOC_STATUS_NOT_COLLECTED')
  assert.equal(result.items[0].status, 'unknown')
  assert.equal(result.items[0].complete, true)
  assert.equal(item.reasonCode, undefined, '汇总不修改原子结果')
  for (const asset of [{}, { online: 'invalid' }]) {
    assert.equal(summary('status', [classifyStatus(asset)], context()).status, 'incomplete')
  }
})

test('未绑定模板、未采集基线和无匹配检查对各自保留业务终态', () => {
  for (const [kind, status, reasonCode] of [
    ['baseline', 'unknown', 'NO_TEMPLATE'],
    ['baseline', 'unknown', 'NO_DATA'],
    ['baseline', 'not_applicable', 'NO_APPLICABLE_ITEM'],
    ['reachability', 'unknown', 'NO_MATCHING_PAIRS'],
    ['reachability', 'not_applicable', 'NO_MATCHING_PAIRS'],
  ]) {
    const result = summary(kind, [{ status, reasonCode }], context())
    assert.equal(result.status, 'completed')
    assert.equal(result.complete, true)
    assert.equal(result.counts.normal, 0)
    assert.equal(result.counts[status], 1)
    assert.deepEqual(result.items[0], { status, reasonCode, complete: true })
  }
})

test('检查缺证据、失败、未执行或显式未完成时保留不完整', () => {
  for (const item of [{ status: 'failed', complete: true }, { status: 'unknown', complete: true },
    { status: 'not_executed' }, { status: 'normal', complete: false }]) {
    assert.equal(summary('status', [item], context()).complete, false)
  }
  assert.equal(summary('status', [], context()).status, 'incomplete')
})

test('组合完成性核对当前条目和嵌套子检查', () => {
  const completed = { kind: 'reachability', status: 'completed', items: [{ status: 'not_applicable', reasonCode: 'NO_MATCHING_PAIRS' }] }
  const incomplete = { ...completed, items: [{ status: 'unknown' }] }
  assert.equal(checkComplete(completed), true)
  assert.equal(checkComplete(incomplete), false)
  assert.equal(checkComplete({ kind: 'routine', status: 'completed', checks: { reachability: incomplete } }), false)
})

const layers = [
  ...['core', 'aggregation', 'access', 'unclassified'].map((code, index) => ({ id: index + 1, code, category: 'network_tier', type: 'built_in' })),
  { id: 328, code: 'dept_100', category: 'dept', type: 'custom' },
]
const selector = networkTier => ({ scope: 'ASSETS', networkTiers: [networkTier] })
const rules = [
  { id: 1, enabled: true, builtIn: true, ruleType: 'FORBIDDEN', sourceSelector: selector('dmz'), destSelector: selector('core'), selectorIssues: [{ side: 'source', code: 'dmz', reason: 'LAYER_NOT_FOUND' }] },
  { id: 2, enabled: true, builtIn: true, ruleType: 'FORBIDDEN', sourceSelector: selector('access'), destSelector: selector('core') },
  { id: 3, enabled: true, builtIn: true, ruleType: 'FORBIDDEN', sourceSelector: selector('dmz'), destSelector: { scope: 'ASSETS', assetTypes: ['database'] }, selectorIssues: [{ side: 'source', code: 'dmz', reason: 'LAYER_NOT_FOUND' }] },
]

test('layerId仅通过冻结network_tier code匹配，不匹配部门或猜中文、不继承宿主', () => {
  assert.equal(matches({ layerId: 3, networkTier: null }, selector('access'), layers), true)
  assert.equal(matches({ layerId: 328 }, selector('dept_100'), layers), false)
  assert.equal(matches({ layerId: 4, hostname: '接入层' }, selector('access'), layers), false)
  assert.equal(matches({ hostAssetId: 9106 }, selector('core'), layers), false)
  assert.equal(matches({ networkTier: 'access' }, selector('access'), layers), true)
  assert.equal(matches({ layerId: 4 }, selector('dmz'), layers), false)
  assert.throws(() => matches({ layerId: 3 }, selector('access')), /目录未成功冻结/)
  for (const rule of rules) assert.doesNotThrow(() => applicableRule(rule))
})
