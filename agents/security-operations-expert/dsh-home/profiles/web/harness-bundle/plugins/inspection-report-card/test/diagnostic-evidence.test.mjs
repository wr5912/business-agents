import test from 'node:test'
import assert from 'node:assert/strict'
import { businessAccessCandidateRules, candidateStates, deviceOfflineCandidateRules, diagnosticTime, evaluateCandidate, normalizeDiagnosticAtoms } from '../diagnostic-evidence.mjs'

test('未知故障起点与历史窗不阻挡当前状态', () => {
  const time = diagnosticTime({})
  assert.equal(time.fault_started_at, null)
  assert.equal(time.query_window, null)
  assert.match(time.observation_requested_at, /Z$/)
  assert.throws(() => diagnosticTime({ from: '2026-11-09T10:00:00Z' }))
})
const rule = { id: 'power-off', title: '当前关机（不等于触发原因）', support: [{ predicate: 'power', value: 'off' }], confirm: [{ predicate: 'power', value: 'off' }, { predicate: 'management-bound', value: true }], refute: [{ predicate: 'power', value: 'on' }] }
const atom = (id, predicate, value, extra = {}) => ({ id, object_id: 'asset:1', predicate, value, observed_at: '2026-11-09T10:00:00Z', applicability: 'applicable', result: 'observed', provenance_verified: true, ...extra })
test('候选六态由已核原子和明确权限阻塞更新', () => {
  const off = atom('e1', 'power', 'off'), binding = atom('e2', 'management-bound', true), on = atom('e3', 'power', 'on')
  assert.equal(evaluateCandidate(rule, [], 'asset:1').status, 'unknown')
  assert.equal(evaluateCandidate(rule, [off], 'asset:1').status, 'supported')
  assert.equal(evaluateCandidate(rule, [off, binding], 'asset:1').status, 'confirmed')
  assert.equal(evaluateCandidate(rule, [on], 'asset:1').status, 'refuted')
  assert.equal(evaluateCandidate(rule, [off, on], 'asset:1').status, 'conflict')
  assert.equal(evaluateCandidate(rule, [], 'asset:1', ['explicit-403']).status, 'insufficient_capability')
})
test('失败/无数据/身份不符/时间未知不作业务反证', () => {
  for (const extra of [{ result: 'failed' }, { result: 'no_data' }, { object_id: 'asset:2' }, { observed_at: null }, { provenance_verified: false }, { applicability: 'unknown' }]) {
    assert.equal(evaluateCandidate(rule, [atom('bad', 'power', 'on', extra)], 'asset:1').status, 'unknown')
  }
})
test('无关predicate、cause、对象和窗外证据的冲突不污染当前候选', () => {
  const off = atom('off', 'power', 'off'), binding = atom('binding', 'management-bound', true)
  const irrelevant = [
    atom('route', 'route-error', true, { conflicts: ['route-other'] }), atom('route-other', 'route-error', false),
    atom('other-cause', 'power', 'on', { cause_id: 'upstream-outage', conflicts: ['off'] }),
    atom('other-object', 'power', 'on', { object_id: 'asset:2', conflicts: ['off'] }),
    atom('old', 'power', 'on', { observed_at: '2026-11-08T10:00:00Z', conflicts: ['off'] }),
  ]
  const result = evaluateCandidate(rule, [off, binding, ...irrelevant], 'asset:1', [], { window: { from: '2026-11-09T09:59:00Z', to: '2026-11-09T10:01:00Z' } })
  assert.equal(result.status, 'confirmed')
  assert.deepEqual(result.conflicts, [])
})
test('同一cause与predicate的真实冲突才影响候选；任意字符串不充当cause白名单', () => {
  const off = atom('off', 'power', 'off', { conflicts: ['on', 'unverified-conflict-label'] })
  const result = evaluateCandidate(rule, [off, atom('on', 'power', 'on')], 'asset:1')
  assert.equal(result.status, 'conflict')
  assert.deepEqual(result.conflicts, ['on'])
})
test('不同观测时间不拼接确认；显式跨度下所有判据仍须落在同一窗', () => {
  const off = atom('off', 'power', 'off'), laterBinding = atom('binding', 'management-bound', true, { observed_at: '2026-11-09T10:02:00Z' })
  const result = evaluateCandidate(rule, [off, laterBinding], 'asset:1')
  assert.equal(result.status, 'supported')
  assert.equal(result.temporal_confirmation_missing, true)
  assert.deepEqual(result.confirmation_evidence_ids, [])
  assert.equal(evaluateCandidate(rule, [off, laterBinding], 'asset:1', [], { maxEvidenceSpanMs: 120_000 }).status, 'confirmed')
  assert.equal(evaluateCandidate({ ...rule, maxEvidenceSpanMs: 119_999 }, [off, laterBinding], 'asset:1').status, 'supported')
  const three = { ...rule, confirm: [...rule.confirm, { predicate: 'third', value: true }] }
  const final = atom('third', 'third', true, { observed_at: '2026-11-09T10:04:00Z' })
  assert.equal(evaluateCandidate(three, [off, laterBinding, final], 'asset:1', [], { maxEvidenceSpanMs: 120_000 }).status, 'supported')
})
test('未满足完整confirm的局部判据不单独制造支持与反证冲突', () => {
  const onlyConfirm = { ...rule, support: [] }
  const result = evaluateCandidate(onlyConfirm, [atom('binding', 'management-bound', true), atom('on', 'power', 'on')], 'asset:1')
  assert.equal(result.status, 'refuted')
  assert.deepEqual(result.confirmation_evidence_ids, [])
})
test('时间窗与跨度合法，时间可按相同时刻而非字符串相等判断', () => {
  for (const observed_at of ['not-a-date', '2026-11-09T10:00:00']) assert.equal(evaluateCandidate(rule, [atom('bad', 'power', 'on', { observed_at })], 'asset:1').status, 'unknown')
  assert.equal(evaluateCandidate(rule, [atom('off', 'power', 'off'), atom('binding', 'management-bound', true, { observed_at: '2026-11-09T18:00:00+08:00' })], 'asset:1').status, 'confirmed')
  for (const maxEvidenceSpanMs of [-1, NaN, Infinity]) assert.throws(() => evaluateCandidate(rule, [], 'asset:1', [], { maxEvidenceSpanMs }))
  assert.throws(() => evaluateCandidate(rule, [], 'asset:1', [], { window: { from: 'bad', to: 'bad' } }))
})
test('旧的相反状态不与新的状态构成同时冲突；可从多份证据找到真正共同窗', () => {
  const off = atom('off', 'power', 'off'), binding = atom('binding', 'management-bound', true)
  assert.equal(evaluateCandidate(rule, [off, binding, atom('old-on', 'power', 'on', { observed_at: '2026-11-08T10:00:00Z' })], 'asset:1').status, 'confirmed')
  const result = evaluateCandidate(rule, [atom('old-off', 'power', 'off', { observed_at: '2026-11-08T10:00:00Z' }), binding, off], 'asset:1')
  assert.equal(result.status, 'confirmed')
  assert.deepEqual(result.confirmation_evidence_ids.sort(), ['binding', 'off'])
})

// 纯本地测试fixture，不代表任何线上工具或已取得的目录schema。
// 测试校验器实际检查下列fixture所用JSON Schema关键字；生产须注入目录配套的完整校验器。
const binding={objectId:'pair:192.0.2.1->192.0.2.2',sourceId:'master',receiptId:'receipt',ip:'192.0.2.2',port:80,protocol:'tcp'}
// 内部适配合同fixture：现场AjaxResult未声明data结构，不能作为SOC成功payload证据。
const observation=predicate=>({ip:'192.0.2.2',port:80,protocol:'tcp',sourceId:'collector',observedAt:'2026-11-10T09:00:00Z',validity:'VALID',applicability:'applicable',predicate,value:predicate==='listener-state'?'not-listening':'stopped'})
test('内部适配合同：平台关联目标到冻结pair，不要求SOC返回pair ID；复合确认走生产评估器',()=>{
 const atoms=normalizeDiagnosticAtoms({items:[observation('listener-state'),observation('service-state')]},binding)
 const rule=businessAccessCandidateRules.find(rule=>rule.id==='service-not-listening')
 assert.equal(evaluateCandidate(rule,atoms,binding.objectId).status,'confirmed')
 assert.notEqual(evaluateCandidate(rule,atoms.slice(0,1),binding.objectId).status,'confirmed')
 assert.equal(normalizeDiagnosticAtoms({items:[{...observation('listener-state'),ip:'192.0.2.3'}]},binding).length,0)
 assert.equal(normalizeDiagnosticAtoms({code:403,msg:'没有业务访问权限'},binding).length,0)
 assert.equal(normalizeDiagnosticAtoms({online:false},binding).length,0)
})

test('两条诊断合同公开各自的业务判据，共用六态', () => {
  assert.deepEqual(candidateStates, ['confirmed', 'supported', 'refuted', 'unknown', 'conflict', 'insufficient_capability'])
  const offline = deviceOfflineCandidateRules.find(rule => rule.id === 'device-offline')
  const before = atom('offline', 'soc-online', false)
  const after = atom('online', 'soc-online', true)
  assert.equal(evaluateCandidate(offline, [before], 'asset:1').status, 'supported')
  assert.equal(evaluateCandidate(offline, [after], 'asset:1').status, 'refuted')
})
