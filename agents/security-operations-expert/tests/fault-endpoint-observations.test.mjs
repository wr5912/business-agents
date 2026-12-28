import assert from 'node:assert/strict'
import test from 'node:test'
import { socEndpointObservations, accessOutcome } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-endpoint-observations.mjs'

const run_id = 'run-receipt-fixture'
const source = { ip: '192.0.2.10', assetId: 10 }
const target = { ip: '192.0.2.20', assetId: 20 }
const observed_at = '2026-11-30T12:12:12Z'
const checked = Date.parse(observed_at)
const port = 36000
const pair = `pair:${source.ip}->${target.ip}`
const access = outcome => ({ check: 'source-access', tool: 'endpoint-observation', observation: { device_ip: source.ip, observed_at, outcome } })
const atom = (predicate, value, object_id = pair) => ({ predicate, value, object_id, observed_at, applicability: 'applicable',
  result: 'observed', provenance_verified: true, source_id: 'registered', receipt_id: 'receipt' })
const item = (check, object, atoms) => ({
  check, execution_status: 'completed', run_id, ...object, atoms, raw_receipt_refs: [{ run_id, receipt_id: 'receipt' }],
})
const portItem = (...atoms) => item('portEvidence', { evidence: { ip: target.ip, port, protocol: 'tcp', status: 'OBSERVED' } }, atoms)
const sourceItem = state => item('source-soc-state', { ip: source.ip, assetId: source.assetId }, [
  atom('source-interface-state', state, `asset:${source.assetId}`),
])
const targetItem = state => item('target-soc-state', { ip: target.ip, assetId: target.assetId }, [
  atom('target-interface-state', state, `asset:${target.assetId}`),
])
const detail = items => ({ run_id, kind: 'business-access', input: { source, target, protocol: 'tcp', port }, items,
  endpoint_identities: { source: { status: 'resolved', selected: source }, target: { status: 'resolved', selected: target } } })
const validate = items => socEndpointObservations(detail(items), checked - 500, checked + 500)

test('四种排查结果基于原客户端实测及同次 SOC 设备或端口事实', () => {
  assert.equal(accessOutcome([access('connected')]).code, 'TCP_NOT_REPRODUCED')
  const listening = portItem(atom('listener-state', 'listening'))
  assert.equal(accessOutcome([access('no-route'), ...validate([sourceItem('down'), listening])]).code, 'SOURCE_ACCESS_DOWN')
  assert.equal(accessOutcome([access('timeout'), ...validate([sourceItem('up'), targetItem('down')])]).code, 'TARGET_ACCESS_DOWN')
  const stopped = portItem(atom('listener-state', 'not-listening'), atom('service-state', 'stopped'))
  assert.equal(accessOutcome([access('refused'), ...validate([stopped])]).code, 'SERVICE_STOPPED')
})

test('无记录、错端口、过期、无回执或相互矛盾的证据不能升级结论', () => {
  const stopped = portItem(atom('listener-state', 'not-listening'), atom('service-state', 'stopped'))
  assert.deepEqual(validate([{ ...stopped, evidence: { ...stopped.evidence, port: 80 } }]), [])
  assert.deepEqual(validate([{ ...stopped, evidence: { ...stopped.evidence, status: 'NO_RECORD' } }]), [])
  assert.deepEqual(validate([{ ...stopped, raw_receipt_refs: [] }]), [])
  assert.deepEqual(socEndpointObservations(detail([stopped]), checked + 60_000, checked + 61_000), [])
  assert.equal(accessOutcome([access('refused'), ...validate([stopped, portItem(atom('listener-state', 'listening'))])]).code, 'ORIGINAL_TCP_FAILED')
  assert.equal(accessOutcome([access('connected'), ...validate([stopped])]), undefined)
  assert.equal(accessOutcome(validate([stopped])), undefined)
  assert.equal(accessOutcome([access('refused'), ...validate([portItem(atom('listener-state', 'not-listening'))])]).code, 'PORT_NOT_LISTENING')
})

test('旁路可通时首要结论保留原客户端的实际失败', () => {
  const outcome = accessOutcome([access('timeout'), { check: 'instance-tcp', observation: { outcome: 'connected' } }])
  assert.equal(outcome.code, 'ORIGINAL_TCP_FAILED')
  assert.match(outcome.title, /原客户端连接超时，旁路可建连/u)
  assert.doesNotMatch(outcome.title, /根因已确认|未复现/u)
})
