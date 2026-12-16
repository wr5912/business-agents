import test from 'node:test'
import assert from 'node:assert/strict'
import { createFaultLogReader, reviewLiveAccess } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-live-review.mjs'

const sourceIp = '192.0.2.17', targetIp = '192.0.2.21', port = 443, sourcePort = 41180
const end = Date.parse('2026-11-30T08:00:01.000Z')
const start = end - 1000
const detail = { input: { source: { ip: sourceIp }, target: { ip: targetIp }, port, protocol: 'tcp' } }
const direct = { check: 'source-access', observation: {
  provider: 'SOC 源端 TCP 探测', device_ip: sourceIp, target_ip: targetIp, target_port: port, protocol: 'tcp',
  outcome: 'refused', source_port: sourcePort, started_at: new Date(start).toISOString(),
  observed_at: new Date(end).toISOString(), receipt_id: 'tcp-test', execution_id: 'execution-test',
} }
const instance = { check: 'instance-tcp', observation: {
  target: targetIp, port, mode: 'tcp', outcome: 'refused', startedAt: new Date(start).toISOString(),
  observedAt: new Date(end).toISOString(), observer: { address: '192.0.2.228', nodeIp: '192.0.2.88', sourcePort },
} }
const log = { id: 'log-1', index: 'ocsf-opnsense-test', observerIp: '192.0.2.99', direction: 'FORWARD',
  srcIp: sourceIp, srcPort: sourcePort, dstIp: targetIp, dstPort: port, protocol: 'TCP',
  action: 'block', ruleId: 'rule-42', eventTimeMs: start + 500 }

function provider({ rows = [log], change, calls = [] } = {}) {
  return async (operation, args) => {
    calls.push([operation, args])
    if (operation === 'get_graph_path_evidence') {
      return { code: 0, data: { sourceIp: args.srcIp, targetIp: args.dstIp, port, protocol: 'TCP', probeWindowRequested: true,
        trafficEvidence: { status: 'AVAILABLE', scope: 'OPNSENSE_DECISIONS',
          windowStartMs: args.probeStartMs, windowEndMs: args.probeEndMs, unassigned: rows, hops: [], truncated: false,
        } } }
    }
    const { index, id } = args
    const event = { index, id, found: true, source: { time: log.eventTimeMs, ocsf: {
      time: log.eventTimeMs, device: { ip: log.observerIp },
      src_endpoint: { ip: log.srcIp, port: log.srcPort }, dst_endpoint: { ip: log.dstIp, port: log.dstPort },
      connection_info: { protocol_name: 'TCP' }, firewall_rule: { uid: log.ruleId }, unmapped: { opnsense: { action: 'block' } },
    } } }
    change?.(event)
    return { code: 200, data: event }
  }
}

test('同一次原客户端失败和确切拒绝原文才能确认规则', async () => {
  const calls = []
  const result = await reviewLiveAccess(detail, [direct, instance], provider({ calls,
    change: event => { event.source.api_token = 'fixture-sensitive' },
  }))
  assert.equal(result.state, 'confirmed')
  assert.equal(result.event.rule, 'rule-42')
  assert.equal(result.event.observer, '192.0.2.99')
  assert.equal(result.rawReceipt.ocsf.firewall_rule.uid, 'rule-42')
  assert.doesNotMatch(JSON.stringify(result.rawReceipt), /fixture-sensitive/u)
  assert.deepEqual(calls.map(([operation]) => operation), ['get_graph_path_evidence', 'get_event_by_id'])
  assert.equal(calls[0][1].srcIp, sourceIp)
  assert.equal(calls[0][1].probeStartMs, start)
  assert.equal(calls[0][1].probeEndMs, end + 1)
})

test('端口不同、原文改写、过期记录和冲突日志均不能定因', async () => {
  for (const scenario of [
    { rows: [{ ...log, srcPort: sourcePort + 1 }] },
    { rows: [{ ...log, eventTimeMs: start - 1 }] },
    { rows: [log, { ...log, action: 'pass' }] },
    { rows: [log, { ...log, id: 'allow', action: 'pass' }] },
    { change: event => { event.source.ocsf.firewall_rule.uid = 'different' } },
  ]) assert.notEqual((await reviewLiveAccess(detail, [direct], provider(scenario))).state, 'confirmed')
})

test('只用旁路、原端建连成功或没有原端源端口时，不冒认原连接被阻断', async () => {
  const calls = []
  const aux = await reviewLiveAccess(detail, [instance], provider({ calls }))
  assert.notEqual(aux.state, 'confirmed')
  assert.equal(calls[0][1].srcIp, instance.observation.observer.address)
  assert.notEqual(calls[0][1].srcIp, instance.observation.observer.nodeIp)
  for (const patch of [{ source_port: undefined }, { outcome: 'connected' }, { outcome: 'no-route' }]) {
    const incomplete = { ...direct, observation: { ...direct.observation, ...patch } }
    assert.notEqual((await reviewLiveAccess(detail, [incomplete], provider()))?.state, 'confirmed')
  }
})

test('读失败保留原因，成功无记录和能力未覆盖各自显示', async () => {
  assert.equal((await reviewLiveAccess(detail, [direct], provider({ rows: [] }))).state, 'no_match')
  const failed = await reviewLiveAccess(detail, [direct], async () => ({ code: 503, msg: '设备日志超时 token=secret' }))
  assert.equal(failed.state, 'failed')
  assert.match(failed.reason, /设备日志超时/)
  assert.doesNotMatch(failed.reason, /secret/)
  assert.equal((await reviewLiveAccess(detail, [direct], async () => ({ code: 0, data: {} }))).state, 'unverified')
  assert.equal(await reviewLiveAccess(detail, [], async () => assert.fail('无实测不调用')), undefined)
})

test('原生远端 V2 分组使用目录摘要派发，拒绝本地登记不匹配的目录', async () => {
  const operation = 'get_graph_path_evidence', digest = 'a'.repeat(64)
  const targetKey = 'io.deepseek.dsh/mcp-group-target'
  const exec = { signal: new AbortController().signal }
  const calls = []
  const manager = {
    currentGroup: () => undefined,
    listGroupTools: async () => ({ _meta: { [targetKey]: { version: 2, digest } },
      tools: [{ name: operation, inputSchema: { type: 'object', properties: { srcIp: { type: 'string' } } },
        _meta: { 'io.deepseek.dsh/mcp-group-tool': { kind: 'tool', serverId: 'ai-soc-graph', sourceName: operation } } }] }),
    callGroupTool: async (...args) => { calls.push(args); return { structuredContent: { code: 200, data: [] } } },
  }
  assert.deepEqual(await createFaultLogReader(manager, exec, () => {})(operation, { srcIp: sourceIp }), { code: 200, data: [] })
  assert.deepEqual(calls[0][4], { [targetKey]: { version: 2, digest } })
  manager.currentGroup = () => ({ targetDigest: 'b'.repeat(64) })
  await assert.rejects(createFaultLogReader(manager, exec, () => {})(operation, { srcIp: sourceIp }), /来源目录无法核对/)
  assert.equal(calls.length, 1)
})
