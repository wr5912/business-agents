import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import test from 'node:test'
import { instanceFallbackMode, instanceProbeMode, instanceProbeNeeded, instanceProbeSummary, observeInstanceEndpoint } from '../dsh/managed/fault-endpoint-probe.mjs'

test('only a direct request for the original endpoint authorizes the runtime check', () => {
  assert.equal(instanceProbeMode('按刚才的连接做实例侧 TCP 探测。'), 'tcp')
  assert.equal(instanceProbeMode('对刚才排故的目标做实例侧 Ping 探测'), 'icmp')
  for (const text of ['实例侧 TCP 探测可以查什么', '不要做实例侧 TCP 探测', '按刚才的连接做实例侧 TCP 探测 192.0.2.4:8080']) {
    assert.equal(instanceProbeMode(text), undefined)
  }
})

test('same-turn fallback requires explicit authorization and a gap in the original evidence', () => {
  const suffix = '；如 SOC 无记录，允许从实例侧做单端口 TCP 探测。'
  assert.equal(instanceFallbackMode('排查实际连接' + suffix), 'tcp')
  assert.equal(instanceFallbackMode('只读排查实际连接' + suffix), undefined)
  const detail = status_detail => ({ run_id: 'r', items: [{ run_id: 'r', check: 'portEvidence', execution_status: 'completed', status_detail }] })
  assert.equal(instanceProbeNeeded(detail('NO_RECORD'), 'tcp'), true)
  assert.equal(instanceProbeNeeded(detail('OPEN'), 'tcp'), false)
})

test('actual socket result retains the instance observation point and the recorded SOC gap', async t => {
  const server = createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const port = server.address().port
  const result = await observeInstanceEndpoint({ mode: 'tcp', target: '127.0.0.1', port })
  assert.equal(result.outcome, 'connected')
  assert.equal(result.observer.address, '127.0.0.1')
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result, 'DSH requires a lossless JSON tool receipt')
  const text = instanceProbeSummary({ ...result, target: '192.0.2.44' }, { run_id: 'run-demo', kind: 'business-access',
    input: { source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port },
    items: [{ run_id: 'run-demo', check: 'portEvidence', execution_status: 'completed', status_detail: 'NO_RECORD' }],
  })
  assert.match(text, /SOC 查询阶段.*NO_RECORD/u)
  assert.match(text, /实例侧对照阶段.*TCP 建连成功/u)
  assert.match(text, /原客户端的建连状态仍未由本次对照验证/u)
  assert.doesNotMatch(text, /服务正常|目标端口正在监听/u)
})

test('instance ICMP result omits fields that were not observed', async () => {
  const result = await observeInstanceEndpoint({ mode: 'icmp', target: '127.0.0.1' })
  assert.equal('port' in result, false)
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result, 'DSH requires a lossless JSON tool receipt')
})
