import assert from 'node:assert/strict'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { planAccessChecks, runAccessChecks } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-field-verification.mjs'
import * as fieldVerification from '../dsh-home/profiles/web/harness-bundle/plugins/fault-field-verification.mjs'
import { instanceFallbackMode, instanceProbeInput, instanceProbeMode, instanceProbeNeeded, instanceProbeSummary, observeDatagramIcmp, observeInstanceEndpoint, observeInstanceListener, readProbeNodeIp } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-endpoint-probe.mjs'

test('only matching automatic URLs from the managed deployment can supply the node address', async t => {
  const assetRoot = await mkdtemp(join(tmpdir(), 'secops-node-'))
  t.after(() => rm(assetRoot, { recursive: true, force: true }))
  const config = join(assetRoot, 'config')
  await mkdir(config)
  const binding = { agentId: 'security-operations-expert', runtimeGeneration: 'test-generation' }
  const gateway = { publicOriginMode: 'auto', managementUrlMode: 'auto',
    publicOrigin: 'http://192.0.2.80:53106', managementUrl: 'http://192.0.2.80:18121/hep/' }
  const save = overrides => writeFile(join(config, 'business-access.json'), JSON.stringify({ gateway: { ...gateway, ...overrides } }))
  assert.equal(await readProbeNodeIp(binding, assetRoot), undefined)
  await save({})
  assert.equal(await readProbeNodeIp(binding, assetRoot), '192.0.2.80')
  assert.equal(await readProbeNodeIp(undefined, assetRoot), undefined)
  for (const overrides of [{ managementUrlMode: 'explicit' }, { publicOriginMode: 'explicit' },
    { managementUrl: 'http://192.0.2.81:18121/hep/' },
    { publicOrigin: 'http://127.0.0.1:53106', managementUrl: 'http://127.0.0.1:18121/hep/' }]) {
    await save(overrides)
    assert.equal(await readProbeNodeIp(binding, assetRoot), undefined)
  }
})

test('plans each endpoint gap and the distinct service checks without depending on the wording of the request', () => {
  const input = { source: { ip: '172.16.138.197' }, target: { ip: '172.16.138.210' }, protocol: 'tcp', port: 36000 }
  const detail = { kind: 'business-access', run_id: 'run-a', input, items: [{ run_id: 'run-a', check: 'source-soc-state', online: 'online', execution_status: 'completed' }] }
  assert.deepEqual(planAccessChecks(detail, '请帮忙查一下这条业务连接为啥连不上').map(x => x.check), ['source-reachability', 'target-reachability', 'instance-tcp', 'target-listener'])
  assert.deepEqual(planAccessChecks({ ...detail, items: [] }, '排查这条连接').map(x => x.check), ['source-reachability', 'target-reachability', 'instance-tcp', 'target-listener'])
  assert.deepEqual(planAccessChecks(detail, '排查 172.16.138.212 的 TCP/36000'), [])
  assert.deepEqual(planAccessChecks(detail, '排查 172.16.138.210 的 TCP/36001'), [])
  assert.deepEqual(planAccessChecks(detail, '只读查历史，别主动探测'), [])
  assert.deepEqual(planAccessChecks(detail, '只读排查这条连接').map(x => x.check), ['source-reachability', 'target-reachability', 'instance-tcp', 'target-listener'])
  assert.deepEqual(planAccessChecks(detail, '排查这条连接，不主动探测').map(x => x.check), ['target-listener'])
  assert.deepEqual(planAccessChecks(detail, '只查已有记录，不发起新的采集'), [])
  assert.deepEqual(planAccessChecks(detail, '排查这条连接，只查记录'), [])
  assert.deepEqual(planAccessChecks(detail, '排查这条连接是否被策略禁止访问').map(x => x.check), ['source-reachability', 'target-reachability', 'instance-tcp', 'target-listener'])
  assert.deepEqual(planAccessChecks({ ...detail, scope: { time: { query_window: {} } } }, '排查这条连接'), [])
  const request = '只读排查 172.16.138.197 访问 172.16.138.210 的 TCP/36000 为什么不通。'
  const recent = { ...detail, scope: { time: { initial_log_window: { from: '2026-11-30T07:20:00Z', to: '2026-11-30T07:30:00Z' } } } }
  const warning = { reason: 'SOC 图谱查询 HTTP 403' }
  assert.deepEqual(planAccessChecks({ ...recent, gaps: [warning], diagnostic_loop: { denied_sources: ['ai-soc-graph'] } }, request).map(x => x.check),
    ['source-reachability', 'target-reachability', 'instance-tcp', 'target-listener'])
  assert.deepEqual(planAccessChecks({ ...recent, gaps: [warning], diagnostic_loop: { blocker: { kind: 'soc-authentication' } } }, request), [])
  assert.deepEqual(planAccessChecks({ ...recent, gaps: [warning] }, request), [])
})

test('only a direct request for the original endpoint authorizes the runtime check', () => {
  assert.equal(instanceProbeMode('按刚才的连接做实例侧 TCP 探测。'), 'tcp')
  assert.equal(instanceProbeMode('对刚才排故的目标做实例侧 Ping 探测'), 'icmp')
  for (const text of ['实例侧 TCP 探测可以查什么', '不要做实例侧 TCP 探测', '按刚才的连接做实例侧 TCP 探测 192.0.2.4:8080']) {
    assert.equal(instanceProbeMode(text), undefined)
  }
})

test('离线诊断仅为授权的单一设备地址补查当前 ICMP 可达性', () => {
  const plan = fieldVerification.planDeviceOfflineChecks
  const ip = '192.0.2.20'
  const request = `帮我排查 ${ip} 为什么不在线`
  const asset = { ip, assetId: 7 }
  const input = { asset: { ip } }
  const observedAt = '2026-12-01T08:00:00+08:00'
  const state = { run_id: 'run-offline', check: 'soc-state', assetId: 7,
    execution_status: 'completed', observed_at: observedAt }
  const detail = { kind: 'device-offline', run_id: 'run-offline', input,
    scope: { asset, time: { observation_requested_at: observedAt } } }
  const planWith = (status, query = request, expected = input) => plan({ ...detail, items: status }, query, expected)
  const expectedCheck = [{ check: 'device-reachability', tool: 'instance-icmp', target: ip }]
  const selected = checks => checks.map(({ reason, ...check }) => check)
  for (const facts of [[], [{ ...state, reported_state: 'OFFLINE' }], [{ ...state, reported_state: 'UNKNOWN' }],
    [{ ...state, reported_state: 'ONLINE', observed_at: '昨天' }],
    [{ ...state, reported_state: 'ONLINE', observed_at: '2026-11-30T09:00:00+08:00' }],
    [{ ...state, reported_state: 'ONLINE', stateEvidence: { signals: [
      { validity: 'VALID', observedAt, supportsOnline: false },
    ] } }],
    [{ ...state, reported_state: 'ONLINE' }, { ...state, reported_state: 'OFFLINE' }]]) {
    assert.deepEqual(selected(planWith(facts)), expectedCheck)
  }
  assert.deepEqual(planWith([{ ...state, reported_state: 'ONLINE' }]), [])
  for (const restriction of ['只看已有的 SOC 记录', '不要主动发起任何探测', '仅限查看记录', '只查记录', '先不要 Ping', '禁止 ICMP']) {
    assert.deepEqual(planWith([], `${request}，${restriction}`), [], restriction)
  }
  assert.deepEqual(planWith([], request, { asset: { ip: '192.0.2.57' } }), [])
  assert.deepEqual(planWith([], request.replace(ip, '192.0.2.57')), [])
  assert.deepEqual(planWith([], request.replace(ip, `::ffff:${ip}`)), [])
  assert.deepEqual(planWith([{ ...state, execution_status: 'failed', request_attempts: [{ http_status: 403 }] }]), [])
  assert.deepEqual(plan({ ...detail, input: { ...input, from: observedAt } }, request, input), [])
  const resolve = { run_id: detail.run_id, check: 'resolve', execution_status: 'completed',
    ready: false, exact_matches: { asset: 0, observer: 0 } }
  const addressOnly = { ...detail, scope: {}, items: [resolve] }
  assert.deepEqual(selected(plan(addressOnly, request, input)), expectedCheck)
  assert.deepEqual(plan(addressOnly, '排查防火墙为什么离线', input), [])
  assert.deepEqual(plan({ ...addressOnly, items: [{ ...resolve, exact_matches: { asset: 2, observer: 0 } }] }, request, input), [])
})

test('常用续查问法由原运行接续，既有记录查询不变成复测', () => {
  const { faultContinuationIntent, planFaultSupplement } = fieldVerification
  assert.equal(faultContinuationIntent('还是不通，请复测。'), 'retest')
  assert.equal(faultContinuationIntent('36000 就是服务端口，请继续排故'), 'continue')
  assert.equal(faultContinuationIntent('继续核对这条连接的策略'), 'policy')
  assert.equal(faultContinuationIntent('再查一下目标监听'), 'listener')
  assert.equal(faultContinuationIntent('不要复测'), undefined)
  assert.equal(faultContinuationIntent('复测 192.0.2.99 的 TCP/443'), undefined)
  const detail = { kind: 'business-access', run_id: 'run-1', input: { source: { ip: '192.0.2.10' }, target: { ip: '192.0.2.20' }, protocol: 'tcp', port: 36000 } }
  assert.deepEqual(planFaultSupplement(detail, 'retest', '复测', '只查记录'), [])
  assert.deepEqual(planFaultSupplement(detail, 'retest', '复测', '排查这条连接').map(row => row.check),
    ['source-reachability', 'target-reachability', 'instance-tcp', 'target-listener'])
  assert.deepEqual(planFaultSupplement(detail, 'listener', '再查一下目标监听', '排查这条连接').map(row => row.check), ['target-listener'])
  assert.deepEqual(planFaultSupplement(detail, 'listener', '再查一下目标监听', '只查记录'), [])
  const offline = { kind: 'device-offline', input: { asset: { ip: '192.0.2.20' } }, scope: { asset: { ip: '192.0.2.20', assetId: 7 } } }
  assert.deepEqual(planFaultSupplement(offline, 'retest', '复测', '排查是否离线').map(row => row.target), ['192.0.2.20'])
  assert.deepEqual(planFaultSupplement({ ...offline, scope: { asset: { ip: '192.0.2.21', assetId: 7 } } }, 'retest', '复测', '排查是否离线'), [])
  const unresolved = { ...offline, run_id: 'run-device', scope: {}, items: [{ run_id: 'run-device', check: 'resolve',
    execution_status: 'completed', ready: false, exact_matches: { asset: 0, observer: 0 } }] }
  assert.deepEqual(planFaultSupplement(unresolved, 'retest', '复测', '排查 192.0.2.20 是否离线').map(row => row.target), ['192.0.2.20'])
  assert.deepEqual(planFaultSupplement(unresolved, 'retest', '复测', '排查是否离线'), [])
  for (const exact_matches of [{ asset: 2, observer: 0 }, { asset: 0, observer: 2 }]) {
    assert.deepEqual(planFaultSupplement({ ...unresolved, items: [{ ...unresolved.items[0], exact_matches }] }, 'retest', '复测',
      '排查 192.0.2.20 是否离线'), [])
  }
})

test('补查只比较同一观察点，拒绝建连时保留未读监听的证据缺口', () => {
  const tcp = (outcome, nodeIp) => ({ check: 'instance-tcp', tool: 'instance-tcp', observation: {
    target: '192.0.2.20', port: 36000, outcome, observer: { nodeIp }, observedAt: '2026-11-30T09:00:00Z',
  } })
  const before = [tcp('connected', '192.0.2.30')]
  const after = [tcp('refused', '192.0.2.30'), { check: 'target-listener', tool: 'local-listener', observation: {
    target_ip: '192.0.2.20', target_port: 36000, state: 'target_unavailable',
  } }]
  const summary = fieldVerification.faultSupplementSummary(after, before)
  assert.match(summary, /上次建连成功，本次连接被拒绝/u)
  assert.match(summary, /缺少目标机采集入口，本次未读取监听/u)
  assert.doesNotMatch(summary, /当前未监听|已确认服务停止/u)
  assert.doesNotMatch(fieldVerification.faultSupplementSummary(after, [tcp('connected', '192.0.2.40')]), /上次建连成功/u)
})

test('地址和端口补查按故障方向给出下一步', () => {
  const nodeIp = '192.0.2.30'
  const address = (side, target, outcome) => ({ check: `${side}-reachability`, tool: 'instance-icmp',
    observation: { target, outcome, observer: { nodeIp } } })
  const connection = outcome => ({ check: 'instance-tcp', tool: 'instance-tcp',
    observation: { target: '192.0.2.20', port: 443, outcome, observer: { nodeIp } } })
  const destination = fieldVerification.faultSupplementSummary([
    address('source', '192.0.2.10', 'reply'), address('target', '192.0.2.20', 'no_reply'), connection('timeout'),
  ])
  assert.match(destination, /优先核对目标设备和接入链路/u)
  assert.doesNotMatch(destination, /优先核实目标端口的监听|已确认离线/u)
  const origin = fieldVerification.faultSupplementSummary([
    address('source', '192.0.2.10', 'no_reply'), address('target', '192.0.2.20', 'reply'), connection('connected'),
  ])
  assert.match(origin, /优先核对原客户端的网络接入和出站路径/u)
  assert.doesNotMatch(origin, /已确认离线|已确认.*策略/u)
})

test('same-turn fallback requires explicit authorization and a gap in the original evidence', () => {
  const suffix = '；如 SOC 无记录，允许从实例侧做单端口 TCP 探测。'
  assert.equal(instanceFallbackMode('排查实际连接' + suffix), 'tcp')
  assert.equal(instanceFallbackMode('只读排查实际连接' + suffix), undefined)
  const detail = status_detail => ({ run_id: 'r', items: [{ run_id: 'r', check: 'portEvidence', execution_status: 'completed', status_detail }] })
  assert.equal(instanceProbeNeeded(detail('NO_RECORD'), 'tcp'), true)
  assert.equal(instanceProbeNeeded(detail('OPEN'), 'tcp'), false)
})

test('a complete current TCP incident can use address-only comparison after an exact SOC miss', () => {
  const prompt = '排查172.16.138.197为什么不能访问172.16.138.210的TCP/36000服务'
  const detail = { kind: 'business-access', run_id: 'run-original',
    input: { source: { ip: '172.16.138.197' }, target: { ip: '172.16.138.210' }, protocol: 'tcp', port: 36000 },
    endpoint_identities: { target: { status: 'not_found', requested: { ip: '172.16.138.210' } } } }
  assert.equal(instanceFallbackMode(prompt, detail), 'tcp')
  assert.equal(instanceProbeNeeded(detail, 'tcp'), true)
  assert.deepEqual(instanceProbeInput(detail, 'tcp'), { mode: 'tcp', target: '172.16.138.210', port: 36000 })
  assert.equal(instanceFallbackMode(prompt + '，不要探测', detail), undefined)
  assert.equal(instanceFallbackMode(prompt, { ...detail, input: { ...detail.input, port: 36001 } }), undefined)
  assert.equal(instanceFallbackMode(prompt, { ...detail, scope: { time: { query_window: {} } } }), undefined)
  const target = { ...detail.endpoint_identities.target, status: 'failed' }
  assert.equal(instanceProbeNeeded({ ...detail, endpoint_identities: { target } }, 'tcp'), false)
  assert.throws(() => instanceProbeInput({ ...detail, endpoint_identities: { target: { ...target, status: 'ambiguous' } } }, 'tcp'))
})

test('the actual listener tool reports TCP bindings only for a local target', async t => {
  const server = createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const port = server.address().port
  const here = await observeInstanceListener({ target: '127.0.0.1', port })
  assert.equal(here.state, 'listening', JSON.stringify(here))
  assert.deepEqual(here.bindings, ['127.0.0.1'])
  const remote = await observeInstanceListener({ target: '192.0.2.233', port })
  assert.equal(remote.state, 'target_unavailable')
  assert.equal('bindings' in remote, false)
  const [broken, captured] = await runAccessChecks([
    { check: 'instance-tcp', tool: 'instance-tcp', reason: 'test', target: 'invalid-target', port },
    { check: 'target-listener', tool: 'local-listener', reason: 'test', target: '127.0.0.1', port },
  ])
  assert.equal(broken.observation.outcome, 'execution_failed')
  assert.equal(captured.observation.state, 'listening')
})

test('a controlled loopback service changes from listening to refused and recovers', async t => {
  const target = '127.0.0.1'
  const server = createServer()
  t.after(() => { if (server.listening) server.close() })
  const listen = port => new Promise(resolve => server.listen(port, target, resolve))
  await listen(0)
  const port = server.address().port
  const connect = () => observeInstanceEndpoint({ mode: 'tcp', target, port })
  const listener = () => observeInstanceListener({ target, port })
  assert.equal((await connect()).outcome, 'connected')
  assert.equal((await listener()).state, 'listening')
  await new Promise(resolve => server.close(resolve))
  assert.equal((await connect()).outcome, 'refused')
  assert.equal((await listener()).state, 'no_listener')
  await listen(port)
  assert.equal((await connect()).outcome, 'connected')
  assert.equal((await listener()).state, 'listening')
})

test('actual socket result retains the instance observation point and the recorded SOC gap', async t => {
  const server = createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const port = server.address().port
  const result = await observeInstanceEndpoint({ mode: 'tcp', target: '127.0.0.1', port, nodeIp: '192.0.2.80' })
  assert.equal(result.outcome, 'connected')
  assert.equal(result.observer.address, '127.0.0.1')
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result, 'DSH requires a lossless JSON tool receipt')
  assert.equal(result.observer.nodeIp, '192.0.2.80')
  const text = instanceProbeSummary({ ...result, target: '192.0.2.44' }, { run_id: 'run-demo', kind: 'business-access',
    input: { source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port },
    items: [{ run_id: 'run-demo', check: 'portEvidence', execution_status: 'completed', status_detail: 'NO_RECORD' }],
  }, { state: 'target_unavailable', observed_on: result.observer.hostname, observed_at: result.observedAt })
  assert.match(text, /SOC 记录.*SOC 未查到该端口的记录/u)
  assert.match(text, /主动探测.*\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} 安全运营实例（192\.0\.2\.80）测试.*TCP 建连成功/u)
  assert.doesNotMatch(text, /127\.0\.0\.1/u)
  assert.match(text, /端口可连接，业务状态待核查.*应用访问日志尚未核查.*从原客户端访问实际业务地址，核对响应是否符合预期/u)
  assert.match(text, /缺少目标主机的采集入口，未读取监听状态/u)
  assert.ok(!text.includes(result.observer.hostname))
  assert.doesNotMatch(text, /NO_RECORD|\dT\d|服务正常|目标端口正在监听/u)
})

test('instance ICMP result omits fields that were not observed', async () => {
  const result = await observeInstanceEndpoint({ mode: 'icmp', target: '127.0.0.1' })
  assert.equal('port' in result, false)
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result, 'DSH requires a lossless JSON tool receipt')
})

test('a refused TCP connection keeps the local socket address in the receipt', async () => {
  const server = createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  await new Promise(resolve => server.close(resolve))
  const result = await observeInstanceEndpoint({ mode: 'tcp', target: '127.0.0.1', port })
  assert.equal(result.outcome, 'refused')
  assert.equal(result.observer.address, '127.0.0.1')
  assert.ok(result.observer.sourcePort > 0)
  const message = instanceProbeSummary(result, {})
  assert.match(message, /本次测试 127\.0\.0\.1:/u)
  assert.doesNotMatch(message, /安全运营实例/u)
})

test('Linux ICMP datagram fallback receives an actual reply without the ping executable', async () => {
  const result = await observeDatagramIcmp('127.0.0.1')
  assert.deepEqual(result, { outcome: 'reply', mechanism: 'icmp-datagram', address: '127.0.0.1' })
})
