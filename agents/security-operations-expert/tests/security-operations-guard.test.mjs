import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { apply, createSecurityOperationsGuard, TOOL_ROUTES, visibleToolsForDepth } from '../dsh/managed/security-operations-guard.mjs'
import { selectTroubleshootingRun } from '../dsh/managed/security-report-source.mjs'
import { apply as applySchedule } from '../dsh/managed/threat-schedule-retirement.mjs'
import { pendingTool, pilotPrompt } from '../dsh/managed/threat-schedule-pilot.mjs'

function activeRequest(request, time) {
  const events = [{ type: 'turn/start', seq: 1 }, { type: 'user/message', seq: 2, time,
    data: { id: 'current-request', source: { kind: 'user' }, content: [{ type: 'text', text: request }] } }]
  return { session: { header: { delegationDepth: 0 }, snapshotEvents: () => events } }
}

test('威胁研判仅允许一次已确认校验失败后的同轮修正', async () => {
  const hooks = []
  apply({ tools: { guard() {} }, on: (name, hook) => { if (name === 'tools/execute') hooks.push(hook) } })
  const agent = activeRequest('研判指定事件')
  const name = 'mcp__threat-compositions__submit_threat_judgement'
  const run_id = 'run-9eed621f-e9d7-461d-8d7c-3647cacab6af'
  const failed_run_id = 'run-e66e81f0-2708-4d33-8d12-e7a30c61e122'
  const repair = { kind: 'repair_v2', failed_run_id, patch: { actions: [] } }
  const events = agent.session.snapshotEvents()
  const invoke = async (callId, status, outcome = { kind: 'fast' }) => {
    const call = { name, callId, agent, arguments: { run_id, outcome } }
    events.push({ type: 'tool/call', seq: events.length + 1,
      data: { callId, name, arguments: JSON.stringify(call.arguments) } })
    const result = await hooks.reduceRight((next, hook) => () => hook(call, next),
      () => ({ marker: 'executed' }))()
    if (status) events.push({ type: 'tool/result', seq: events.length + 1, data: { message: {
      role: 'tool', toolCallId: callId, isError: false, source: { kind: 'tool', callId },
      content: [{ type: 'text', text: JSON.stringify({ ok: true, result: {
        status, prepare_run_id: run_id, run_id: failed_run_id, repair_field: 'actions',
      } }) }],
    } } })
    return result
  }
  assert.equal((await invoke('first', 'validation_failed')).marker, 'executed')
  assert.equal((await invoke('correction', 'validation_failed', repair)).marker, 'executed')
  assert.equal((await invoke('third')).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  const newTurn = () => events.push({ type: 'turn/end', seq: events.length + 1 }, { type: 'turn/start', seq: events.length + 2 },
    { type: 'user/message', seq: events.length + 3, data: { id: 'new-request', source: { kind: 'user' } } })
  newTurn()
  assert.equal((await invoke('new-turn', 'unknown')).marker, 'executed')
  assert.equal((await invoke('uncertain-retry', undefined, repair)).isError, true)
  newTurn()
  assert.equal((await invoke('invalid-first', 'validation_failed')).marker, 'executed')
  assert.equal((await invoke('whole-resubmit')).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  newTurn()
  assert.equal((await invoke('repair-first', undefined, repair)).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  newTurn()
  const malformed = await invoke('string-outcome', undefined, '{"kind":"fast"}')
  assert.equal(malformed.error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  assert.match(malformed.error.message, /尚未启动提交编排.*停止本轮提交/u)
  assert.equal((await invoke('after-malformed')).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
})

test('威胁研判日程只接受本会话明确授权，保留普通提醒和旧任务的停用', async () => {
  const hooks = new Map(), authority = []
  const id = 'schedule-e66e81f0-2708-4d33-8d12-e7a30c61e122'
  const rrule = 'DTSTART:20261204T000000Z\nRRULE:FREQ=MINUTELY;COUNT=1'
  const agent = activeRequest(`开启自动研判\n${rrule}`)
  agent.session.id = 'session-owned'
  let enabled = false
  const task = { id, status: 'active', prompt: pilotPrompt,
    target: { kind: 'session', sessionId: agent.session.id }, updatedAt: 'revision', scheduledAt: 'next' }
  const runtime = { scheduleAdmission(sessionId, request) {
    assert.equal(sessionId, agent.session.id)
    authority.push(request.kind)
    return enabled
  } }
  const context = { on: (name, hook) => hooks.set(name, hook),
    get: name => name === 'schedule' ? { view: () => task } : runtime }
  applySchedule(context)
  const argumentsForCreate = { rrule, prompt: pilotPrompt, target: 'this_session' }
  const preflight = (name, args, current = agent) => hooks.get('tools/pre-execute')({ name, arguments: args, agent: current }, () => 'allowed')
  assert.equal((await preflight('schedule_create', { prompt: '请每小时研判一条待处理威胁事件' })).kind, 'deny')
  assert.equal((await preflight('schedule_create', { prompt: pilotPrompt }, activeRequest('启动旧任务'))).kind, 'deny')
  assert.equal(await preflight('schedule_create', { prompt: '提醒我手工核对威胁研判台账' }), 'allowed')
  assert.equal((await preflight('schedule_edit', { id, action: 'update', active: true })).kind, 'deny')
  assert.equal(await preflight('schedule_edit', { id, action: 'update', active: false }), 'allowed')
  assert.equal(await preflight('schedule_edit', { id, action: 'delete' }), 'allowed')
  assert.equal(await preflight('schedule_create', argumentsForCreate), 'allowed')
  const create = (current, next) => hooks.get('tools/execute')({ name: 'schedule_create', arguments: argumentsForCreate, agent: current }, next)
  assert.equal((await create(agent, () => assert.fail('default off'))).isError, true)
  assert.deepEqual(authority, ['check'])
  enabled = true
  const current = activeRequest(`开启自动研判\n${rrule}`)
  current.session.id = agent.session.id
  const reply = { structuredContent: { id } }
  assert.equal(await create(current, () => reply), reply)
  assert.equal((await create(current, () => assert.fail('one registration'))).isError, true)
  assert.deepEqual(authority, ['check', 'check', 'register'])
})

test('经核验的原生到期按待办顺序认领，明确冲突可跳过，且只提交一次', async () => {
  const hooks = []
  const id = 'schedule-e66e81f0-2708-4d33-8d12-e7a30c61e122'
  const at = '2026-12-03T01:00:00.000Z', nextAt = '2026-12-03T01:01:00.000Z'
  const first = 'INC-20261203-000091', second = 'INC-20261203-000092'
  const item = { schedule_id: id, occurrence_at: at, reminder_prompt: pilotPrompt }
  const makeAgent = (items, source = 'schedule') => {
    const agent = activeRequest(`[SCHEDULE REMINDER BATCH]\nreminders_json: ${JSON.stringify(items)}`)
    agent.session.id = 'session-owned'
    agent.session.snapshotEvents()[1].data.source.kind = source
    return agent
  }
  const task = { id, status: 'active', prompt: pilotPrompt, target: { kind: 'session', sessionId: 'session-owned' },
    updatedAt: at, scheduledAt: nextAt, lastDelivery: { messageId: 'current-request', targetSessionId: 'session-owned',
      scheduledAt: at, deliveredAt: at } }
  const admitted = []
  apply({ tools: { guard() {} }, on: (name, fn) => { if (name === 'tools/execute') hooks.push(fn) },
    get: name => name === 'schedule' ? { view: () => task } : name === 'businessRuntime' ? { scheduleAdmission(session, request) {
      assert.equal(session, 'session-owned')
      admitted.push(request)
      return admitted.length === 1
    } } : undefined })
  const prepare = 'mcp__threat-compositions__prepare_threat_evidence'
  const submit = 'mcp__threat-compositions__submit_threat_judgement'
  const invoke = (agent, name, args, data) => {
    const call = { name, arguments: args, agent }
    return hooks.reduceRight((next, hook) => () => hook(call, next),
      () => data ? { structuredContent: data } : assert.fail('blocked operation reached a tool'))()
  }
  const list = { code: 200, data: { rows: [first, second].map(incidentId => ({ incidentId })) } }
  const agent = makeAgent([item])
  assert.equal((await invoke(agent, prepare, { incident_id: first })).isError, true)
  assert.deepEqual((await invoke(agent, pendingTool, { judgeStatus: 'NONE' }, list)).structuredContent, list)
  assert.deepEqual(admitted, [{ kind: 'admit', taskId: id, occurrenceAt: at, messageId: 'current-request',
    revision: at, deliveredAt: at, nextAt }])
  assert.equal((await invoke(agent, prepare, { incident_id: second })).isError, true)
  await invoke(agent, prepare, { incident_id: first }, { ok: true, result: { incident_id: first,
    status: 'rejected', claim_status: 'rejected', error_code: 409, skip_pending_candidate: true } })
  const run_id = 'run-frozen'
  await invoke(agent, prepare, { incident_id: second }, { ok: true, result: { incident_id: second,
    status: 'full', claim_status: 'claimed', run_id } })
  const args = { run_id, outcome: { kind: 'result_v2' } }
  const result = { ok: true, result: { status: 'unknown' } }
  assert.deepEqual((await invoke(agent, submit, args, result)).structuredContent, result)
  assert.equal((await invoke(agent, submit, args)).isError, true)
  assert.equal((await invoke(makeAgent([item, item]), prepare, { incident_id: first })).isError, true)
  task.scheduledAt = at
  assert.equal((await invoke(makeAgent([item]), pendingTool, { judgeStatus: 'NONE' })).isError, true)
  assert.equal(admitted.length, 1)
  task.scheduledAt = nextAt
  assert.equal((await invoke(makeAgent([item]), pendingTool, { judgeStatus: 'NONE' })).isError, true)
  assert.equal(admitted.length, 2)
})

test('inspection preview cannot create a schedule, and recovery candidates cannot use dispatch history', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const preview = activeRequest('我想建立每 10 分钟执行一次的周期常规巡检，但先不要创建。')
  assert.match(guard.decide({ agent: preview, name: 'schedule_create', arguments: {} }), /预览/)
  assert.equal(guard.decide({ agent: preview, name: 'schedule_list', arguments: {} }), undefined)
  const recovery = activeRequest('查询当前已有访问异常的业务连接，列出源目、协议、目的端口和异常依据，让我选要恢复的一条，先不要修改。')
  assert.match(guard.decide({ agent: recovery, name: 'mcp__policy-response__get_admin_dispatch_task' }), /异常连接/)
  assert.match(guard.decide({ agent: recovery, name: 'mcp__troubleshooting-compositions__diagnose_business_access' }), /异常连接/)
  assert.equal(guard.decide({ agent: recovery, name: 'mcp__soc-readonly__get_graph_path_query' }), undefined)
})

test('设备离线路径不使用入口地址作源，明确选择观察点后才允许同一对端点', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const agent = activeRequest('帮我排查 192.0.2.189 为什么不在线')
  agent.session.snapshotEvents().push({ type: 'user/message', seq: 3, data: {
    id: 'runtime', source: { kind: 'plugin' }, content: [{ type: 'text', text: 'Current Web GUI URL: http://192.0.2.228:53106/' }],
  } })
  const call = { agent, name: 'mcp__soc-readonly__get_graph_path_query', arguments: {
    srcIp: '192.0.2.228', dstIp: '192.0.2.189', includeNetworkPath: true,
  } }
  assert.match(guard.decide(call), /未核实路径查询的源端/u)
  const authorized = activeRequest('从 192.0.2.223 观察，帮我排查 192.0.2.189 为什么不在线')
  assert.match(guard.decide({ ...call, agent: authorized }), /未核实路径查询的源端/u)
  assert.equal(guard.decide({ ...call, agent: authorized, arguments: { ...call.arguments, srcIp: '192.0.2.223' } }), undefined)
  assert.match(guard.decide({ ...call, agent: authorized, arguments: { srcIp: '192.0.2.223', dstIp: '192.0.2.9' } }), /与所指设备不一致/u)
})

test('模型不可以使用零值示例Run回查', () => {
  const guard = createSecurityOperationsGuard()
  const agent = activeRequest('这次巡检有哪些没查清？')
  for (const run_id of ['run-00000000-0000-0000-0000-000000000000', 'run-00000000-0000-4000-8000-000000000000']) {
    assert.match(guard.decide({ agent, name: 'mcp__inspection-compositions__get_composition_run', arguments: { run_id } }), /本会话真实运行/u)
  }
})

test('report artifacts are transferred by the export tool, not loaded into model context', () => {
  const guard = createSecurityOperationsGuard()
  const agent = activeRequest('给我刚才巡检的 HTML 报告')
  const call = { agent, name: 'mcp__inspection-compositions__get_composition_artifact', arguments: { run_id: 'run-fixture', artifactId: 'report' } }
  assert.match(guard.decide(call), /export_security_report/)
  assert.equal(guard.decide({ ...call, parent: { callId: 'programmatic-export' } }), undefined)
  assert.equal(guard.decide({ ...call, arguments: { ...call.arguments, artifactId: 'summary' } }), undefined)
})

test('both fault starts overwrite relative times from the trusted message clock', async () => {
  const observers = new Map()
  apply({ tools: { guard() {} }, on: (event, fn) => observers.set(event, fn) })
  const execute = observers.get('tools/execute')
  const timestamp = Date.parse('2026-11-20T22:30:00+08:00')
  for (const [raw, request] of [
    ['diagnose_business_access', '排查192.0.2.2访问192.0.2.8的 TCP/8080 最近三小时为什么失败。'],
    ['diagnose_device_offline', '对刚才第一台离线设备，用查到的观察设备分析最近 3 小时的情况。'],
  ]) {
    const call = { agent: activeRequest(request, timestamp), name: `mcp__troubleshooting-compositions__${raw}`,
      arguments: { from: '2026-01-01T00:00:00Z', to: '2026-01-01T01:00:00Z' } }
    await execute(call, () => {
      assert.deepEqual(call.arguments, { from: '2026-11-20T11:30:00.000Z', to: '2026-11-20T14:30:00.000Z' })
    })
  }
  const ambiguous = { agent: activeRequest('排查最近三小时和过去两小时的失败', timestamp),
    name: 'mcp__troubleshooting-compositions__diagnose_business_access', arguments: {} }
  assert.equal((await execute(ambiguous, () => assert.fail('must not start with ambiguous history'))).isError, true)
  const detail = { agent: activeRequest('核对这个缺口', timestamp),
    name: 'mcp__troubleshooting-compositions__get_composition_details', arguments: { run_id: 'run-fixture', node_id: 'node-1' } }
  await execute(detail, () => assert.equal(detail.arguments.limit, 1))
  detail.arguments = { ...detail.arguments, offset: 10, limit: 50 }
  await execute(detail, () => assert.deepEqual(detail.arguments, { run_id: 'run-fixture', node_id: 'node-1', offset: 10, limit: 5 }))
})

test('开发实例的受信项目工作区允许写入，验证工作区和受保护路径仍拒绝', () => {
  const agent = { session: { header: { delegationDepth: 0 } } }
  const guard = createSecurityOperationsGuard({ environment: {
    DSH_WORKSPACE_PATH: '/work/project', DSH_PERMISSION_MODE: 'workspace-write',
  } })
  const decide = (name, path) => guard.decide({ agent, name, arguments: { path } })
  assert.equal(decide('write', '/work/project/report.md'), undefined)
  assert.equal(decide('edit', 'report.md'), undefined)
  assert.match(decide('write', '/work/harness/workspace/report.md'), /当前 Candidate workspace/)
  assert.match(decide('write', '/work/project/../harness/workspace/report.md'), /当前 Candidate workspace/)
  assert.match(decide('write', '/work/project/.env'), /不得访问 DSH 数据、凭据/)
  assert.match(decide('write', '/opt/dsh-managed/guard.mjs'), /不得访问 DSH 数据、凭据/)
})

test('默认验证工作区保持只读，不能把运行模式改成 authoring 绕过受信权限', () => {
  const agent = { session: { header: { delegationDepth: 0 } } }
  const guard = createSecurityOperationsGuard({ environment: {
    DSH_WORKSPACE_PATH: '/work/harness/workspace', DSH_PERMISSION_MODE: 'read-only', DSH_HARNESS_MODE: 'authoring',
  } })
  assert.match(guard.decide({ agent, name: 'write', arguments: { path: 'report.md' } }), /当前运行工作区为只读/)
  assert.equal(guard.decide({ agent, name: 'read', arguments: { path: 'report.md' } }), undefined)
})

test('a port reply keeps the intermittent symptom window tied to the earlier request time', async () => {
  const observers = new Map()
  apply({ tools: { guard() {} }, on: (event, fn) => observers.set(event, fn) })
  const timestamp = Date.parse('2026-11-20T22:30:00+08:00')
  const agent = activeRequest('服务时好时坏，查过去半小时', timestamp)
  agent.session.snapshotEvents().push({ type: 'turn/start', seq: 3 }, {
    type: 'user/message', seq: 4, time: timestamp + 60_000, data: {
      id: 'port-reply', source: { kind: 'user' }, content: [{ type: 'text', text: 'TCP/443' }],
    },
  })
  const call = { agent, name: 'mcp__troubleshooting-compositions__diagnose_business_access', arguments: {} }
  await observers.get('tools/execute')(call, () => {
    assert.deepEqual(call.arguments, { from: '2026-11-20T14:00:00.000Z', to: '2026-11-20T14:30:00.000Z' })
  })
})

test('主会话的 Skill 切换不阻断已注册 MCP、定时任务及用户后续问题', () => {
  const registered = new Set(['mcp__inspection__list_executable_inspections', 'mcp__new-service__query'])
  const guard = createSecurityOperationsGuard({ registeredMcp: exec => registered.has(exec.name) })
  const agent = { session: { header: { delegationDepth: 0 } } }
  const decide = (name, args = {}) => guard.decide({ agent, name, arguments: args })
  guard.beginTurn(agent, '巡检后统计事件')
  assert.equal(decide('skill', { name: 'security-inspection' }), undefined)
  assert.equal(decide('mcp__inspection__list_executable_inspections'), undefined)
  assert.equal(decide('skill', { name: 'policy-configuration' }), undefined)
  assert.equal(decide('mcp__new-service__query'), undefined)
  for (const name of ['schedule_create', 'schedule_list', 'schedule_view', 'schedule_edit']) {
    assert.equal(decide(name), undefined, name)
    assert.ok(visibleToolsForDepth(0).includes(name), name)
    assert.ok(!visibleToolsForDepth(1).includes(name), name)
  }
  for (const action of ['update', 'delete']) assert.equal(decide('schedule_edit', { id: 'schedule-task', action }), undefined)
  assert.ok(decide('schedule_update'))
  assert.ok(decide('schedule_delete'))
  assert.match(decide('analyze_pending_threat_incidents'), /被拒绝/)
  assert.ok(decide('mcp__unknown__write'))
})

test('注册目录不能越过永久禁用与专用子角色边界', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const root = { session: { header: { delegationDepth: 0 } } }
  const child = { session: { header: { delegationDepth: 1 } } }
  assert.match(guard.decide({ agent: root, name: 'mcp__policy-configuration__confirm_policy_configuration' }), /永久禁用/)
  for (const name of ['schedule_create', 'schedule_list', 'schedule_view', 'schedule_edit']) {
    assert.match(guard.decide({ agent: child, name }), /主 Agent/)
  }
  assert.match(guard.decide({ agent: child, name: 'mcp__new-service__write' }), /当前子角色/)
  assert.ok(visibleToolsForDepth(0).includes('schedule_create'))
  assert.ok(!visibleToolsForDepth(1).includes('schedule_create'))
})

test('手工研判只调用实际注册的原生编排，旧委派、本地工具和底层写入均不可见、不可调用', () => {
  const root = { session: { header: { delegationDepth: 0 } } }
  const child = { session: { header: { delegationDepth: 1 } } }
  const disabled = ['delegate_threat_analysis', 'analyze_threat_incident']
  const bindings = [...TOOL_ROUTES.threatAnalysis, ...TOOL_ROUTES.deniedThreatWrites]
  const nativeName = (source, operation) => {
    const full = `mcp__${source}__${operation}`
    if (full.length <= 64) return full
    return `${full.slice(0, 51)}_${createHash('sha256').update(`${source}\0${operation}`).digest('hex').slice(0, 12)}`
  }
  const actualNames = new Map(bindings.map(canonical => {
    const [, source, operation] = canonical.split('__')
    return [canonical, nativeName(source === 'threat-compositions' ? 'threat-local-alias' : source, operation)]
  }))
  assert.ok(TOOL_ROUTES.deniedThreatWrites.some(name => actualNames.get(name) !== name))
  const registered = new Set([...actualNames.values(), ...disabled])
  let decide, created
  const restrictions = new Map()
  for (const agent of [root, child]) agent.ctx = { tools: { restrict(value) {
    restrictions.set(agent, value)
    return () => restrictions.delete(agent)
  } } }
  apply({
    tools: { guard: hook => { decide = hook }, get: name => registered.has(name) ? {} : undefined },
    mcpSessionManager: {
      sourceStatus: () => undefined,
      resolveTool: (source, operation) => actualNames.get(`mcp__${source}__${operation}`),
    },
    on: (event, listener) => { if (event === 'agent/created') created = listener },
  })
  created({ agent: root }); created({ agent: child })
  for (const name of disabled) {
    assert.ok(restrictions.get(root).deny.includes(name))
    assert.ok(!visibleToolsForDepth(0).includes(name) && !visibleToolsForDepth(1).includes(name))
    for (const agent of [root, child]) assert.match(decide({ agent, name }), /永久禁用/u)
  }
  for (const canonical of TOOL_ROUTES.threatAnalysis) {
    const name = actualNames.get(canonical)
    assert.ok(visibleToolsForDepth(0).includes(canonical) && !visibleToolsForDepth(1).includes(canonical))
    assert.ok(!restrictions.get(root).deny.includes(name) && !restrictions.get(child).allow.includes(name))
    assert.equal(decide({ agent: root, name }), undefined)
    assert.match(decide({ agent: child, name }), /只允许主 Agent/u)
    registered.delete(name)
    assert.match(decide({ agent: root, name }), /未注册/u)
    registered.add(canonical)
    assert.match(decide({ agent: root, name: canonical }), /未注册/u, '同名工具不能替代实际绑定')
  }
  for (const canonical of TOOL_ROUTES.deniedThreatWrites) {
    const name = actualNames.get(canonical)
    assert.match(decide({ agent: root, name }), /永久禁用/u)
    assert.ok(restrictions.get(root).deny.includes(name))
  }
  assert.equal(decide({ agent: root, name: 'delegate_fault_analysis' }), undefined)
  assert.match(decide({ agent: root, name: 'delegate_response_planning' }), /默认拒绝/u)
})

test('同一轮每件事件只认领一次，仍可认领其他事件或查询原运行', async () => {
  const group = 'threat-compositions'
  const start = `mcp__${group}__prepare_threat_evidence`
  const executeHooks = []
  const dispatched = []
  apply({
    tools: { guard() {} },
    mcpSessionManager: { resolveTool: (source, op) => `mcp__${source}__${op}` },
    on: (name, hook) => { if (name === 'tools/execute') executeHooks.push(hook) },
  })
  const agent = activeRequest('请研判例行盘点事件 INC-20261010-000001、INC-20261010-000002')
  const firstId = 'INC-20261010-000001', secondId = 'INC-20261010-000002'
  const events = agent.session.snapshotEvents()
  const run = (exec, next) => executeHooks.reduceRight((continuation, hook) => () => hook(exec, continuation), next)()
  const request = { agent, name: start, arguments: { incident_id: firstId }, callId: 'first' }
  const dispatch = id => () => { dispatched.push(id); return 'receipt' }
  const noUser = await run({ ...request, agent: { session: { snapshotEvents: () => [] } } }, dispatch(firstId))
  assert.match(noUser.error.message, /本轮用户请求/u)
  agent.inbox = { nextTurn: [{ source: { kind: 'user' } }], nextStep: [] }
  assert.match((await run(request, dispatch(firstId))).error.message, /新的用户消息/u)
  assert.deepEqual(dispatched, [])
  agent.inbox.nextTurn = []
  const first = run(request, dispatch(firstId))
  assert.match((await run({ ...request, callId: 'retry' }, dispatch(firstId))).error.message, /核对原运行/u)
  assert.equal(await first, 'receipt')
  assert.equal(await run({ ...request, callId: 'second', arguments: { incident_id: secondId } }, dispatch(secondId)), 'receipt')
  assert.deepEqual(dispatched, [firstId, secondId])
  assert.equal(await run({ ...request, name: `mcp__${group}__get_composition_run` }, () => 'read-only'), 'read-only')
  events.push({ type: 'turn/end', seq: 3 }, { type: 'turn/start', seq: 4 }, { ...events[1], seq: 5 })
  assert.equal(await run({ ...request, callId: 'new-request' }, dispatch(firstId)), 'receipt')
  assert.deepEqual(dispatched, [firstId, secondId, firstId])
})

test('同一用户请求只启动一个排故 Run，重复调用不覆盖原报告来源', async () => {
  const startTool = 'mcp__troubleshooting-compositions__diagnose_business_access'
  const getter = 'mcp__troubleshooting-compositions__get_composition_run'
  const group = 'troubleshooting-compositions'
  const observers = new Map()
  apply({
    tools: { guard() {} },
    mcpSessionManager: { resolveTool: (_source, raw) => `mcp__${group}__${raw}` },
    on: (name, handler) => observers.set(name, handler),
  })
  const execute = observers.get('tools/execute') ?? ((_exec, next) => next())
  const events = [], agent = { id: 'session-fixture', session: { snapshotEvents: () => events } }
  const add = (type, data) => events.push({ seq: events.length + 1, type, data })
  add('turn/start', { turn: 1 })
  add('user/message', { id: 'request-1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '核查文档示例连接' }] })
  add('tool/call', { name: startTool, callId: 'first', arguments: '{}', turn: 1, step: 1 })
  let starts = 0
  const start = async () => ({ isError: false, content: [{ type: 'text', text: JSON.stringify({
    run_id: `run-fixture-${++starts}`, composition_id: 'troubleshooting-business-access', status: 'accepted',
  }) }] })
  let finishFirst
  const pending = new Promise(resolve => { finishFirst = resolve })
  const first = execute({ agent, name: startTool, callId: 'first' }, async () => { await pending; return start() })
  add('tool/call', { name: startTool, callId: 'second', arguments: '{}', turn: 1, step: 1 })
  const second = await execute({ agent, name: startTool, callId: 'second' }, start)
  finishFirst()
  const original = await first
  for (const [callId, result] of [['second', second], ['first', original]]) {
    add('tool/result', { turn: 1, step: 1, meta: result.meta, message: {
      role: 'tool', toolCallId: callId, source: { kind: 'tool', callId }, content: result.content, isError: result.isError,
    } })
  }
  assert.equal(second.isError, true)
  assert.equal(starts, 1)
  assert.equal(selectTroubleshootingRun(agent.id, events).run_id, 'run-fixture-1')
  let queried = false
  await execute({ agent, name: getter, callId: 'read' }, async () => { queried = true })
  assert.equal(queried, true)
  add('turn/end', { turn: 1 })
  add('turn/start', { turn: 2 })
  add('user/message', { id: 'resume', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '继续排故' }] })
  assert.equal((await execute({ agent, name: startTool, callId: 'restart-on-resume' }, start)).isError, true)
  assert.equal(starts, 1)
  add('turn/end', { turn: 2 })
  add('turn/start', { turn: 3 })
  add('user/message', { id: 'request-3', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '重新排查文档示例连接' }] })
  assert.equal((await execute({ agent, name: startTool, callId: 'third' }, start)).isError, false)
  assert.equal(starts, 2)
})
