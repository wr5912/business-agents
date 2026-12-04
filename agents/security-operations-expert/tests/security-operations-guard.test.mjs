import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { apply, createSecurityOperationsGuard, TOOL_ROUTES, visibleToolsForDepth } from '../dsh/managed/security-operations-guard.mjs'
import { selectTroubleshootingRun } from '../dsh/managed/security-report-source.mjs'

function activeRequest(request, time) {
  const events = [{ type: 'turn/start', seq: 1 }, { type: 'user/message', seq: 2, time,
    data: { id: 'current-request', source: { kind: 'user' }, content: [{ type: 'text', text: request }] } }]
  return { session: { header: { delegationDepth: 0 }, snapshotEvents: () => events } }
}

test('同一待办入口直接调用真实工具，未获授权或空队列时直接结束', async () => {
  const prompt = '按待研判队列顺序办理一件威胁事件'
  const prepare = 'mcp__threat-compositions__prepare_threat_evidence'
  const hooks = new Map(), executors = [], guards = []
  const signal = new AbortController().signal
  const agent = activeRequest(prompt)
  agent.session.id = 'ordered-test'
  const events = agent.session.snapshotEvents()
  events[0].data = { turn: 1 }
  const step = { agent, messages: [], step: 1, turn: 1, signal }
  const request = { sessionId: agent.session.id, signal, tools: [{ name: prepare }] }
  const restrictions = []
  agent.ctx = { tools: { restrict(filter) { restrictions.push(filter); return () => restrictions.pop() } } }
  let admitted = false
  apply({ tools: { guard(fn) { guards.push(fn) }, get() {} }, mcpSessionManager: { resolveTool: (source, name) => `mcp__${source}__${name}` }, on(name, hook) {
    if (name === 'tools/execute') executors.push(hook)
    else hooks.set(name, hook)
  }, get: name => name === 'businessRuntime' ? { authorizeCurrentRequest: async () =>
    admitted ? { kind: 'deferred', text: prompt } : undefined } : undefined })
  const stream = async () => {
    const chunks = []
    for await (const chunk of hooks.get('llm/stream')(Object.freeze({ ...request }), () => { throw Error('model invoked') })) chunks.push(chunk)
    return chunks.find(chunk => chunk.type === 'block-end').block
  }
  await hooks.get('agent/pre-step')(step, () => {})
  const first = await stream()
  assert.equal(first.name, prepare)
  const queue = { next_pending: true }
  assert.deepEqual(JSON.parse(first.arguments), queue)
  const prepareReply = (status, markdown) => executors.reduceRight((next, hook) => () => hook({
    name: prepare, arguments: queue, agent, signal,
  }, next), () => ({ structuredContent: { ok: true, result: { status, delivery: { markdown } } } }))()
  await prepareReply('empty', '当前页没有待研判事件。')
  assert.match((await stream()).text, /当前页没有待研判事件/u)
  events.push({ type: 'turn/start', seq: 3, data: { turn: 2 } }, { ...events[1], seq: 4,
    data: { id: 'unverified', source: { kind: 'schedule' }, content: [{ type: 'text', text: `投递正文：${prompt}` }] } })
  await hooks.get('agent/pre-step')({ ...step, turn: 2 }, () => {})
  assert.match((await stream()).text, /无法核验.*投递/u)
  admitted = true
  events.push({ type: 'turn/start', seq: 5, data: { turn: 3 } }, { ...events.at(-1), seq: 6,
    data: { ...events.at(-1).data, id: 'verified' } })
  await hooks.get('agent/pre-step')({ ...step, turn: 3 }, () => {})
  assert.equal((await stream()).name, prepare)
  await prepareReply('select_failed', 'SOC 清单回执不完整，本轮未认领事件。')
  assert.match((await stream()).text, /清单回执不完整.*未认领/u)

  const incident_id = 'INC-20261203-000091'
  const submit = 'mcp__threat-compositions__submit_threat_judgement'
  const artifact = 'mcp__threat-compositions__get_composition_artifact'
  events.push({ type: 'turn/start', seq: 7, data: { turn: 4 } }, { ...events[1], seq: 8,
    data: { ...events[1].data, id: 'specified', content: [{ type: 'text', text: `请研判以下威胁事件：${incident_id}` }] } })
  request.tools = [{ name: prepare }, { name: submit }]
  await hooks.get('agent/pre-step')({ ...step, turn: 4 }, () => {})
  const take = await stream()
  assert.equal(take.name, prepare)
  assert.deepEqual(JSON.parse(take.arguments), { incident_id })
  const run_id = 'run-frozen'
  await executors.reduceRight((next, hook) => () => hook({
    name: prepare, arguments: { incident_id }, agent, signal,
  }, next), () => ({ structuredContent: { ok: true, result: {
    incident_id, run_id, claim_status: 'claimed', status: 'failure',
  } } }))()
  const finish = await stream()
  assert.equal(finish.name, submit)
  assert.deepEqual(JSON.parse(finish.arguments), { run_id, outcome: { kind: 'failure', reason: 'EvidenceUnavailable' } })

  events.push({ type: 'turn/start', seq: 9, data: { turn: 5 } }, { ...events.at(-1), seq: 10,
    data: { ...events.at(-1).data, id: 'specified-full' } })
  request.tools.push({ name: 'skill' })
  await hooks.get('agent/pre-step')({ ...step, turn: 5 }, () => {})
  assert.equal((await stream()).name, prepare)
  await executors.reduceRight((next, hook) => () => hook({
    name: prepare, arguments: { incident_id }, agent, signal,
  }, next), () => ({ structuredContent: { ok: true, result: {
    incident_id, run_id, claim_status: 'claimed', status: 'full',
  } } }))()
  const skill = await stream()
  assert.equal(skill.name, 'skill')
  await executors.reduceRight((next, hook) => () => hook({ name: 'skill', arguments: { name: 'threat-analysis' }, agent, signal }, next),
    () => ({ isError: false }))()
  assert.deepEqual(restrictions, [{ allow: [submit, artifact] }])
  events.push({ type: 'tool/call', seq: 11, data: { name: skill.name, callId: skill.id } },
    { type: 'tool/result', seq: 12, data: { message: { toolCallId: skill.id, isError: false } } })
  let modelCalls = 0
  const invoke = hooks.get('llm/stream')(Object.freeze({ ...request }), async function* () { modelCalls++ })
  for await (const _chunk of invoke) assert.fail('预期由原生模型接续')
  assert.equal(modelCalls, 1)
  assert.ok(guards.some(guard => guard({ name: artifact, agent }) === '本轮只允许调用待研判流程的当前环节'))
  const submitReply = async (callId, outcome, result) => {
    const args = { run_id, outcome }
    events.push({ type: 'tool/call', seq: events.at(-1).seq + 1,
      data: { callId, name: submit, arguments: JSON.stringify(args) } })
    const reply = await executors.reduceRight((next, hook) => () => hook({
      name: submit, arguments: args, callId, agent, signal,
    }, next), () => ({ structuredContent: { ok: true, result } }))()
    events.push({ type: 'tool/result', seq: events.at(-1).seq + 1, data: {
      error: reply.error?.info, message: { role: 'tool', toolCallId: callId, source: { kind: 'tool', callId },
        isError: Boolean(reply.isError), content: reply.content ?? [{ type: 'text', text: JSON.stringify(reply.structuredContent) }] },
    } })
    return reply
  }
  await submitReply('malformed', '{"kind":"result_v2"', {})
  await submitReply('original', { kind: 'result_v2' }, {
    status: 'validation_failed', prepare_run_id: run_id, run_id: 'failed-run', repair_field: 'facts', error: '事实引用不完整',
  })
  for await (const _chunk of hooks.get('llm/stream')(Object.freeze({ ...request }), async function* () { modelCalls++ })) assert.fail()
  assert.equal(modelCalls, 2)
  await submitReply('repair', { kind: 'repair_v2', failed_run_id: 'failed-run', patch: { facts: [] } }, {
    status: 'validation_failed', prepare_run_id: run_id, error: '证据原值无法核对',
  })
  assert.match((await stream()).text, /已在 SOC 认领.*未发起结果回写.*证据原值无法核对.*原取证保留/u)
  hooks.get('session/event')(agent.session, { type: 'turn/end' })
  assert.deepEqual(restrictions, [])
})

test('同案续办交付原件后直接回显已成功的提交回执', async () => {
  const id = 'INC-20261203-000091'
  const agent = activeRequest(`继续研判事件 ${id}，沿用原取证。`)
  agent.session.id = 'resumed-threat'
  const events = agent.session.snapshotEvents()
  events[0].data = { turn: 1 }
  const hooks = new Map(), signal = new AbortController().signal
  apply({ tools: { guard() {}, get() {} }, on(name, hook) { hooks.set(name, hook) } })
  await hooks.get('agent/pre-step')({ agent, messages: [], step: 1, turn: 1, signal }, () => {})
  const request = { sessionId: agent.session.id, signal }
  const shown = '本次威胁研判\n\n已完成 SOC 回写，原件已核验。'
  const tool = { type: 'tool/call', seq: 3, data: { name: 'mcp__threat-compositions__list_incident_judgements', callId: 'submission' } }
  events.push(tool, { type: 'deliverables/presented', seq: 4, data: {
    callId: 'submission', files: [{ threatReport: { name: `${id}-JDG-123.html` } }],
  } }, { type: 'tool/result', seq: 5, data: {
    message: { toolCallId: 'submission', isError: false, content: [{ type: 'text', text: shown }] },
  } })
  const run = async () => {
    const blocks = []
    const native = async function* () { yield { type: 'block-end', block: { type: 'text', text: 'native' } } }
    for await (const item of hooks.get('llm/stream')(request, native)) if (item.type === 'block-end') blocks.push(item.block.text)
    return blocks
  }
  assert.deepEqual(await run(), ['native'])
  tool.data.name = 'mcp__threat-compositions__submit_threat_judgement'
  assert.deepEqual(await run(), [shown])
})

test('精简研判补齐空建议并最多保留两条高优先级处置建议', async () => {
  const hooks = []
  apply({ tools: { guard() {} }, on: (name, hook) => { if (name === 'tools/execute') hooks.push(hook) } })
  const decision = { verdict: '可疑' }
  const reason = { kind: 'data_insufficient', detail: '证据不足以支持处置建议' }
  for (const [suggestions, expected] of [
    [{ no_suggestion_reason: reason }, { no_suggestion_reason: reason, items: [] }],
    [{ no_suggestion_reason: reason, items: null }, { no_suggestion_reason: reason, items: null }],
    [{ no_suggestion_reason: reason, extra: true }, { no_suggestion_reason: reason, extra: true }],
  ]) {
    const call = { name: 'mcp__threat-compositions__submit_threat_judgement', callId: 'submit',
      agent: activeRequest('研判指定事件'), arguments: {
        run_id: 'run-9eed621f-e9d7-461d-8d7c-3647cacab6af', outcome: { kind: 'result_v2', decision, suggestions },
      } }
    await hooks.reduceRight((next, hook) => () => hook(call, next), () => {
      assert.deepEqual(call.arguments.outcome.decision, decision)
      assert.deepEqual(call.arguments.outcome.suggestions, expected)
      return { isError: false }
    })()
  }
  const actions = ['P2', 'P3', 'P1', 'P2'].map((priority, index) => ({
    priority, target_ref: `T00${index + 1}`, action: '核查进程', reason: '冻结证据记录了异常行为',
  }))
  const facts = Array.from({ length: 9 }, (_, index) => ({ ref: `R00${index + 1}`, text: `观察 ${index + 1}` }))
  const path = [{ description: '主机观察', refs: ['R009', 'R011'] }]
  const call = { name: 'mcp__threat-compositions__submit_threat_judgement', callId: 'submit',
    agent: activeRequest('研判指定事件'), arguments: {
      run_id: 'run-9eed621f-e9d7-461d-8d7c-3647cacab6af',
      outcome: { kind: 'result_v2', decision: { ...decision, actions, facts, path, secondary: { type: '侦察' } } },
    } }
  await hooks.reduceRight((next, hook) => () => hook(call, next), () => {
    assert.deepEqual(call.arguments.outcome.decision, {
      ...decision, actions: [actions[2], actions[0]], facts: [...facts.slice(0, 6), facts[8]], path,
    })
    assert.equal(actions.length, 4)
    assert.equal(facts.length, 9)
    return { isError: false }
  })()
})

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
      () => ({ marker: 'executed', outcome: call.arguments.outcome }))()
    if (result.isError || status) events.push({ type: 'tool/result', seq: events.length + 1, data: {
      ...(result.isError ? { error: { code: result.error.info.code } } : {}),
      message: {
        role: 'tool', toolCallId: callId, isError: Boolean(result.isError), source: { kind: 'tool', callId },
        content: result.content ?? [{ type: 'text', text: JSON.stringify({ ok: true, result: {
          status, prepare_run_id: run_id, run_id: failed_run_id, repair_field: 'actions',
        } }) }],
      },
    } })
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
  assert.equal((await invoke('invalid-decision', 'validation_failed')).marker, 'executed')
  const whole = { kind: 'result_v2', decision: { verdict: '可疑', actions: [] } }
  assert.deepEqual((await invoke('projected-repair', 'validation_failed', whole)).outcome, repair)
  assert.equal((await invoke('replayed-repair', 'validation_failed', whole)).isError, true)
  newTurn()
  assert.equal((await invoke('repair-first', undefined, repair)).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  newTurn()
  assert.equal((await invoke('serialized-outcome', 'validation_failed', '{"kind":"fast"}')).marker, 'executed')
  assert.equal((await invoke('serialized-repair', 'validation_failed', JSON.stringify(repair))).marker, 'executed')
  newTurn()
  const malformed = await invoke('string-outcome', undefined, '{"kind":"fast"')
  assert.equal(malformed.error?.info?.code, 'THREAT_OUTCOME_FORMAT')
  assert.match(malformed.error.message, /JSON 对象.*尚未启动提交编排/u)
  assert.match(malformed.error.message, /重新构造.*outcome.*decision.*同案/u)
  assert.equal((await invoke('object-outcome', 'validation_failed')).marker, 'executed')
  assert.equal((await invoke('field-repair', 'validation_failed', repair)).marker, 'executed')
  assert.equal((await invoke('after-repair')).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  newTurn()
  await invoke('first-malformed', undefined, '{"kind":"fast"')
  assert.equal((await invoke('second-malformed', undefined, '[]')).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
  assert.equal((await invoke('after-two-malformed')).error?.info?.code, 'THREAT_SUBMISSION_BLOCKED')
})

test('已核验的请求共用待办选案、同案提交与停止规则', async () => {
  const hooks = []
  const request = '按待研判队列顺序办理一件威胁事件'
  const first = 'INC-20261203-000091', second = 'INC-20261203-000092'
  const makeAgent = (source, text = request) => {
    const agent = activeRequest(text)
    agent.session.id = 'session-owned'
    const events = agent.session.snapshotEvents()
    events[1].data.source.kind = source
    for (const kind of ['agent-instructions', 'runtime-context', 'skill-catalog', 'time-context']) {
      events.push({ type: 'user/message', seq: events.length + 1, data: {
        id: kind, source: { kind }, content: [{ type: 'text', text: '本轮上下文，不是业务请求' }],
      } })
    }
    return agent
  }
  const authorized = makeAgent('schedule'), rejected = makeAgent('schedule')
  rejected.session.id = 'session-other'
  let admissions = 0
  apply({ tools: { guard() {} }, on: (name, fn) => { if (name === 'tools/execute') hooks.push(fn) },
    get: name => name === 'businessRuntime' ? { authorizeCurrentRequest(session, message) {
      admissions++
      if (session === 'session-owned') return { kind: 'deferred', text: message.content[0].text }
    } } : undefined })
  const pending = 'mcp__threat-compositions__get_correlate_incident'
  const prepare = 'mcp__threat-compositions__prepare_threat_evidence'
  const submit = 'mcp__threat-compositions__submit_threat_judgement'
  const invoke = (agent, name, args, data) => {
    const events = agent.session.snapshotEvents()
    const callId = String(events.length + 1)
    const call = { name, arguments: args, agent, callId }
    events.push({ type: 'tool/call', seq: events.length + 1, data: { name, callId, arguments: JSON.stringify(args) } })
    return hooks.reduceRight((next, hook) => () => hook(call, next), () => {
      assert.ok(data, 'blocked operation reached a tool')
      events.push({ type: 'tool/result', seq: events.length + 1, data: { message: {
        toolCallId: callId, content: [{ type: 'text', text: JSON.stringify(data) }],
      } } })
      const content = [{ type: 'text', text: JSON.stringify(data) }]
      return data.body ? { content, structuredContent: { contents: content } } : { structuredContent: data }
    })()
  }
  assert.equal((await invoke(rejected, prepare, { incident_id: first })).isError, true)
  const list = { body: { code: 200, data: { rows: [first, second].map(incidentId => ({ incidentId, judgeStatus: 'NEW' })) } } }
  const listArgs = { judgeStatus: 'NONE', pageNum: 1, pageSize: 10 }
  const readonly = makeAgent('user', '待研判威胁事件有哪些')
  assert.deepEqual(JSON.parse((await invoke(readonly, pending, listArgs, list)).content[0].text), list)
  assert.equal(admissions, 1)
  for (const agent of [authorized, makeAgent('user')]) {
    assert.equal((await invoke(agent, prepare, { incident_id: second })).isError, true)
    const run_id = 'run-frozen'
    await invoke(agent, prepare, { next_pending: true }, { ok: true, result: { incident_id: second,
      status: 'full', claim_status: 'claimed', run_id } })
    assert.equal((await invoke(agent, prepare, { next_pending: true })).isError, true)
    const args = { run_id, outcome: { kind: 'result_v2' } }
    const result = { ok: true, result: { status: 'unknown' } }
    assert.deepEqual((await invoke(agent, submit, args, result)).structuredContent, result)
    assert.equal((await invoke(agent, submit, args)).isError, true)
    agent.inbox = { nextTurn: [{ source: { kind: 'user' } }] }
    assert.equal((await invoke(agent, prepare, { incident_id: 'INC-20261203-000093' })).isError, true)
  }
  const explicit = makeAgent('schedule', `研判事件 ${first}`)
  const evidence = { ok: true, result: { status: 'fast', incident_id: first, run_id: 'run-explicit' } }
  assert.deepEqual((await invoke(explicit, prepare, { incident_id: first }, evidence)).structuredContent, evidence)
  assert.equal(admissions, 3)
})

test('inspection preview cannot create a schedule, and recovery candidates cannot use dispatch history', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const preview = activeRequest('我想建立每 10 分钟执行一次的周期常规巡检，但先不要创建。')
  assert.match(guard.decide({ agent: preview, name: 'schedule_create', arguments: {} }), /预览/)
  assert.equal(guard.decide({ agent: preview, name: 'schedule_list', arguments: {} }), undefined)
  const recovery = activeRequest('查询当前已有访问异常的业务连接，列出源目、协议、目的端口和异常依据，让我选要恢复的一条，先不要修改。')
  assert.match(guard.decide({ agent: recovery, name: 'mcp__policy-response__get_admin_dispatch_task' }), /异常连接/)
  assert.match(guard.decide({ agent: recovery, name: 'preview_single_acl_change' }), /异常连接/)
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
  const unrelatedId = 'INC-20261010-000003'
  const unrelated = await run({ ...request, callId: 'unrelated', arguments: { incident_id: unrelatedId } }, dispatch(unrelatedId))
  assert.match(unrelated.error?.message ?? '', /未指定该事件/u)
  assert.deepEqual(dispatched, [])
  const first = run(request, dispatch(firstId))
  assert.match((await run({ ...request, callId: 'retry' }, dispatch(firstId))).error.message, /受理状态待核实/u)
  assert.equal(await first, 'receipt')
  assert.equal(await run({ ...request, callId: 'second', arguments: { incident_id: secondId } }, dispatch(secondId)), 'receipt')
  assert.deepEqual(dispatched, [firstId, secondId])
  assert.equal(await run({ ...request, name: `mcp__${group}__get_composition_run` }, () => 'read-only'), 'read-only')
  events.push({ type: 'turn/end', seq: 3 }, { type: 'turn/start', seq: 4 }, { ...events[1], seq: 5 })
  assert.equal(await run({ ...request, callId: 'new-request' }, dispatch(firstId)), 'receipt')
  assert.deepEqual(dispatched, [firstId, secondId, firstId])
})

test('取证在运行前被拒绝时，重复调用报告实际停点', async () => {
  const hooks = []
  apply({ tools: { guard() {} }, mcpSessionManager: { resolveTool: (group, tool) => `mcp__${group}__${tool}` },
    on: (name, hook) => { if (name === 'tools/execute') hooks.push(hook) } })
  const incident = 'INC-20261010-000001'
  const request = { agent: activeRequest(`请研判 ${incident}`), arguments: { incident_id: incident },
    name: 'mcp__threat-compositions__prepare_threat_evidence', callId: 'first' }
  const run = (exec, next) => hooks.reduceRight((continuation, hook) => () => hook(exec, continuation), next)()
  const rejected = await run(request, () => ({ isError: true,
    content: [{ type: 'text', text: 'Error: 固定组合实现已变化或来源不明，请恢复对应实现或重新预览' }] }))
  assert.match(rejected.error?.message ?? '', /尚未启动取证/u)
  const duplicate = await run({ ...request, callId: 'retry' }, () => assert.fail('重复派发取证'))
  assert.equal(duplicate.error?.message, rejected.error.message)
  assert.doesNotMatch(duplicate.error.message, /原运行|运行号/u)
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
