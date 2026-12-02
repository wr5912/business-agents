import assert from 'node:assert/strict'
import test from 'node:test'
import { runtimeRequire } from '../dsh/managed/runtime-require.mjs'
import { apply } from '../dsh/managed/threat-analysis.mjs'
import { GROUP, installThreatScheduleBridge, SCHEDULE_TOOL, TOOL } from '../dsh/managed/threat-analysis/schedule-runtime.mjs'

const require = runtimeRequire()
const { markAgentLoopRequest } = require('@deepseek-ai/dsh-llm')
const TARGET_META = 'io.deepseek.dsh/mcp-group-target'
const TOOL_META = 'io.deepseek.dsh/mcp-group-tool'
const now = Date.parse('2026-12-01T12:00:00.000Z')
const at = new Date(now - 1000).toISOString(), later = new Date(now + 1000).toISOString()
const plan = JSON.stringify({ type: 'threat-analysis.pending', version: 1, batchSize: 1 })
const parentRun = 'run-11111111-1111-4111-8111-111111111111', itemRun = 'run-22222222-2222-4222-8222-222222222222'
const incident = 'INC-20261201-000001'
let seq = 0
const user = (kind, text) => ({ role: 'user', id: `fixture-${++seq}`, source: { kind }, content: [{ type: 'text', text }] })
const batchReminder = (entries, kind = 'schedule') => user(kind, `[SCHEDULE REMINDER BATCH]\nThis is a scheduled message from the user\nreminders_json: ${JSON.stringify(entries)}`)
const reminder = ({ scheduleId = 'schedule-fixture', occurrence = at, prompt = plan, kind = 'schedule' } = {}) =>
  batchReminder([{ schedule_id: scheduleId, occurrence_at: occurrence, reminder_prompt: prompt }], kind)
const record = (message, subject = 'session-fixture', occurrence = at, prompt = plan) => ({ messageId: message.id,
  targetSessionId: subject, scheduledAt: occurrence, deliveredAt: occurrence, prompt })
const listed = () => ({ tools: [{ name: TOOL, inputSchema: { type: 'object', required: ['batch_size'], additionalProperties: false,
  properties: { batch_size: { type: 'integer', const: 1 } } }, _meta: { [TOOL_META]: { serverId: 'platform-compositions', kind: 'tool', sourceName: TOOL } } }],
_meta: { [TARGET_META]: { version: 2, digest: 'a'.repeat(64) } } })
const value = (fields = {}) => ({ schema_version: '1.1', status: 'completed', requested: 1, run_id: parentRun, found: 0,
  attempted: 0, completed: 0, skipped_claim_rejected: 0, failed: 0, stopped_reason: 'empty', results: [], ...fields })
const envelope = result => ({ structuredContent: { ok: true, result } })
const collect = async stream => { const chunks = []; for await (const chunk of stream) chunks.push(chunk); return chunks }
const fixed = chunks => chunks.find(chunk => chunk.type === 'block-end')?.block

function session(id = 'session-fixture', events = [], header = {}) {
  const agent = { id, session: { id, header: { id, agentPreset: 'security-operations-expert', ...header }, snapshotEvents: () => events },
    inbox: { nextTurn: [], nextStep: [] } }
  const emit = (type, data, time = now, extra) => {
    events.push({ type, seq: events.length + 1, time, data, ...extra })
    return events.at(-1)
  }
  return { agent, events, emit }
}

function harness({ production = false, now: clock = () => now, records = {}, trustedTransport, callTimeoutMs } = {}) {
  const hooks = new Map(), registrations = new Map(), guards = [], reads = []
  const ctx = {
    on(name, listener) { hooks.set(name, listener) },
    tools: { register(tool, options) { registrations.set(tool.name, { tool, options }) }, guard(guard) { guards.push(guard) } },
    schedule: { async history(request) { reads.push(request); return { id: request.id, records: records[request.id] ?? [] } } },
    mcpSessionManager: { listGroupTools() { assert.fail('不能使用普通 MCP 发现') }, callGroupTool() { assert.fail('不能使用普通 MCP 调用') },
      groupFetch() { assert.fail('不能使用普通签名或 Bearer') } },
    llm: { registerAdapter() { assert.fail('生产入口不注册本地模型路由') } },
    sessionQuery: { readSession() { assert.fail('不读取无关历史') } },
  }
  if (production) apply(ctx)
  else installThreatScheduleBridge(ctx, { trustedTransport, now: clock, callTimeoutMs })
  const { tool, options } = registrations.get(TOOL)
  const prepare = async (subject, messages, { turn = 1, step = 1, accepted = messages, claimed = messages, kind = 'enter',
    signal = new AbortController().signal, commit = true, faked = false } = {}) => {
    const { agent, emit } = subject
    if (step === 1) emit('turn/start', { turn })
    else if (!subject.events.length) {
      emit('turn/start', { turn })
      emit('step/start', { turn, step: step - 1 })
      emit('step/end', { turn, step: step - 1 })
    }
    for (const message of claimed) hooks.get('agent/inbox/claimed')({ agent, message, turn })
    // 锁定的原生循环先 claim，然后求值 when，最后运行 pre-step 并提交消息。
    const visible = options.when({ agent, signal })
    await hooks.get('agent/pre-step')({ agent, messages, turn, step, signal }, async () => ({ kind, messages: accepted }))
    if (commit) {
      emit('step/start', { turn, step })
      for (const message of accepted) emit('user/message', message)
    }
    const request = { sessionId: agent.session.id, signal }
    if (!faked) markAgentLoopRequest(request)
    const stream = () => hooks.get('llm/stream')(request, async function* () { yield { type: 'passthrough' } })
    const invoke = async () => {
      const block = fixed(await collect(stream()))
      assert.equal(block?.name, TOOL)
      const call = emit('tool/call', { name: block.name, callId: block.id, arguments: block.arguments, turn, step })
      const exec = { agent, signal, name: block.name, callId: block.id, rootCallId: block.id, token: Symbol('native-root') }
      return { call, exec }
    }
    const settle = (call, result, projectedText) => {
      const message = { role: 'tool', source: { kind: 'tool', callId: call.data.callId }, toolCallId: call.data.callId,
        content: projectedText === undefined ? tool.output.render({}, result) : [{ type: 'text', text: projectedText }], isError: false }
      emit('tool/result', { turn, step, message, meta: tool.output.presentationMeta({}, result) }, now, { sourceEventSeqs: [call.seq] })
      emit('step/end', { turn, step })
    }
    return { visible, stream, invoke, settle }
  }
  return { tool, prepare, guards, registrations, hooks, reads }
}

test('没有受信传输时自动研判日程不能创建、改周期或恢复，普通日程及暂停删除保留原生入口', async () => {
  const f = harness({ production: true })
  const authorize = f.hooks.get('tools/pre-execute')
  const signal = new AbortController().signal
  const task = { id: 'fixture-task', prompt: plan }
  const host = { hooks: new Map(), tools: { register() {}, guard() {} }, schedule: {
    async view({ id }) { return id === task.id ? task : { id, prompt: '记录本周盘点进度' } },
  } }
  installThreatScheduleBridge({ ...host, on: (name, handler) => host.hooks.set(name, handler) })
  const gate = host.hooks.get('tools/pre-execute')
  const allow = async () => ({ kind: 'allow' })
  const check = (name, args) => gate({ name, arguments: args, signal }, allow)
  assert.equal(typeof authorize, 'function')
  assert.match((await check('schedule_create', { prompt: plan })).reason, /不能创建.*恢复/u)
  const edit = args => check('schedule_edit', { id: task.id, action: 'update', ...args })
  for (const args of [{ active: true }, { rrule: 'fixture' }, { target: 'this_session' }]) assert.equal((await edit(args)).kind, 'deny')
  assert.equal((await edit({ active: false })).kind, 'allow')
  assert.equal((await check('schedule_edit', { id: task.id, action: 'delete' })).kind, 'allow')
  assert.equal((await edit({ id: 'ordinary', active: true })).kind, 'allow')
  assert.equal((await check('schedule_create', { prompt: '记录本周盘点进度' })).kind, 'allow')
})

test('生产入口默认拒绝跨服务执行，不公开手工工具或模型入口；真投递才给出未认领的阻断回执', async () => {
  const message = reminder(), f = harness({ production: true, records: { 'schedule-fixture': [record(message)] } }), s = session()
  assert.deepEqual([...f.registrations.keys()], [TOOL])
  assert.equal(f.tool[SCHEDULE_TOOL], true)
  assert.equal(f.hooks.has('agent/request'), false)
  const prepared = await f.prepare(s, [message])
  assert.equal(prepared.visible, true)
  const { call, exec } = await prepared.invoke()
  assert.equal(f.guards[0](exec), undefined)
  assert.match(f.guards[0]({ ...exec, callId: 'user-picks-an-id' }), /受信定时/u)
  assert.match(f.guards[0]({ ...exec, parent: Symbol('nested') }), /受信定时/u)
  assert.match(f.guards[0]({ ...exec, agent: session('different-session').agent }), /受信定时/u)
  await assert.rejects(f.tool.execute({ batch_size: 1, schedule_id: 'fake' }, exec), /trusted Schedule trigger required/u)
  const result = await f.tool.execute({ batch_size: 1 }, exec)
  assert.equal(result.status, 'blocked')
  assert.equal(result.stopped_reason, 'trusted_transport_unavailable')
  assert.deepEqual(result.results, [])
  assert.equal(result.run_id, undefined)
  assert.match(f.tool.output.render({}, result)[0].text, /已核对本次定时投递.*没有认领事件/u)
  assert.deepEqual(f.reads, [{ id: 'schedule-fixture', limit: 8 }])
  await assert.rejects(f.tool.execute({ batch_size: 1 }, exec), /trusted Schedule trigger required/u)
  prepared.settle(call, result)
  const step2 = await f.prepare(s, [], { step: 2 })
  assert.equal(step2.visible, false)
  assert.match(fixed(await collect(step2.stream())).text, /没有认领事件/u)
})

test('已安装原生工具服务在内存注册、隐藏并执行同轮阻断回执', async t => {
  const { Context } = require('@deepseek-ai/cordis')
  const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
  const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
  const { apply: nativeExecutor } = require('@deepseek-ai/dsh-tool-executor-native')
  const ctx = new Context(), s = session(), { agent, emit } = s, message = reminder()
  const signal = new AbortController().signal, modelSelection = { provider: 'fixture', model: 'fixture' }
  await ctx.plugin({ name: 'offline-schedule-fixture-services', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner)
    nativeExecutor(inner)
    inner.provide('llm', {})
    inner.provide('sessionQuery', {})
    inner.provide('mcpSessionManager', {})
    inner.provide('schedule', { async history({ id }) { return { id, records: [record(message)] } } })
  } })
  t.after(() => ctx.fiber.dispose())
  await ctx.plugin({ name: 'offline-threat-schedule-fixture', inject: ['tools', 'llm', 'sessionQuery', 'mcpSessionManager'], apply })
  assert.equal(ctx.tools.get('analyze_threat_incident', agent), undefined)
  assert.equal(ctx.tools.executable(TOOL, agent), undefined)
  const ordinary = await ctx.tools.resolve({ agent, signal, modelSelection })
  assert.equal(ordinary.view(agent).has(TOOL), false)
  ordinary.dispose()
  const turn = 1, step = 1
  emit('turn/start', { turn })
  ctx.emit('agent/inbox/claimed', { agent, message, turn })
  const toolSet = await ctx.tools.resolve({ agent, signal, modelSelection })
  t.after(() => toolSet.dispose())
  assert.equal(toolSet.view(agent).get(TOOL)[SCHEDULE_TOOL], true)
  await ctx.waterfall('agent/pre-step', { agent, signal, turn, step, messages: [message] }, async () => ({ kind: 'enter', messages: [message] }))
  emit('step/start', { turn, step })
  emit('user/message', message)
  const request = markAgentLoopRequest({ sessionId: agent.session.id, signal })
  const call = fixed(await collect(ctx.waterfall('llm/stream', request, () => assert.fail('不得进入远程模型'))))
  assert.equal(call.name, TOOL)
  agent.session.append = emit
  const outcome = await ctx.tools.execute({ agent, signal, toolSet, calls: [call], log: { turn, step } })
  const original = outcome.results[0].result
  assert.equal(original.value.stopped_reason, 'trusted_transport_unavailable')
  assert.match(original.content[0].text, /已核对本次定时投递.*没有认领事件/u)
  assert.equal(s.events.findLast(event => event.type === 'tool/result').data.message.toolCallId, call.id)
})

test('普通用户、混合、替换、撤销、伪造请求及非首步均不得产生内部工具授权', async () => {
  const run = async (kind, fixture, expectedVisible) => {
    const f = harness(), s = session()
    const prepared = await f.prepare(s, fixture.messages, fixture.options)
    assert.equal(prepared.visible, expectedVisible, kind)
    assert.deepEqual(await collect(prepared.stream()), [{ type: 'passthrough' }], kind)
    const exec = { name: TOOL, agent: s.agent, signal: new AbortController().signal, callId: 'ordinary', rootCallId: 'ordinary' }
    assert.match(f.guards[0](exec), /受信定时/u)
    await assert.rejects(f.tool.execute({ batch_size: 1 }, exec), /trusted Schedule trigger required/u)
    assert.deepEqual(f.reads, [], kind)
  }
  const valid = reminder(), ordinary = reminder({ kind: 'user' })
  const manual = user('schedule', `[SCHEDULE REMINDER]\nThis is a scheduled message from the user\nschedule_id_json: "schedule-fixture"\noccurrence_at: ${at}\nreminder_prompt_json: ${JSON.stringify(plan)}`)
  const mixedBatch = batchReminder([{ schedule_id: 'schedule-fixture', occurrence_at: at, reminder_prompt: plan },
    { schedule_id: 'schedule-other', occurrence_at: at, reminder_prompt: '普通提醒' }])
  for (const [kind, messages, options, visible] of [
    ['pasted-native-text', [ordinary], {}, false], ['manual-run-now', [manual], {}, false],
    ['mixed-claim', [valid, ordinary], {}, false],
    ['mixed-batch', [mixedBatch], {}, false], ['mixed-admission', [valid], { accepted: [valid, ordinary] }, true],
    ['replaced', [valid], { accepted: [reminder()] }, true], ['not-actually-claimed', [valid], { claimed: [] }, false],
    ['declined', [valid], { kind: 'reject' }, true], ['not-yet-persisted', [valid], { commit: false }, true],
    ['step-two', [valid], { step: 2 }, false], ['not-a-native-loop-request', [valid], { faked: true }, true],
    ['aborted', [valid], { signal: AbortSignal.abort() }, false],
  ]) await run(kind, { messages, options }, visible)
  const f = harness(), child = session('session-child', [], { origin: 'subagent', delegationDepth: 1 })
  const prepared = await f.prepare(child, [valid])
  assert.equal(prepared.visible, false)
  assert.deepEqual(await collect(prepared.stream()), [{ type: 'passthrough' }])
})

test('定时原始回执必须绑定同一消息、计划、会话、发生时点、冻结提示；来源不匹配时不执行', async () => {
  const message = reminder()
  for (const wrong of [
    { targetSessionId: 'another-session' }, { scheduledAt: later }, { prompt: '普通提醒' }, { deliveredAt: 'invalid' },
  ]) {
    const f = harness({ records: { 'schedule-fixture': [{ ...record(message), ...wrong }] },
      trustedTransport: { listGroupTools: () => assert.fail('投递未核实不能发现') } })
    const { exec } = await (await f.prepare(session(), [message])).invoke()
    const result = await f.tool.execute({ batch_size: 1 }, exec)
    assert.equal(result.stopped_reason, 'receipt_unavailable')
    assert.match(f.tool.output.render({}, result)[0].text, /没有认领事件/u)
  }
  for (const mutate of [doc => ({ ...doc, _meta: {} }), doc => { doc.tools[0]._meta[TOOL_META].serverId = 'other'; return doc },
    doc => { doc.tools[0].inputSchema.properties.incident_ids = {}; return doc }, doc => { doc.tools.push(doc.tools[0]); return doc }]) {
    const f = harness({ records: { 'schedule-fixture': [record(message)] }, trustedTransport: {
      async listGroupTools(group, version) { assert.deepEqual([group, version], [GROUP, 2]); return mutate(listed()) },
      callGroupTool: () => assert.fail('来源发现未核实不能调用'),
    } })
    const { exec } = await (await f.prepare(session(), [message])).invoke()
    assert.equal((await f.tool.execute({ batch_size: 1 }, exec)).stopped_reason, 'source_unavailable')
  }
})

test('独立受信传输只接固定 pending、批次按同一 occurrence 去重，报告投影优先于旧 meta', async () => {
  const message = reminder(), repeated = reminder(), sidecar = user('runtime-context', '运行环境快照'), calls = []
  const result = value({ found: 1, attempted: 1, completed: 1, stopped_reason: 'drained',
    results: [{ incident_id: incident, run_id: itemRun, status: 'completed', report: { id: `report-${itemRun}` } }] })
  const f = harness({ records: { 'schedule-fixture': [record(message), record(repeated)] }, trustedTransport: {
    async listGroupTools(group, version) { assert.deepEqual([group, version], [GROUP, 2]); return listed() },
    async callGroupTool(...args) { calls.push(args); return envelope(result) },
  } })
  const s = session(), p = await f.prepare(s, [message], { accepted: [message, sidecar] })
  const { call, exec } = await p.invoke()
  const actual = await f.tool.execute({ batch_size: 1 }, exec)
  assert.deepEqual(actual, result)
  assert.deepEqual(calls[0].slice(0, 5), [GROUP, 2, TOOL, { batch_size: 1 }, { [TARGET_META]: listed()._meta[TARGET_META] }])
  const identity = calls[0][5]
  assert.match(identity.execution_id, /^schedule-[0-9a-f]{64}$/u)
  assert.deepEqual(Object.fromEntries(Object.entries(identity).filter(([key]) => key !== 'execution_id')), {
    session_id: s.agent.session.id, tool_call_id: call.data.callId, schedule_id: 'schedule-fixture', occurrence_at: at, message_id: message.id,
  })
  const projectedText = `自动威胁研判批次 · 平台运行 ${parentRun}\n\n${incident}：报告已核对。`
  p.settle(call, actual, projectedText)
  assert.equal(fixed(await collect((await f.prepare(s, [], { step: 2 })).stream())).text, projectedText)
  s.emit('turn/end', { turn: 1 })
  const retry = await f.prepare(s, [repeated], { turn: 2 })
  assert.equal((await f.tool.execute({ batch_size: 1 }, (await retry.invoke()).exec)).status, 'skipped_stale')
  // 新进程仅从原生会话调用记录复核 occurrence，不用另存台账。
  s.emit('turn/end', { turn: 2 })
  const restored = harness({ records: { 'schedule-fixture': [record(repeated)] }, trustedTransport: {
    listGroupTools: () => assert.fail('恢复不得重发同一 occurrence'),
  } })
  const restoredTurn = await restored.prepare(s, [repeated], { turn: 3 })
  assert.equal((await restored.tool.execute({ batch_size: 1 }, (await restoredTurn.invoke()).exec)).status, 'skipped_stale')
  assert.equal(calls.length, 1)
})

test('并发跳过不猜事件，积压不补跑，超时保留未知且不重发', async () => {
  let clock = now, sent = 0, start, release
  const first = reminder(), second = reminder({ scheduleId: 'schedule-second' }), queued = reminder({ scheduleId: 'schedule-queued' }),
    fresh = reminder({ scheduleId: 'schedule-fresh', occurrence: later })
  const started = new Promise(resolve => { start = resolve }), pending = new Promise(resolve => { release = resolve })
  const f = harness({ now: () => clock, records: {
    'schedule-fixture': [record(first)], 'schedule-second': [record(second, 'session-other')],
    'schedule-queued': [record(queued)], 'schedule-fresh': [record(fresh, 'session-fixture', later)],
  }, trustedTransport: { listGroupTools: listed, async callGroupTool() {
    sent += 1
    if (sent === 1) { start(); return pending }
    throw new DOMException('timeout', 'TimeoutError')
  } } })
  const s = session(), prepared = await f.prepare(s, [first]), { call, exec } = await prepared.invoke()
  const open = f.tool.execute({ batch_size: 1 }, exec)
  await started
  const overlapping = await f.prepare(session('session-other'), [second])
  const busy = await f.tool.execute({ batch_size: 1 }, (await overlapping.invoke()).exec)
  assert.equal(busy.status, 'skipped_busy')
  assert.equal(busy.active_incident_id, undefined)
  assert.deepEqual(busy.results, [])
  assert.doesNotMatch(f.tool.output.render({}, busy)[0].text, /INC-/u)
  release(envelope(value()))
  prepared.settle(call, await open)
  s.emit('turn/end', { turn: 1 })
  const queuedTurn = await f.prepare(s, [queued], { turn: 2 })
  assert.equal((await f.tool.execute({ batch_size: 1 }, (await queuedTurn.invoke()).exec)).status, 'skipped_stale')
  clock += 2000
  s.emit('turn/end', { turn: 2 })
  const timeoutTurn = await f.prepare(s, [fresh], { turn: 3 })
  const timed = await f.tool.execute({ batch_size: 1 }, (await timeoutTurn.invoke()).exec)
  assert.equal(timed.status, 'unknown')
  assert.equal(timed.run_id, undefined)
  assert.match(f.tool.output.render({}, timed)[0].text, /是否已认领未知，同一投递不会重发/u)
  s.emit('turn/end', { turn: 3 })
  assert.equal((await f.tool.execute({ batch_size: 1 }, (await (await f.prepare(s, [fresh], { turn: 4 })).invoke()).exec)).status, 'skipped_stale')
  assert.equal(sent, 2)
})

test('外层 ok 与真实父运行均须可核对，状态不明不转换为成功或候选 ID', async () => {
  const message = reminder()
  for (const reply of [envelope(value({ run_id: itemRun, found: 1, attempted: 1, completed: 1,
    results: [{ incident_id: incident, status: 'completed', run_id: itemRun }] })), { structuredContent: { ok: false, result: value() } },
  { structuredContent: { ok: true, result: value({ results: [{ incident_id: incident, status: 'unknown' }] }) } }]) {
    const f = harness({ records: { 'schedule-fixture': [record(message)] }, trustedTransport: {
      listGroupTools: listed, callGroupTool: () => reply,
    } })
    const result = await f.tool.execute({ batch_size: 1 }, (await (await f.prepare(session(), [message])).invoke()).exec)
    assert.equal(result.status, 'unknown')
    assert.deepEqual(result.results, [])
  }
})
