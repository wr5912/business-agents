import { createHash, randomBytes } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { runtimeRequire } from '../runtime-require.mjs'

export const TOOL = 'analyze_pending_threat_incidents'
export const GROUP = 'threat-schedule'
export const SCHEDULE_TOOL = Symbol.for('security-operations.threat-schedule-tool')
const TARGET_META = 'io.deepseek.dsh/mcp-group-target'
const TOOL_META = 'io.deepseek.dsh/mcp-group-tool'
const CALL_PREFIX = 'scheduled-threat-v2-'
const callPrefix = execution => `${CALL_PREFIX}${execution.slice(9, 29)}-`
export const isScheduleCallId = id => typeof id === 'string' && /^scheduled-threat-v2-[0-9a-f]{20}-[A-Za-z0-9_-]{16}$/.test(id)
const ARGS = Object.freeze({ batch_size: 1 })
const ARG_JSON = JSON.stringify(ARGS)
const SIDECARS = new Set(['runtime-context', 'model-selection', 'policy-confirmation'])
const OLD_PROVIDERS = new Set(['threat-analysis-automation', 'threat-analysis-delivery'])
const PENDING_FAILURES = new Set(['pending_fetch_failed', 'pending_response_invalid'])
const RUN = /^run-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const INCIDENT = /^INC-\d{8}-\d{6}$/
const object = value => !!value && typeof value === 'object' && !Array.isArray(value)
const text = message => message?.content?.length === 1 && message.content[0]?.type === 'text' ? message.content[0].text : undefined
const time = iso => typeof iso === 'string' && Number.isFinite(Date.parse(iso)) && new Date(iso).toISOString() === iso
const sessionId = agent => agent?.session?.id
const root = agent => {
  const id = sessionId(agent), header = agent?.session?.header
  return typeof id === 'string' && id.length > 0 && id === agent.id && id === header?.id
    && header.agentPreset === 'security-operations-expert' && (header.delegationDepth ?? 0) === 0 && header.origin === undefined
}
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex')

function threatPrompt(text) {
  if (typeof text !== 'string' || text.length > 1024) return false
  try {
    const value = JSON.parse(text)
    return object(value) && Object.keys(value).length === 3 && value.type === 'threat-analysis.pending'
      && value.version === 1 && value.batchSize === 1
  } catch { return false }
}

function parseReminder(message) {
  if (message?.role !== 'user' || message.source?.kind !== 'schedule' || typeof message.id !== 'string' || !message.id) return
  const body = text(message)
  if (typeof body !== 'string' || body.length > 64_000) return
  const [header, origin, payload, ...extra] = body.split('\n')
  // 本业务只接本会话 RRULE 的自然到期。原生立即运行也写 kind=schedule，但使用单条消息格式。
  if (header !== '[SCHEDULE REMINDER BATCH]' || origin !== 'This is a scheduled message from the user'
    || extra.length || !payload?.startsWith('reminders_json: ')) return
  try {
    const items = JSON.parse(payload.slice('reminders_json: '.length))
    const valid = item => {
      return object(item) && typeof item.schedule_id === 'string' && item.schedule_id.length > 0 && item.schedule_id.length <= 128
        && time(item.occurrence_at) && threatPrompt(item.reminder_prompt)
    }
    if (!Array.isArray(items) || !items.length || items.some(item => !valid(item))) return
    return items.map(item => ({ scheduleId: item.schedule_id, occurrenceAt: item.occurrence_at,
      prompt: item.reminder_prompt, messageId: message.id, body }))
  } catch { /* 来源不完整或夹入其他提醒，不获得执行权。 */ }
}

function currentStep(events, turn, step) {
  const turnBoundary = events.findLast(event => ['turn/start', 'turn/end'].includes(event.type))
  const stepBoundary = events.findLast(event => ['step/start', 'step/end'].includes(event.type))
  return turnBoundary?.type === 'turn/start' && turnBoundary.data.turn === turn
    && stepBoundary?.type === 'step/start' && stepBoundary.data.turn === turn && stepBoundary.data.step === step
    ? stepBoundary : undefined
}

function committedReminder(events, step, reminder) {
  const business = events.filter(event => event.type === 'user/message' && event.seq > step.seq && !SIDECARS.has(event.data?.source?.kind))
  return business.length > 0 && business.every(event => parseReminder(event.data))
    && business.some(event => event.data.id === reminder.messageId && text(event.data) === reminder.body)
}

export function pairedScheduleMarkdown(events, turn, step) {
  const last = events.findLast(event => ['tool/result', 'assistant/message', 'user/message'].includes(event.type)
    && !(event.type === 'user/message' && SIDECARS.has(event.data?.source?.kind)))
  if (last?.type !== 'tool/result' || last.data.turn !== turn || last.data.step !== step - 1) return
  const message = last.data.message, id = message?.toolCallId
  if (message?.role !== 'tool' || message.source?.kind !== 'tool' || message.source.callId !== id || !isScheduleCallId(id)) return
  const calls = events.filter(event => event.type === 'tool/call' && event.data.callId === id)
  const call = calls[0]
  if (calls.length !== 1 || call.seq >= last.seq || call.data.name !== TOOL || call.data.turn !== turn || call.data.step !== step - 1
    || call.data.arguments !== ARG_JSON || !last.sourceEventSeqs?.includes(call.seq)) return
  if (message.isError || last.data.error) return '自动威胁研判未取得原执行回执。同一投递不会重发。'
  if (last.data.meta?.threat_analysis_batch?.schema_version !== '1.1'
    || !message.content?.length || !message.content.every(block => block.type === 'text' && typeof block.text === 'string')) return
  return message.content.map(block => block.text).join('\n')
}

function batch(status, stopped_reason) {
  return { schema_version: '1.1', status, requested: 1, found: 0, attempted: 0, completed: 0,
    skipped_claim_rejected: 0, failed: 0, stopped_reason, results: [] }
}

function markdown(value) {
  switch (value.stopped_reason) {
    case 'receipt_unavailable': return '自动威胁研判未开始：未能核对本次定时投递的原始回执，没有认领事件。'
    case 'trusted_transport_unavailable': return '自动威胁研判未开始：已核对本次定时投递，但没有能验证定时执行身份的受信连接，没有认领事件。'
    case 'source_unavailable': return '自动威胁研判未开始：本次定时研判的工具来源或接口未核实，没有认领事件。'
    case 'receipt_unknown': return '自动威胁研判没有取得可核对的运行回执。是否已认领未知，同一投递不会重发。'
    case 'stale': return '自动威胁研判投递已跳过：重复或上一轮执行期间积压的投递不会补跑。'
    case 'busy': return '自动威胁研判投递已跳过：上一轮仍在运行，尚未取得可核对的事件标识，没有新增排队任务。'
  }
  const id = value.run_id ? `平台运行：${value.run_id}` : ''
  if (value.status === 'failed') return `自动威胁研判未开始：待研判事件读取失败，没有认领事件。${id ? `\n${id}` : ''}`
  return [`自动威胁研判批次结束：发现 ${value.found} 条，尝试 ${value.attempted} 条，完成 ${value.completed} 条，认领被拒跳过 ${value.skipped_claim_rejected} 条，未完成 ${value.failed} 条。`, id,
    ...value.results.map(row => `- ${row.incident_id}：${row.status === 'completed' ? '已完成' : row.status === 'skipped_claim_rejected' ? '认领冲突，已跳过' : row.status === 'unknown' ? '结果待核验' : '未完成'}`),
  ].filter(Boolean).join('\n')
}

async function confirmsDelivery(schedule, reminder, targetSessionId, signal, now) {
  if (typeof schedule?.history !== 'function' || Date.parse(reminder.occurrenceAt) > now()) return false
  // 原生服务先唤醒 Session、再提交投递回执。只等同一只读记录可见，不重复执行组合。
  for (let attempt = 0; attempt < 5; attempt += 1) {
    signal.throwIfAborted()
    const page = await schedule.history({ id: reminder.scheduleId, limit: 8 })
    if (page?.id !== reminder.scheduleId || !Array.isArray(page.records)) return false
    const matching = page.records.filter(record => record?.messageId === reminder.messageId)
    if (matching.length) {
      const record = matching[0]
      return matching.length === 1 && record.targetSessionId === targetSessionId && record.scheduledAt === reminder.occurrenceAt
        && record.prompt === reminder.prompt && time(record.deliveredAt) && Date.parse(record.deliveredAt) >= Date.parse(record.scheduledAt)
    }
    if (attempt < 4) await delay(25, undefined, { signal })
  }
  return false
}

function pendingToolBinding(listed) {
  const target = listed?._meta?.[TARGET_META]
  const tools = Array.isArray(listed?.tools) ? listed.tools.filter(tool => tool?.name === TOOL) : []
  const tool = tools[0], owner = tool?._meta?.[TOOL_META], schema = tool?.inputSchema
  if (target?.version !== 2 || typeof target.digest !== 'string' || !/^[a-f0-9]{64}$/.test(target.digest) || tools.length !== 1
    || owner?.serverId !== 'platform-compositions' || owner.kind !== 'tool' || owner.sourceName !== TOOL
    || schema?.type !== 'object' || schema.additionalProperties !== false || schema.required?.length !== 1 || schema.required[0] !== 'batch_size'
    || Object.keys(schema.properties ?? {}).length !== 1 || schema.properties?.batch_size?.type !== 'integer'
    || schema.properties.batch_size.const !== 1) return
  return { [TARGET_META]: { version: 2, digest: target.digest } }
}

function compositionResult(reply) {
  if (reply?.isError || reply?._truncated || reply?.structuredContent?._truncated) return
  const block = Array.isArray(reply?.content) && reply.content.length === 1 ? reply.content[0] : undefined
  let envelope
  try { envelope = reply?.structuredContent ?? (block?.type === 'text' ? JSON.parse(block.text) : reply) }
  catch { return }
  const value = envelope?.result, rows = value?.results
  if (envelope?.ok !== true || envelope._truncated || !object(value) || value._truncated || value.schema_version !== '1.1' || !RUN.test(value.run_id ?? '')
    || !['completed', 'failed'].includes(value.status) || value.requested !== 1 || ![0, 1].includes(value.attempted)
    || ![0, 1].includes(value.completed) || ![0, 1].includes(value.failed)
    || (value.status === 'failed' ? !PENDING_FAILURES.has(value.stopped_reason) || value.found !== 0
      : value.stopped_reason !== (value.found === 0 ? 'empty' : rows?.length === value.found ? 'drained' : 'max_events'))
    || !Number.isSafeInteger(value.found) || value.found < 0 || value.found > 100
    || !Number.isSafeInteger(value.skipped_claim_rejected) || value.skipped_claim_rejected < 0
    || !Array.isArray(rows) || rows.length > value.found || rows.length !== value.attempted + value.skipped_claim_rejected
    || rows.filter(row => row?.status === 'completed').length !== value.completed
    || rows.filter(row => row?.status === 'skipped_claim_rejected').length !== value.skipped_claim_rejected
    || (value.status === 'failed' ? rows.length !== 0 || value.failed !== 1 : value.failed !== value.attempted - value.completed)
    || rows.some(row => !object(row) || !INCIDENT.test(row.incident_id ?? '') || !/^[a-z][a-z0-9_-]{0,63}$/.test(row.status ?? '')
      || (row.run_id === undefined ? !['unknown', 'execution_failed'].includes(row.status) : !RUN.test(row.run_id) || row.run_id === value.run_id))
    || new Set(rows.map(row => row.incident_id)).size !== rows.length) return
  return value
}

const fixedText = async function* (value) {
  if (value) {
    yield { type: 'block-start', index: 0, blockType: 'text' }
    yield { type: 'text-delta', index: 0, text: value }
    yield { type: 'block-end', index: 0, block: { type: 'text', text: value } }
  }
  yield { type: 'finish', reason: { kind: 'stop' } }
}

function protectUnavailableSchedules(ctx) {
  const unavailable = { kind: 'deny', reason: '当前没有可验证定时身份的研判入口，不能创建、修改周期或恢复自动研判。' }
  ctx.on('tools/pre-execute', async (exec, next) => {
    const { name, arguments: args } = exec
    if (name !== 'schedule_create' && name !== 'schedule_edit') return next()
    if (threatPrompt(args?.prompt)) return unavailable
    // 暂停、删除及只改标题不会接通执行入口；其他任务仍由原生日程工具办理。
    if (name !== 'schedule_edit' || args?.action !== 'update' || typeof args.id !== 'string'
      || (args.active !== true && ['prompt', 'rrule', 'target'].every(field => args[field] === undefined))) return next()
    exec.signal.throwIfAborted()
    const schedule = ctx.get?.('schedule') ?? ctx.schedule
    let task
    try { task = await schedule.view({ id: args.id }) }
    catch { exec.signal.throwIfAborted(); return { kind: 'deny', reason: '未核实该日程，未提交修改。' } }
    exec.signal.throwIfAborted()
    return threatPrompt(task?.prompt) ? unavailable : next()
  })
}

/** 安装独立于旧执行器的定时桥。普通 MCP 签名/Bearer 不含定时身份；生产未连接受信传输。 */
export function installThreatScheduleBridge(ctx, { historyMarkdown, separateHistoryNotices, trustedTransport, runPending, now = Date.now, callTimeoutMs = 44 * 60_000 } = {}) {
  const { isAgentLoopRequest } = runtimeRequire()('@deepseek-ai/dsh-llm')
  if (!trustedTransport && !runPending) protectUnavailableSchedules(ctx)
  const claims = new WeakMap(), admitted = new Map(), processed = new Set()
  let active, lastFinished = 0

  ctx.on('agent/inbox/claimed', ({ agent, message, turn }) => {
    if (!root(agent)) return
    if (claims.get(agent)?.turn !== turn) claims.set(agent, { turn, messages: [] })
    claims.get(agent).messages.push(message)
  })
  ctx.on('agent/pre-step', async ({ agent, turn, step, messages, signal }, next) => {
    const id = sessionId(agent), claim = claims.get(agent)
    claims.delete(agent)
    if (id) admitted.delete(id)
    const original = root(agent) && step === 1 && claim?.turn === turn && claim.messages.length === messages.length
      && messages.every((message, index) => message.id === claim.messages[index].id && text(message) === text(claim.messages[index]))
      && messages.length ? messages.map(parseReminder) : undefined
    let decision = await next()
    if (!id || signal.aborted || decision.kind !== 'enter') return decision
    if (separateHistoryNotices && decision.messages.some(message => message.source?.kind === 'subagent-settled')) {
      decision = separateHistoryNotices(agent, messages, decision)
    }
    const state = { agent, turn, step, signal, messages: decision.messages.slice() }
    if (original?.every(Boolean)) {
      const kept = decision.messages.filter(message => !SIDECARS.has(message.source?.kind))
      if (kept.length === original.length && original.every(items => kept.filter(message => message.id === items[0].messageId
        && message.source?.kind === 'schedule' && text(message) === items[0].body).length === 1)) {
        state.reminder = original.flat().sort((left, right) => right.occurrenceAt.localeCompare(left.occurrenceAt))[0]
      }
    }
    admitted.set(id, state)
    return decision
  }, { prepend: true })
  ctx.on('session/event', (session, event) => {
    if (event.type === 'turn/end') admitted.delete(session.id)
  })
  ctx.on('agent/disposed', ({ agent }) => { claims.delete(agent); admitted.delete(sessionId(agent)) })
  ctx.on('agent/created', ({ agent }) => {
    if (!OLD_PROVIDERS.has(agent.model?.current()?.provider)) return
    const native = route => route?.model && route.provider && !OLD_PROVIDERS.has(route.provider)
    const route = agent.session.snapshotEvents().findLast(event => event.type === 'request/header' && native(event.data?.header?.config))?.data.header.config
      ?? (native(agent.options) ? agent.options : undefined)
    if (route) agent.model.select(route)
  })
  ctx.on('llm/stream', (request, next) => {
    const state = admitted.get(request.sessionId)
    if (!state || state.signal !== request.signal || request.signal.aborted || !isAgentLoopRequest(request)) return next()
    const events = state.agent.session.snapshotEvents(), boundary = currentStep(events, state.turn, state.step)
    if (!boundary) return next()
    const reminder = state.reminder
    if (reminder && committedReminder(events, boundary, reminder)) {
      if (state.callId) return fixedText('本次定时工具请求已经提交，不会重复发起。')
      state.executionId = `schedule-${hash([request.sessionId, reminder.scheduleId, reminder.occurrenceAt])}`
      state.callId = `${callPrefix(state.executionId)}${randomBytes(12).toString('base64url')}`
      const call = { type: 'tool-call', id: state.callId, name: TOOL, arguments: ARG_JSON }
      return (async function* () {
        request.signal.throwIfAborted()
        yield { type: 'block-start', index: 0, blockType: 'tool-call' }
        yield { type: 'tool-call-delta', index: 0, id: call.id, name: TOOL, argumentsDelta: ARG_JSON }
        yield { type: 'block-end', index: 0, block: call }
        yield { type: 'finish', reason: { kind: 'tool-calls' } }
      })()
    }
    if (state.messages.some(message => ['user', 'schedule'].includes(message.source?.kind))) return next()
    const paired = pairedScheduleMarkdown(events, state.turn, state.step)
    if (paired !== undefined) return fixedText(paired)
    if (!historyMarkdown) return next()
    return (async function* () {
      const history = await historyMarkdown(state.agent, events, state.turn, state.messages)
      request.signal.throwIfAborted()
      yield* typeof history === 'string' ? fixedText(history) : next()
    })()
  })

  const eligible = exec => {
    const id = sessionId(exec.agent), state = admitted.get(id)
    if (!root(exec.agent) || !state?.reminder || !state.callId || state.used || state.signal.aborted || exec.signal.aborted
      || exec.parent || exec.callId !== state.callId || exec.rootCallId !== state.callId || state.agent !== exec.agent) return
    const events = exec.agent.session.snapshotEvents(), boundary = currentStep(events, state.turn, state.step)
    if (!boundary || !committedReminder(events, boundary, state.reminder)) return
    const calls = events.filter(event => event.type === 'tool/call' && event.data.callId === exec.callId)
    if (calls.length !== 1 || calls[0].seq <= boundary.seq || calls[0].data.name !== TOOL
      || calls[0].data.turn !== state.turn || calls[0].data.step !== state.step || calls[0].data.arguments !== ARG_JSON) return
    return { id, state, events, call: calls[0] }
  }
  ctx.tools.guard(exec => exec.name === TOOL && !eligible(exec) ? '自动威胁研判只接受本次受信定时投递。' : undefined)
  ctx.tools.register({
    name: TOOL, [SCHEDULE_TOOL]: true,
    description: '仅承接受信定时投递，不接受普通消息发起。',
    parameters: { type: 'object', required: ['batch_size'], additionalProperties: false, properties: { batch_size: { type: 'integer', const: 1 } } },
    output: { schema: { type: 'object', additionalProperties: true }, render: (_args, value) => [{ type: 'text', text: markdown(value) }],
      presentationMeta: (_args, value) => ({ threat_analysis_batch: value }) },
    timeoutMs: 45 * 60_000,
    isConcurrencySafe: () => false,
    async execute(args, exec) {
      const found = eligible(exec)
      if (!found || !object(args) || Object.keys(args).length !== 1 || args.batch_size !== 1) throw new Error('trusted Schedule trigger required')
      const { id, state, events, call } = found, { reminder } = state
      state.used = true
      const occurrence = state.executionId, prefix = callPrefix(occurrence)
      if (processed.has(occurrence) || events.some(event => event.type === 'tool/call' && event.seq < call.seq
        && event.data.name === TOOL && event.data.arguments === ARG_JSON && isScheduleCallId(event.data.callId)
        && event.data.callId.startsWith(prefix))) return batch('skipped_stale', 'stale')
      processed.add(occurrence)
      if (processed.size > 256) processed.delete(processed.values().next().value)
      if (active) return batch('skipped_busy', 'busy')
      const previous = events.findLast(event => event.type === 'tool/result' && ['completed', 'failed', 'unknown', 'blocked'].includes(event.data.meta?.threat_analysis_batch?.status))
      if (Date.parse(reminder.occurrenceAt) <= Math.max(lastFinished, previous?.time ?? 0)) return batch('skipped_stale', 'stale')
      active = state
      try {
        let receipt
        try { receipt = await confirmsDelivery(ctx.get?.('schedule') ?? ctx.schedule, reminder, id, exec.signal, now) }
        catch { /* 不通过其他来源推断投递。 */ }
        exec.signal.throwIfAborted()
        if (!receipt) return batch('blocked', 'receipt_unavailable')
        const signal = AbortSignal.any([exec.signal, AbortSignal.timeout(callTimeoutMs)])
        if (runPending) {
          try {
            const reply = await runPending(exec, occurrence, signal)
            return !signal.aborted && compositionResult(reply) || batch('unknown', 'receipt_unknown')
          } catch { return batch('unknown', 'receipt_unknown') }
        }
        if (!trustedTransport) return batch('blocked', 'trusted_transport_unavailable')
        if (typeof trustedTransport.listGroupTools !== 'function' || typeof trustedTransport.callGroupTool !== 'function') return batch('blocked', 'source_unavailable')
        let binding
        try { binding = pendingToolBinding(await trustedTransport.listGroupTools(GROUP, 2, AbortSignal.any([exec.signal, AbortSignal.timeout(120_000)]))) }
        catch { /* 发现失败时没有发送执行调用。 */ }
        exec.signal.throwIfAborted()
        if (!binding) return batch('blocked', 'source_unavailable')
        // 此内部元数据不是跨服务证明。任何未来传输必须独立验证真实到期与本次执行身份。
        const execution = Object.freeze({ execution_id: occurrence, session_id: id, tool_call_id: exec.callId,
          schedule_id: reminder.scheduleId, occurrence_at: reminder.occurrenceAt, message_id: reminder.messageId })
        try {
          const reply = await trustedTransport.callGroupTool(GROUP, 2, TOOL, ARGS, binding, execution, signal)
          return !signal.aborted && compositionResult(reply) || batch('unknown', 'receipt_unknown')
        } catch { return batch('unknown', 'receipt_unknown') }
      } finally {
        lastFinished = now()
        active = undefined
      }
    },
  }, { when: ({ agent, signal }) => {
    if (signal.aborted || !root(agent)) return false
    const candidate = claims.get(agent)
    if (!candidate?.messages.length || !candidate.messages.every(parseReminder)) return false
    const boundary = agent.session.snapshotEvents().findLast(event => ['turn/start', 'turn/end', 'step/start', 'step/end'].includes(event.type))
    return boundary?.type === 'turn/start' && boundary.data.turn === candidate.turn
  } })
}
