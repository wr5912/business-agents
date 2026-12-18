import { ownsLoopRequest } from './runtime-require.mjs'
import { randomUUID } from 'node:crypto'
import { canonicalToolName, canonicalToolEvents } from './mcp-tool-identity.mjs'

export const name = 'operation-result-delivery'
export const inject = ['llm', 'mcpSessionManager']

const DELIVERY_PROVIDER = 'security-operation-delivery'
export const CONTROLLED_OUTPUT_MARKER = '[security-operation-controlled-output/v1]'
const EMERGENCY_PREFIX = 'mcp__emergency-action__'
const DELIVERY_SOURCES = Object.freeze({
  'emergency-action': [
    'prepare_emergency_action', 'revise_emergency_action', 'get_emergency_action',
    'list_emergency_actions', 'get_emergency_action_result', 'cancel_emergency_action',
  ],
})
const CONFIRMATION_SOURCES = new Set([
  'emergency-confirmation-runtime',
])
const queuedOutputs = new Map()
const modelContinuations = new Set()
const postDeliveryInteractions = new Map()
const originalRoutes = new Map()

/** 首轮固定交付前尚无原生请求头；只读复用同一模块捕获的实际路由。 */
export function getOriginalRoute(sessionId) {
  const route = originalRoutes.get(sessionId)
  return route ? { provider: route.provider, model: route.model } : undefined
}

function record(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null
}

function compactText(value, maximum = 180) {
  if (typeof value !== 'string') return null
  const text = value.replace(/\s+/g, ' ').trim()
  if (!text) return null
  return text.length <= maximum ? text : `${text.slice(0, maximum - 1)}…`
}

function line(label, value) {
  const text = compactText(value, 256)
  return text ? `${label}：${text}` : null
}

function operationLine(operationId) {
  return /^op_[a-f0-9]{32}$/.test(operationId ?? '') ? `操作号：${operationId}` : null
}

function joinLines(...values) {
  return values.flat().filter(Boolean).join('\n')
}

function toolText(message) {
  if (!Array.isArray(message?.content)) return null
  const block = message.content.find(item => item?.type === 'tool-result')
  const content = Array.isArray(block?.content) ? block.content : message.content
  const text = content.find(item => item?.type === 'text')?.text
  return typeof text === 'string' ? text : null
}

function toolResult(events, event) {
  const message = event?.data?.message
  const callId = message?.source?.callId ?? message?.toolCallId
  const call = events.findLast(item => item.type === 'tool/call' && item.data?.callId === callId)
  if (!call || typeof call.data?.name !== 'string') return null
  let args = {}
  try { args = JSON.parse(call.data.arguments ?? '{}') } catch { /* Invalid args are represented as no trusted operation id. */ }
  const rawText = toolText(message)
  let value = null
  try { value = JSON.parse(rawText) } catch { /* Transport and tool errors are often plain text. */ }
  return {
    name: call.data.name,
    args: record(args) ?? {},
    isError: message?.isError === true || message?.content?.some(item => item?.isError === true),
    rawText,
    value: record(value),
  }
}

function envelope(result) {
  if (!result?.value) return { data: null, code: null, message: null }
  if (Object.hasOwn(result.value, 'code')) {
    return {
      data: record(result.value.data),
      code: String(result.value.code),
      message: compactText(result.value.msg ?? result.value.message),
    }
  }
  return { data: result.value, code: '200', message: null }
}

function operationId(result, data) {
  return data?.operation_id ?? result.args?.operationId ?? null
}

function codeFailure(domain, code, operationIdValue) {
  const reasons = {
    '404': '未找到对应操作或当前账号无权读取。',
    '409': '操作状态已变化，当前请求无法继续。',
    '422': '请求参数或当前操作状态不符合要求。',
    '503': `${domain}服务暂时不可用。`,
  }
  return joinLines(
    '处理结果：未完成',
    `原因：${reasons[code] ?? `${domain}服务返回未识别错误。`}`,
    operationLine(operationIdValue),
  )
}

function toolFailure(domain, operationIdValue, rawText) {
  const timedOut = /\b(?:request\s+)?timed?\s*out\b|\btimeout\b/i.test(rawText ?? '')
  return joinLines(
    '处理结果：未完成',
    timedOut
      ? `原因：${domain}服务调用超时，未在等待时间内取得平台回执。`
      : `原因：未取得${domain}服务的有效回执。`,
    operationLine(operationIdValue),
    operationIdValue
      ? '下一步：请稍后只查询该操作，避免重复提交。'
      : '下一步：请稍后重试；当前没有可用于查账的操作号。',
  )
}

function authorityUnknown(operationIdValue) {
  return joinLines(
    '处理结果：无法确认',
    '原因：未获得完整的平台或安全运营系统权威事实。',
    operationLine(operationIdValue),
    operationIdValue ? '下一步：请稍后只查询该操作。' : '下一步：请核对服务状态后重试。',
  )
}

export function formatEmergencyStatus(state, view) {
  if (!view || (!state?.phase && view.phase === 'READY')) {
    return state?.message ?? joinLines('执行结果：待核实', '原因：未取得平台或安全运营系统权威执行结果。')
  }
  const socStatus = view.soc_observation?.evidence?.status
  let result
  if (socStatus === 'SUCCESS') result = '执行结果：成功'
  else if (socStatus === 'FAILED' || socStatus === 'BLOCKED') result = '执行结果：失败'
  else if (socStatus === 'REJECTED') result = '执行结果：审批已拒绝，未执行'
  else if (socStatus === 'RUNNING') result = '当前进度：执行中'
  else if (socStatus === 'AWAITING_APPROVAL') result = '当前进度：待审批'
  else if (view.execution_status === 'SUCCEEDED') result = '执行结果：成功'
  else if (view.execution_status === 'FAILED') result = '执行结果：失败'
  else if (view.approval_status === 'REJECTED') result = '执行结果：审批已拒绝，未执行'
  else if (view.execution_status === 'RUNNING') result = '当前进度：执行中'
  else if (view.approval_status === 'PENDING') result = '当前进度：待审批'
  else if (view.phase === 'SUBMISSION_UNKNOWN') result = '当前进度：提交结果待核实'
  else result = '当前进度：处理中'
  const ids = [operationLine(view.operation_id)]
  if (compactText(view.soc_execution_id, 128)) {
    ids.push(`安全运营系统执行号：${compactText(view.soc_execution_id, 128)}`)
  }
  return joinLines(result, ids)
}

function snapshotValue(snapshot, keys) {
  for (const key of keys) {
    const value = compactText(snapshot?.[key], 160)
    if (value) return value
  }
  return null
}

function emergencySnapshot(data) {
  const envelope = record(data?.snapshot) ?? {}
  return record(envelope.content) ?? envelope
}

/** Fail closed when Platform freezes the opposite of the user's block/unblock intent. */
export function emergencyDraftConflict(data) {
  const snapshot = emergencySnapshot(data)
  const intent = snapshotValue(snapshot, ['intent'])?.toLowerCase() ?? ''
  const actionKey = snapshotValue(snapshot, ['action_key', 'action'])?.toLowerCase() ?? ''
  if (!intent || !actionKey) return null
  const wantsUnblock = /解除.{0,80}封禁|取消.{0,80}封禁|解封|unblock|remove.{0,40}block/i.test(intent)
  const wantsBlock = !wantsUnblock && /封禁|阻断|拉黑|\bblock\b/i.test(intent)
  const isUnblock = actionKey.includes('unblock')
  const isBlock = actionKey.includes('block') && !isUnblock
  if (wantsUnblock && !isUnblock) return `用户意图是解除封禁，但冻结动作是 ${actionKey}`
  if (wantsBlock && !isBlock) return `用户意图是封禁，但冻结动作是 ${actionKey}`
  const wantsFirewall = /防火墙|网络设备|跨厂商|opnsense|(?<![\w-])(?:un)?block-ip(?![\w-])/i.test(intent)
  const wantsHost = /主机(?:侧|设备|上)|\bedr\b|\bwazuh\b/i.test(intent)
  if (wantsFirewall && /^(?:host-)(?:un)?block-ip(?:-port)?$/.test(actionKey)) {
    return `用户指定防火墙动作，但冻结动作是 ${actionKey}`
  }
  if (wantsHost && /^(?:un)?block-ip$/.test(actionKey)) {
    return `用户指定主机动作，但冻结动作是 ${actionKey}`
  }
  const params = record(snapshot.params) ?? {}
  if (snapshotValue(params, ['port']) && /^host-(?:un)?block-ip$/.test(actionKey)) {
    return `用户指定了端口，但冻结动作 ${actionKey} 不包含端口`
  }
  const ruleName = snapshotValue(params, ['rule_name'])
  if (actionKey === 'block-ip' && !ruleName) return '防火墙封禁草案缺少规则名称'
  if (actionKey === 'unblock-ip' && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ruleName ?? '')) {
    return '防火墙解封草案缺少原规则 UUID'
  }
  return null
}

export function emergencyDraftMarkdown(data, nativeQuestion = false) {
  const op = data?.operation_id
  const snapshot = emergencySnapshot(data)
  const actionKey = snapshotValue(snapshot, ['action_key', 'action'])
  const actionNames = {
    'block-ip': '在防火墙上封禁源 IP',
    'unblock-ip': '在防火墙上解除源 IP 封禁',
    'host-block-ip': '封禁源 IP',
    'host-block-ip-port': '封禁源 IP 的指定端口',
    'host-unblock-ip': '解除源 IP 封禁',
    'host-unblock-ip-port': '解除源 IP 的指定端口封禁',
  }
  const action = snapshotValue(snapshot, ['action_name']) ?? actionNames[actionKey] ?? actionKey
  const targetLabel = snapshotValue(snapshot, ['target_name', 'target_label', 'asset_name'])
  const targetHint = snapshotValue(snapshot, ['target_hint', 'target'])
  const target = targetLabel && targetHint && targetLabel !== targetHint
    ? `${targetLabel}（${targetHint}）`
    : targetLabel ?? targetHint
  const params = record(snapshot.params) ?? {}
  const parameters = [
    snapshotValue(params, ['src_ip']) ? `源 IP \`${snapshotValue(params, ['src_ip'])}\`` : null,
    snapshotValue(params, ['port']) ? `端口 \`${snapshotValue(params, ['port'])}\`` : null,
    snapshotValue(params, ['rule_name']) ? `规则标识 \`${snapshotValue(params, ['rule_name'])}\`` : null,
    snapshotValue(params, ['user']) ? `用户 \`${snapshotValue(params, ['user'])}\`` : null,
  ].filter(Boolean).join('；')
  const execution = [
    line('- **用户意图**', snapshot.intent),
    line('- **动作**', action),
    line('- **目标**', target),
    line('- **参数**', parameters),
  ].filter(Boolean).join('\n')
  const impact = [
    line('- **影响**', snapshot.impact),
    line('- **恢复方式**', snapshot.recovery),
  ].filter(Boolean).join('\n')
  const tracking = operationLine(op)?.replace(/^操作号：/, '- **操作号**：`').concat('`')
  return [
    '### 应急指令草案',
    '**状态**：已生成，尚未执行',
    execution ? `#### 执行内容\n${execution}` : null,
    impact ? `#### 影响与恢复\n${impact}` : null,
    tracking ? `#### 操作信息\n${tracking}` : null,
    nativeQuestion
      ? '> 请在下方选择“确认执行”或“取消执行”，也可以输入更多内容。'
      : '> 请在下方选择操作；若选项不可用，仍可在当前会话单独回复“确认执行”。',
  ].filter(Boolean).join('\n\n')
}

function emergencyDelivery(result) {
  const { data, code } = envelope(result)
  const op = operationId(result, data)
  if (result.isError || !result.value) return toolFailure('应急', op, result.rawText)
  if (code !== '200' || !data) return codeFailure('应急', code, op)

  const next = String(data.required_next_action ?? '').toUpperCase()
  if (next === 'CLARIFY' || next === 'SELECT_TARGET') {
    return joinLines(
      '处理结果：需要补充信息',
      line('需要补充', data.clarification_question ?? data.message ?? data.reason),
      operationLine(op),
    )
  }
  if (next === 'UNAVAILABLE' || data.phase === 'UNAVAILABLE') {
    return joinLines(
      '处理结果：未完成',
      line('原因', data.message ?? data.reason ?? data.error?.summary)
        ?? '原因：当前环境不具备该应急动作所需能力。',
      operationLine(op),
    )
  }

  if (data.phase === 'READY' && data.execution_status === 'NOT_SUBMITTED') {
    const conflict = emergencyDraftConflict(data)
    if (conflict) return joinLines(
      '处理结果：未完成',
      `原因：${conflict}，已拒绝进入确认。`,
      operationLine(op),
      '下一步：请重新生成与用户意图一致的应急指令草案。',
    )
    return emergencyDraftMarkdown(data)
  }
  if (['QUEUED', 'SUBMISSION_UNKNOWN', 'ACCEPTED', 'WAIT', 'TERMINAL'].includes(data.phase)) {
    return formatEmergencyStatus(null, data)
  }
  if (['CANCELLED', 'CANCELED'].includes(data.phase)
      || ['cancelled', 'canceled'].includes(data.operation_status)) {
    return joinLines('处理结果：已取消', operationLine(op))
  }
  if (['FAILED', 'REJECTED', 'BLOCKED'].includes(data.phase)
      || ['failed', 'rejected'].includes(data.operation_status)) {
    return joinLines(
      '处理结果：未完成',
      line('原因', data.message ?? data.reason ?? data.error?.summary),
      operationLine(op),
    )
  }
  if (['CREATED', 'RUNNING', 'RESOLVING'].includes(data.phase)) return undefined
  if (result.name === `${EMERGENCY_PREFIX}get_emergency_action`
      || result.name === `${EMERGENCY_PREFIX}get_emergency_action_result`) return authorityUnknown(op)
  return undefined
}

function controlledContext(event) {
  const message = event?.data
  if (event?.type !== 'user/message' || !CONFIRMATION_SOURCES.has(message?.source?.kind)) return undefined
  const text = message.content?.filter(item => item.type === 'text').map(item => item.text).join('') ?? ''
  if (!text.startsWith(CONTROLLED_OUTPUT_MARKER)) return undefined
  const markdown = text.slice(CONTROLLED_OUTPUT_MARKER.length).replace(/^\s+/, '')
  return markdown || undefined
}

export function controlledOutput(markdown) {
  return `${CONTROLLED_OUTPUT_MARKER}\n${markdown}`
}

export function queueControlledOutput(agentId, markdown) {
  if (typeof agentId !== 'string' || !agentId || typeof markdown !== 'string' || !markdown.trim()) {
    throw new Error('invalid controlled operation output')
  }
  queuedOutputs.set(agentId, markdown)
}

/** Let one operation-result turn continue through the configured model route. */
export function continueWithModel(agentId) {
  if (typeof agentId !== 'string' || !agentId) throw new Error('invalid model continuation agent')
  modelContinuations.add(agentId)
}

/**
 * Run a trusted UI interaction after the fixed draft has reached the middle
 * transcript, while the same assistant stream is still live. This is the
 * native DSH boundary where the composer can be taken over without moving the
 * draft itself into the question panel.
 */
export function queuePostDeliveryInteraction(agentId, interaction) {
  if (typeof agentId !== 'string' || !agentId || typeof interaction !== 'function') {
    throw new Error('invalid post-delivery interaction')
  }
  postDeliveryInteractions.set(agentId, interaction)
}

export async function runPostDeliveryInteraction(agentId, signal) {
  const interaction = postDeliveryInteractions.get(agentId)
  postDeliveryInteractions.delete(agentId)
  if (interaction) return interaction(signal)
  return undefined
}

export function deliveryMarkdown(events, turn) {
  const last = events.findLast(event => ['tool/result', 'assistant/message', 'user/message'].includes(event.type))
  const context = controlledContext(last)
  if (context) return context
  if (last?.type !== 'tool/result' || last.data?.turn !== turn) return undefined
  const result = toolResult(events, last)
  if (!result) return undefined
  if (result.name.startsWith(EMERGENCY_PREFIX)) return emergencyDelivery(result)
  return undefined
}

function modelRoute(config, events, captured) {
  if (config.provider !== DELIVERY_PROVIDER) return config
  const original = captured ?? events.findLast(event => event.type === 'request/header'
    && event.data.header.config.provider !== DELIVERY_PROVIDER)?.data.header.config
  if (!original) throw new Error('missing original operation-result model route')
  return original
}

export function apply(ctx) {
  const pending = new Map()
  const canonical = name => canonicalToolName(ctx.mcpSessionManager, name, DELIVERY_SOURCES)
  ctx.on('agent/created', ({ agent }) => {
    const selected = agent.model.current()
    if (selected?.provider === DELIVERY_PROVIDER) {
      agent.model.select(modelRoute(selected, agent.session.snapshotEvents(), agent.options))
    }
  })
  ctx.on('agent/request', async ({ agent, turn, signal }, next) => {
    const config = await next()
    // 首次固定交付可能先于首个模型调用；此时尚无原始 request/header。
    if (config.provider !== DELIVERY_PROVIDER) originalRoutes.set(agent.id, config)
    const events = canonicalToolEvents(agent.session.snapshotEvents(), canonical)
    if (modelContinuations.delete(agent.id)) {
      pending.delete(agent.id)
      queuedOutputs.delete(agent.id)
      return config
    }
    const queued = queuedOutputs.get(agent.id)
    queuedOutputs.delete(agent.id)
    const markdown = queued ?? deliveryMarkdown(events, turn)
    if (typeof markdown === 'string') {
      pending.set(agent.id, { markdown, signal })
      return config
    }
    pending.delete(agent.id)
    return config
  })
  const deliveryAdapter = {
    providerInfo: provider => ({ id: provider, name: '安全操作结果（本地固定输出）' }),
    providerRetryPolicy: () => undefined,
    imageRequestPricing: () => undefined,
    listModels: async () => [],
    resolveModel: async (provider, model) => ({ provider, id: model, name: model }),
    async prepareCall(provider, model, signal) {
      return { model: await this.resolveModel(provider, model, signal), stream: options => this.stream(options) }
    },
    async *stream(request) {
      const delivery = pending.get(request.sessionId)
      if (!ownsLoopRequest(request, delivery?.signal)) throw new Error('controlled operation request mismatch')
      const initialText = delivery.markdown
      if (typeof initialText !== 'string') throw new Error('missing controlled operation result')
      pending.delete(request.sessionId)
      request.signal?.throwIfAborted()
      let text = initialText
      yield { type: 'block-start', index: 0, blockType: 'text' }
      yield { type: 'text-delta', index: 0, text }
      try {
        const appended = await runPostDeliveryInteraction(request.sessionId, request.signal)
        if (typeof appended === 'string' && appended.trim()) {
          const delta = `\n\n---\n\n${appended.trim()}`
          text += delta
          yield { type: 'text-delta', index: 0, text: delta }
        }
      } catch (error) {
        ctx.logger?.warn?.(`post-delivery interaction failed: ${error?.message ?? String(error)}`)
      }
      yield { type: 'block-end', index: 0, block: { type: 'text', text } }
      yield { type: 'finish', reason: { kind: 'stop' } }
    },
  }
  ctx.llm.registerAdapter([DELIVERY_PROVIDER], deliveryAdapter)
  ctx.on('llm/stream', (request, next) => ownsLoopRequest(request, pending.get(request.sessionId)?.signal) ? deliveryAdapter.stream(request) : next())
  ctx.on('agent/disposed', ({ agent }) => {
    pending.delete(agent.id)
    originalRoutes.delete(agent.id)
    queuedOutputs.delete(agent.id)
    modelContinuations.delete(agent.id)
    postDeliveryInteractions.delete(agent.id)
  })
}

export function controlledContextMessage(source, markdown) {
  return {
    id: randomUUID(), role: 'user', source: { kind: source, form: 'result' },
    content: [{ type: 'text', text: controlledOutput(markdown) }],
  }
}
