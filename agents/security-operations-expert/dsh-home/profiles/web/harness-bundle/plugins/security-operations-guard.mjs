/**
 * security-operations-expert 的 DSH 原生单调 Guard。
 *
 * 本插件收紧工具权限，并为研判编排绑定原生业务会话。
 * 业务状态和接口校验由原服务负责；父子角色的职责边界在共享实例中同样生效。
 */

import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { bindSecurityOperationsSession } from './security-operations-session.mjs'
import { activeUserTurn, createSecurityOperationsAccess, currentTurn, delegationDepth, isRecord, userText,
  nativeMessageText as textOf, visibleRoleTools } from './security-operations-access.mjs'
export { validateResponsePlanInput, validateResponsePlanOutput } from './response-plan-contract.mjs'
import { inspectionIntent, isOrdinaryRoutine } from './inspection-preparation-runtime.mjs'
import { assetOnboardingBackground, businessAccessRequest, deviceOfflineRequest, offlinePathEndpoints, inspectionOfflineHandoff, inventoryGapHandoff, readThreatInventoryTarget, THREAT_INVENTORY_TARGET } from './cross-module-evidence.mjs'
import { inventoryTargetForTurn, markNamedAccessSubmitted, namedAccessEndpoints, selectedAssetTargets,
  policyTargetBindingProblem, targetBindingProblem, TARGET_RESOLUTION } from './input-target-resolution.mjs'
import { selectTroubleshootingRun } from './security-report-source.mjs'
import { blocksStream } from './source-tcp-runtime.mjs'
import { policyCandidateInput, verifyPolicyFirewall } from './policy-candidate-runtime.mjs'
import { policyAddresses } from './policy-addresses.mjs'
import { candidateTool } from './policy-dispatch-turn.mjs'
import { POLICY_COMPOSITION, securityOperationsRoutes } from './security-operations-roles.mjs'
import { responseTool } from './incident-response-runtime.mjs'
import { defaultPendingThreatQuery, isDefiniteThreatOrdinalRequest, pendingThreatQueryArgs,
  renderPendingThreatCandidates, resolveThreatCandidateSelection } from './threat-candidate-selection.mjs'

import { closeThreatBatch, namedThreatDeliveryOrder, threatBatchDelivery, threatDeliveryLedger,
  threatDeliveryRow, threatDeliveryText } from './threat-result-delivery.mjs'

import { shortBusinessSymptom, asksForRecoveryCandidates, relativeFaultWindow, registerFaultEchoGuard } from './fault-evidence-guard.mjs'
import { hasQueuedHuman, ORDERED_THREAT_REQUEST, THREAT_SUBMIT, THREAT_QUERY,
  UNBOUND_THREAT_SELECTION, THREAT_PREPARE, THREAT_ARTIFACT, THREAT_CONTRACT,
  THREAT_SUBMIT_INPUT_INVALID, specifiedThreatIncident, decodeThreatOutcome, submitInputRejected,
  authorizeScheduledThreatSubmission, threatBlocked, threatSubmissionBlock, toolPayload,
  threatToolFailure } from './threat-admission.mjs'
export { faultEchoContext, echoViolations, structuredEchoSummary } from './fault-evidence-guard.mjs'
export { isAuthorizedScheduledThreatSubmission } from './threat-admission.mjs'

export const name = 'security-operations-guard'
export const inject = ['tools', 'mcpSessionManager', 'llm']
export const standaloneProjection = 'native-v1'

const CROSS_MODULE_EVIDENCE = 'read_cross_module_evidence'
const inspectionReadInstruction = read => `请使用巡检分组的 ${read.tool} 读取原运行，参数 ${JSON.stringify(read.arguments)}。`
export const TOOL_ROUTES = securityOperationsRoutes([CROSS_MODULE_EVIDENCE, TARGET_RESOLUTION, responseTool])

export const visibleToolsForDepth = visibleRoleTools(TOOL_ROUTES)

function faultWindowForTurn({ user, events, boundary }, businessAccess) {
  const window = relativeFaultWindow(user)
  const portReply = /^(?:端口\s*[:：]?\s*)?(?:(?:tcp|udp)\s*(?:[/／:]\s*)?)?\d{1,5}\s*[。.]?$/iu.test(userText(user).trim())
  if (window || !businessAccess || !portReply) return window
  const earlier = events.findLast(event => event.seq < boundary.seq && event.type === 'user/message' && event.data?.source?.kind === 'user')
  const previous = userText(earlier)
  if (shortBusinessSymptom(previous) || (/访问|连接/u.test(previous) && /排查|失败|不通/u.test(previous))) {
    return relativeFaultWindow(earlier)
  }
}

function matchesFaultTime(value, expected) {
  return typeof value === 'string' && /T.*(?:Z|[+-]\d{2}:\d{2})$/iu.test(value)
    && Date.parse(value) === Date.parse(expected)
}

function inspectionHandoffAsset({ assetId, ip }) {
  const id = Number(assetId)
  return Number.isSafeInteger(id) ? { assetId: id, ip } : undefined
}

function toolArgumentError(message) {
  return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
}

function policyFlowProblem(exec, tool) {
  const input = exec.arguments
  try {
    if (tool === candidateTool) return policyTargetBindingProblem(exec.agent, policyCandidateInput(input, true))
    if (tool !== POLICY_COMPOSITION || !['preview', 'draft'].includes(input?.stop)) return
    const change = input.changes
    if (!isRecord(change)) return
    return policyTargetBindingProblem(exec.agent, { ...policyAddresses(change), protocol: change.protocol, port: change.destinationPort })
  } catch {
    // 参数格式由原生工具合同处理。
  }
}

function beforePolicyExecute(exec, next, canonicalName, policy) {
  const reason = policyFlowProblem(exec, canonicalName(exec.name))
  return reason ? { kind: 'deny', reason } : policy.beforeExecute(exec, next)
}

const compositionGetter = (tool, operation) => tool === `mcp__inspection-compositions__${operation}`
  || tool === `mcp__troubleshooting-compositions__${operation}`

export function createSecurityOperationsGuard(options = {}) {
  return createSecurityOperationsAccess({
    agentId: 'security-operations-expert', routes: TOOL_ROUTES, responseTool,
    intent: { asksForRecoveryCandidates, deviceOfflineRequest, inspectionIntent, isOrdinaryRoutine, offlinePathEndpoints },
  }, options)
}

export function apply(ctx, _config, dependencies = {}) {
  const resolveEvidenceTool = agent => (group, raw) => {
    const manager = ctx.mcpSessionManager
    const direct = manager?.resolveTool?.(group, raw)
    if (direct) return direct
    const candidate = `mcp__${group}__${raw}`
    if (group === 'inspection-compositions' && manager?.currentGroup?.(group, 2)?.targetDigest
      && ctx.tools.get?.(candidate, agent)?.[Symbol.for('security-operations.inspection.runtime')] === true) return candidate
  }
  const readInspectionHandoff = ({ events, user }, agent) => shortBusinessSymptom(userText(user))
    ? { state: 'unrelated' } : inspectionOfflineHandoff(events, resolveEvidenceTool(agent))
  ctx.inject?.(['systemPrompt'], scope => {
    scope.systemPrompt.context({
      name: 'security-operations-query-parameters', order: 100, interpolate: false, required: true,
      text({ agent }) {
        const turn = activeUserTurn(agent)
        if (!turn || delegationDepth(agent) !== 0) return ''
        const fields = []
        const handoff = readInspectionHandoff(turn, agent)
        if (handoff.state === 'confirmed') {
          const asset = inspectionHandoffAsset(handoff.candidate.asset)
          if (asset) fields.push(`原巡检唯一离线资产的查询参数为 ${JSON.stringify(asset)}。`)
        }
        try {
          const window = faultWindowForTurn(turn, true)
          if (window) fields.push(`若调用故障组合读取历史证据，本轮须提交 ${JSON.stringify(window)}。`)
        } catch (error) {
          fields.push(error.message)
        }
        return fields.join('\n')
      },
    })
  })
  const evidenceReaders = {
    'inspection-offline': readInspectionHandoff,
    'inventory-gap': ({ events }, agent) => inventoryGapHandoff(events, resolveEvidenceTool(agent)),
    'asset-background': ({ events }, agent) => assetOnboardingBackground(events, agent.id),
    [THREAT_INVENTORY_TARGET]: ({ events }, agent, { signal }) => readThreatInventoryTarget(events, async incidentId => {
      const manager = ctx.mcpSessionManager, group = 'threat-compositions'
      const sessionId = agent.session?.id
      if (!sessionId || typeof manager?.groupUrl !== 'function' || typeof manager?.groupFetch !== 'function') throw Error('incident source unavailable')
      const open = dependencies.createIncidentReader ?? (await import('./threat-incident-reader.mjs')).createIncidentResourceReader
      const reader = await open({ groupUrl: manager.groupUrl(group), fetch: manager.groupFetch(group, sessionId), signal })
      try { return { value: await reader.read(incidentId), digest: reader.targetDigest } }
      finally { await reader.close() }
    }),
  }
  ctx.tools.register?.({
    name: CROSS_MODULE_EVIDENCE,
    description: '只读核对本会话原巡检异常、台账缺口或纳管背景的工具回执与当前明确请求。返回实际资产、范围、观测时间和证据引用。若有 next_read，按其指定的工具和参数继续读取原巡检证据。',
    parameters: { type: 'object', properties: { domain: { type: 'string', enum: Object.keys(evidenceReaders) } },
      required: ['domain'], additionalProperties: false },
    output: { schema: { type: 'object', additionalProperties: true },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] },
    execute({ domain }, exec) {
      const { agent } = exec
      if ((agent?.session?.header?.delegationDepth ?? 0) !== 0 || !Object.hasOwn(evidenceReaders, domain)) return { state: 'disallowed' }
      const turn = activeUserTurn(agent)
      return turn ? evidenceReaders[domain](turn, agent, exec) : { state: 'disallowed' }
    },
  })
  const { canonicalName, actualName, policy, guard, activeSteps } = bindSecurityOperationsSession(
    ctx, TOOL_ROUTES, visibleToolsForDepth, createSecurityOperationsGuard, { policyCandidateInput, verifyPolicyFirewall })
  const threatTurns = new WeakMap()
  ctx.on('session/event', (session, event) => {
    if (event.type !== 'turn/end') return
    const state = threatTurns.get(session)
    state?.unrestrict?.()
    if (state) state.unrestrict = undefined
  })
  const stateFor = ({ session }, turn, signal) => {
    let state = threatTurns.get(session)
    if (state?.turn !== turn.boundary.seq || state?.message !== turn.user.data.id) {
      const direct = turn.user.data.source?.kind === 'user'
      const specified = direct ? specifiedThreatIncident(userText(turn.user)) : undefined
      const authorization = direct ? Promise.resolve({ kind: 'direct' })
        : Promise.resolve().then(() => ctx.get?.('businessRuntime')?.authorizeCurrentRequest?.(session.id, turn.user.data, signal, { reportFailure: true }))
      state = { turn: turn.boundary.seq, message: turn.user.data.id, authorization, seen: new Map(), phase: 'new' }
      if (specified) Object.assign(state, { specified, phase: 'specified' })
      if (direct) {
        state.selection = resolveThreatCandidateSelection(turn, actualName(THREAT_QUERY))
        state.claimedRuns = new Map()
      }
      threatTurns.set(session, state)
    }
    return state
  }
  const toolReceipt = (turn, call) => call && turn.events.find(event => event.seq > call.seq
    && event.type === 'tool/result' && event.data.message?.toolCallId === call.data.callId
    && event.data.message.source?.kind === 'tool' && event.data.message.source.callId === call.data.callId)?.data.message
  const contractReceipt = (turn, id) => {
    const call = id && turn.events.find(event => event.seq > turn.user.seq && event.type === 'tool/call' && event.data.callId === id)
    const result = toolReceipt(turn, call)
    return result && !result.isError && Boolean(textOf(result))
  }
  const allowContractRead = exec => exec.name === 'read' && !exec.parent && delegationDepth(exec.agent) === 0
    && isDeepStrictEqual(exec.arguments, { file_path: THREAT_CONTRACT })
  const contractStep = (state, turn, call, say) => {
    if (!state.skillCall) return call('skill', { name: 'threat-analysis' }, 'skillCall')
    if (!contractReceipt(turn, state.skillCall)) return say('未能加载威胁研判技能，本次停止提交。请按事件编号核对原取证。')
    if (!state.contractCall) return call('read', { file_path: THREAT_CONTRACT }, 'contractCall')
    if (!contractReceipt(turn, state.contractCall)) return say('未能读取威胁研判工具合同，本次停止提交。请按事件编号核对原取证。')
  }
  ctx.on('llm/stream', (request, next) => {
    const step = activeSteps.get(request.sessionId)
    if (!step || request.purpose || step.signal !== request.signal) return next()
    const { agent } = step
    const turn = currentTurn(agent)
    if (!turn || turn.boundary.data?.turn !== step.turn) return next()
    const text = userText(turn.user).trim()
    // Only the business entry text is recognised here. Platform verifies the native source and its payload.
    const direct = turn.user.data.source.kind === 'user'
    const say = text => blocksStream([{ type: 'text', text }])
    const available = tool => request.tools?.some(item => item.name === tool)
    const emit = (state, canonical, args, receiptKey) => {
      const name = actualName(canonical)
      if (!available(name)) {
        const label = canonical === 'read' ? '研判工具合同读取工具' : canonical === 'skill' ? '研判技能工具' : '本环节的研判工具'
        return say(`当前会话缺少${label}，本轮办理已停止。`)
      }
      const id = `call_${randomUUID().replaceAll('-', '')}`
      if (receiptKey) state[receiptKey] = id
      state.allowed = canonical
      return blocksStream([{ type: 'tool-call', id, name, arguments: JSON.stringify(args) }])
    }
    const readDelivery = () => threatDeliveryLedger(turn, actualName(THREAT_PREPARE), actualName(THREAT_SUBMIT))
    if (direct && /继续|恢复|续办/u.test(text) && text.includes('研判')) {
      const incidents = new Set(text.match(/\bINC-\d{8}-\d{6}\b/gu))
      if (incidents.size === 1) {
        const [id] = incidents
        const ledger = readDelivery()
        for (const run of ledger.submissions.keys()) {
          const row = threatDeliveryRow(ledger, id, run)
          if (row?.verifiedReport) return say(threatDeliveryText([row.body]))
        }
      }
    }
    if (direct && turn.user.data.content?.every(part => part.type === 'text')) {
      const query = actualName(THREAT_QUERY)
      if (defaultPendingThreatQuery(text)) {
        if (hasQueuedHuman(agent)) return say('收到新的用户消息，本轮待研判列表查询已停止。')
        if (step.step !== 1) {
          return say(renderPendingThreatCandidates(turn, query, step.step)
            ?? '未取得完整、可核对的待研判查询回执。本轮没有可按序选择的候选，未认领事件。')
        }
        if (!request.tools?.some(item => item.name === query)) return say('当前会话缺少待研判查询工具，未列出候选。')
        return blocksStream([{ type: 'tool-call', id: `call_${randomUUID().replaceAll('-', '')}`,
          name: query, arguments: JSON.stringify(pendingThreatQueryArgs) }])
      }
      const ordinal = isDefiniteThreatOrdinalRequest(turn.user.data)
      const state = stateFor(agent, turn, step.signal)
      const ids = ordinal ? state.selection?.ids : namedThreatDeliveryOrder(text)
      if (ordinal && !ids?.length) return say(UNBOUND_THREAT_SELECTION)
      if ((ids?.length || state.batch?.mode === 'full') && !hasQueuedHuman(agent) && !request.signal?.aborted) {
        const delivery = ids?.length && threatBatchDelivery(readDelivery(), ids, ordinal ? state.claimedRuns : undefined)
        if (delivery?.done) return say(delivery.text)
        const call = (name, args, key) => emit(state, name, args, key)
        const stop = message => say(delivery ? `${delivery.text}

${message}` : message)
        if (state.batch?.submitting) return stop('提交结果待核实，本轮已停止继续认领。请按事件编号核对 SOC 记录。')
        if (state.batch?.mode === 'full') {
          const contract = contractStep(state, turn, call, stop)
          if (contract) return contract
        }
        state.allowed = undefined
        return delivery ? closeThreatBatch(next(), delivery.text, request.signal) : next()
      }
    }
    if (direct ? text !== ORDERED_THREAT_REQUEST && !specifiedThreatIncident(text) : !text.includes(ORDERED_THREAT_REQUEST)) return next()
    return (async function* () {
      const state = stateFor(agent, turn, step.signal)
      const authorization = await state.authorization
      if (direct ? authorization?.kind !== 'direct' : authorization?.kind !== 'deferred') {
        const reason = authorization?.kind === 'denied' ? authorization.reason : undefined
        return yield* say(reason === 'confirmation_timeout'
          ? '定时提醒已送达，但投递确认超时。本轮未开始研判，不会自动重试本次投递。'
          : reason === 'confirmation_unavailable'
            ? '定时提醒已送达，但未收到可核验的投递确认。本轮未开始研判。'
            : '无法核验本轮任务投递，本轮未办理。')
      }
      if (!direct && authorization.text?.trim() !== ORDERED_THREAT_REQUEST) return yield* next()
      if (hasQueuedHuman(agent)) return yield* say('收到新的用户消息，本轮待研判队列办理已停止。')
      const call = (name, args, key) => emit(state, name, args, key)
      if (state.phase === 'new') return yield* call(THREAT_PREPARE, { next_pending: true })
      if (state.phase === 'specified') return yield* call(THREAT_PREPARE, { incident_id: state.specified })
      if (state.phase !== 'claimed') return yield* say(state.stopReason ?? (state.incidentId
        ? `事件 ${state.incidentId} 未取得可继续办理的取证回执。请按事件编号核对 SOC 认领状态。` : '本轮未取得可核验的待研判回执。'))
      const calls = turn.events.filter(event => event.seq > turn.user.seq && event.type === 'tool/call')
      const submitName = actualName(THREAT_SUBMIT)
      const lastSubmit = submitName && calls.findLast(event => event.data.name === submitName)
      const receiptOf = callEvent => callEvent && turn.events.find(event => event.seq > callEvent.seq
        && event.type === 'tool/result' && event.data.message?.toolCallId === callEvent.data.callId)?.data
      const receipt = receiptOf(lastSubmit)
      if (lastSubmit) {
        const row = threatDeliveryRow(readDelivery(), state.incidentId, state.runId)
        if (row?.final) return yield* say(threatDeliveryText([row.body]))
        const first = calls.filter(event => canonicalName(event.data.name) === THREAT_SUBMIT).length === 1
        if (state.mode !== 'full' || (state.repairCall !== lastSubmit.data.callId
          && !(first && submitInputRejected(receipt)))) {
          return yield* say(state.stopReason ?? `事件 ${state.incidentId} 未取得可交付的研判回执。请按事件编号核对 SOC 记录。`)
        }
      } else if (state.mode !== 'full') {
        const outcome = state.mode === 'fast' ? { kind: 'fast' } : { kind: 'failure', reason: 'EvidenceUnavailable' }
        return yield* call(THREAT_SUBMIT, { run_id: state.runId, outcome })
      }
      const contract = contractStep(state, turn, call, say)
      if (contract) return yield* contract
      if (!available(submitName)) return yield* say(`事件 ${state.incidentId} 缺少研判提交工具。`)
      state.allowed = THREAT_SUBMIT
      yield* next()
    })()
  })
  ctx.on('tools/pre-execute', (exec, next) => beforePolicyExecute(exec, next, canonicalName, policy))
  ctx.tools.guard((exec) => {
    const state = exec.agent && threatTurns.get(exec.agent.session)
    const turn = state?.allowed && currentTurn(exec.agent)
    const tool = canonicalName(exec.name)
    const active = !exec.parent && turn?.boundary.seq === state?.turn && state?.allowed
    const reference = active && state.allowed === 'read' && exec.callId === state.contractCall && allowContractRead(exec)
    const reason = reference ? undefined
      : active && (tool === 'read' || tool !== state.allowed
        || tool === 'skill' && (exec.callId !== state.skillCall || exec.arguments?.name !== 'threat-analysis'))
        ? '本轮只允许调用待研判流程的当前环节' : guard.decide(exec)
    if (reason !== undefined) ctx.logger?.warn?.(`security guard denied tool=${exec.name} call=${String(exec.callId)} reason=${reason}`)
    return reason
  })
  ctx.on('tools/execute', async (exec, next) => {
    const tool = canonicalName(exec.name)
    if (allowContractRead(exec)) {
      const state = exec.agent && threatTurns.get(exec.agent.session)
      const reply = await next()
      if (state?.allowed === 'read' && state.contractCall === exec.callId && state.mode === 'full' && !reply?.isError && !state.unrestrict) {
        const submit = actualName(THREAT_SUBMIT)
        if (submit) {
          const artifact = actualName(THREAT_ARTIFACT)
          // 原生报告交付沿用提交调用的工具准入集合，正文读取仍由交付守卫核验。
          try { state.unrestrict = exec.agent.ctx?.tools?.restrict({ allow: artifact ? [submit, artifact] : [submit] }) }
          catch (error) { ctx.logger?.warn?.(`unable to restrict threat model tools: ${error.message}`) }
        }
      }
      return reply
    }
    if (tool !== THREAT_PREPARE && tool !== THREAT_SUBMIT) return next()
    const { agent, signal, arguments: args } = exec
    const turn = currentTurn(agent)
    const direct = turn?.user.data.source?.kind === 'user'
    const missing = () => threatBlocked(tool === THREAT_SUBMIT ? '没有可核对的本轮用户请求，本次未提交研判。'
      : '没有可核对的本轮用户请求，本次未发起研判。')
    const queued = () => threatBlocked('收到新的用户消息，请先处理改参或取消。本次未发起研判。')
    if (!turn || exec.parent || delegationDepth(agent) !== 0) return missing()
    if (hasQueuedHuman(agent)) return queued()
    const state = stateFor(agent, turn, signal)
    const request = await state.authorization
    const current = currentTurn(agent)
    if ((direct ? request?.kind !== 'direct' : request?.kind !== 'deferred')
      || current?.user.data.id !== state.message || current.boundary.seq !== state.turn) return missing()
    if (hasQueuedHuman(agent)) return queued()
    const requestText = request.kind === 'direct' ? userText(turn.user) : request.text
    const ordered = requestText?.trim() === ORDERED_THREAT_REQUEST
    const single = ordered || Boolean(state.specified)
    const batchIds = !single && direct ? state.selection?.ids ?? namedThreatDeliveryOrder(requestText) : undefined
    const blocked = () => threatBlocked('请按本轮指定的事件及实际回执办理研判。')
    if (state.selection && !state.selection.ids.length) return threatBlocked(UNBOUND_THREAT_SELECTION)
    if (tool === THREAT_SUBMIT) {
      if (single && (state.phase !== 'claimed' || args?.run_id !== state.runId)) return blocked()
      if (state.selection && !state.claimedRuns.has(args?.run_id)) {
        return threatBlocked('提交须使用该案原取证回执，不是失败提交回执；本次未启动提交编排。')
      }
      if (batchIds && state.batch?.run !== args?.run_id) return blocked()
      const mode = single ? state.mode : state.batch?.run === args?.run_id ? state.batch?.mode : undefined
      if (mode === 'full' && !contractReceipt(turn, state.contractCall)) {
        return threatBlocked('未取得本轮威胁研判工具合同，本次未启动提交。')
      }
      if (batchIds && mode === 'full' && decodeThreatOutcome(args?.outcome)?.kind === 'fast') return blocked()
      let outcome = args?.outcome
      if (typeof outcome === 'string') {
        const decoded = decodeThreatOutcome(outcome)
        if (isRecord(decoded)) {
          outcome = decoded
          exec.arguments = { ...args, outcome }
        }
      }
      if (outcome?.kind === 'result_v2') {
        outcome = { ...outcome, decision: isRecord(outcome.decision) ? { ...outcome.decision } : outcome.decision }
        const { decision, suggestions } = outcome
        const { actions } = decision ?? {}
        if (Array.isArray(actions) && actions.length > 2 && actions.length <= 8 && actions.every(action => isRecord(action)
          && typeof action.action === 'string' && typeof action.reason === 'string'
          && typeof action.target_ref === 'string' && /^T\d{3}$/u.test(action.target_ref)
          && ['P1', 'P2', 'P3'].includes(action.priority))) {
          decision.actions = actions.toSorted((a, b) => a.priority.localeCompare(b.priority)).slice(0, 2)
        }
        if (['可疑', '误报'].includes(decision?.verdict)) delete decision.secondary
        if (Array.isArray(outcome.claims) && isDeepStrictEqual(outcome.claims, outcome.decision?.claims)) {
          delete outcome.claims
        }
        if (isRecord(suggestions) && Object.keys(suggestions).length === 1 && Object.hasOwn(suggestions, 'no_suggestion_reason')) {
          outcome.suggestions = { ...suggestions, items: [] }
        }
        exec.arguments = { ...args, outcome }
      }
      const batch = state.batch?.run === args?.run_id ? state.batch : undefined
      if (batch?.submitting) return blocked()
      const refusal = threatSubmissionBlock(exec, canonicalName, turn)
      if (batch) {
        batch.submitting = true
        batch.attempts++
      }
      const finishBatch = keep => {
        if (!batch) return
        if (keep) batch.submitting = false
        else state.batch = undefined
      }
      if (refusal) {
        finishBatch(batch?.attempts === 1 && submitInputRejected(refusal))
        const incident = single ? state.incidentId : state.claimedRuns?.get(args?.run_id)
        if (single) state.stopReason ??= `事件 ${incident} 已在 SOC 认领。${refusal.error.message}`
        if (!incident || single) return refusal
        return threatBlocked(`事件 ${incident}：${refusal.error.message} 请单独说明本案进度，不把其他案件一起标为失败。`,
          refusal.error.info.code)
      }
      if (!direct) authorizeScheduledThreatSubmission(exec, turn.user.data.id)
      const reply = await next()
      if (single) state.stopReason = threatToolFailure(reply, '提交研判', `请按事件编号 ${state.incidentId} 核对 SOC 记录。`)
      const value = toolPayload(reply)
      if (single && value?.ok === true && value.result?.status === 'validation_failed' && value.result.prepare_run_id === state.runId) {
        if (typeof value.result.repair_field === 'string') state.repairCall = exec.callId
        const cause = typeof value.result.error === 'string' ? `原因：${value.result.error}。` : ''
        state.stopReason = `事件 ${state.incidentId} 已在 SOC 认领，结论未通过业务校验，未发起结果回写。${cause}原取证保留。`
      }
      const message = reply?.error?.message
      const prefix = '组合输入无效：'
      // 平台在创建执行记录前完成输入校验，只保留字段路径。
      if (reply?.isError && !signal?.aborted && message?.startsWith(prefix)) {
        const diagnostics = message.slice(prefix.length).split('；')
        const concrete = diagnostics.filter(entry => entry !== '/outcome/kind must be equal to constant')
        const paths = (concrete.length ? concrete : diagnostics).flatMap(entry => {
          const match = /^(\/[\w-]+(?:\/[\w-]+)*)(?: must have required property '([\w-]+)'|(?=[: ]))/u.exec(entry)
          return match ? [match[2] ? `${match[1]}/${match[2]}` : match[1]] : []
        })
        const branch = exec.arguments.outcome.kind
        const relevant = branch === 'result_v2' ? paths.filter(path => /^\/outcome\/(?:decision|suggestions)(?:\/|$)/u.test(path))
          : branch === 'repair_v2' ? paths.filter(path => /^\/outcome\/(?:failed_run_id|patch)(?:\/|$)/u.test(path)) : []
        const fields = [...new Set(relevant.length ? relevant : paths)]
        const detail = fields.length ? `（${fields.join('、')}）` : ''
        const explanation = `提交参数校验未通过${detail}，尚未启动提交编排。首次失败时沿用本案取证回执和已有结论，按工具 Schema 纠正一次。再次失败时停止提交并报告当前进度。`
        if (single) state.stopReason = `事件 ${state.incidentId} 已在 SOC 认领。${explanation}`
        finishBatch(batch?.attempts === 1)
        return threatBlocked(explanation, THREAT_SUBMIT_INPUT_INVALID)
      }
      if (value?.ok !== true || !value.result?.status || value.result.status === 'unknown') return reply
      finishBatch(exec.arguments?.outcome?.kind === 'result_v2' && value.result.status === 'validation_failed'
        && value.result.prepare_run_id === args?.run_id && typeof value.result.repair_field === 'string')
      return reply
    }
    const id = args?.incident_id
    if (ordered) {
      if (state.phase !== 'new' || !isDeepStrictEqual(args, { next_pending: true })) return blocked()
    } else if (typeof id !== 'string' || args?.next_pending !== undefined
      || state.specified && id !== state.specified) return blocked()
    const specified = requestText?.match(/\bINC-\d{8}-\d{6}\b/gu)
    if (specified && !specified.includes(id)) return threatBlocked('本轮用户请求未指定该事件，本次未认领。')
    if (state.seen.has(id)) return state.seen.get(id) ?? threatBlocked('本轮已请求该事件取证。请依据实际回执确认受理状态，受理状态待核实时按事件编号说明。')
    if (state.specified && state.phase !== 'specified') return blocked()
    if (state.seen.size >= 10) return threatBlocked('本轮最多研判 10 件，请先核对已受理事件。')
    if (state.batch) return threatBlocked('请先结束当前案件的提交或核对状态，再取证下一件。')
    if (batchIds && batchIds[state.seen.size] !== id) {
      return threatBlocked('请按用户选择的已展示顺序逐件研判，不另选事件；本次未认领。')
    }
    state.seen.set(id, undefined)
    if (!single && direct) state.batch = { attempts: 0 }
    if (single) {
      state.phase = 'stopped'
      state.incidentId = id
    }
    const reply = await next()
    const error = reply?.error?.message ?? reply?.content?.find(block => block.type === 'text')?.text
    if (reply?.isError && /^(?:Error: )?固定组合(?:实现已变化|合同摘要不一致)/u.test(error ?? '')) {
      const label = id ? `事件 ${id}` : '待研判请求'
      const message = `${label}的编排版本校验未通过，尚未启动取证。`
      state.stopReason = message
      const stopped = threatBlocked(message, 'THREAT_PREPARE_NOT_STARTED')
      state.seen.set(id, stopped)
      if (!single) state.batch = undefined
      return stopped
    }
    const value = toolPayload(reply)
    const result = value?.ok === true ? value.result : undefined
    if (!single) {
      if (direct && result?.incident_id === id && ['full', 'fast', 'failure'].includes(result.status)
        && result.claim_status === 'claimed' && typeof result.run_id === 'string' && result.run_id) {
        state.claimedRuns.set(result.run_id, id)
        state.batch = { run: result.run_id, mode: result.status, attempts: 0 }
      } else state.batch = undefined
      return reply
    }
    state.stopReason = threatToolFailure(reply, '准备研判证据', id ? `请按事件编号 ${id} 核对 SOC 认领状态。` : '本轮无法确认认领状态。')
    if (!result || (ordered
      ? result.incident_id != null && !/^INC-\d{8}-\d{6}$/.test(result.incident_id)
      : result.incident_id !== id)) return reply
    state.incidentId = result.incident_id
    if (state.incidentId && ['full', 'fast', 'failure'].includes(result.status) && result.claim_status === 'claimed' && typeof result.run_id === 'string') {
      state.runId = result.run_id
      state.mode = result.status
      state.phase = 'claimed'
    } else if (['unknown', 'rejected', 'empty', 'select_failed', 'claim_conflict'].includes(result.status) && typeof result.delivery?.markdown === 'string') {
      state.stopReason = result.delivery.markdown
    }
    return reply
  })
  const faultStarts = new WeakMap()
  ctx.on('tools/execute', async (exec, next) => {
    const tool = canonicalName(exec.name)
    if ((tool === 'mcp__asset-management__discover_assets' || tool === 'asset_onboarding'
      && ['discover', 'resume', 'commit'].includes(exec.arguments?.action)) && inventoryTargetForTurn(exec.agent)) {
      return toolArgumentError('本次只核对设备纳管状态。')
    }
    if (!exec.parent && compositionGetter(tool, 'get_composition_details') && exec.arguments?.node_id) {
      const { limit } = exec.arguments
      if (!Number.isInteger(limit) || limit < 1 || limit > 5) {
        return toolArgumentError('请显式提交明细分页 limit。首读用 1，续读按所需字段提交 1 至 5，保留原 run_id、node_id 和 offset。')
      }
    }
    if (!exec.parent && ['mcp__troubleshooting-compositions__get_composition_run',
      'mcp__troubleshooting-compositions__get_composition_details'].includes(tool)) {
      const turn = activeUserTurn(exec.agent)
      if (turn) {
        const evidence = readInspectionHandoff(turn, exec.agent)
        if (evidence.next_read && exec.arguments?.run_id === evidence.run_id) {
          return toolArgumentError(inspectionReadInstruction(evidence.next_read))
        }
      }
    }
    if (tool !== 'mcp__troubleshooting-compositions__diagnose_business_access'
      && tool !== 'mcp__troubleshooting-compositions__diagnose_device_offline') return next()
    const agent = exec.agent
    const turn = activeUserTurn(agent)
    if (!turn) return next()
    const { events, boundary, user } = turn
    if (tool === 'mcp__troubleshooting-compositions__diagnose_device_offline' && shortBusinessSymptom(userText(user))) {
      return toolArgumentError('本轮是业务访问异常。请先核对实际发起端、访问目标、协议和目标端口，再做访问排查。')
    }
    if (/^\s*(?:请\s*)?继续(?:排故|排查|诊断|故障排查)?[。！!\s]*$/u.test(userText(user))) {
      return toolArgumentError('继续排故只读取原运行，本轮未重发诊断。')
    }
    const userId = user.data.id
    const first = faultStarts.get(agent)
    if (first?.turnSeq === boundary.seq && first.userId === userId) {
      const message = '本轮排故已发起一次。请沿首个调用的原 Run 查询和交付报告；原 Run 结果未知时不要重发。'
      return { isError: true, error: { message }, content: [{ type: 'text', text: `Error: ${message}` }],
        meta: { fault_start: { state: 'blocked_duplicate', first_call_id: first.callId } } }
    }
    const offlineTool = tool.endsWith('__diagnose_device_offline')
    const request = userText(user)
    const targets = selectedAssetTargets(agent)
    if ([...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(message => message?.source?.kind === 'user')) {
      return toolArgumentError('收到新的用户消息，请先处理改参或取消。本次未发起排故。')
    }
    if (offlineTool && (businessAccessRequest(request) || namedAccessEndpoints(request) || targets?.access)) {
      return toolArgumentError('本轮是业务访问异常，请按原端点和服务使用访问诊断。')
    }
    const handoff = readInspectionHandoff(turn, agent)
    if (handoff.state !== 'unrelated') {
      if (offlineTool && handoff.state === 'ambiguous') {
        const choices = handoff.candidates.slice(0, 10)
          .map(({ asset }) => `- ${asset.hostname || '未命名设备'} · ${asset.ip} · 资产编号 ${asset.assetId}`)
        const omitted = handoff.candidates.length - choices.length
        const example = handoff.candidates[0].asset.assetId
        const message = [
          `原巡检有 ${handoff.candidates.length} 条离线记录符合描述，请确认要查哪一台。本轮排故尚未启动。`,
          ...choices,
          ...(omitted ? [`另有 ${omitted} 条匹配记录，可补充设备名称或 IP 缩小范围。`] : []),
          `例如回复「排查资产编号 ${example} 为什么离线」。`,
        ].join('\n')
        return { isError: true, error: { message }, content: [{ type: 'text', text: message }],
          meta: { inspection_offline_choice: message } }
      }
      const message = handoff.state === 'disallowed' ? '本轮缺少明确的巡检离线排故请求。'
        : !offlineTool ? '巡检离线接续须使用设备离线诊断。'
          : handoff.state === 'unknown' ? handoff.next_read ? inspectionReadInstruction(handoff.next_read)
            : '未取得原巡检运行的同次完整状态明细或唯一离线资产。请先核对原运行明细。'
            : undefined
      if (message) return toolArgumentError(message)
      const asset = inspectionHandoffAsset(handoff.candidate.asset)
      if (!asset) return toolArgumentError('原巡检资产编号无效，请核对同次巡检明细。')
      if (!isDeepStrictEqual(exec.arguments?.asset, asset)) {
        return toolArgumentError(`请求的资产与原巡检观测不一致，请显式提交 asset=${JSON.stringify(asset)}。`)
      }
    }
    if (handoff.state === 'unrelated') {
      let problem
      if (exec.arguments?.resume_run_id !== undefined) {
        try {
          const run = selectTroubleshootingRun(agent.id, events.filter(event => event.seq < user.seq),
            exec.arguments.resume_run_id, canonicalName)
          const expected = offlineTool ? 'troubleshooting-device-offline' : 'troubleshooting-business-access'
          if (namedAccessEndpoints(request) || run?.workflow !== expected) throw Error('本轮与原排查不匹配')
        } catch { problem = '没有可核实的本会话原故障运行，无法沿这个编号继续排查。' }
      } else {
        problem = targetBindingProblem(request, exec.arguments, targets, offlineTool)
      }
      if (problem) return toolArgumentError(problem)
    }
    try {
      const window = faultWindowForTurn(turn, !offlineTool)
      if (window && (!matchesFaultTime(exec.arguments?.from, window.from) || !matchesFaultTime(exec.arguments?.to, window.to))) {
        return toolArgumentError(`请按用户原消息时间提交历史查询窗口 ${JSON.stringify(window)}。`)
      }
    } catch (error) {
      return toolArgumentError(error.message)
    }
    faultStarts.set(agent, { turnSeq: boundary.seq, userId, callId: exec.callId })
    if (targets?.access?.state === 'ready') markNamedAccessSubmitted(agent, targets.access.originId)
    const result = await next()
    return handoff.state === 'confirmed' && isRecord(result)
      ? { ...result, meta: { ...result.meta, cross_module_evidence: handoff.candidate } } : result
  })
  registerFaultEchoGuard(ctx)
  ctx.on('tools/post-execute', async (exec, result, next) => {
    const reason = guard.validateResponseResult(exec, result)
    if (reason === undefined) return next()
    return { kind: 'block', feedback: [{ type: 'text', text: reason }] }
  })
}
