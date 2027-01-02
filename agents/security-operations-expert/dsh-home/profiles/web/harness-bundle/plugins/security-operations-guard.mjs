/**
 * security-operations-expert 的 DSH 原生单调 Guard。
 *
 * 本插件收紧工具权限，并为研判编排绑定原生业务会话。
 * 业务状态和接口校验由原服务负责；父子角色的职责边界在共享实例中同样生效。
 */

import { isDeepStrictEqual } from 'node:util'
import { bindSecurityOperationsSession } from './security-operations-session.mjs'
import { activeUserTurn, createSecurityOperationsAccess, delegationDepth, isRecord, userText,
  visibleRoleTools } from './security-operations-access.mjs'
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
import { shortBusinessSymptom, asksForRecoveryCandidates, relativeFaultWindow, registerFaultEchoGuard } from './fault-evidence-guard.mjs'
import { createThreatTurnAdmission } from './threat-turn-admission.mjs'
export { faultEchoContext, echoViolations, structuredEchoSummary } from './fault-evidence-guard.mjs'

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

function registerEvidenceTools(ctx, dependencies) {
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
  return readInspectionHandoff
}

function compositionArgumentProblem(exec, tool, readInspectionHandoff) {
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
  if (exec.parent || !['mcp__troubleshooting-compositions__get_composition_run',
    'mcp__troubleshooting-compositions__get_composition_details'].includes(tool)) return
  const turn = activeUserTurn(exec.agent)
  if (!turn) return
  const evidence = readInspectionHandoff(turn, exec.agent)
  if (evidence.next_read && exec.arguments?.run_id === evidence.run_id) {
    return toolArgumentError(inspectionReadInstruction(evidence.next_read))
  }
}

function inspectionHandoffChoice(handoff) {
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

function inspectionHandoffProblem(handoff, offlineTool, args) {
  if (offlineTool && handoff.state === 'ambiguous') return inspectionHandoffChoice(handoff)
  const message = handoff.state === 'disallowed' ? '本轮缺少明确的巡检离线排故请求。'
    : !offlineTool ? '巡检离线接续须使用设备离线诊断。'
      : handoff.state === 'unknown' ? handoff.next_read ? inspectionReadInstruction(handoff.next_read)
        : '未取得原巡检运行的同次完整状态明细或唯一离线资产。请先核对原运行明细。'
        : undefined
  if (message) return toolArgumentError(message)
  const asset = inspectionHandoffAsset(handoff.candidate.asset)
  if (!asset) return toolArgumentError('原巡检资产编号无效，请核对同次巡检明细。')
  if (!isDeepStrictEqual(args?.asset, asset)) {
    return toolArgumentError(`请求的资产与原巡检观测不一致，请显式提交 asset=${JSON.stringify(asset)}。`)
  }
}

function faultTargetProblem(exec, turn, targets, offlineTool, canonicalName) {
  const { user, events } = turn
  const request = userText(user)
  const args = exec.arguments
  if (args?.resume_run_id === undefined) return targetBindingProblem(request, args, targets, offlineTool)
  try {
    const run = selectTroubleshootingRun(exec.agent.id, events.filter(event => event.seq < user.seq),
      args.resume_run_id, canonicalName)
    const expected = offlineTool ? 'troubleshooting-device-offline' : 'troubleshooting-business-access'
    if (!namedAccessEndpoints(request) && run?.workflow === expected) return
  } catch {
    // 原运行不可用时使用统一的拒绝回执。
  }
  return '没有可核实的本会话原故障运行，无法沿这个编号继续排查。'
}

function faultWindowProblem(turn, offlineTool, exec) {
  try {
    const window = faultWindowForTurn(turn, !offlineTool)
    if (window && (!matchesFaultTime(exec.arguments?.from, window.from) || !matchesFaultTime(exec.arguments?.to, window.to))) {
      return toolArgumentError(`请按用户原消息时间提交历史查询窗口 ${JSON.stringify(window)}。`)
    }
  } catch (error) {
    return toolArgumentError(error.message)
  }
}

function faultStartProblem({ user, boundary }, agent, targets, offlineTool, first) {
  const request = userText(user)
  if (offlineTool && shortBusinessSymptom(request)) {
    return toolArgumentError('本轮是业务访问异常。请先核对实际发起端、访问目标、协议和目标端口，再做访问排查。')
  }
  if (/^\s*(?:请\s*)?继续(?:排故|排查|诊断|故障排查)?[。！!\s]*$/u.test(request)) {
    return toolArgumentError('继续排故只读取原运行，本轮未重发诊断。')
  }
  if (first?.turnSeq === boundary.seq && first.userId === user.data.id) {
    const message = '本轮排故已发起一次。请沿首个调用的原 Run 查询和交付报告；原 Run 结果未知时不要重发。'
    return { isError: true, error: { message }, content: [{ type: 'text', text: `Error: ${message}` }],
      meta: { fault_start: { state: 'blocked_duplicate', first_call_id: first.callId } } }
  }
  if ([...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(message => message?.source?.kind === 'user')) {
    return toolArgumentError('收到新的用户消息，请先处理改参或取消。本次未发起排故。')
  }
  if (offlineTool && (businessAccessRequest(request) || namedAccessEndpoints(request) || targets?.access)) {
    return toolArgumentError('本轮是业务访问异常，请按原端点和服务使用访问诊断。')
  }
}

function registerFaultDispatch(ctx, canonicalName, readInspectionHandoff) {
  const faultStarts = new WeakMap()
  ctx.on('tools/execute', async (exec, next) => {
    const tool = canonicalName(exec.name)
    const compositionProblem = compositionArgumentProblem(exec, tool, readInspectionHandoff)
    if (compositionProblem) return compositionProblem
    if (tool !== 'mcp__troubleshooting-compositions__diagnose_business_access'
      && tool !== 'mcp__troubleshooting-compositions__diagnose_device_offline') return next()
    const agent = exec.agent
    const turn = activeUserTurn(agent)
    if (!turn) return next()
    const { boundary, user } = turn
    const first = faultStarts.get(agent)
    const offlineTool = tool.endsWith('__diagnose_device_offline')
    const targets = selectedAssetTargets(agent)
    const startProblem = faultStartProblem(turn, agent, targets, offlineTool, first)
    if (startProblem) return startProblem
    const handoff = readInspectionHandoff(turn, agent)
    if (handoff.state === 'unrelated') {
      const problem = faultTargetProblem(exec, turn, targets, offlineTool, canonicalName)
      if (problem) return toolArgumentError(problem)
    } else {
      const problem = inspectionHandoffProblem(handoff, offlineTool, exec.arguments)
      if (problem) return problem
    }
    const windowProblem = faultWindowProblem(turn, offlineTool, exec)
    if (windowProblem) return windowProblem
    faultStarts.set(agent, { turnSeq: boundary.seq, userId: user.data.id, callId: exec.callId })
    if (targets?.access?.state === 'ready') markNamedAccessSubmitted(agent, targets.access.originId)
    const result = await next()
    return handoff.state === 'confirmed' && isRecord(result)
      ? { ...result, meta: { ...result.meta, cross_module_evidence: handoff.candidate } } : result
  })
}

export function apply(ctx, _config, dependencies = {}) {
  const readInspectionHandoff = registerEvidenceTools(ctx, dependencies)
  const { canonicalName, actualName, policy, guard, activeSteps } = bindSecurityOperationsSession(
    ctx, TOOL_ROUTES, visibleToolsForDepth, createSecurityOperationsGuard, { policyCandidateInput, verifyPolicyFirewall })
  const registerThreatTools = createThreatTurnAdmission(ctx, {
    canonicalName, actualName, guard, activeSteps, blocksStream, reportClaimConflict: true,
  })
  ctx.on('tools/pre-execute', (exec, next) => beforePolicyExecute(exec, next, canonicalName, policy))
  registerThreatTools()
  registerFaultDispatch(ctx, canonicalName, readInspectionHandoff)
  registerFaultEchoGuard(ctx)
  ctx.on('tools/post-execute', async (exec, result, next) => {
    const reason = guard.validateResponseResult(exec, result)
    if (reason === undefined) return next()
    return { kind: 'block', feedback: [{ type: 'text', text: reason }] }
  })
}
