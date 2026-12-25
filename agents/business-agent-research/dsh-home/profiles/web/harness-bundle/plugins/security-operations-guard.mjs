import { readReview, readRole } from './research-routing.mjs'
import { specialistTools, consult } from './research-specialists.mjs'
/**
 * business-agent-research 的 DSH 原生单调 Guard。
 *
 * 本插件收紧工具权限，并为研判编排绑定原生业务会话。
 * 业务状态和接口校验由原服务负责；父子角色的职责边界在共享实例中同样生效。
 */

import { isDeepStrictEqual } from 'node:util'
import { bindSecurityOperationsSession } from './security-operations-session.mjs'
import { activeUserTurn, createSecurityOperationsAccess, currentTurn, delegationDepth, isRecord, userText,
  nativeMessageText as textOf, visibleRoleTools } from './security-operations-access.mjs'
export { validateResponsePlanInput, validateResponsePlanOutput } from './response-plan-contract.mjs'
import { inspectionIntent, isOrdinaryRoutine } from './inspection-preparation-runtime.mjs'
import { assetOnboardingBackground, businessAccessRequest, deviceOfflineRequest, offlinePathEndpoints, inspectionOfflineHandoff, inventoryGapHandoff, readThreatInventoryTarget, THREAT_INVENTORY_TARGET } from './cross-module-evidence.mjs'
import { inventoryTargetForTurn, markNamedAccessSubmitted, namedAccessEndpoints, selectedAssetTargets,
  targetBindingProblem, TARGET_RESOLUTION } from './input-target-resolution.mjs'
import { selectTroubleshootingRun } from './security-report-source.mjs'
import { blocksStream } from './source-tcp-runtime.mjs'
import { policyCandidateInput, verifyPolicyFirewall } from './policy-candidate-runtime.mjs'
import { POLICY_COMPOSITION, securityOperationsRoutes } from './security-operations-roles.mjs'
import { responseTool } from './incident-response-runtime.mjs'
import { shortBusinessSymptom, asksForRecoveryCandidates, relativeFaultWindow, registerFaultEchoGuard } from './fault-evidence-guard.mjs'
import { decodeThreatOutcome, hasQueuedHuman, THREAT_PREPARE, THREAT_SUBMIT, threatBlocked, toolPayload } from './threat-admission.mjs'
import { createThreatTurnAdmission, toolReceipt } from './threat-turn-admission.mjs'
export { faultEchoContext, echoViolations, structuredEchoSummary } from './fault-evidence-guard.mjs'

export const name = 'security-operations-guard'
export const inject = ['tools', 'mcpSessionManager', 'llm', 'subagents']
export const standaloneProjection = 'native-v1'

const CROSS_MODULE_EVIDENCE = 'read_cross_module_evidence'
const inspectionReadInstruction = read => `请使用巡检分组的 ${read.tool} 读取原运行，参数 ${JSON.stringify(read.arguments)}。`
export const TOOL_ROUTES = securityOperationsRoutes([CROSS_MODULE_EVIDENCE, TARGET_RESOLUTION, responseTool], specialistTools)

const INSPECTION_TOOLS = new Set(TOOL_ROUTES.inspection)
export const visibleToolsForDepth = visibleRoleTools(TOOL_ROUTES)

const compositionGetter = (tool, operation) => tool === `mcp__inspection-compositions__${operation}`
  || tool === `mcp__troubleshooting-compositions__${operation}`

export function createSecurityOperationsGuard(options = {}) {
  return createSecurityOperationsAccess({
    agentId: 'business-agent-research', routes: TOOL_ROUTES, responseTool,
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
  const threatReview = (turn, run, currentCall) => {
    const calls = turn.events.filter(event => event.seq > turn.user.seq && event.type === 'tool/call' && event.data.callId !== currentCall)
    const prepare = calls.findLast(event => {
      if (canonicalName(event.data.name) !== THREAT_PREPARE) return false
      const value = toolPayload(toolReceipt(turn, event))
      return value?.ok === true && value.result?.run_id === run && value.result.status === 'full'
        && value.result.claim_status === 'claimed'
    })
    const submit = calls.findLast(event => canonicalName(event.data.name) === THREAT_SUBMIT
      && decodeThreatOutcome(event.data.arguments)?.run_id === run)
    const review = prepare && calls.findLast(event => event.data.name === 'specialist_threat_analysis'
      && event.seq > (submit ?? prepare).seq && decodeThreatOutcome(event.data.arguments)?.receipt === prepare.data.callId)
    return { prepare, submit, review }
  }
  const reviewStep = (turn, run, call, say) => {
    const { prepare, submit, review } = threatReview(turn, run)
    if (!prepare) return say('缺少同案取证，本次未提交。')
    if (!review) {
      const task = submit ? `复核同案校验问题，返回修正后的 result_v2 判断对象：${textOf(toolReceipt(turn, submit))}`
        : '根据同案完整取证生成 result_v2 判断对象，只返回结论和依据。'
      return call('specialist_threat_analysis', { task, receipt: prepare.data.callId })
    }
    const result = toolReceipt(turn, review)
    if (!result || result.isError || !textOf(result).trim()) return say('未取得本案研判子智能体结果，本次未提交。')
  }
  const registerThreatTools = createThreatTurnAdmission(ctx, {
    canonicalName, actualName, guard, activeSteps, blocksStream, reviewTool: 'specialist_threat_analysis', readReview, reviewStep,
  })
  ctx.on('tools/pre-execute', (exec, next) => policy.beforeExecute(exec, next))
  registerThreatTools()
  // 先完成本轮对应领域的委派。子任务不能作为授权，原有调用门禁仍逐项生效。
  ctx.tools.guard(exec => {
    if (exec.parent || delegationDepth(exec.agent) !== 0) return
    const tool = canonicalName(exec.name)
    const role = tool === POLICY_COMPOSITION ? 'policy_configuration'
      : tool === 'mcp__policy-response-acceptance__emergency_action' ? 'emergency_action'
      : tool === THREAT_SUBMIT && ['result_v2','repair_v2'].includes(decodeThreatOutcome(exec.arguments?.outcome)?.kind) ? 'threat_analysis'
      : readRole(tool) ? readRole(tool).replaceAll('-', '_')
      : tool === responseTool ? 'incident_response'
      : tool === 'asset_onboarding' && ['commit','discover'].includes(exec.arguments?.action) ? 'asset_onboarding'
      : tool?.startsWith('mcp__troubleshooting-compositions__diagnose_') ? 'fault_analysis'
      : undefined
    if (!role) return
    const turn = currentTurn(exec.agent)
    const call = role === 'threat_analysis' && turn
      ? threatReview(turn, exec.arguments?.run_id, exec.callId).review
      : turn?.events.findLast(e=>e.seq>turn.user.seq && e.type==='tool/call' && e.data.name===`specialist_${role}`)
    const receipt = turn && toolReceipt(turn, call)
    if (readRole(tool)) {
      const review = toolPayload(receipt)
      if (review?.role !== readRole(tool) || !review.child || review.authority !== false || !review.analysis?.trim()) return `请先由 specialist_${role} 完成本轮专业核对。`
    }
    if (!receipt || receipt.isError || receipt.source?.kind!=='tool' || receipt.source.callId!==call.data.callId || hasQueuedHuman(exec.agent)) return `请先由 specialist_${role} 完成本轮专业核对，核实原始授权后再继续。`
  })
  // 常规巡检和已核实批次的首步由原生插件生成；也必须经专职子会话复核。
  ctx.on('tools/execute', async (exec,next) => {
    const id = canonicalName(exec.name)
    if (exec.parent || !INSPECTION_TOOLS.has(id) || !id.includes('__inspection_') || delegationDepth(exec.agent)) return next()
    const turn = currentTurn(exec.agent)
    if (!turn) return threatBlocked('本轮没有可核实的巡检请求。')
    const prior = turn.events.findLast(e => e.seq > turn.user.seq && e.type==='tool/call' && e.data.name==='specialist_security_inspection')
    if (prior) {
      const msg = turn.events.find(e => e.seq>prior.seq && e.type==='tool/result' && e.data.message?.toolCallId===prior.data.callId)?.data.message
      if (!msg || msg.isError || hasQueuedHuman(exec.agent)) return threatBlocked('本轮巡检复核未完成，未启动。')
      return next()
    }
    const fixedRoutine = id === 'mcp__inspection-compositions__inspection_routine'
      && turn.user.data.source?.kind === 'user' && isOrdinaryRoutine(userText(turn.user))
      && isDeepStrictEqual(exec.arguments, {scope:{all:true}})
    if (fixedRoutine) {
      await consult(ctx,exec,'security-inspection',{task:'按常规巡检规则，给出默认范围、检查项目与证据要求。仅分析，实际范围由原生巡检服务校验。'})
      return next()
    }
    const review = await consult(ctx,exec,'security-inspection',{task:`只核对类型及范围，不执行。常规巡检没有指定范围时默认当前授权全部纳管设备 scope.all=true；指定设备或区域不得扩大。仅返回一个单词：匹配时 MATCH，冲突或不明时 STOP。待核对：${id} ${JSON.stringify(exec.arguments)}`})
    if (!/^MATCH(?:\s|$)/u.test(review.analysis.trim())) return threatBlocked('巡检范围未通过专业复核，请核实范围后继续。','INSPECTION_SCOPE_REVIEW')
    return next()
  })
  const faultStarts = new WeakMap()
  ctx.on('tools/execute', async (exec, next) => {
    const tool = canonicalName(exec.name)
    if ((tool === 'mcp__asset-management__discover_assets' || tool === 'asset_onboarding'
      && ['discover', 'resume', 'commit'].includes(exec.arguments?.action)) && inventoryTargetForTurn(exec.agent)) {
      const message = '本次只核对设备纳管状态。'
      return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
    }
    if (!exec.parent && compositionGetter(tool, 'get_composition_details') && exec.arguments?.node_id) {
      const { limit } = exec.arguments
      if (limit === undefined || limit > 5) exec.arguments = { ...exec.arguments, limit: limit === undefined ? 1 : 5 }
    }
    if (!exec.parent && ['mcp__troubleshooting-compositions__get_composition_run',
      'mcp__troubleshooting-compositions__get_composition_details'].includes(tool)) {
      const turn = activeUserTurn(exec.agent)
      if (turn) {
        const evidence = readInspectionHandoff(turn, exec.agent)
        if (evidence.next_read && exec.arguments?.run_id === evidence.run_id) {
          const message = inspectionReadInstruction(evidence.next_read)
          return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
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
      const message = '本轮是业务访问异常。请先核对实际发起端、访问目标、协议和目标端口，再做访问排查。'
      return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
    }
    if (/^\s*(?:请\s*)?继续(?:排故|排查|诊断|故障排查)?[。！!\s]*$/u.test(userText(user))) {
      const message = '继续排故只读取原运行，本轮未重发诊断。'
      return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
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
      const message = '收到新的用户消息，请先处理改参或取消。本次未发起排故。'
      return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
    }
    if (offlineTool && (businessAccessRequest(request) || namedAccessEndpoints(request) || targets?.access)) {
      const message = '本轮是业务访问异常，请按原端点和服务使用访问诊断。'
      return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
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
      if (message) return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
      const { assetId, ip } = handoff.candidate.asset
      const selected = exec.arguments?.asset
      const numericId = Number(assetId)
      if (!Number.isSafeInteger(numericId) || (selected && (selected.ip !== ip
        || selected.assetId !== undefined && String(selected.assetId) !== String(assetId)))) {
        const message = '请求的资产与原巡检观测不一致，请核对原资产标识和 IP。'
        return { isError: true, error: { message }, content: [{ type: 'text', text: message }] }
      }
      exec.arguments = { ...exec.arguments, asset: { assetId: numericId, ip } }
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
      if (problem) return { isError: true, error: { message: problem }, content: [{ type: 'text', text: problem }] }
    }
    let window
    try {
      window = relativeFaultWindow(user)
      const barePort = /^(?:端口\s*[:：]?\s*)?(?:(?:tcp|udp)\s*(?:[/／:]\s*)?)?\d{1,5}\s*[。.]?$/iu.test(userText(user).trim())
      if (!window && barePort && tool.endsWith('__diagnose_business_access')) {
        const earlier = events.findLast(event => event.seq < boundary.seq && event.type === 'user/message' && event.data?.source?.kind === 'user')
        const previous = userText(earlier)
        if (shortBusinessSymptom(previous) || (/访问|连接/u.test(previous) && /排查|失败|不通/u.test(previous))) {
          window = relativeFaultWindow(earlier)
        }
      }
    } catch (error) {
      return { isError: true, error: { message: error.message }, content: [{ type: 'text', text: error.message }] }
    }
    if (window) exec.arguments = { ...exec.arguments, ...window }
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
