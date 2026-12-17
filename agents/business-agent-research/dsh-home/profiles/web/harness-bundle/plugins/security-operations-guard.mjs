import { readReview, readRole } from './research-routing.mjs'
import { specialistTools, consult } from './research-specialists.mjs'
/**
 * business-agent-research 的 DSH 原生单调 Guard。
 *
 * 本插件收紧工具权限，并为研判编排绑定原生业务会话。
 * 业务状态和接口校验由原服务负责；父子角色的职责边界在共享实例中同样生效。
 */

import { createHash, randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { canonicalToolName } from './mcp-tool-identity.mjs'
import { guardEchoViolations as echoViolations, structuredSummary as structuredEchoSummary } from './inspection-report-card/advice.mjs'
import { canWriteWorkspace, isWorkspacePath, resolveWorkspacePath } from './workspace-boundary.mjs'
import { inspectionIntent, isOrdinaryRoutine } from './inspection-preparation-runtime.mjs'
import { assetOnboardingBackground, businessAccessRequest, deviceOfflineRequest, offlinePathEndpoints, inspectionOfflineHandoff, inventoryGapHandoff, readThreatInventoryTarget, THREAT_INVENTORY_TARGET } from './cross-module-evidence.mjs'
import { inventoryTargetForTurn, markNamedAccessSubmitted, namedAccessEndpoints, selectedAssetTargets,
  targetBindingProblem, TARGET_RESOLUTION } from './input-target-resolution.mjs'
import { selectTroubleshootingRun } from './security-report-source.mjs'
import { blocksStream } from './source-tcp-runtime.mjs'
import { previewTool, confirmTool } from './policy-dispatch-turn.mjs'
import { responseTool } from './incident-response-runtime.mjs'
import { defaultPendingThreatQuery, isDefiniteThreatOrdinalRequest, pendingThreatQueryArgs,
  renderPendingThreatCandidates, resolveThreatCandidateSelection } from './threat-candidate-selection.mjs'

import { closeThreatBatch, namedThreatDeliveryOrder, threatBatchDelivery, threatDeliveryLedger,
  threatDeliveryRow, threatDeliveryText } from './threat-result-delivery.mjs'

export const name = 'security-operations-guard'
export const inject = ['tools', 'mcpSessionManager', 'llm', 'subagents']
export const standaloneProjection = 'native-v1'

const CROSS_MODULE_EVIDENCE = 'read_cross_module_evidence'
const inspectionReadInstruction = read => `请使用巡检分组的 ${read.tool} 读取原运行，参数 ${JSON.stringify(read.arguments)}。`
// 只禁止原始策略动作；同组的 GET dry-run、原任务回读及应急不属于这条限制。
// 同时识别组工具原名、旧组成员别名及原来源直连名，由真实注册目录解析实际名称。
const POLICY_COMPOSITION = 'mcp__policy-response-acceptance__policy_change'
const RAW_POLICY_MCP_TOOLS = Object.entries({
  'ai-soc-ingest': [
    'preview_admin_dispatch_task', 'create_admin_dispatch_task', 'precheck_admin_dispatch_task',
    'submit_admin_dispatch_task', 'execute_admin_dispatch_task', 'rollback_admin_dispatch_task',
  ],
  'ai-soc-framework': ['approve_workflow_task'],
}).flatMap(([source, operations]) => operations.flatMap(operation => [
  `mcp__policy-response__${operation}`,
  `mcp__policy-response__${source}__${operation}`,
  `mcp__policy-response__mcp__${source}__${operation}`,
  `mcp__${source}__${operation}`,
]))

export const TOOL_ROUTES = Object.freeze({
  workspace: Object.freeze([
    'read',
    'write',
    'edit',
    'glob',
    'grep',
    'skill',
  ]),
  attachment: Object.freeze(['read_attachment_table']),
  policyResponse: Object.freeze([
    'discover_policy_firewalls',
    previewTool,
    confirmTool,
    POLICY_COMPOSITION,
    'mcp__policy-response-acceptance__emergency_action',
    'mcp__policy-response__execute_resp_agent_actions',
    'mcp__policy-response__search_graph_assets',
    'mcp__policy-response__get_graph_resolve_ip_host',
    'mcp__policy-response__get_resp_action_defs',
    'mcp__policy-response__get_admin_dispatch_task',
    'mcp__policy-response__get_ingest_dispatch_dispatchable_devices',
    'mcp__policy-response__get_admin_dispatch_task_by_id',
    'mcp__policy-response__get_admin_dispatch_task_tracking',
    'mcp__policy-response__dry_run_admin_dispatch_task',
    'mcp__policy-response__get_admin_dispatch_task_policy_configs',
    'mcp__policy-response__get_admin_dispatch_task_input_fields',
    'mcp__policy-response__get_dispatch_task_by_workflow_tracking',
    'mcp__policy-response__get_resp_action_defs_by_action_key',
    'mcp__policy-response__get_resp_agent_actions_executions',
    'mcp__policy-response__get_resp_actions_target_candidates',
    'mcp__policy-response__get_resp_actions_recommend',
    'mcp__policy-response__get_resp_actions_executions',
    'mcp__policy-response__get_resp_actions_executions_by_id',
    'mcp__policy-response__get_resp_actions_device_agents',
    'mcp__policy-response__get_resp_actions_by_workflow_tracking',
  ]),
  resources: Object.freeze([
    'list_mcp_resources',
    'list_mcp_resource_templates',
    'read_mcp_resource',
  ]),
  assetOnboarding: Object.freeze(['asset_onboarding']),
  crossModuleEvidence: Object.freeze([CROSS_MODULE_EVIDENCE, TARGET_RESOLUTION, responseTool]),
  // 分组和直连来源均保留给受信纳管运行时，主会话只调用 asset_onboarding。
  assetOnboardingSoc: Object.freeze(['asset-management', 'ai-soc-master'].flatMap(source => [
    'create_soc_asset_probe',
    'create_soc_discovery_identify',
    'create_soc_discovery_tasks',
    'start_soc_discovery_tasks',
    'create_soc_discovery_tasks_adopt',
    'create_soc_asset',
  ].map(operation => `mcp__${source}__${operation}`)).concat(
    'mcp__asset-management__discover_assets',
    'mcp__asset-management__get_composition_run',
    'mcp__asset-management__get_composition_artifact',
    'mcp__asset-management__list_soc_asset',
    'mcp__asset-management__get_soc_asset_by_asset_id',
  )),
  readonly: Object.freeze([
    'mcp__soc-readonly__search_graph_assets',
    'mcp__soc-readonly__get_graph_resolve_ip_host',
    'mcp__soc-readonly__get_soc_asset_by_asset_id',
    'mcp__soc-readonly__list_soc_asset',
    'mcp__soc-readonly__get_soc_asset_vulnerabilities',
    'mcp__soc-readonly__get_admin_baseline_report_latest',
    'mcp__soc-readonly__get_graph_path_query',
  ]),
  schedule: Object.freeze([
    'schedule_create',
    'schedule_create_interval',
    'schedule_list',
    'schedule_view',
    'schedule_edit',
  ]),
  inspection: Object.freeze([
    'mcp__inspection-compositions__inspection_baseline',
    'mcp__inspection-compositions__inspection_vulnerabilities',
    'mcp__inspection-compositions__inspection_reachability',
    'mcp__inspection-compositions__inspection_routine',
    'mcp__inspection-compositions__inspection_deep',
    'mcp__inspection-compositions__get_composition_run',
    'mcp__inspection-compositions__get_composition_details',
    'mcp__inspection-compositions__get_composition_artifact',
    // 同次巡检或故障结果的本地HTML导出；来源仍由工具自身核验。
    'export_security_report',
  ]),
  troubleshooting: Object.freeze([
    'collect_secops_access_evidence',
    'mcp__troubleshooting-compositions__diagnose_business_access',
    'mcp__troubleshooting-compositions__diagnose_device_offline',
    'mcp__troubleshooting-compositions__get_composition_run',
    'mcp__troubleshooting-compositions__get_composition_artifact',
    'mcp__troubleshooting-compositions__get_composition_details',
  ]),
  faultAnalysis: Object.freeze([
    'mcp__sec-ops__search_graph_assets',
    'mcp__sec-ops__get_graph_resolve_ip_host',
    'mcp__sec-ops__get_soc_asset_by_asset_id',
    'mcp__sec-ops__list_soc_asset',
    'mcp__sec-ops__get_soc_asset_biz_systems',
    'mcp__sec-ops__get_soc_asset_vulnerabilities',
    'mcp__sec-ops__get_ingest_devices_by_asset_by_asset_id',
    'mcp__sec-ops__get_graph_node_detail',
    'mcp__sec-ops__get_graph_path_query',
    'mcp__sec-ops__get_reachability_path_by_ip',
    'mcp__sec-ops__get_graph_flow_host_pair_ports',
    'mcp__sec-ops__get_reachability_cross_signal',
    'mcp__sec-ops__get_graph_compliance_violations',
    'mcp__sec-ops__get_graph_coverage',
    'mcp__sec-ops__get_event_by_id',
  ]),
  threatAnalysis: Object.freeze([
    'mcp__threat-compositions__get_correlate_incident',
    'mcp__threat-compositions__prepare_threat_evidence',
    'mcp__threat-compositions__submit_threat_judgement',
    'mcp__threat-compositions__get_threat_judgement_report',
    'mcp__threat-compositions__get_composition_run',
    'mcp__threat-compositions__get_composition_artifact',
    'mcp__threat-compositions__get_composition_details',
  ]),
  delegates: Object.freeze([
    ...specialistTools,
    'delegate_fault_analysis',
    'delegate_response_planning',
  ]),
  deniedThreatWrites: Object.freeze(['ai-soc-correlate', 'threat-compositions'].flatMap(source => [
    'create_incident_judgement_claim',
    'update_incident_judgement_result',
    'create_correlate_incident_judgement_fail',
  ].map(operation => `mcp__${source}__${operation}`))),
  denied: Object.freeze([
    ...RAW_POLICY_MCP_TOOLS,
    'mcp__troubleshooting__list_troubleshooting_playbooks',
    'mcp__troubleshooting__start_diagnosis',
    'mcp__troubleshooting__get_diagnosis_result',
    'mcp__sec-ops__select_policy_configuration_candidate',
    'mcp__sec-ops__decide_policy_configuration',
  ]),
})

const DELEGATE_TOOLS = new Set(TOOL_ROUTES.delegates)
const POLICY_RESPONSE_TOOLS = new Set(TOOL_ROUTES.policyResponse)
const SCHEDULE_TOOLS = new Set(TOOL_ROUTES.schedule)
const INSPECTION_TOOLS = new Set(TOOL_ROUTES.inspection)
const TROUBLESHOOTING_TOOLS = new Set(TOOL_ROUTES.troubleshooting)
const FAULT_TOOLS = new Set(TOOL_ROUTES.faultAnalysis)
const WORKSPACE_TOOLS = new Set(TOOL_ROUTES.workspace.filter(tool => tool !== 'skill'))
const ATTACHMENT_TOOLS = new Set(TOOL_ROUTES.attachment)
const ROOT_VISIBLE_TOOLS = Object.freeze([
  ...TOOL_ROUTES.resources,
  ...TOOL_ROUTES.workspace,
  ...TOOL_ROUTES.attachment,
  ...TOOL_ROUTES.assetOnboarding,
  ...TOOL_ROUTES.crossModuleEvidence,
  ...TOOL_ROUTES.readonly,
  ...TOOL_ROUTES.policyResponse,
  ...TOOL_ROUTES.schedule,
  ...TOOL_ROUTES.inspection,
  ...TOOL_ROUTES.troubleshooting,
  ...TOOL_ROUTES.threatAnalysis,
  ...TOOL_ROUTES.delegates,
])
const CHILD_VISIBLE_TOOLS = Object.freeze([
  ...TOOL_ROUTES.resources,
  ...TOOL_ROUTES.faultAnalysis,
])
const NO_VISIBLE_TOOLS = Object.freeze([])
const PERMANENTLY_DENIED = new Set([
  'bash',
  'pwsh',
  'run_code',
  'web_search',
  'web_fetch',
  'subagent',
  'subagent_fork',
  'send_message',
  'interrupt_agent',
  'list_agents',
  'mcp__sec-ops__prepare_policy_configuration',
  'mcp__sec-ops__get_policy_configuration_status',
  'mcp__sec-ops__get_policy_configuration_result',
  'mcp__policy-configuration__confirm_policy_configuration',
  'mcp__policy-configuration__decide_policy_configuration',
  'mcp__emergency-action__confirm_emergency_action',
  'mcp__emergency-action__submit_emergency_action',
  // 保留历史识别，不允许旧委派、本地执行器或 MCP 写接口绕过手工研判编排。
  'delegate_threat_analysis',
  'analyze_threat_incident',
  ...TOOL_ROUTES.deniedThreatWrites,
  ...TOOL_ROUTES.denied,
])

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function exactKeys(value, keys) {
  if (!isRecord(value)) return false
  const actual = Object.keys(value).sort()
  const expected = [...keys].sort()
  return actual.length === expected.length && actual.every((key, index) => key === expected[index])
}

function nonEmptyString(value, maximum = Number.MAX_SAFE_INTEGER) {
  return typeof value === 'string' && value.length > 0 && value.length <= maximum
}

function uniqueArray(value, maximum, validator) {
  if (!Array.isArray(value) || value.length > maximum || !value.every(validator)) return false
  return new Set(value.map(item => JSON.stringify(item))).size === value.length
}

function parameter(value) {
  return exactKeys(value, ['name', 'value']) && nonEmptyString(value.name, 128)
}

export function validateResponsePlanInput(value) {
  if (!exactKeys(value, [
    'schema_version', 'request_id', 'incident_summary', 'confirmed_evidence', 'constraints', 'requested_output',
  ])) return '响应规划输入的顶层字段不符合 response-plan-input/v1'
  if (value.schema_version !== 'response-plan-input/v1'
    || value.requested_output !== 'response-plan-output/v1'
    || !nonEmptyString(value.request_id, 128)
    || !nonEmptyString(value.incident_summary, 4000)) return '响应规划输入身份或摘要无效'
  if (!uniqueArray(value.confirmed_evidence, 256, item => isRecord(item)
    && Object.keys(item).every(key => ['evidence_ref', 'statement', 'source'].includes(key))
    && Object.prototype.hasOwnProperty.call(item, 'evidence_ref')
    && Object.prototype.hasOwnProperty.call(item, 'statement')
    && nonEmptyString(item.evidence_ref, 256)
    && nonEmptyString(item.statement, 2000)
    && (item.source === undefined || item.source === null || nonEmptyString(item.source, 512)))) {
    return '响应规划证据集合无效'
  }
  const constraints = value.constraints
  if (!exactKeys(constraints, [
    'mode', 'eligible_published_candidates', 'eligible_temporary_actions', 'success_criteria',
  ])) return '响应规划约束字段无效'
  if (!['published_semantic_selection', 'temporary_action_composition'].includes(constraints.mode)) {
    return '响应规划模式无效'
  }
  if (!uniqueArray(constraints.eligible_published_candidates, 256, item => exactKeys(item, ['playbook_id', 'summary'])
    && nonEmptyString(item.playbook_id, 256) && nonEmptyString(item.summary, 2000))) {
    return '已发布候选集合无效'
  }
  if (!uniqueArray(constraints.eligible_temporary_actions, 256, item => exactKeys(item, ['action_key', 'target', 'parameters'])
    && nonEmptyString(item.action_key, 256) && nonEmptyString(item.target, 512)
    && uniqueArray(item.parameters, 256, parameter))) return '临时动作候选集合无效'
  if (!uniqueArray(constraints.success_criteria, 256, item => nonEmptyString(item, 1000))) {
    return '成功标准集合无效'
  }
  return undefined
}

function validatePlanStep(step, input) {
  if (!exactKeys(step, ['action_key', 'target', 'parameters', 'reason'])
    || !nonEmptyString(step.action_key, 256)
    || !nonEmptyString(step.target, 512)
    || !nonEmptyString(step.reason, 500)
    || !uniqueArray(step.parameters, 256, parameter)) return false
  return input.constraints.eligible_temporary_actions.some(candidate =>
    candidate.action_key === step.action_key
    && candidate.target === step.target
    && JSON.stringify(candidate.parameters) === JSON.stringify(step.parameters))
}

export function validateResponsePlanOutput(value, input) {
  if (!exactKeys(value, ['schema_version', 'request_id', 'plan', 'assumptions', 'risks', 'evidence_refs'])) {
    return '响应规划输出的顶层字段不符合 response-plan-output/v1'
  }
  if (value.schema_version !== 'response-plan-output/v1' || value.request_id !== input.request_id) {
    return '响应规划输出身份未与冻结输入绑定'
  }
  if (!uniqueArray(value.assumptions, 256, item => nonEmptyString(item, 1000))
    || !uniqueArray(value.risks, 256, item => nonEmptyString(item, 1000))
    || !uniqueArray(value.evidence_refs, 256, item => nonEmptyString(item, 256))) {
    return '响应规划输出的假设、风险或证据引用无效'
  }
  const plan = value.plan
  if (!exactKeys(plan, ['resolution', 'decision_reason', 'selected_playbook_id', 'steps'])
    || !['published_reuse', 'temporary', 'needs_human_review'].includes(plan.resolution)
    || !nonEmptyString(plan.decision_reason, 500)
    || !Array.isArray(plan.steps)
    || plan.steps.length > 256) return '响应规划 plan 无效'
  if (plan.resolution === 'published_reuse') {
    if (!nonEmptyString(plan.selected_playbook_id, 256) || plan.steps.length !== 0) {
      return '复用已发布剧本时选择或步骤无效'
    }
    if (!input.constraints.eligible_published_candidates.some(candidate =>
      candidate.playbook_id === plan.selected_playbook_id)) return '输出选择了冻结集合之外的剧本'
  } else if (plan.resolution === 'temporary') {
    if (plan.selected_playbook_id !== null || plan.steps.length < 1
      || !plan.steps.every(step => validatePlanStep(step, input))) {
      return '临时响应计划包含冻结候选集合之外的动作'
    }
  } else if (plan.selected_playbook_id !== null || plan.steps.length !== 0) {
    return '人工复核输出不得携带剧本或动作'
  }
  return undefined
}

function textOutput(value) {
  if (!isRecord(value) || value.kind !== 'foreground' || !Array.isArray(value.output)) return undefined
  const blocks = value.output
  if (!blocks.every(block => isRecord(block) && block.type === 'text' && typeof block.text === 'string')) return undefined
  return blocks.map(block => block.text).join('')
}

function delegationDepth(agent) {
  const value = agent?.session?.header?.delegationDepth
  return Number.isSafeInteger(value) && value >= 0 ? value : 0
}

function depthOf(exec) {
  return delegationDepth(exec?.agent)
}

export function visibleToolsForDepth(depth) {
  if (depth === 0) return ROOT_VISIBLE_TOOLS
  if (depth === 1) return CHILD_VISIBLE_TOOLS
  return NO_VISIBLE_TOOLS
}

function pathArguments(args) {
  if (!isRecord(args)) return []
  return ['file_path', 'path', 'directory', 'cwd']
    .map(key => args[key])
    .filter(value => typeof value === 'string')
}

function outsideWorkspace(value, environment = process.env) {
  return !isWorkspacePath(value, environment)
}

function sensitivePath(value, environment = process.env) {
  const normalized = resolveWorkspacePath(value, environment).target
  return normalized === '/var/lib/dsh'
    || normalized.startsWith('/var/lib/dsh/')
    || normalized === '/opt/dsh-managed'
    || normalized.startsWith('/opt/dsh-managed/')
    || normalized === '/opt/dsh-presets'
    || normalized.startsWith('/opt/dsh-presets/')
    || /(?:^|[/\\])\.env(?:$|[/\\.])/.test(value)
}

function responseInput(exec, environment) {
  if (environment.DSH_SEC_OPS_RESPONSE_PLANNING_ENABLED !== 'true') {
    return { error: '响应规划受信 Gate 未开启，默认拒绝' }
  }
  if (!isRecord(exec.arguments) || typeof exec.arguments.prompt !== 'string') {
    return { error: '响应规划必须使用裸 JSON prompt' }
  }
  let input
  try {
    input = JSON.parse(exec.arguments.prompt)
  } catch {
    return { error: '响应规划 prompt 不是有效 JSON' }
  }
  const validation = validateResponsePlanInput(input)
  if (validation !== undefined) return { error: validation }
  const expected = environment.DSH_SEC_OPS_RESPONSE_INPUT_SHA256
  if (!/^[0-9a-f]{64}$/i.test(expected ?? '')) return { error: '响应规划缺少受信输入摘要' }
  const actual = createHash('sha256').update(exec.arguments.prompt, 'utf8').digest('hex')
  if (actual.toLowerCase() !== expected.toLowerCase()) return { error: '响应规划输入摘要与受信绑定不一致' }
  return { input }
}

/** 两类故障回显校验：只读结论与文本，不触碰 Run/HTML/证据。 */
const FAULT_KINDS = new Set(['business-access', 'device-offline'])
const statusLabels = { CONFIRMED: '已确认', SUPPORTED: '得到支持', REFUTED: '被反驳', UNKNOWN: '未知', CONFLICT: '证据冲突', INSUFFICIENT_CAPABILITY: '能力不足' }

function deepFindConclusion(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 12) return undefined
  if (value.unified_conclusion && typeof value.unified_conclusion === 'object') return value.unified_conclusion
  for (const entry of Object.values(value)) {
    const found = deepFindConclusion(entry, depth + 1)
    if (found) return found
  }
  return undefined
}

function textOf(message) {
  const content = message?.content
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content.filter(block => block?.type === 'text' && typeof block.text === 'string').map(block => block.text).join('')
}

/** 取最近一次两类故障组合结果的统一结论与本轮最后一条助手文本。 */
export function faultEchoContext(events) {
  let conclusion, assistant = ''
  for (const event of events ?? []) {
    if (event?.type === 'tool/result') {
      const text = textOf(event.data?.message)
      if (text.includes('unified_conclusion')) {
        try {
          const found = deepFindConclusion(JSON.parse(text))
          if (found && FAULT_KINDS.has(found.kind)) conclusion = found
        } catch { /* 非 JSON 回执不参与校验 */ }
      }
    }
    if (event?.type === 'assistant/message') {
      const text = textOf(event.data?.message)
      if (text.trim()) assistant = text
    }
  }
  return { conclusion, assistant }
}

export { echoViolations, structuredEchoSummary }

function hasNativeFaultReport(events, sessionId, runId) {
  if (!sessionId || !runId) return false
  const boundary = events.findLast(event => event.type === 'user/message' && event.data?.source?.kind === 'user')?.seq ?? 0
  const calls = new Map(events.filter(event => event.type === 'tool/call' && event.seq > boundary
    && event.data?.name === 'export_security_report').map(event => [event.data.callId, event]))
  return events.some(event => {
    const message = event.data?.message, call = calls.get(message?.source?.callId), meta = event.data?.meta
    if (event.type !== 'tool/result' || !call || event.seq <= call.seq || message?.role !== 'tool'
      || message.source.kind !== 'tool' || message.toolCallId !== call.data.callId
      || message.isError === true || event.data.isError === true || event.data.error) return false
    const report = meta?.resources?.report
    return meta?.schema_version === 'security-report/v1' && meta.kind === 'fault' && meta.session_id === sessionId
      && meta.source?.run_id === runId && meta.status === 'static' && typeof meta.html === 'string' && meta.html.length > 0
      && meta.presentation?.schema === 'fault-chat/v1' && meta.presentation.renderer === 'dsh-ui-html'
      && meta.presentation.readonly === true && meta.presentation.run_id === runId
      && typeof meta.file_path === 'string' && meta.file_path.startsWith('/')
      && Number.isSafeInteger(meta.bytes) && meta.bytes > 0 && /^[a-f0-9]{64}$/i.test(meta.sha256 ?? '')
      && report?.session_id === sessionId && report.file_path === meta.file_path
      && report.bytes === meta.bytes && report.sha256 === meta.sha256
  })
}

// 原生上下文也记为 user/message；只有人工消息和原生日程是本轮业务请求。
function currentTurn(agent, accepts = event => ['user', 'schedule'].includes(event.data?.source?.kind)) {
  const events = agent?.session?.snapshotEvents?.() ?? []
  const boundary = events.findLast(event => event.type === 'turn/start' || event.type === 'turn/end')
  const user = events.findLast(event => event.type === 'user/message' && accepts(event))
  if (boundary?.type === 'turn/start' && typeof user?.data?.id === 'string' && user.seq > boundary.seq) return { events, boundary, user }
}

function activeUserTurn(agent) {
  return currentTurn(agent, event => event.data?.source?.kind === 'user')
}

function hasQueuedHuman(agent) {
  return [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(item => item?.source?.kind === 'user')
}

const ORDERED_THREAT_REQUEST = '按待研判队列顺序办理一件威胁事件'
const THREAT_SUBMIT = 'mcp__threat-compositions__submit_threat_judgement'
const THREAT_QUERY = 'mcp__threat-compositions__get_correlate_incident'
const UNBOUND_THREAT_SELECTION = '没有可核对的已展示待研判顺序，本轮未认领。请直接提供事件编号，或单独发送「待研判事件有哪些」重新查询，再按新列表选择。'
const THREAT_PREPARE = 'mcp__threat-compositions__prepare_threat_evidence'
const THREAT_ARTIFACT = 'mcp__threat-compositions__get_composition_artifact'
const THREAT_CONTRACT = '/var/lib/dsh/skills/threat-analysis/references/tool-contract.md'
const THREAT_OUTCOME_FORMAT = 'THREAT_OUTCOME_FORMAT'
const THREAT_SUBMIT_INPUT_INVALID = 'THREAT_SUBMIT_INPUT_INVALID'
const authorizedScheduledSubmissions = new WeakMap()

function specifiedThreatIncident(text) {
  return /^(?:请\s*)?研判(?:(?:以下)?(?:威胁)?事件)?\s*[:：]?\s*(INC-\d{8}-\d{6})[。.!！]?$/u.exec(text.trim())?.[1]
}

function decodeThreatOutcome(value) {
  if (typeof value !== 'string') return value
  try { return JSON.parse(value) } catch { /* 保留现有对象校验。 */ }
  // 仅修复两类已观察到的完整 result_v2 边界：末尾多一个 }，或规则建议对象完整但根对象少一个 }。
  // 不补业务字段、不搜索 JSON 片段，也不尝试修复截断的字段值。仍走原有准入与编排校验。
  if (value.length > 16_384) return value
  const trimmed = value.replace(/[ \t\r\n]+$/u, '')
  const missingRoot = trimmed.endsWith(']}')
  const candidate = missingRoot ? `${trimmed}}` : trimmed.endsWith('}}') ? trimmed.slice(0, -1) : undefined
  if (candidate === undefined) return value
  try {
    const parsed = JSON.parse(candidate)
    if (isRecord(parsed) && parsed.kind === 'result_v2' && isRecord(parsed.decision)
      && (!missingRoot || Object.keys(parsed).at(-1) === 'suggestions' && isRecord(parsed.suggestions)
        && Object.keys(parsed.suggestions).at(-1) === 'items' && Array.isArray(parsed.suggestions.items))) return parsed
  } catch { /* 仍不是完整单对象，按原无效参数拒绝。 */ }
  return value
}

function submitInputRejected(receipt) {
  return [THREAT_OUTCOME_FORMAT, THREAT_SUBMIT_INPUT_INVALID].includes(receipt?.error?.code ?? receipt?.error?.info?.code)
}

export function isAuthorizedScheduledThreatSubmission(exec, messageId) {
  return typeof messageId === 'string' && authorizedScheduledSubmissions.get(exec) === messageId
}

function threatBlocked(message, code = 'THREAT_SUBMISSION_BLOCKED') {
  return { isError: true, error: { message, info: { code } },
    content: [{ type: 'text', text: message }] }
}

function threatReferenceProblem(outcome) {
  const fields = outcome.kind === 'result_v2' ? outcome.decision
    : outcome.kind === 'repair_v2' ? outcome.patch?.decision ?? outcome.patch : undefined
  if (!isRecord(fields)) return
  const facts = Array.isArray(fields.facts) ? fields.facts.map(fact => fact?.ref) : []
  const path = Array.isArray(fields.path) ? fields.path.flatMap(node => Array.isArray(node?.refs) ? node.refs : []) : []
  const chain = Array.isArray(fields.chain_support_refs) ? fields.chain_support_refs : []
  const count = new Set([...facts, ...path, ...chain].filter(ref => typeof ref === 'string')).size
  if (count > 8) return `facts、path、chain_support_refs 去重合计引用了 ${count} 个证据编号，最多 8 个`
}

function threatSubmissionInputBlock(outcome, hasPrior) {
  if (!isRecord(outcome)) return hasPrior
    ? threatBlocked('本轮提交参数仍无效，请停止提交，按事件编号说明当前进度。')
    : threatBlocked('outcome 必须是 JSON 对象，尚未启动提交编排。请重新构造调用：outcome 为对象，decision 也为对象。沿用同案取证和已有判断，只带必填判断、支撑结论的证据编号及必要的不确定性；省略其余可选字段。请勿重发原字符串，只纠正一次。', THREAT_OUTCOME_FORMAT)
  const problem = outcome.kind === 'result_v2' && !isRecord(outcome.decision)
    ? 'outcome.decision 必须是 JSON 对象'
    : outcome.kind === 'repair_v2' && (!isRecord(outcome.patch)
      || Object.hasOwn(outcome.patch, 'decision') && !isRecord(outcome.patch.decision))
      ? 'outcome.patch 和其中的 decision 必须是 JSON 对象' : threatReferenceProblem(outcome)
  if (problem) return hasPrior
    ? threatBlocked(`${problem}。这次未启动提交编排；请停止本案提交，保留原取证。`)
    : threatBlocked(`${problem}。尚未启动提交编排。请沿用原取证、保留支撑结论的证据，只纠正一次。`, THREAT_SUBMIT_INPUT_INVALID)
}

function threatRepairReferenceBlock(call, field, changed) {
  const raw = call?.data.arguments
  const previous = decodeThreatOutcome((typeof raw === 'string' ? JSON.parse(raw) : raw)?.outcome)
  if (previous?.kind !== 'result_v2' || !isRecord(previous.decision)) return
  const decision = field === 'decision' ? changed : { ...previous.decision, [field]: changed }
  const problem = threatReferenceProblem({ kind: 'result_v2', decision })
  if (problem) return threatBlocked(`${problem}。本次未启动修正编排，请停止本案提交，保留原取证。`)
}

function threatSubmissionBlock(exec, canonicalName, turn) {
  const { run_id: run, outcome } = exec.arguments ?? {}
  if (typeof run !== 'string' || !run) {
    return threatBlocked('缺少本案取证回执，尚未启动提交。请停止本轮提交，按事件编号说明当前进度。')
  }
  const current = turn.events.find(event => event.type === 'tool/call' && event.data.callId === exec.callId)
  const past = turn.events.filter(event => event.seq > turn.user.seq && (!current || event.seq < current.seq))
  const prior = past.filter(event => {
    if (event.type !== 'tool/call' || canonicalName(event.data.name) !== THREAT_SUBMIT) return false
    try {
      const args = event.data.arguments
      return (typeof args === 'string' ? JSON.parse(args) : args)?.run_id === run
    } catch { return false }
  })
  const receiptOf = call => call && past.find(event => event.type === 'tool/result' && event.seq > call.seq
    && event.data.message?.role === 'tool' && event.data.message.source?.kind === 'tool'
    && event.data.message.source.callId === call.data.callId && event.data.message.toolCallId === call.data.callId)?.data
  const inputBlock = threatSubmissionInputBlock(outcome, prior.length > 0)
  if (inputBlock) return inputBlock
  // 只有首个调用的原生回执明确表示编排未启动，才允许纠正一次。
  const first = receiptOf(prior[0])
  const attempts = first?.message?.isError === true && submitInputRejected(first)
    ? prior.slice(1) : prior
  if (!attempts.length && outcome.kind !== 'repair_v2') return
  if (attempts.length > 1) return threatBlocked('本轮已尝试提交及修正。请停止提交，按事件编号说明当前进度。')
  const receipt = receiptOf(attempts[0])?.message
  if (receipt?.role === 'tool' && !receipt.isError) {
    try {
      const value = JSON.parse(textOf(receipt))
      const result = value.result
      if (value.ok === true && result?.status === 'validation_failed' && result.prepare_run_id === run
        && typeof result.run_id === 'string' && typeof result.repair_field === 'string') {
        const field = result.repair_field
        const patch = outcome.patch
        if (outcome.kind === 'repair_v2' && result.run_id === outcome.failed_run_id && isRecord(patch)
          && Object.keys(patch).length === 1 && Object.hasOwn(patch, field)) {
          return threatRepairReferenceBlock(attempts[0], field, patch[field])
        }
        if (outcome.kind === 'result_v2') {
          const source = ['decision', 'suggestions'].includes(field) ? outcome : outcome.decision
          const changed = isRecord(source) && Object.hasOwn(source, field) ? source[field] : undefined
          if (changed !== undefined) {
            const refusal = threatRepairReferenceBlock(attempts[0], field, changed)
            if (refusal) return refusal
            // 编排从原回执恢复其他字段，整份重发只取本轮明确允许修正的字段。
            exec.arguments = { ...exec.arguments, outcome: {
              kind: 'repair_v2', failed_run_id: result.run_id, patch: { [field]: changed },
            } }
            return
          }
        }
      }
    } catch { /* 只有明确的校验回执才可修正。 */ }
  }
  return threatBlocked('修正须匹配本轮同案校验回执及允许字段。请停止提交，按事件编号说明当前进度。')
}

function toolPayload(reply) {
  if (!reply || reply.isError || reply.error) return
  const value = isRecord(reply.value) ? reply.value : reply
  const structured = value.structuredContent
  if (isRecord(structured) && !Array.isArray(structured.contents)) return structured
  try {
    return JSON.parse((value.content ?? reply.content)?.filter(block => block.type === 'text').map(block => block.text).join(''))
  } catch { return }
}

function threatToolFailure(reply, step, impact) {
  if (!reply?.isError) return
  const error = reply.error?.message ?? reply.content?.find(block => block.type === 'text')?.text ?? ''
  if (/Connection terminated due to connection timeout|timeout exceeded when trying to connect/u.test(error)) {
    return `${step}时，平台数据库连接超时，未取得本环节回执。${impact}`
  }
  if (/timed?\s*out|timeout|超时/iu.test(error)) return `${step}时，请求等待超时，未取得本环节回执。${impact}`
}

function userText(event) {
  return event?.data?.content?.filter(part => part.type === 'text').map(part => part.text).join('\n') ?? ''
}

function shortBusinessSymptom(request) {
  return /^\s*(?:请\s*)?(?:帮我\s*)?(?:排查\s*)?(?:(?:刚才|最近[^，。\n]{1,12}?)[，,\s]*)?[\p{L}\p{N}·_-]{0,20}(?:业务(?:服务)?|服务)\s*(?:访问不通|不通|不可用|时好时坏|时通时断|间歇(?:异常|失败|不可用))(?!常)/u.test(request)
}

function asksForRecoveryCandidates(request) {
  return /列|找|查询|查看|筛选/u.test(request) && /(?:访问|连接)(?:异常|失败|不通)/u.test(request)
    && /恢复/u.test(request) && /候选|选择|让我选|先不要修改|仅只读/u.test(request)
}

function relativeFaultWindow(event) {
  const digits = '零一二三四五六七八九'
  const digit = value => value === '两' ? 2 : digits.indexOf(value)
  const duration = value => {
    if (value === '半') return 0.5
    if (/^\d/u.test(value)) return Number(value)
    if (!value.includes('十')) return digit(value)
    const [tens, units] = value.split('十')
    return (tens ? digit(tens) : 1) * 10 + (units ? digit(units) : 0)
  }
  const intervals = [...userText(event).matchAll(/(?:最近|过去|近)\s*(\d+(?:\.\d+)?|[一二两三四五六七八九]?十[一二三四五六七八九]?|[零一二两三四五六七八九半])\s*(?:个?\s*)?(小时|分钟|天)/gu)]
    .map(([, value, unit]) => duration(value) * { 分钟: 60, 小时: 3600, 天: 86400 }[unit] * 1000)
  if (!intervals.length) return
  const [length] = intervals
  const to = event.time
  const from = to - length
  if (intervals.some(value => value !== length) || !Number.isSafeInteger(length) || length <= 0
    || !Number.isSafeInteger(to) || !Number.isFinite(new Date(to).getTime()) || !Number.isFinite(new Date(from).getTime())) {
    throw new Error('无法从当前用户消息确认唯一历史时间窗口，请明确查询时段')
  }
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString() }
}

const compositionGetter = (tool, operation) => tool === `mcp__inspection-compositions__${operation}`
  || tool === `mcp__troubleshooting-compositions__${operation}`

export function createSecurityOperationsGuard(options = {}) {
  const environment = options.environment ?? process.env
  const canonicalName = options.canonicalName ?? (name => name)
  const trustedRuntime = options.trustedRuntime ?? (() => false)
  const registeredMcp = options.registeredMcp ?? (() => false)
  const writableWorkspace = canWriteWorkspace(environment)
  const discoveryAdmission = options.discoveryAdmission ?? (() => false)
  const denyManagedPolicyWrite = options.denyManagedPolicyWrite ?? (() => false)
  const mode = environment.DSH_HARNESS_MODE === 'authoring' ? 'authoring' : 'verification'
  const responseInputs = new WeakMap()
  const beginTurn = () => {}

  const decide = (exec) => {
    const tool = canonicalName(exec?.name)
    if (typeof tool !== 'string') return '缺少有效工具身份'
    if (PERMANENTLY_DENIED.has(tool)) return '该能力在 business-agent-research 中永久禁用'
    const agent = exec.agent
    if (!isRecord(agent)) return '模型工具调用缺少 Agent 运行身份'
    const depth = depthOf(exec)
    if (depth > 0 && DELEGATE_TOOLS.has(tool)) return '子 Agent 不得再次委派'

    if (!exec.parent && /^mcp__(?:inspection|troubleshooting)-compositions__get_composition_(?:run|artifact|details)$/u.test(tool)
      && /^run-00000000-0000-[04]000-[08]000-000000000000$/iu.test(exec.arguments?.run_id ?? exec.arguments?.runId ?? '')) {
      return '请使用本会话真实运行的标识，示例运行标识不能用于回查'
    }

    if (tool === 'mcp__soc-readonly__get_graph_path_query' || tool === 'mcp__sec-ops__get_graph_path_query') {
      const turn = activeUserTurn(agent)
      const request = userText(turn?.user)
      const previous = turn?.events.findLast(event => event.seq < turn.boundary.seq && event.type === 'user/message'
        && event.data?.source?.kind === 'user')
      const continuation = /^(?:请)?\s*(?:继续(?:排查|排故|诊断|查)?|我先从哪里查|现在查到什么了)[。？?!！\s]*$/u.test(request)
      const original = continuation ? userText(previous) : request
      if (deviceOfflineRequest(original)) {
        const { source, target } = offlinePathEndpoints(original)
        if (!source || exec.arguments?.srcIp !== source) return '未核实路径查询的源端，请使用离线诊断中有证据的观察点'
        if (!target || exec.arguments?.dstIp !== target) return '路径查询的目的端与所指设备不一致'
      }
    }

    if (!exec.parent && compositionGetter(tool, 'get_composition_artifact')
      && /^(?:report|chat|details)(?:\.(?:html|json))?$/iu.test(exec.arguments?.artifactId ?? '')) {
      return '完整报告请用 export_security_report 交付同一 Run。核对具体事实时按真实节点分页读取明细'
    }
    if (tool === previewTool || tool === confirmTool || /^mcp__policy-response(?:-acceptance)?__|^mcp__troubleshooting-compositions__diagnose_/u.test(tool)) {
      if (asksForRecoveryCandidates(userText(activeUserTurn(agent)?.user))) {
        return '恢复候选需要同一异常连接的真实现状与时间证据。当前轮仅允许只读核对连接事实'
      }
    }
    if (WORKSPACE_TOOLS.has(tool)) {
      const paths = pathArguments(exec.arguments)
      if (paths.some(path => sensitivePath(path, environment))) return '不得访问 DSH 数据、凭据或 managed/preset 平面'
      if (paths.some(path => outsideWorkspace(path, environment))) return '文件能力仅限当前 Candidate workspace'
      if (tool === 'write' || tool === 'edit') {
        if (!writableWorkspace) return '当前运行工作区为只读，只有开发实例的受信项目工作区允许写入'
        if (paths.length === 0) return '写操作缺少可验证的 workspace 路径'
      }
      return undefined
    }

    if (tool === 'show_ui' || tool === 'inspect_device_status') {
      if (depth !== 0) return '业务HTML与设备状态面板仅由主 Agent 发起'
      return undefined
    }

    if (tool === 'ask_user_question') {
      if (depth !== 0) return '原生用户提问仅由主 Agent 发起'
      return undefined
    }

    if (ATTACHMENT_TOOLS.has(tool)) {
      if (depth !== 0) return '附件读取工具只允许主 Agent 调用'
      // 只读事实提取；不切换业务域、不授予策略准备或执行权限。
      return undefined
    }

    if (tool === 'skill') {
      if (depth > 0) return '角色子 Agent 不得加载额外 Skill 扩大能力'
      return undefined
    }
    if (tool === POLICY_COMPOSITION || /^mcp__.+__policy_change$/u.test(tool)) {
      if (depth !== 0) return '策略变更由主 Agent 调用'
      if (denyManagedPolicyWrite(exec)) return '此单条 ACL 须经本地草案确认，不允许直接调用组合、换入口或重放旧指纹。'
    }
    if (POLICY_RESPONSE_TOOLS.has(tool)) {
      if (depth !== 0) return '策略、应急与目标查询由主 Agent 调用'
      if (tool === confirmTool && exec.parent) return '仅允许主会话直接调用单条 ACL 确认'
      return undefined
    }
    if (DELEGATE_TOOLS.has(tool)) {
      if (depth !== 0) return '子 Agent 不得再次委派'
      if (tool !== 'delegate_response_planning') {
        return undefined
      }
      const result = responseInput(exec, environment)
      if (result.error !== undefined) return result.error
      responseInputs.set(exec, result.input)
      return undefined
    }
    if (SCHEDULE_TOOLS.has(tool)) {
      if (depth !== 0) return '自动化任务只允许主 Agent 调用'
      if (tool === 'schedule_create' || tool === 'schedule_create_interval') {
        const turn = activeUserTurn(agent)
        if (tool === 'schedule_create_interval' && !turn) return '创建固定间隔任务需要当前轮的人工请求'
        const request = userText(turn?.user)
        const intent = inspectionIntent(request)
        if (isOrdinaryRoutine(request)) return '本轮要求即时常规巡检，不能创建定时任务'
        if (intent === 'results' || /巡检|业务互联/u.test(request) && intent === 'preview') {
          return '本轮仅允许读取已有巡检结果、预览、咨询或取消，不能创建定时任务'
        }
      }
      return undefined
    }
    if (TOOL_ROUTES.resources.includes(tool)) {
      if (depth > 1) return '资源工具只允许当前主 Agent 或子 Agent 调用'
      return undefined
    }
    if (INSPECTION_TOOLS.has(tool)) {
      if (depth !== 0) return '巡检工具只能由主 Agent 调用'
      if (tool.startsWith('mcp__inspection-compositions__inspection_')
        && !trustedRuntime(exec, 'inspection')) return '巡检工具未通过运行插件校验，请核对当前实例的插件版本和加载状态'
      return undefined
    }
    if (TROUBLESHOOTING_TOOLS.has(tool)) {
      if (depth !== 0) return '故障只读组合及原结果查询只能由主 Agent 调用'
      return undefined
    }
    if (TOOL_ROUTES.readonly.includes(tool)) {
      if (depth !== 0) return '简单事实查询由主 Agent 直接办理'
      return undefined
    }
    if (TOOL_ROUTES.assetOnboardingSoc.includes(tool)) {
      if (tool === 'mcp__asset-management__discover_assets' && depth === 0 && discoveryAdmission(exec)) return undefined
      return '资产管理分组接口只允许受信纳管流程使用，模型不能绕过清单和确认'
    }
    if (TOOL_ROUTES.assetOnboarding.includes(tool)) {
      if (depth !== 0) return '资产纳管只允许主 Agent 调用'
      return undefined
    }
    if (tool === responseTool) return depth === 0 && !exec.parent ? undefined : '事件处置准备仅由主会话直接办理'
    if (tool === CROSS_MODULE_EVIDENCE || tool === TARGET_RESOLUTION) {
      return depth === 0 ? undefined : '跨模块会话证据只允许主 Agent 读取'
    }
    if (FAULT_TOOLS.has(tool)) {
      if (depth !== 1) return 'SOC 故障取证工具只能由故障分析子 Agent 调用'
      return undefined
    }
    if (TOOL_ROUTES.threatAnalysis.includes(tool)) {
      if (depth !== 0) return '威胁研判编排及原结果回查只允许主 Agent 调用'
      if (!registeredMcp(exec, tool)) return '当前会话未注册所需的威胁研判编排工具'
      return undefined
    }

    // 根会话普通MCP能力由真实绑定目录和DSH原生权限决定；不另维护新来源工具名名单。
    // 上面的旧SOC禁止接口及专用子角色边界仍优先判定。
    if (tool.startsWith('mcp__')) {
      if (depth === 0 && registeredMcp(exec)) return undefined
      return '未列入本角色真实注册目录，或不属于当前子角色的MCP工具被拒绝'
    }
    return '未列入 business-agent-research 显式工具集合的能力被拒绝'
  }

  const validateResponseResult = (exec, result) => {
    if (exec.name !== 'delegate_response_planning' || result.isError) return undefined
    const input = responseInputs.get(exec)
    responseInputs.delete(exec)
    if (input === undefined) return '响应规划结果缺少冻结输入绑定'
    const text = textOutput(result.value)
    if (text === undefined) return '响应规划必须以前台纯文本返回裸 JSON'
    let output
    try {
      output = JSON.parse(text)
    } catch {
      return '响应规划输出不是裸 JSON object'
    }
    return validateResponsePlanOutput(output, input)
  }

  return { decide, validateResponseResult, beginTurn }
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
  const known = [
    ...Object.values(TOOL_ROUTES).flat(),
    ...PERMANENTLY_DENIED,
  ].filter(name => typeof name === 'string' && name.startsWith('mcp__'))
  const sources = {}
  for (const canonical of known) {
    const split = canonical.indexOf('__', 5)
    const sourceId = canonical.slice(5, split)
    ;(sources[sourceId] ??= []).push(canonical.slice(split + 2))
  }
  const canonicalName = name => {
    const canonical = canonicalToolName(ctx.mcpSessionManager, name, sources)
    // 保留未知来源的原生名字，由下面的实际注册目录核对；旧别名仍先规范化。
    return canonical === '__unbound_mcp_tool__' && typeof name === 'string' && name.startsWith('mcp__') ? name : canonical
  }
  const actualName = canonical => {
    if (!canonical.startsWith('mcp__')) return canonical
    const split = canonical.indexOf('__', 5)
    return ctx.mcpSessionManager?.resolveTool?.(canonical.slice(5, split), canonical.slice(split + 2))
  }
  const guard = createSecurityOperationsGuard({ canonicalName,
    registeredMcp: (exec, expected) => (!expected || actualName(expected) === exec.name)
      && Boolean(ctx.tools.get(exec.name, exec.agent)),
    discoveryAdmission: exec => ctx.get?.('assetDiscoveryAdmission')?.allows(exec) === true,
    denyManagedPolicyWrite: exec => {
      const admission = ctx.get?.('policyDispatchAdmission')
      return admission ? admission.denies(exec) : exec.arguments?.stop === 'apply' && isRecord(exec.arguments.changes)
    },
    trustedRuntime: (exec, domain) => {
    const tool = ctx.tools.get(exec.name, exec.agent)
    return tool?.[Symbol.for(`security-operations.${domain}.runtime`)] === true
  } })
  const restrictions = new WeakMap()
  const release = agent => { restrictions.get(agent)?.(); restrictions.delete(agent) }
  const restrictionDeferred = (agent, creating = false) => {
    // 子角色不等待根策略源；延续创建即隔离，depth > 1 也不借用 depth 1 名单。
    if (creating && delegationDepth(agent) > 0) return false
    // 缺少挂载状态/身份映射时，不在根创建阶段冻结可能尚未完成的目录。
    // 保留原 pre-step 的兼容路径及逐调用门禁；此时不保证首请求已隐藏角色外工具。
    if (creating && delegationDepth(agent) === 0 &&
        (typeof ctx.mcpSessionManager?.resolveTool !== 'function' ||
         typeof ctx.mcpSessionManager?.sourceStatus !== 'function')) {
      ctx.logger?.warn?.('security guard deferred creation restriction: MCP mount APIs unavailable')
      return true
    }
    return false
  }
  const restrictAgent = agent => {
    release(agent)
    const root = delegationDepth(agent) === 0
    const selected = root
      ? [...PERMANENTLY_DENIED, ...TOOL_ROUTES.assetOnboardingSoc, ...TOOL_ROUTES.faultAnalysis]
      : visibleToolsForDepth(delegationDepth(agent))
    const allowsProgramDiscovery = root && typeof ctx.get?.('assetDiscoveryAdmission')?.allows === 'function'
    const tools = selected.filter(tool => !allowsProgramDiscovery || tool !== 'mcp__asset-management__discover_assets')
      .map(actualName).filter(tool => tool && ctx.tools.get(tool, agent) !== undefined)
    if (root && tools.length === 0) return
    try {
      // 主会话不以固定allow冻结新增绑定；仅保留已有禁用和子角色专属边界。
      // 子角色仍按原职责集合收紧，生命周期继续归DSH原生SDK管理。
      restrictions.set(agent, agent.ctx.tools.restrict(root ? { deny: tools } : { allow: tools }))
    } catch (error) {
      // 可见不等于可限制：global/祖先工具可收紧，自身层工具可能令整次 restrict 失败。
      // 失败不能标记完成，后续 step 仍须重试；逐调用拒绝门禁保持独立生效。
      ctx.logger?.warn?.(`security guard tool restriction unavailable: ${error?.message ?? error}`)
      return
    }
  }
  const activeSteps = new Map()
  // 角色职责限制不依赖实例是否需要登录。
  const retiredProviders = new Set(['threat-analysis-automation', 'threat-analysis-delivery'])
  ctx.on('agent/created', ({ agent }) => {
    if (retiredProviders.has(agent.model?.current()?.provider)) {
      const native = route => route?.model && route.provider && !retiredProviders.has(route.provider)
      const route = agent.session.snapshotEvents().findLast(event =>
        event.type === 'request/header' && native(event.data?.header?.config))?.data.header.config
        ?? (native(agent.options) ? agent.options : undefined)
      if (route) agent.model.select(route)
    }
    if (!restrictionDeferred(agent, true)) restrictAgent(agent)
  })
  ctx.on('agent/pre-step', async ({ agent, messages, step, turn, signal }, next) => {
    if (agent.session.id && delegationDepth(agent) === 0) activeSteps.set(agent.session.id, { agent, turn, step, signal })
    release(agent)
    if (step === 1) {
      const user = messages.filter(message => message.source?.kind === 'user').at(-1)
      const text = user?.content?.filter(item => item.type === 'text').map(item => item.text).join('') ?? ''
      guard.beginTurn(agent, text)
    }
    // 创建期未就绪或 restrict 失败时继续异步挂载/失败重试；不把失败标为完成。
    if (!restrictionDeferred(agent)) restrictAgent(agent)
    return next()
  })
  ctx.on('agent/disposed', ({ agent }) => {
    if (activeSteps.get(agent.session.id)?.agent === agent) activeSteps.delete(agent.session.id)
  })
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
        if (state.batch?.mode === 'full') {
          const review = reviewStep(turn, state.batch.run, call, stop)
          if (review) return review
        }
        state.allowed = undefined
        return delivery ? closeThreatBatch(next(), delivery.text, request.signal) : next()
      }
    }
    if (direct && turn.user.data.content?.every(part => part.type === 'text') && !specifiedThreatIncident(text) && text !== ORDERED_THREAT_REQUEST) {
      const route = readReview({ turn, text, canonical: canonicalName, receipt: toolReceipt, say,
        pending: hasQueuedHuman(agent) || request.signal?.aborted,
        emit: (name, args) => available(name)
          ? blocksStream([{ type: 'tool-call', id: `call_${randomUUID().replaceAll('-', '')}`, name, arguments: JSON.stringify(args) }])
          : say('本次所需的专业核对或查询能力不可用，已停止办理。') })
      if (route) return route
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
      const review = reviewStep(turn, state.runId, call, say)
      if (review) return yield* review
      if (!available(submitName)) return yield* say(`事件 ${state.incidentId} 缺少研判提交工具。`)
      state.allowed = THREAT_SUBMIT
      yield* next()
    })()
  })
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
          try { state.unrestrict = exec.agent.ctx?.tools?.restrict({ allow: [submit, ...(artifact ? [artifact] : []), 'specialist_threat_analysis'] }) }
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
      if (!direct) authorizedScheduledSubmissions.set(exec, turn.user.data.id)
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
    } else if (['unknown', 'rejected', 'empty', 'select_failed'].includes(result.status) && typeof result.delivery?.markdown === 'string') {
      state.stopReason = result.delivery.markdown
    }
    return reply
  })
  // 先完成本轮对应领域的委派。子任务不能作为授权，原有调用门禁仍逐项生效。
  ctx.tools.guard(exec => {
    if (exec.parent || delegationDepth(exec.agent) !== 0) return
    const tool = canonicalName(exec.name)
    const role = tool === POLICY_COMPOSITION || tool === previewTool || tool === confirmTool ? 'policy_configuration'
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
  // 两类故障回显：本轮结束前校验，违规时注入结构化摘要要求更正；不拦截工具、不改 Run/HTML/证据。
  const echoChecked = new WeakMap()
  ctx.on('agent/turn-stopping', async ({ agent, turn }) => {
    const checked = echoChecked.get(agent) ?? new Set()
    if (checked.has(turn)) return
    let events = []
    try { events = agent.session?.snapshotEvents?.() ?? [] } catch { return }
    const { conclusion, assistant } = faultEchoContext(events)
    if (!conclusion || !assistant) return
    if (hasNativeFaultReport(events, agent.id, conclusion.runId)) return
    const violations = echoViolations(conclusion, assistant)
    if (!violations.length) return
    checked.add(turn)
    echoChecked.set(agent, checked)
    try {
      agent.steer({ id: randomUUID(), role: 'user', source: { kind: 'fault-echo-guard', form: 'correction' },
        content: [{ type: 'text', text: `上一条回显与本次故障结论不一致（${violations.join('、')}）。请仅按以下结构化摘要原样复述，不新增、不改写事实、不重新取证：\n${structuredEchoSummary(conclusion)}` }] })
    } catch { /* 会话不可写入时保持原回显，不阻断 */ }
  })
  ctx.on('tools/post-execute', async (exec, result, next) => {
    const reason = guard.validateResponseResult(exec, result)
    if (reason === undefined) return next()
    return { kind: 'block', feedback: [{ type: 'text', text: reason }] }
  })
}
