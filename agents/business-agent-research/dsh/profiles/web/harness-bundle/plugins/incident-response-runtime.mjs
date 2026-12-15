import { randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import { blocksStream } from './source-tcp-runtime.mjs'
import { renderIncidentResponse } from './incident-response-presentation.mjs'
import { compoundCapabilityCandidates, compoundManualParts, describeRecommendation, extractManualItems, restrictions, splitAdvice, unresolvedRecommendation, settleManualItems, validTargetIp } from './incident-response-items.mjs'

export const name = 'incident-response-runtime'
export const inject = ['tools', 'mcpSessionManager', 'llm']
export const responseTool = 'prepare_incident_disposition'
const group = 'threat-compositions'
const incidentPattern = /^INC-\d{8}-\d{6}$/u
const judgementPattern = /^JDG-[A-Za-z0-9_-]{1,80}$/u
const passed = new Set(['passed', 'passed_with_warnings', 'not_applicable_fast_classification'])
const verdicts = { TRUE_POSITIVE: '真实告警', SUSPICIOUS: '可疑', FALSE_POSITIVE: '误报' }
const operation = value => String(value ?? '').split('__').at(-1)
const toolCall = (name, args) => blocksStream([{ type: 'tool-call', id: `call_${randomUUID().replaceAll('-', '')}`, name, arguments: JSON.stringify(args) }])
const confirmLabel = item => item.srcIp ? `确认封禁源 IP ${item.srcIp}（目标 ${item.ip}）` : `确认在 ${item.ip} 执行主机自封网络`
const verificationStops = new Set(['prepared', 'previewed', 'awaiting-agent-selection'])

export function verifiedTarget(rows, item, args) {
  for (const row of rows.toReversed()) {
    const r = row.value?.result
    if (row.error || !verificationStops.has(r?.stage) || row.args?.stop === 'execute' || row.args?.deviceId !== args.deviceId
      || r.deviceId !== args.deviceId || r.actionKey !== item.actionKey) continue
    const agents = r.stage === 'awaiting-agent-selection' && r.selection?.kind === 'agent' && r.selection.deviceId === args.deviceId
      ? r.selection.candidates : r.agent && r.agentId !== undefined && String(r.agent.agentId ?? r.agent.id) === String(r.agentId) ? [r.agent] : []
    if (!Array.isArray(agents)) continue
    const matches = agents.filter(agent => agent.ip === item.ip && /^\d{3,8}$/u.test(String(agent.agentId ?? agent.id)))
    if (matches.length === 1) return String(matches[0].agentId ?? matches[0].id)
  }
}

const parse = value => { try { return typeof value === 'string' ? JSON.parse(value) : value } catch { return undefined } }
const body = value => [200, '200', 0, '0'].includes(value?.code) ? value.data : undefined
const text = value => Array.isArray(value) ? value.filter(block => block?.type === 'text').map(block => block.text).join('') : ''

export function dispositionTurn(agent) {
  if ((agent?.session?.header?.delegationDepth ?? 0) !== 0) return
  const events = agent?.session?.snapshotEvents?.() ?? []
  const boundary = events.findLast(event => event.type === 'turn/start' || event.type === 'turn/end')
  const user = events.findLast(event => event.type === 'user/message' && event.data?.source?.kind === 'user')
  if (boundary?.type !== 'turn/start' || !user?.data?.id || user.seq <= boundary.seq) return
  const request = text(user.data.content)
  if (!/处置/u.test(request) || !/研判|事件|INC-\d{8}-\d{6}|(?:第|刚才|上一)\S{0,12}(?:条|件)/u.test(request)
    || /(?:如何|怎么)(?:研判并)?处置|(?:不要|无需|暂不|先不|先别|不用|取消)\s*(?:实际|执行|下发)?\s*处置|(?:有哪些|有什么|是什么|看看|查看).{0,12}处置(?:建议|办法|方案|流程|动作)/u.test(request)) return
  const prior = events.filter(event => event.seq < user.seq && event.type === 'assistant/message')
  return { turn: boundary.data.turn, user: user.data.id, request, prior, events: events.filter(event => event.seq > user.seq) }
}

const filePattern = /文件|样本|脚本|哈希|签名|\.(?:exe|vbs|dll|ps1|bat|js)(?![\w.])/iu
const hostNetwork = /^(?:建议\s*|立即\s*)?(?:(?:执行\s*)?(?:主机[·：:]?)?自封网络|主机网络隔离|隔离(?:该|这台|受影响)?主机的?网络|限制(?:该|这台|受影响)?主机的?(?:外联|联网))(?:[（(\s]*[\d.]+[）)]?)?$/u
const sourceBlock = /^(?:对)?(?:封禁|阻断)\s*(?:恶意|攻击)?(?:源|来源)\s*(?:IP\s*)?[:：]?\s*((?:\d{1,3}\.){3}\d{1,3})$/iu

function matchAction(part, ip, target) {
  if (!ip || filePattern.test(part)) return
  const source = sourceBlock.exec(part)?.[1]
  if (isIP(source ?? '') && source !== ip) {
    return { actionKey: 'host-block-ip', ip, srcIp: source, label: `封禁源 IP ${source}（${target}）`, state: 'candidate' }
  }
  if (!hostNetwork.test(part)) return
  const named = part.match(/(?:\d{1,3}\.){3}\d{1,3}/u)?.[0]
  if (!named || named === ip) return { actionKey: 'host-selfblock-net', ip, label: `主机自封网络：${target}`, state: 'candidate' }
}

function expandRecommendation(item, index) {
  if (typeof item?.action !== 'string' || !item.action.trim() || item.action.length > 1600) throw new Error('原处置建议不完整')
  const ip = validTargetIp(item)
  const host = typeof item.target?.host_name === 'string' ? item.target.host_name : ''
  const target = [host, ip].filter(Boolean).join(' / ')
  const restricted = restrictions.test(item.action) || restrictions.test(item.reason ?? '')
  const compound = compoundCapabilityCandidates(item, index, ip, target)
  if (compound.length && (compound.length > 1 || compound[0].port || compound[0].quote !== item.action.trim() && /查杀|清除|断网隔离/u.test(item.action))) {
    return [...compound, ...compoundManualParts(item.action.trim(), compound).map(quote => ({ label: quote, target, quote,
      recommendation: index, priority: item.priority, originalAction: item.action, originalReason: item.reason }))]
  }
  const parts = restricted ? [item.action.trim()] : splitAdvice(item.action)
  const descriptions = describeRecommendation(item, index)
  const items = parts.flatMap(part => {
    const candidate = !restricted && matchAction(part, ip, target)
    if (candidate) return [{ ...candidate, recommendation: index, quote: part, priority: item.priority, confirmLabel: confirmLabel(candidate) }]
    return extractManualItems(part, item, index, ip, target).map(entry => {
      const relevant = descriptions.filter(description => part.includes(description.quote) || description.quote.includes(part))
      return !entry.actionKey && relevant.length ? { ...entry, descriptions: relevant } : entry
    })
  })
  return items.map(entry => entry.actionKey && !entry.confirmLabel && item.target?.asset_id != null
    ? { ...entry, assetId: String(item.target.asset_id) } : entry)
}

function deduplicate(items) {
  const unique = new Map()
  const rank = { P1: 1, P2: 2, P3: 3 }
  for (const item of items) {
    const key = JSON.stringify(item.actionKey
      ? [item.actionKey, item.ip, item.assetId, item.srcIp, item.port, !!item.confirmLabel]
      : [item.recommendation, item.label, item.target])
    const prior = unique.get(key)
    if (!prior || (rank[item.priority] ?? 4) < (rank[prior.priority] ?? 4)) unique.set(key, item)
  }
  return [...unique.values()]
}

export function classifyRecommendations(recommendations) {
  const items = recommendations.flatMap(expandRecommendation)
  if (items.length > 16) throw new Error('原处置建议超出交付范围')
  const rows = deduplicate(items)
  return { manual: rows.filter(item => !item.actionKey), immediate: rows.filter(item => item.confirmLabel),
    alternatives: rows.filter(item => item.actionKey && !item.confirmLabel).map(item => {
      const hostname = recommendations[item.recommendation]?.target?.host_name
      return typeof hostname === 'string' && hostname.trim() ? { ...item, expectedHostname: hostname.trim() } : item
    }) }
}

function currentJudgement(detail) {
  const stale = detail.judgeEvidenceVersion != null && detail.judgeBasedEvidenceVersion != null
    && detail.judgeEvidenceVersion !== detail.judgeBasedEvidenceVersion
  return !stale && detail.judgeStatus === 'DONE' && judgementPattern.test(detail.latestJudgementId ?? '') && passed.has(detail.judgeValidationStatus)
}

function checkedHistory(detail, rows) {
  if (!Array.isArray(rows) || rows.length > 1000 || rows.some(row => row?.incidentId !== detail.incidentId)) return
  const matches = rows.filter(row => row.judgementId === detail.latestJudgementId)
  if (matches.length !== 1) return
  const [row] = matches
  const verdict = verdicts[row.verdict]
  if (!verdict || (detail.judgeVerdict && detail.judgeVerdict !== row.verdict) || row.status !== 'DONE'
    || row.validationStatus !== detail.judgeValidationStatus) return
  return { row, verdict }
}

function checkedAdvice(row, verdict) {
  const original = typeof row.resultJson === 'string' && row.resultJson.length <= 250_000 ? parse(row.resultJson) : undefined
  if (original?.incident_id !== row.incidentId || original.judgement_id !== row.judgementId || original.status !== 'completed'
    || original.validation?.status !== row.validationStatus || original.result?.verdict !== verdict) return
  if (original.result.unified_event_id !== undefined && original.result.unified_event_id !== row.incidentId) return
  const advice = original.result.recommended_actions
  if (Array.isArray(advice) && advice.length <= 2) return { recommendations: advice, adviceStatus: advice.length ? 'present' : 'empty' }
  if (advice === undefined && row.validationStatus === 'not_applicable_fast_classification') {
    return { recommendations: [], adviceStatus: 'not_applicable' }
  }
}

function planItems(recommendations, verdict) {
  const { manual, immediate, alternatives } = classifyRecommendations(recommendations)
  const seen = new Set([...immediate, ...alternatives].map(item => item.recommendation))
  const pending = recommendations.map(unresolvedRecommendation).filter(item => item && !seen.has(item.recommendation))
  if (verdict === '误报') return { manual: [...manual, ...[...immediate, ...alternatives].map(item => ({ label: item.quote, target: item.target ?? item.ip }))], immediate: [], alternatives: [] }
  return { manual, immediate, alternatives, ...(pending.length ? { pending } : {}) }
}

export function prepareDisposition(incidentId, requestedJudgement, detailReply, historyReply) {
  const detail = body(detailReply)
  if (!incidentPattern.test(incidentId) || detail?.incidentId !== incidentId) return { status: 'unavailable', incidentId }
  if ((detail.judgeStatus === null || ['NONE', 'PENDING'].includes(detail.judgeStatus)) && !detail.latestJudgementId && !detail.judgeSummary && !detail.judgeLeaseUntil) {
    return { status: 'unjudged', incidentId }
  }
  if (!currentJudgement(detail)) return { status: 'no_valid_judgement', incidentId }
  if (requestedJudgement && requestedJudgement !== detail.latestJudgementId) return { status: 'judgement_mismatch', incidentId }
  const checked = checkedHistory(detail, body(historyReply))
  if (!checked) return { status: 'unavailable', incidentId }
  const { row, verdict } = checked
  const advice = checkedAdvice(row, verdict)
  if (!advice) return { status: 'unavailable', incidentId }
  const { recommendations, adviceStatus } = advice
  const targets = [...new Set(recommendations.map(item => [item.target?.host_name, item.target?.ip,
    item.target?.asset_id == null ? '' : `资产 ${item.target.asset_id}`]
    .filter(value => typeof value === 'string' && value).join(' / ')).filter(Boolean))]
  const target = targets.length === 1 ? targets[0] : ''
  return { status: 'ready', incidentId, judgementId: row.judgementId, verdict, target, adviceStatus, ...planItems(recommendations, verdict) }
}

function pairs(turn) {
  const calls = new Map(), results = new Map()
  for (const event of turn.events) {
    if (event.data?.turn !== turn.turn) continue
    if (event.type === 'tool/call') calls.set(event.data.callId, calls.has(event.data.callId) ? null : event)
    const msg = event.data.message
    if (event.type === 'tool/result' && msg?.source?.kind === 'tool' && msg.source.callId === msg.toolCallId) {
      results.set(msg.toolCallId, results.has(msg.toolCallId) ? null : event)
    }
  }
  return [...calls.values()].filter(Boolean).flatMap(call => {
    const event = results.get(call.data.callId)
    const msg = event?.data.message
    if (!msg || event.seq <= call.seq || event.data.step !== call.data.step) return []
    const content = text(msg.content)
    return [{ name: call.data.name, args: parse(call.data.arguments), seq: event.seq, error: msg.isError === true,
      content, value: parse(content.replace(/^Error: /u, '')) }]
  })
}

function latestPreparation(turn) {
  return pairs(turn).findLast(row => row.name === responseTool && row.args?.mode === 'prepare' && !row.error
    && row.value?.tool === responseTool && row.value?.plan?.incidentId === row.args.incidentId)
}

export function responsePlan(turn) {
  const record = latestPreparation(turn)
  if (record?.value.plan.status !== 'ready') return
  const settled = pairs(turn).findLast(row => row.name === responseTool && row.args?.mode === 'refine' && !row.error
    && row.seq > record.seq && row.value?.tool === responseTool && row.value?.plan?.incidentId === record.args.incidentId
    && row.value.plan.judgementId === record.value.plan.judgementId && !row.value.plan.pending)
  return { plan: settled?.value.plan ?? record.value.plan, seq: record.seq }
}

function stoppedBeforeDispatch(reply) {
  const result = reply.value?.result
  return reply.error && reply.value?.ok === false && result?.workflow === 'emergency-action' && result.status === 'failed'
    && ['root/discover', 'root/parameters'].some(id => result.nodes?.[id]?.status === 'failed')
    && !result.nodes?.['root/execute']
}

function matchesReceipt(result, args) {
  const sent = result?.input ?? result
  return sent?.actionKey === args.actionKey && sent.deviceId === args.deviceId
    && (!args.requestId || (result.requestId ?? sent.requestId) === args.requestId)
}

function executionState(value, stop) {
  const rows = Array.isArray(value.executions) ? value.executions : value.executions?.rows
  const same = Array.isArray(rows) ? rows.filter(entry => entry?.requestId === value.requestId && entry.actionKey === value.actionKey) : []
  if (stop === 'execute' && same.length === 1 && same[0].status === 'SUCCESS') return 'succeeded'
  if (stop === 'execute' && same.length === 1 && same[0].status === 'FAILED') return 'failed'
  return ['accepted', 'observed'].includes(value.stage) && value.receipt ? 'accepted' : 'unknown'
}

function actionResult(last) {
  if (stoppedBeforeDispatch(last)) return { state: 'blocked', reason: '动作或目标未通过校验，未下发' }
  const value = last.value?.result
  if (!matchesReceipt(value, last.args)) return { state: 'unknown' }
  if (value.status === 'NEEDS_SELECTION') return { state: 'selection' }
  if (['preview-blocked', 'blocked'].includes(value.stage)) return { state: 'blocked', reason: '未通过处置预检' }
  if (value.stage === 'prepared') return { state: 'prepared' }
  if (value.stage === 'previewed') return { state: last.args.stop === 'execute' ? 'blocked' : 'previewed' }
  if (['execute-unknown', 'observe-unknown'].includes(value.stage)) return { state: 'unknown' }
  return { state: executionState(value, last.args.stop) }
}

function candidateFailed(reply) {
  if (!reply) return false
  const devices = body(reply.value)
  return reply.error || (Array.isArray(devices) && !devices.some(device => device?.mode === 'device' && device.value))
}

export function dispositionReport(turn, recorded, emergencyName, candidateName, agentListName) {
  const { plan, seq } = recorded
  const rows = pairs(turn).filter(row => row.seq > seq)
  const immediate = plan.immediate.map(item => {
    // A shared action key cannot identify one host. Fail closed instead of copying another host's receipt.
    const ambiguous = plan.immediate.some(other => other !== item && other.actionKey === item.actionKey
      && (other.srcIp ?? '') === (item.srcIp ?? ''))
    if (ambiguous) return { ...item, state: 'unknown', reason: '多个主机使用同一动作，无法唯一关联回执' }
    const last = rows.findLast(row => emergencyName && row.name === emergencyName && row.args?.actionKey === item.actionKey
      && (!item.srcIp || row.args.params?.src_ip === item.srcIp))
    if (last) return { ...item, ...actionResult(last) }
    const candidate = queryRow(rows, candidateName, 'actionKey', item.actionKey)
    return candidateFailed(candidate) ? { ...item, state: 'blocked', reason: '未取得合格执行点，未下发' } : item
  })
  const alternatives = (plan.alternatives ?? []).map(item => alternativeReceipt(item, rows, candidateName, agentListName))
  return { ...plan, immediate, alternatives }
}

function queryRow(rows, tool, parameter, value) {
  return tool && rows.findLast(row => row.name === tool && row.args?.[parameter] === value)
}

function candidateDevices(receipt) {
  const devices = !receipt?.error && body(receipt?.value)
  if (!Array.isArray(devices)) return
  return [...new Set(devices.filter(device => device?.mode === 'device' && typeof device.value === 'string' && device.value)
    .map(device => device.value))]
}

function terminalMatches(agent, item) {
  return agent?.ip === item.ip && /^\d{3,8}$/u.test(String(agent.agentId ?? ''))
    && (!item.assetId || agent.managedAssetId == null || String(agent.managedAssetId) === item.assetId)
}

function alternativeReceipt(item, rows, candidateName, agentListName) {
  const receipt = queryRow(rows, candidateName, 'actionKey', item.actionKey)
  if (!receipt) return item
  const devices = candidateDevices(receipt)
  if (!devices) return { ...item, state: 'unknown', reason: '动作执行点查询失败或回执不可核对；未下发' }
  if (!devices.length) return { ...item, state: 'blocked', reason: '动作目录未返回合格执行点；未下发' }
  if (devices.length !== 1) return { ...item, state: 'selection', reason: '动作目录有多个执行点，无法唯一关联同案主机；未下发' }
  const agents = queryRow(rows, agentListName, 'deviceId', devices[0])
  if (!agents) return { ...item, reason: '动作目录有执行点，但受管终端尚未核对；未下发' }
  const terminals = !agents.error && body(agents.value)
  if (!Array.isArray(terminals)) return { ...item, state: 'unknown', reason: '受管终端查询失败或回执不可核对；未下发' }
  const matches = terminals.filter(agent => terminalMatches(agent, item))
  if (!matches.length) return { ...item, state: 'blocked', reason: '当前执行点未匹配到该研判目标的受管终端；未下发' }
  if (matches.length !== 1) return { ...item, state: 'selection', reason: '有多个终端匹配研判地址，需核对身份；未下发' }
  const limit = item.actionKey === 'host-selfblock-net' ? '仅本机限网，非摘网' : '未验证入站方向与目的端口的实际限制效果'
  const hostname = typeof matches[0].hostname === 'string' ? matches[0].hostname.trim() : ''
  if (item.expectedHostname && hostname && hostname.toLowerCase() !== item.expectedHostname.toLowerCase()) {
    return { ...item, state: 'unknown', reason: `地址相同，但主机名不一致，终端身份有歧义，需人工核实；${limit}；执行未验证、未下发。目录主机名：${hostname}` }
  }
  return { ...item, state: 'listed', reason: `按研判主机地址匹配到一个受管终端；${limit}；执行未验证、未下发` }
}

const statusMessage = {
  unjudged: '该事件尚无有效研判；本轮未启动处置。',
  no_valid_judgement: '当前没有可用于处置的有效研判；未下发。',
  judgement_mismatch: '指定研判记录不是当前有效记录；未下发。',
  unavailable: '无法核对同案有效研判及原建议；未下发。',
}
const resultText = value => JSON.stringify(value)

function uniqueMatches(value, pattern) {
  return [...new Set(value.match(pattern) ?? [])]
}

function displayedIncident(turn, incidentId) {
  // 多张符合的历史列表不猜用户指的是哪张。
  const lists = turn.prior.map(event => text(event.data?.message?.content))
    .filter(message => /已研判|研判结果汇总/u.test(message) && /\bINC-\d{8}-\d{6}\b/u.test(message))
  if (lists.length !== 1) return false
  const ordinal = /第([一二三四五六七八九十1-9]|10)(?:条|件|个)/u.exec(turn.request)?.[1]
  const position = ordinal && ('一二三四五六七八九十'.includes(ordinal) ? '一二三四五六七八九十'.indexOf(ordinal) + 1 : Number(ordinal))
  const displayed = uniqueMatches(lists[0], /\bINC-\d{8}-\d{6}\b/gu)
  return position ? displayed[position - 1] === incidentId : displayed.length === 1 && displayed[0] === incidentId
}

function checkSelection(args, turn) {
  const ids = uniqueMatches(turn.request, /\bINC-\d{8}-\d{6}\b/gu)
  if (ids.length ? ids.length !== 1 || ids[0] !== args.incidentId : !displayedIncident(turn, args.incidentId)) {
    throw new Error('处置对象不能从当前请求或已展示列表唯一核对，请确认事件编号')
  }
  const judgements = uniqueMatches(turn.request, /\bJDG-[A-Za-z0-9_-]{1,80}\b/gu)
  if (judgements.length > 1 || judgements[0] !== args.judgementId) throw new Error('研判记录与当前请求不一致')
}

function hasNewInput(agent) {
  return [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(message => message.source?.kind === 'user')
}

async function readDisposition(args, exec, manager, dependencies) {
  try {
    const open = dependencies.openReader ?? (await import('./threat-incident-reader.mjs')).createIncidentResourceReader
    const reader = await open({ groupUrl: manager.groupUrl(group), fetch: manager.groupFetch(group, exec.agent.session.id), signal: exec.signal, includeJudgements: true })
    try {
      const detail = await reader.read(args.incidentId)
      const history = currentJudgement(body(detail) ?? {}) ? await reader.readJudgements(args.incidentId) : undefined
      return prepareDisposition(args.incidentId, args.judgementId, detail, history)
    } finally { await reader.close() }
  } catch {
    exec.signal?.throwIfAborted()
    return { status: 'unavailable', incidentId: args.incidentId }
  }
}

function savedJudgement(turn, previous, manager) {
  if (previous?.value.plan.status !== 'unjudged' || !canStartJudgement(turn, previous.args.judgementId)) return
  const prepare = manager?.resolveTool?.(group, 'prepare_threat_evidence')
  const submit = manager?.resolveTool?.(group, 'submit_threat_judgement')
  if (!prepare || !submit) return
  const { incidentId } = previous.args
  const rows = pairs(turn)
  const evidence = rows.find(row => !row.error && row.name === prepare && row.seq > previous.seq
    && row.args?.incident_id === incidentId && row.value?.ok === true
    && row.value.result?.incident_id === incidentId && row.value.result.claim_status === 'claimed')
  const source = evidence?.value.result
  if (!source || !/^run-[0-9a-f-]{36}$/u.test(source.run_id ?? '') || !judgementPattern.test(source.judgement_id ?? '')) return
  const receipt = rows.findLast(row => row.name === submit && row.seq > evidence.seq && row.args?.run_id === source.run_id)
  if (!receipt || receipt.error) return
  // 原生简报与结构化回执只指示可回读；真正准入还需同案同研判的 SOC 已保存记录。
  const heading = `本次威胁研判\n\n**事件 ID：** ${incidentId}\n\n**研判结论：** `
  const rendered = receipt.content.startsWith(heading)
    && /^(?:真实告警|可疑|误报)(?:（名单快判）)?\n\n/u.test(receipt.content.slice(heading.length))
  const result = receipt.value?.ok === true ? receipt.value.result : undefined
  const row = result?.prepare_run_id === source.run_id && result.results?.length === 1 ? result.results[0] : undefined
  const saved = row?.incident_id === incidentId && row.judgement_id === source.judgement_id && row.run_id === source.run_id
    && row.status === 'completed' && passed.has(row.validation?.status) && row.delivery?.storage?.summary?.status === 'saved'
  if (rendered || saved) return { judgementId: source.judgement_id, seq: receipt.seq }
}

async function executeDisposition(args, exec, manager, dependencies, bindings) {
  const turn = !exec.parent && dispositionTurn(exec.agent)
  if (!turn || !incidentPattern.test(args.incidentId)) throw new Error('缺少本轮明确的事件处置请求')
  checkSelection(args, turn)
  const recorded = responsePlan(turn)
  if (args.mode === 'refine' || args.mode === 'report') return followDisposition(args, recorded, turn, bindings)
  const previous = latestPreparation(turn)
  const handoff = savedJudgement(turn, previous, manager)
  if (previous && (previous.args.incidentId !== args.incidentId || !handoff)) return previous.value
  const plan = await readDisposition(handoff ? { ...args, judgementId: handoff.judgementId } : args, exec, manager, dependencies)
  exec.signal?.throwIfAborted()
  if (dispositionTurn(exec.agent)?.user !== turn.user || hasNewInput(exec.agent)) throw new Error('本轮事件处置请求已变化')
  if (plan.status === 'unjudged' && handoff) {
    return { tool: responseTool, plan, message: '已收到本轮研判回执，但暂未读到同一研判的有效记录；未启动处置，不重复研判。' }
  }
  if (plan.status === 'unjudged' && canStartJudgement(turn, args.judgementId) && !previous) {
    return { tool: responseTool, plan, message: '该事件尚未研判；按本轮请求先办理同一事件的研判，核验结果后再准备处置。' }
  }
  if (plan.status !== 'ready') return { tool: responseTool, plan, message: statusMessage[plan.status] }
  return plan.immediate.length || plan.alternatives?.length || plan.pending?.length ? { tool: responseTool, plan }
    : { tool: responseTool, plan, summary: renderIncidentResponse(plan) }
}

function followDisposition(args, recorded, turn, { emergency, candidate, agentList }) {
  if (recorded?.plan.incidentId !== args.incidentId) throw new Error('本轮没有该事件的处置准备回执')
  if (args.mode === 'refine') {
    if (!recorded.plan.pending?.length) throw new Error('本轮没有待拆解的原建议')
    return { tool: responseTool, plan: settleManualItems(recorded.plan, args.spans) }
  }
  return { tool: responseTool, summary: renderIncidentResponse(dispositionReport(turn, recorded, emergency, candidate, agentList)) }
}

const blockedOperations = new Set(['execute_resp_agent_actions', 'execute_resp_actions', 'get_resp_actions_executions', 'get_resp_actions_executions_by_id',
  'search_graph_assets', 'list_soc_asset', 'get_soc_asset_by_asset_id', 'get_soc_asset_source_identities_resolve',
  'get_ingest_devices_by_asset_by_asset_id', 'get_resp_action_defs', 'create_send_hm_cmd', 'create_send_hm_policy', 'sendHmCmdUsingPOST', 'sendHmPolicyUsingPOST'])
const guardedOperations = new Set(['emergency_action', 'get_resp_actions_target_candidates', 'get_resp_actions_device_agents', 'get_resp_action_defs_by_action_key', 'get_resp_agent_actions_executions', 'ask_user_question'])

function mayReadRequest(rows, exec, emergency) {
  const requestId = exec.arguments?.requestId
  return requestId && emergency && rows.some(row => row.name === emergency && row.args?.stop === 'execute'
    && row.args.requestId === requestId && ['execute-unknown', 'observe-unknown', 'accepted', 'observed'].includes(row.value?.result?.stage))
}

function knownDevice(rows, candidateName, actionKey, deviceId) {
  return !!candidateName && rows.some(row => {
    const devices = body(row.value)
    return row.name === candidateName && row.args?.actionKey === actionKey && !row.error && Array.isArray(devices)
      && devices.some(device => device?.mode === 'device' && device.value === deviceId)
  })
}

function selectedConfirmation(rows, preparation, item) {
  const question = rows.findLast(row => row.name === 'ask_user_question' && row.seq > preparation.seq)
  if (!question || question.error || question.args?.questions?.length !== 1) return false
  const [spec] = question.args.questions
  const choices = question.value?.answers
  const label = confirmLabel(item)
  return spec?.multiSelect !== true && spec.options?.length === 2
    && spec.options.some(option => option.label === label) && spec.options.some(option => option.label === '取消执行')
    && Array.isArray(choices) && choices.length === 1 && choices[0].id === spec.id && !choices[0].custom
    && choices[0].selected?.length === 1 && choices[0].selected[0] === label
}

function validateDispatch(turn, rows, previous, item, args) {
  if (args.stop !== 'execute' || typeof args.requestId !== 'string' || !/^[A-Za-z0-9._:-]{1,64}$/u.test(args.requestId)) return '实际处置必须使用可回查的原请求号。'
  if (/(?:只|仅)(?:做|出|看|需要)?(?:准备|预览|草案|方案|建议)|(?:不要|无需|暂不|先不|先别|不用|取消|不得|禁止|不能|避免)\s*(?:实际|执行|下发|隔离|阻断|封禁|限制|处置|自封)/u.test(turn.request)) return '本轮未授权实际下发。'
  const preparation = previous.findLast(row => verifiedTarget([row], item, args) === args.agentId)
  if (!preparation || !selectedConfirmation(rows, preparation, item)) return '缺少当前终端及具体动作的原生确认。'
}

function validateAction(exec, turn, rows, item, candidateName) {
  const args = exec.arguments
  const previous = rows.filter(row => row.name === exec.name && row.args?.actionKey === item.actionKey && (!item.srcIp || row.args.params?.src_ip === item.srcIp))
  if (Object.keys(args.params ?? {}).some(key => !item.srcIp || key !== 'src_ip')) return '动作参数扩大了已核对的处置范围。'
  if (previous.some(row => row.error || row.args?.stop === 'execute' || ['blocked', 'preview-blocked', 'execute-unknown', 'observe-unknown', 'accepted', 'observed'].includes(row.value?.result?.stage))) {
    return '同一动作已明确受阻或已有执行回执，请交付简报，不重放。'
  }
  if (!knownDevice(rows, candidateName, item.actionKey, args.deviceId)) return '请先按已选动作核对真实执行点候选。'
  if (args.stop === 'prepare' && args.agentId === undefined && previous.length === 0) return
  if (!args.agentId || args.agentId !== verifiedTarget(previous, item, args)) return '请沿原准备回执绑定研判中的同一终端。'
  if (args.stop === 'preview' || args.stop === 'prepare' && previous.length === 1) return
  return validateDispatch(turn, rows, previous, item, args)
}

function checkActionEntry(exec, turn, tool, rows, items, { manager, emergency, candidateName }) {
  const match = items.filter(item => item.actionKey === exec.arguments?.actionKey
    && (tool !== 'emergency_action' || !item.srcIp || item.srcIp === exec.arguments?.params?.src_ip))
  if (tool !== 'emergency_action') return match.length && exec.name === manager?.resolveTool?.('policy-response', tool)
    ? undefined : '只使用已绑定的同案动作核对入口。'
  if (match.length !== 1 || exec.name !== emergency || hasNewInput(exec.agent)) return '该动作不在同案已核对的立即处置事项中。'
  return validateAction(exec, turn, rows, match[0], candidateName)
}

function canStartJudgement(turn, requestedJudgement) {
  const { request } = turn
  if (requestedJudgement) return false
  const referenceOnly = /(?:已有|既有|现有|已完成的)研判|已研判|(?:只|仅)\s*(?:做|进行)?\s*(?:处置|查询|查看|读取|看|预览|核对候选|查候选|读候选|只读核对)|只读/u
  const cancelled = /(?:不|不要|无需|不用|无须|先别|别|暂不|取消|跳过)\s*(?:(?:再|重新|进行|启动|发起|需要|帮我|给我|帮忙)\s*)*研判/u
  const hypothetical = /如何|怎么|怎样|是否|能否|为什么|能不能|可不可以|是什么|什么意思|举例|例如|示例|如果|假如|[？?]/u
  if ([referenceOnly, cancelled, hypothetical].some(pattern => pattern.test(request))) return false
  return /研判[^。！？!?\n]{0,72}?(?:并且|并|然后|接着|之后|后|再|同时|以及|和|及)[\s，,]*(?:再[\s，,]*)?(?:进行\s*)?处置/u.test(request)
}

function mayStartJudgement(exec, turn, manager) {
  const preparation = latestPreparation(turn)
  const plan = preparation?.value.plan
  const prepare = manager?.resolveTool?.(group, 'prepare_threat_evidence')
  return prepare === exec.name && plan?.status === 'unjudged' && canStartJudgement(turn, preparation.args.judgementId)
    && exec.arguments?.incident_id === plan.incidentId && Object.keys(exec.arguments).length === 1
    && !hasNewInput(exec.agent)
    && !turn.events.some(event => event.type === 'tool/call' && event.data.name === prepare && event.data.callId !== exec.callId)
}

function readOnlyCandidateRequest(turn) {
  return /(?:只|仅)(?:读|核对|查)候选|(?:只|仅)做只读核对|不(?:做|进行)?预览/u.test(turn.request)
}

function checkDispositionEntry(exec, turn, tool, rows, items, alternatives, bindings) {
  if (tool === 'emergency_action' && readOnlyCandidateRequest(turn)) return '本轮只核对候选，不调用应急编排。'
  const permitted = tool === 'emergency_action' ? items : [...items, ...alternatives]
  return checkActionEntry(exec, turn, tool, rows, permitted, bindings)
}

function allowedAgentLookup(exec, rows, alternatives, { candidate, agentList }) {
  const { deviceId } = exec.arguments ?? {}
  if (!agentList || exec.name !== agentList || !deviceId || Object.keys(exec.arguments).length !== 1
    || hasNewInput(exec.agent)) return false
  return alternatives.some(item => {
    const devices = candidateDevices(queryRow(rows, candidate, 'actionKey', item.actionKey))
    return devices?.length === 1 && devices[0] === deviceId
  })
}

function checkRecordedEntry(exec, turn, tool, manager, bindings) {
  const recorded = responsePlan(turn)
  const items = recorded?.plan.immediate ?? []
  if (tool === 'ask_user_question') return !recorded || items.length && !readOnlyCandidateRequest(turn) ? undefined : '本轮没有需要原生下发确认的动作。'
  const rows = recorded ? pairs(turn).filter(row => row.seq > recorded.seq) : []
  const alternatives = recorded?.plan.alternatives ?? []
  if (tool === 'get_resp_actions_device_agents') return allowedAgentLookup(exec, rows, alternatives, bindings)
    ? undefined : '只能读取已核对的同案动作唯一执行点下的受管终端。'
  if (tool === 'get_resp_agent_actions_executions') return mayReadRequest(rows, exec, bindings.emergency) ? undefined : '只允许按本案已发送的原请求回查。'
  return checkDispositionEntry(exec, turn, tool, rows, items, alternatives, { manager, emergency: bindings.emergency, candidateName: bindings.candidate })
}

function dispositionGuard(exec, manager, bindings) {
  const turn = !exec.parent && dispositionTurn(exec.agent)
  if (!turn) return
  const tool = operation(exec.name)
  if (tool === 'prepare_threat_evidence') return mayStartJudgement(exec, turn, manager) ? undefined : '先核对指定事件的研判状态；不得重复认领或改用其他事件。'
  if (blockedOperations.has(tool)) return '事件处置只走原应急编排，不直接下发、遍历资产或泛查执行历史。'
  if (guardedOperations.has(tool)) return checkRecordedEntry(exec, turn, tool, manager, bindings)
}

function nextAlternative(request, report, { candidate, agentList }, rows) {
  for (const item of report.alternatives ?? []) {
    if (item.state !== 'candidate') continue
    const executionPoint = queryRow(rows, candidate, 'actionKey', item.actionKey)
    if (!executionPoint && hasTool(request, candidate)) return toolCall(candidate, { actionKey: item.actionKey })
    const devices = candidateDevices(executionPoint)
    if (devices?.length === 1 && hasTool(request, agentList) && !queryRow(rows, agentList, 'deviceId', devices[0])) {
      return toolCall(agentList, { deviceId: devices[0] })
    }
  }
}

function dispositionFollowup(request, called, args, isError, report, bindings, rows) {
  const { candidate, emergency, agentList } = bindings
  const done = () => blocksStream([{ type: 'text', text: renderIncidentResponse(report) }])
  if (called === responseTool && !isError && args?.mode === 'report') return done()
  if (report.pending?.length) return
  const readyToCheck = (called === responseTool && !isError) || [candidate, agentList].includes(called)
  if (readyToCheck) {
    const next = nextAlternative(request, report, bindings, rows)
    if (next) return next
    if (!report.immediate.length) return done()
  }
  const stopped = ['blocked', 'accepted', 'unknown', 'failed', 'succeeded'].includes(report.immediate[0]?.state)
  if ([emergency, candidate].includes(called) && report.immediate.length === 1 && stopped) return done()
}

function hasTool(request, name) {
  return !!name && request.tools?.some(tool => tool.name === name)
}

function startJudgement(request, turn, plan, called, resultSeq, manager) {
  if (turn.events.some(event => event.type === 'tool/call' && operation(event.data.name) === 'prepare_threat_evidence')) return
  const skill = pairs(turn).findLast(row => row.name === 'skill' && row.args?.name === 'threat-analysis')
  if (called !== responseTool && !(called === 'skill' && skill?.seq === resultSeq)) return
  const prepare = manager?.resolveTool?.(group, 'prepare_threat_evidence')
  const stop = reason => blocksStream([{ type: 'text', text: `${plan.incidentId}：${reason}；未启动研判或处置。` }])
  if (!hasTool(request, prepare)) return stop('当前会话缺少研判入口')
  if (!skill) return hasTool(request, 'skill') ? toolCall('skill', { name: 'threat-analysis' }) : stop('当前会话无法加载研判规则')
  if (skill.error) return stop('未能加载研判规则')
  return toolCall(prepare, { incident_id: plan.incidentId })
}

function judgementFollowup(request, turn, agent, called, resultSeq, manager) {
  const preparation = latestPreparation(turn)
  if (!preparation) return
  const { plan, message } = preparation.value
  const needsJudgement = plan.status === 'unjudged' && canStartJudgement(turn, preparation.args.judgementId)
  if (!needsJudgement) return called === responseTool && message ? blocksStream([{ type: 'text', text: message }]) : undefined
  if (hasNewInput(agent)) return
  const handoff = savedJudgement(turn, preparation, manager)
  if (handoff?.seq === resultSeq && hasTool(request, responseTool)) {
    return toolCall(responseTool, { mode: 'prepare', incidentId: plan.incidentId })
  }
  return startJudgement(request, turn, plan, called, resultSeq, manager)
}

export function apply(ctx, _config, dependencies = {}) {
  const steps = new Map()
  const resolve = (group, tool) => ctx.mcpSessionManager?.resolveTool?.(group, tool)
  const bindings = () => ({
    emergency: resolve('policy-response-acceptance', 'emergency_action'),
    candidate: resolve('policy-response', 'get_resp_actions_target_candidates'),
    agentList: resolve('policy-response', 'get_resp_actions_device_agents'),
  })
  ctx.tools.register({
    name: responseTool,
    description: '按事件编号只读核对当前有效研判并拆分处置事项，或按同一事件的真实回执交付简报。不会下发。',
    parameters: { type: 'object', additionalProperties: false, required: ['mode', 'incidentId'], properties: {
      mode: { type: 'string', enum: ['prepare', 'refine', 'report'] }, incidentId: { type: 'string', pattern: incidentPattern.source },
      judgementId: { type: 'string', pattern: judgementPattern.source },
      spans: { type: 'array', maxItems: 16, description: '仅 refine：按原建议相同顺序提交可逐字定位的独立片段。', items: {
        type: 'object', additionalProperties: false, required: ['recommendation', 'quote'], properties: {
          recommendation: { type: 'integer', minimum: 0, maximum: 1 }, quote: { type: 'string', minLength: 1, maxLength: 1600 },
        },
      } },
    } },
    output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: resultText(value) }] },
    execute: (args, exec) => executeDisposition(args, exec, ctx.mcpSessionManager, dependencies, bindings()),
  })
  ctx.on('agent/pre-step', ({ agent, turn, signal }, next) => {
    if ((agent.session.header?.delegationDepth ?? 0) === 0) steps.set(agent.session.id, { agent, turn, signal })
    return next()
  })
  ctx.on('agent/disposed', ({ agent }) => steps.delete(agent.session.id))
  ctx.on('llm/stream', (request, next) => {
    const step = steps.get(request.sessionId)
    if (!step || request.purpose || request.signal !== step.signal) return next()
    const turn = dispositionTurn(step.agent)
    if (!turn || turn.turn !== step.turn) return next()
    const last = turn.events.findLast(event => ['tool/result', 'assistant/message'].includes(event.type)
      || (event.type === 'user/message' && event.data?.source?.kind === 'user'))
    const ids = [...new Set(turn.request.match(/\bINC-\d{8}-\d{6}\b/gu) ?? [])]
    const judgements = [...new Set(turn.request.match(/\bJDG-[A-Za-z0-9_-]{1,80}\b/gu) ?? [])]
    const reviewer = 'specialist_incident_response'
    const reviewed = last?.type === 'tool/result' && turn.events.some(event => event.type === 'tool/call'
      && event.data.name === reviewer && event.data.callId === last.data.message?.toolCallId)
    if ((!last || reviewed) && ids.length === 1 && judgements.length <= 1 && hasTool(request, responseTool)) {
      if (step.agent.session.header.agentPreset === 'business-agent-research') {
        const stop = () => blocksStream([{ type: 'text', text: '未完成本轮事件处置范围核对，已停止办理。' }])
        if (hasNewInput(step.agent) || step.signal?.aborted || !hasTool(request, reviewer)) return stop()
        if (!last) return toolCall(reviewer, { task: '核对本轮事件编号、指定研判编号、只读限制及禁止事项。只返回范围和约束，主会话将查询同案记录，不自行查报告或生成操作。' })
        const row = pairs(turn).find(item => item.name === reviewer && item.seq === last.seq)
        if (!row || row.error || row.value?.role !== 'incident-response' || row.value.authority !== false || !row.value.child || !row.value.analysis?.trim()) return stop()
      }
      const args = { mode: 'prepare', incidentId: ids[0], ...(judgements[0] ? { judgementId: judgements[0] } : {}) }
      return toolCall(responseTool, args)
    }
    const call = last?.type === 'tool/result' && turn.events.find(event => event.type === 'tool/call' && event.data.callId === last.data?.message?.toolCallId)
    if (!call) return next()
    const recorded = responsePlan(turn)
    if (!recorded) return judgementFollowup(request, turn, step.agent, call.data.name, last.seq, ctx.mcpSessionManager) ?? next()
    const args = parse(call.data.arguments)
    const linked = bindings()
    const report = dispositionReport(turn, recorded, linked.emergency, linked.candidate, linked.agentList)
    const rows = pairs(turn).filter(row => row.seq > recorded.seq)
    const direct = dispositionFollowup(request, call.data.name, args, last.data.message.isError, report, linked, rows)
    if (direct) return direct
    return next()
  })
  ctx.tools.guard(exec => dispositionGuard(exec, ctx.mcpSessionManager, bindings()))
}
