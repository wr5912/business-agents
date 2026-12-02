import { createHash } from 'node:crypto'
import { isIPv4 } from 'node:net'
import { displayBusinessTime, injectJsonData } from './business-html.mjs'
import { observeInstanceEndpoint, observeInstanceListener } from './fault-endpoint-probe.mjs'
import { accessOutcome, endpointEvidenceLine } from './fault-endpoint-observations.mjs'

const island = /(<script id="fault-presentation-data" type="application\/json">)([\s\S]*?)(<\/script>)/u
const sha256 = value => createHash('sha256').update(value).digest('hex')
const checkId = { source: 'source-reachability', target: 'target-reachability' }

function verifiedAddress(detail, side) {
  const endpoint = detail.input?.[side]
  const identity = detail.endpoint_identities?.[side]
  const ip = endpoint?.ip
  if (!isIPv4(ip ?? '') || /^(?:0\.|127\.|169\.254\.)/u.test(ip) || Number(ip.split('.')[0]) >= 224) return null
  if (!identity) return endpoint.assetId === undefined ? ip : null
  if (identity.status === 'resolved' && identity.selected?.ip === ip) return ip
  return identity.status === 'not_found' && identity.requested?.ip === ip && endpoint.assetId === undefined
    && !identity.secondary_address_conflicts?.length ? ip : null
}

export function accessEvidenceScope(request, detail) {
  if (detail?.scope?.time?.query_window || detail?.input?.from || detail?.input?.to
    || /(?:只|仅)(?:查询|查看|读取|使用|依据|分析|核对|查|看)\s*(?:(?:(?:已有|现有|历史)的?)?(?:记录|日志|证据)|SOC\b)|只读查历史/u.test(request)) return 'records'
  if (/(?:不要|别|禁止|暂不|无需|先不|不)\s*(?:发起|发|做|进行|执行|开展)?\s*(?:任何)?\s*(?:主动)?\s*(?:单点)?\s*(?:探测|Ping\b|TCP\s*建连测试)/iu.test(request)) return 'passive'
  return 'diagnostic'
}

export function faultContinuationIntent(request) {
  const text = request.trim().replace(/[。！？?!]+$/gu, '')
  if (/^(?:请|帮我)?\s*(?:(?:还是|仍然|依然)不通[，,、]?\s*(?:请|帮我)?\s*)?(?:再|继续)?\s*(?:复测|重新测一下|复测这台设备(?:是否在线|的可达性)?)$/u.test(text)
    || /^(?:现在)?(?:还是|仍然|依然)不通$/u.test(text)) return 'retest'
  if (/^(?:请|帮我)?\s*(?:继续|再)?(?:核对|查(?:一下)?|排查)(?:这条连接的|原连接的|实际)?(?:策略(?:命中|阻断)?|ACL)$/iu.test(text)) return 'policy'
  if (/^(?:请|帮我)?\s*(?:继续|再)?(?:核对|查(?:一下)?|排查)(?:目标(?:端|主机)?|服务端|服务)?(?:的)?(?:端口)?监听(?:状态)?$/u.test(text)) return 'listener'
  if (/^(?:\d{1,5}\s*就是(?:服务端口|所在服务)[，,]\s*)?(?:请|帮我)?\s*继续(?:排故|排查)(?:这条连接)?$/u.test(text)) return 'continue'
}

export function planFaultSupplement(detail, intent, request, originalRequest) {
  const originalScope = accessEvidenceScope(originalRequest, detail)
  const currentScope = accessEvidenceScope(request, detail)
  if (originalScope === 'records' || currentScope === 'records') return []
  if (intent === 'retest' && (originalScope !== 'diagnostic' || currentScope !== 'diagnostic')) return []
  if (detail.kind === 'device-offline' && intent === 'retest') {
    const asset = detail.scope?.asset
    const target = detail.input?.asset?.ip
    const resolution = detail.items?.find(item => item.run_id === detail.run_id && item.check === 'resolve'
      && item.execution_status === 'completed')
    const addressOnly = !asset && detail.input?.asset?.assetId === undefined && !detail.input?.observer
      && resolution?.ready === false && resolution.exact_matches?.asset === 0 && resolution.exact_matches?.observer === 0
    if (!isIPv4(target ?? '') || /^(?:0\.|127\.|169\.254\.)/u.test(target) || Number(target.split('.')[0]) >= 224
      || !addressOnly && (target !== asset?.ip || !asset?.assetId) || detail.identity_blocker
      || detail.gaps?.some(gap => /\b(?:401|403)\b|权限拒绝|SOC认证/u.test(gap?.reason ?? gap?.message ?? gap))) return []
    return [{ check: 'device-reachability', tool: 'instance-icmp', target, reason: '从当前节点复测原设备地址' }]
  }
  if (intent === 'retest') return planAccessChecks(detail, request)
  if (intent === 'listener') {
    const pending = { ...detail, items: detail.items?.filter(item => item.check !== 'portEvidence') }
    return planAccessChecks(pending, '不主动探测').filter(row => row.check === 'target-listener')
  }
  return []
}

export function faultSupplementSummary(checks, prior = [], heading = '本次补查') {
  const tcp = { connected: '建连成功', refused: '连接被拒绝', timeout: '连接超时', execution_failed: '探测执行失败' }
  const icmp = { reply: '收到地址响应', no_reply: '未收到地址响应', execution_failed: '探测执行失败' }
  const listener = { listening: '有该地址的监听', no_listener: '当前未监听', bound_elsewhere: '仅绑定其他地址',
    binding_unknown: '监听绑定待核实', target_unavailable: '缺少目标机采集入口，本次未读取监听', query_failed: '监听读取失败' }
  const port = checks.find(row => row.check === 'instance-tcp')?.observation?.port
  const lines = checks.map(row => {
    const { tool, observation } = row
    if (tool === 'endpoint-observation') return endpointEvidenceLine(row, port)
    const time = displayBusinessTime(observation.observedAt ?? observation.observed_at)
    const prefix = time ? `${time} ` : ''
    const observer = observation.observer?.nodeIp ?? observation.observer?.address
    const place = observer ? `从当前节点 ${observer} ` : '从当前节点'
    if (tool === 'local-listener') return `${prefix}目标 ${observation.target_ip}:${observation.target_port}/TCP，${listener[observation.state]}。`
    if (tool === 'instance-tcp') return `${prefix}${place}复测 ${observation.target}:${observation.port}/TCP，${tcp[observation.outcome]}。`
    return `${prefix}${place}探测 ${observation.target}，${icmp[observation.outcome]}。`
  })
  const before = prior.find(row => row.check === 'instance-tcp')?.observation
  const current = checks.find(row => row.check === 'instance-tcp')?.observation
  const verdict = accessOutcome(checks)
  if (before && current && before.target === current.target && before.port === current.port
      && before.observer?.nodeIp && before.observer.nodeIp === current.observer?.nodeIp
      && [before.outcome, current.outcome].every(outcome => outcome in tcp && outcome !== 'execution_failed')) {
    lines.push(`同一观察点的 TCP 结果，上次${tcp[before.outcome]}，本次${tcp[current.outcome]}。`)
  }
  if (current && !verdict) {
    if (!checks.some(row => row.check === 'source-access'))
      lines.push('旁路探测结果适用于当前观察点。原客户端的实际业务访问仍需按原业务条件核实。')
    const source = checks.find(row => row.check === 'source-reachability')?.observation
    const target = checks.find(row => row.check === 'target-reachability')?.observation
    const nodeIp = current.observer?.nodeIp
    if (current.outcome === 'timeout' && target?.outcome === 'no_reply' && target.target === current.target
      && nodeIp && target.observer?.nodeIp === nodeIp) {
      lines.push('优先核对目标设备和接入链路。恢复目标可达性后，再复查端口监听和访问策略。')
    } else if (current.outcome === 'connected' && source?.outcome === 'no_reply' && nodeIp && source.observer?.nodeIp === nodeIp) {
      lines.push('优先核对原客户端的网络接入和出站路径，包括只影响该客户端的访问策略。')
    } else if (current.outcome === 'refused') {
      lines.push('优先核实目标端口的监听和服务进程。若同期监听正常，再查原连接的实际路径和拒绝位置。')
    } else if (current.outcome === 'timeout') {
      lines.push('核对目标端口监听、原连接路径和策略命中。')
    }
  }
  if (checks.some(row => row.check === 'device-reachability')) lines.push('地址响应记录用于判断当前可达性。设备运行状态与离线原因仍按同设备的管理或现场证据判断。')
  if (verdict) return [`**${heading}**`, verdict.title, ...lines, verdict.next].filter(Boolean).join('\n\n')
  return [`**${heading}**`, ...lines].join('\n\n')
}

export function planAccessChecks(detail, request) {
  const scope = accessEvidenceScope(request, detail)
  const loop = detail?.diagnostic_loop
  const scopedFailure = Array.isArray(loop?.denied_sources) && loop.denied_sources.length > 0 && !loop.blocker
  if (detail?.kind !== 'business-access' || detail.identity_blocker || scope === 'records'
    || loop?.blocker?.kind === 'soc-authentication'
    || !scopedFailure && detail.gaps?.some(gap => /\b(?:401|403)\b|权限拒绝/u.test(gap.reason ?? ''))) return []
  const explicit = request.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/gu)?.filter(ip => isIPv4(ip)) ?? []
  if (explicit.some(ip => ip !== detail.input?.source?.ip && ip !== detail.input?.target?.ip)) return []
  const requestedPort = /\bTCP\s*[/／]\s*(\d{1,5})(?!\d)/iu.exec(request)?.[1]
  if (requestedPort && (detail.input?.protocol !== 'tcp' || Number(requestedPort) !== detail.input?.port)) return []
  const addresses = { source: verifiedAddress(detail, 'source'), target: verifiedAddress(detail, 'target') }
  const { protocol, port } = detail.input ?? {}
  const targetPortKnown = addresses.target && protocol === 'tcp' && Number.isSafeInteger(port) && port >= 1 && port <= 65535
  const compareEndpoints = targetPortKnown && addresses.source
  const items = Array.isArray(detail.items) ? detail.items.filter(item => item.run_id === detail.run_id) : []
  const planned = []
  for (const side of scope === 'diagnostic' ? ['source', 'target'] : []) {
    const ip = addresses[side]
    if (!ip) continue
    const fact = items.findLast(item => item.check === `${side}-soc-state` && item.execution_status === 'completed')
    const state = fact?.online ?? fact?.evidence?.online
    const known = /^(?:online|offline|true|false|在线|离线)$/iu.test(String(state))
    const weak = fact?.conflicts?.length || fact?.gaps?.some(gap => /缺少可核的当前状态|不一致/u.test(gap.reason ?? ''))
    if (compareEndpoints || !known || weak) planned.push({ check: checkId[side], tool: 'instance-icmp', target: ip,
      reason: compareEndpoints ? '从同一实例核对原连接两端的地址可达性'
        : !fact ? 'SOC 未取得该端状态' : !known ? 'SOC 状态缺失或不明确' : 'SOC 状态信号过期、冲突或缺少可核观测' })
  }
  const { target } = addresses
  if (targetPortKnown) {
    const fact = items.findLast(item => item.check === 'portEvidence' && item.execution_status === 'completed')
    const status = fact?.status_detail ?? fact?.evidence?.status
    const supportedListener = status === 'LISTENING' && Boolean(fact?.observed_at)
    if (scope === 'diagnostic') planned.push({ check: 'instance-tcp', tool: 'instance-tcp', target, port, reason: '核对实例观察点到指定服务的当前 TCP 建连' })
    if (!supportedListener) planned.push({ check: 'target-listener', tool: 'local-listener', target, port,
      reason: status === 'NO_RECORD' ? 'SOC 端口查询无记录' : '缺少可核的当前目标监听证据' })
  }
  return planned
}

export async function runAccessChecks(plan, signal, nodeIp) {
  return Promise.all(plan.map(async ({ check, tool, reason, target, port }) => {
    let observation
    try {
      observation = tool === 'local-listener' ? await observeInstanceListener({ target, port }, signal)
        : await observeInstanceEndpoint({ mode: tool === 'instance-icmp' ? 'icmp' : 'tcp', target, port, nodeIp }, signal)
    } catch {
      signal?.throwIfAborted()
      observation = tool === 'local-listener' ? { state: 'query_failed', target_ip: target, target_port: port }
        : { outcome: 'execution_failed', target, ...(port !== undefined && { port }) }
    }
    return { check, tool, reason, observation }
  }))
}

export function supportsAccessChecks(html) {
  const body = html.match(island)?.[2]
  return !!body && Array.isArray(JSON.parse(body)?.report?.field_checks)
}

export function mergeAccessChecks(html, chat, runId, fieldChecks, { scope = 'diagnostic', review } = {}) {
  const inject = (original, limit) => {
    const match = original.match(island)
    if (!match) throw new Error('同次排故产物缺少证据入口')
    const model = JSON.parse(match[2])
    if (model.report?.run_id !== runId || model.report.kind !== 'business-access' || model.report.field_checks?.length !== 0
      || model.report.access_read_only || model.report.access_no_probe
      || scope === 'records' && fieldChecks.length
      || scope === 'passive' && fieldChecks.some(row => row.tool !== 'local-listener')) {
      throw new Error('现场实测与原排故运行不一致')
    }
    model.report.field_checks = fieldChecks
    if (scope === 'diagnostic' && review) {
      const { rawReceipt, ...summary } = review
      model.report.live_review = { ...summary, ...(rawReceipt && { receipt: { content: rawReceipt } }) }
    }
    const verdict = accessOutcome(fieldChecks)
    if (verdict) model.report.endpoint_outcome = verdict
    if (scope === 'records') model.report.access_read_only = true
    if (scope === 'passive') model.report.access_no_probe = true
    const document = original.replace(match[0], () => `${match[1]}__ACCESS_EVIDENCE__${match[3]}`)
    const render = () => injectJsonData(document, '__ACCESS_EVIDENCE__', model)
    let merged = render()
    if (Buffer.byteLength(merged) > limit) {
      model.receipts = model.receipts.map(({ id, operation, address, startedAt }) =>
        ({ id, operation, address, startedAt, text: '', truncated: true }))
      if (model.report.live_review?.receipt) model.report.live_review.receipt = { text: '', truncated: true }
      merged = render()
      if (Buffer.byteLength(merged) > limit) throw new Error('现场实测结果超出聊天报告限额')
    }
    return merged
  }
  const body = inject(html, Infinity), chatBody = inject(chat.html, 256 * 1024)
  return { html: body, sha256: sha256(body), bytes: Buffer.byteLength(body),
    chat: { ...chat, html: chatBody, sha256: sha256(chatBody), bytes: Buffer.byteLength(chatBody) } }
}
