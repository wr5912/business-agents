import { createHash } from 'node:crypto'
import { isIPv4 } from 'node:net'
import { injectJsonData } from './business-html.mjs'
import { observeInstanceEndpoint, observeInstanceListener } from './fault-endpoint-probe.mjs'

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

export function mergeAccessChecks(html, chat, runId, fieldChecks, { scope = 'diagnostic' } = {}) {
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
    if (scope === 'records') model.report.access_read_only = true
    if (scope === 'passive') model.report.access_no_probe = true
    const document = original.replace(match[0], () => `${match[1]}__ACCESS_EVIDENCE__${match[3]}`)
    const render = () => injectJsonData(document, '__ACCESS_EVIDENCE__', model)
    let merged = render()
    if (Buffer.byteLength(merged) > limit) {
      model.receipts = model.receipts.map(receipt => ({ id: receipt.id, text: '', truncated: true }))
      merged = render()
      if (Buffer.byteLength(merged) > limit) throw new Error('现场实测结果超出聊天报告限额')
    }
    return merged
  }
  const body = inject(html, Infinity), chatBody = inject(chat.html, 256 * 1024)
  return { html: body, sha256: sha256(body), bytes: Buffer.byteLength(body),
    chat: { ...chat, html: chatBody, sha256: sha256(chatBody), bytes: Buffer.byteLength(chatBody) } }
}
