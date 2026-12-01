import { isIPv4 } from 'node:net'
import { scrubFaultReceipt } from './fault-report-artifacts.mjs'

const pathOperation = 'get_graph_path_evidence'
const eventOperation = 'get_event_by_id'
const group = 'soc-readonly'
const targetKey = 'io.deepseek.dsh/mcp-group-target'
const ownerKey = 'io.deepseek.dsh/mcp-group-tool'
const sources = { [pathOperation]: 'ai-soc-graph', [eventOperation]: 'ai-soc-event' }
const startLimitMs = 45_000
const date = value => typeof value === 'string' ? Date.parse(value) : NaN
const validPort = value => Number.isInteger(value) && value > 0 && value <= 65535
const upper = value => typeof value === 'string' ? value.toUpperCase() : ''
const deny = value => /^(?:BLOCK|DENY|DROP|REJECT)$/u.test(upper(value))
const token = value => typeof value === 'string' && /^[\p{L}\p{N}_.:@/-]{1,128}$/u.test(value)
const cleanError = value => String(value || '未返回具体原因')
  .replace(/Bearer\s+[^\s"'<>]+/giu, 'Bearer [已隐藏]')
  .replace(/((?:password|passwd|token|api[_-]?key|secret|credential|authorization|cookie)["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&<>]+)/giu, '$1[已隐藏]')
  .replace(/[\r\n]+/gu, ' ').slice(0, 200)

function attemptFrom(detail, checks) {
  const { source, target, port, protocol } = detail.input ?? {}
  if (protocol !== 'tcp' || !validPort(port) || !isIPv4(source?.ip ?? '') || !isIPv4(target?.ip ?? '')) return
  const direct = checks.find(row => row.check === 'source-access')?.observation
  const side = checks.find(row => row.check === 'instance-tcp')?.observation
  const candidate = direct?.provider === 'SOC 源端 TCP 探测' && direct.receipt_id && direct.execution_id
    && direct.device_ip === source.ip && direct.target_ip === target.ip && direct.target_port === port && direct.protocol === protocol
    ? { origin: 'original', srcIp: source.ip, sourcePort: direct.source_port, outcome: direct.outcome,
        start: date(direct.started_at), end: date(direct.observed_at) }
    : side?.target === target.ip && side.port === port && side.mode === protocol && isIPv4(side.observer?.address ?? '')
      ? { origin: 'comparison', srcIp: side.observer.address, sourcePort: side.observer.sourcePort, outcome: side.outcome,
          start: date(side.startedAt), end: date(side.observedAt) } : undefined
  if (!candidate || !['connected', 'refused', 'timeout'].includes(candidate.outcome)
    || !Number.isSafeInteger(candidate.start) || !Number.isSafeInteger(candidate.end)
    || candidate.start > candidate.end || candidate.end - candidate.start > startLimitMs) return
  return { ...candidate, dstIp: target.ip, port, protocol }
}

async function fetchData(invoke, operation, args) {
  const reply = await invoke(operation, args)
  if (reply?.isError || reply?.error || reply?.success === false || !['0', '200'].includes(String(reply?.code))) {
    throw new Error(cleanError(reply?.error?.message ?? reply?.msg ?? reply?.message
      ?? (reply?.code !== undefined ? `SOC 返回 ${reply.code}` : 'SOC 回执无法核对')))
  }
  return reply.data
}

function matchingEvents(data, check) {
  const traffic = data?.trafficEvidence
  if (/FAIL|ERROR|UNAVAILABLE|FORBIDDEN|TIMEOUT/iu.test(`${data?.status ?? ''} ${traffic?.status ?? ''}`)) {
    throw new Error(cleanError(traffic?.error?.message ?? traffic?.message ?? traffic?.status))
  }
  if (data?.sourceIp !== check.srcIp || data.targetIp !== check.dstIp || data.port !== check.port
    || upper(data.protocol) !== 'TCP' || data.probeWindowRequested !== true || traffic?.scope !== 'OPNSENSE_DECISIONS'
    || traffic.windowStartMs !== check.start || traffic.windowEndMs !== check.end + 1) return
  if (!['AVAILABLE', 'PARTIAL', 'TRUNCATED'].includes(traffic.status)
    || !Array.isArray(traffic.unassigned) || !Array.isArray(traffic.hops)
    || traffic.hops.some(hop => !Array.isArray(hop?.observations))) return
  const candidates = Array.isArray(data.candidatePolicies) ? data.candidatePolicies : []
  const rows = [traffic.unassigned, ...traffic.hops.map(hop => hop.observations),
    ...candidates.flatMap(candidate => Array.isArray(candidate?.observations) ? [candidate.observations] : [])].flat()
  const groups = Map.groupBy(rows.filter(row => token(row?.id) && token(row?.index)), row => JSON.stringify([row.index, row.id]))
  const matching = row => row.srcIp === check.srcIp && row.dstIp === check.dstIp && row.dstPort === check.port
    && (!validPort(check.sourcePort) || row.srcPort === check.sourcePort) && upper(row.protocol) === 'TCP'
    && upper(row.direction) === 'FORWARD' && Number.isSafeInteger(row.eventTimeMs)
    && row.eventTimeMs >= check.start && row.eventTimeMs <= check.end
  const sameEvent = (a, b) => matching(b) && ['observerIp', 'ruleId', 'eventTimeMs', 'srcPort', 'action']
    .every(field => a[field] === b[field])
  const selected = [...groups.values()].filter(group => group.some(matching))
  if (selected.some(([first, ...rest]) => !matching(first) || rest.some(row => !sameEvent(first, row)))) return
  const events = selected.map(([row]) => row)
  const incompleteRead = traffic.gaps?.some(gap => /日志查询(?:不可用|失败)|(?:日志|结果)(?:不完整|已截断)/u.test(
    typeof gap === 'string' ? gap : gap?.reason ?? gap?.message ?? ''))
  const complete = traffic.status === 'AVAILABLE' && (traffic.truncated === false || traffic.hasMore === false)
    && !traffic.truncated && !traffic.hasMore && !traffic.nextCursor && !incompleteRead
  return { events, complete }
}

function verifiesDenial(data, event) {
  const source = data?.source, body = source?.ocsf
  const clocks = [source?.time, body?.time].filter(time => time !== null && time !== undefined)
  return data?.found === true && data.index === event.index && data.id === event.id
    && clocks.length > 0 && clocks.every(time => (typeof time === 'number' ? time : date(time)) === event.eventTimeMs)
    && body?.device?.ip === event.observerIp && body?.src_endpoint?.ip === event.srcIp
    && body.src_endpoint.port === event.srcPort && body?.dst_endpoint?.ip === event.dstIp && body.dst_endpoint.port === event.dstPort
    && upper(body?.connection_info?.protocol_name) === 'TCP' && body?.firewall_rule?.uid === event.ruleId
    && upper(body?.unmapped?.opnsense?.action) === upper(event.action)
}

export async function reviewLiveAccess(detail, checks, invoke, signal) {
  const attempt = attemptFrom(detail, checks)
  if (!attempt) return
  const { origin, start, end, srcIp, dstIp, port, protocol } = attempt
  const context = { origin, from: new Date(start).toISOString(), to: new Date(end).toISOString() }
  try {
    signal?.throwIfAborted()
    const data = await fetchData(invoke, pathOperation, { srcIp, dstIp, protocol, port, probeStartMs: start, probeEndMs: end + 1 })
    signal?.throwIfAborted()
    const matches = matchingEvents(data, attempt)
    if (!matches) return { ...context, state: 'unverified' }
    const { events, complete } = matches
    if (!events.length) return { ...context, state: complete ? 'no_match' : 'partial' }
    const blocks = events.filter(event => deny(event.action))
    const verdict = { ...context, state: 'observed', matches: events.length, denials: blocks.length }
    const [event] = blocks
    if (origin !== 'original' || attempt.outcome === 'connected' || !validPort(attempt.sourcePort)
      || !complete || blocks.length !== 1 || events.length !== 1 || !token(event?.ruleId) || !isIPv4(event?.observerIp ?? '')) return verdict
    const { index, id } = event
    const raw = await fetchData(invoke, eventOperation, { index, id })
    signal?.throwIfAborted()
    if (!verifiesDenial(raw, event)) return verdict
    return { ...verdict, state: 'confirmed', event: { index, id, observer: event.observerIp, rule: event.ruleId,
      observed_at: new Date(event.eventTimeMs).toISOString() }, rawReceipt: scrubFaultReceipt(raw.source) }
  } catch (error) {
    signal?.throwIfAborted()
    return { ...context, state: 'failed', reason: cleanError(error.message) }
  }
}

export function liveReviewLine(review) {
  const origin = review.origin === 'original' ? '原客户端' : '辅助探测'
  switch (review.state) {
    case 'confirmed': return `防火墙 ${review.event.observer} 的规则 ${review.event.rule} 拒绝了这次建连。`
    case 'no_match': return `已回查${origin}时段的防火墙日志，未找到匹配记录。`
    case 'observed': return `已回查${origin}时段的防火墙日志，找到 ${review.matches} 条匹配记录，尚未证实原连接被阻断。`
    case 'failed': return `SOC 防火墙日志回查失败。原因：${review.reason}`
    case 'partial': return `SOC 防火墙日志仅返回部分结果，已返回记录未匹配${origin}。`
    default: return `未能核对${origin}时段的防火墙日志覆盖范围。`
  }
}

export function createFaultLogReader(manager, exec, assertCurrent) {
  const current = () => manager?.currentGroup?.(group, 2)?.targetDigest
  let directory
  return async (operation, args) => {
    assertCurrent()
    if (!Object.hasOwn(sources, operation) || !manager?.listGroupTools || !manager?.callGroupTool)
      throw new Error('当前实例未装载 SOC 日志回查入口')
    directory ??= (async () => {
      const local = current()
      const catalog = await manager.listGroupTools(group, 2, exec.signal)
      const target = catalog?._meta?.[targetKey]
      const digest = target?.digest
      // 远端挂载没有本地分组登记。V2 调用携带目录摘要，由绑定的服务端验证。
      if (!/^[a-f0-9]{64}$/u.test(digest ?? '') || target.version !== 2
        || local !== undefined && local !== digest || !Array.isArray(catalog.tools) || catalog.nextCursor)
        throw new Error('SOC 日志来源目录无法核对')
      return { digest, local, tools: catalog.tools }
    })()
    const { digest, local, tools } = await directory
    const matches = tools.filter(tool => {
      const owner = tool?._meta?.[ownerKey]
      return owner?.serverId === sources[operation] && owner.sourceName === operation
        && (owner.kind === 'tool' || operation === eventOperation && owner.kind === 'template'
          && /\/event\/\{id\}\{\?index\}$/u.test(owner.sourceUri ?? ''))
    }).filter(tool => tool.inputSchema?.type === 'object' && Object.keys(args).every(key => Object.hasOwn(tool.inputSchema.properties ?? {}, key))
      && (tool.inputSchema.required ?? []).every(key => Object.hasOwn(args, key)))
    const [tool] = matches
    if (matches.length !== 1 || tool.annotations?.readOnlyHint === false)
      throw new Error('当前实例未找到可核对的 SOC 日志只读入口')
    const bound = () => {
      assertCurrent()
      if (current() !== local) throw new Error('SOC 日志来源已变化')
    }
    bound()
    const result = await manager.callGroupTool(group, 2, tool.name, args, { [targetKey]: { version: 2, digest } }, exec)
    bound()
    if (result?.isError) throw new Error(result.content?.find(part => part.type === 'text')?.text || 'SOC 日志读取失败')
    let value = result?.structuredContent ?? JSON.parse(result?.content?.find(part => part.type === 'text')?.text ?? 'null')
    if (Array.isArray(value?.contents) && value.contents.length === 1) value = JSON.parse(value.contents[0].text)
    return value
  }
}
