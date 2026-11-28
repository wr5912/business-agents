import { execFile } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { isIPv4, SocketAddress } from 'node:net'
import { endianness, hostname, networkInterfaces } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'

const run = promisify(execFile)
const portValid = port => Number.isSafeInteger(port) && port > 0 && port <= 65535
const icmpScript = fileURLToPath(new URL('./instance-icmp.py', import.meta.url))
const tcpScript = fileURLToPath(new URL('./instance-tcp.py', import.meta.url))
const directTcpRequest = /^(?:请\s*)?排查\s*(\d+(?:\.\d+){3})\s*(?:为什么\s*(?:不能|无法)\s*访问|访问|→|->)\s*(\d+(?:\.\d+){3})\s*(?:的|[:：])?\s*TCP\s*[/／]\s*(\d{1,5})\s*(?:服务)?\s*(?:为什么\s*(?:不通|无法访问)|不通|失败)?[？?。！!]*$/iu

export function instanceProbeMode(text) {
  const match = /^(?:请\s*)?(?:按(?:刚才的?|原)(?:排故)?连接|对(?:刚才|本次)排故的目标)(?:做|进行|执行)实例侧\s*(TCP|Ping|ICMP)\s*探测[。！!]*$/iu.exec(text.trim())
  return match && (match[1].toLowerCase() === 'tcp' ? 'tcp' : 'icmp') || undefined
}

export function instanceFallbackMode(text, detail) {
  if (/只读|不要|暂不|无需|禁止|别做|不探测|仅查/u.test(text)) return
  const match = /[，；;]\s*(?:如|如果)\s*(?:SOC\s*)?(?:证据不足|无记录)[，,]\s*(?:允许|请)(?:从实例侧|实例侧)(?:做|执行)\s*(?:单端口\s*)?(TCP|Ping|ICMP)\s*探测[。！!\s]*$/iu.exec(text)
  if (match) return match[1].toLowerCase() === 'tcp' ? 'tcp' : 'icmp'
  const connection = directTcpRequest.exec(text.trim())
  if (!connection || !isIPv4(connection[1]) || !isIPv4(connection[2]) || !portValid(Number(connection[3]))) return
  if (detail && (detail.input?.source?.ip !== connection[1] || detail.input?.target?.ip !== connection[2]
    || detail.input?.protocol !== 'tcp' || detail.input?.port !== Number(connection[3])
    || detail.scope?.time?.query_window || detail.input?.from || detail.input?.to)) return
  return 'tcp'
}

function socFact(detail, mode) {
  const items = Array.isArray(detail.items) ? detail.items : []
  return items.findLast(item => item.run_id === detail.run_id && item.execution_status === 'completed'
    && item.check === (mode === 'tcp' ? 'portEvidence' : 'target-soc-state'))
}

export function instanceProbeNeeded(detail, mode) {
  if (detail.identity_blocker || Object.values(detail.endpoint_identities ?? {}).some(identity => ['failed', 'ambiguous'].includes(identity.status))) return false
  if (detail.gaps?.some(gap => /\b(?:401|403)\b|权限拒绝/u.test(gap.reason ?? ''))) return false
  const item = socFact(detail, mode)
  const status = mode === 'tcp' ? item?.status_detail ?? item?.evidence?.status
    : item?.online ?? item?.evidence?.online
  return status === undefined || ['NO_RECORD', 'UNKNOWN', 'NOT_COLLECTED'].includes(String(status).toUpperCase())
    || (Array.isArray(detail.causes) ? detail.causes : []).some(cause => cause.status === 'conflict' &&
      ['service-not-listening', 'target-offline', 'policy-block'].includes(cause.id))
}

export function instanceProbeInput(detail, mode) {
  const input = detail?.input
  const target = input?.target?.ip
  const identity = detail?.endpoint_identities?.target
  const addressOnly = identity?.status === 'not_found' && identity.requested?.ip === target
    && identity.requested.assetId === undefined && input?.target?.assetId === undefined
    && !identity.secondary_address_conflicts?.length
  if (detail?.kind !== 'business-access' || detail.identity_blocker || !isIPv4(target)
    || identity && !addressOnly && (identity.status !== 'resolved' || identity.selected?.ip !== target)
    || mode === 'tcp' && (input.protocol !== 'tcp' || !portValid(input.port))) {
    throw new Error('原运行没有唯一核实的目标与所需协议端口，实例侧探测未执行。')
  }
  const firstOctet = Number(target.split('.')[0])
  if ([0, 127].includes(firstOctet) || firstOctet >= 224 || target.startsWith('169.254.')) {
    throw new Error('该地址不属于支持的业务目标范围，实例侧探测未执行。')
  }
  return { mode, target, ...(mode === 'tcp' ? { port: input.port } : {}) }
}

function kernelListenerBindings(table, family, port) {
  const [header, ...rows] = table.trim().split('\n')
  if (!/^sl\s+local_address\s/u.test(header)) throw new Error('内核端口表格式无法核对')
  const width = family === 'ipv4' ? 8 : 32
  const bindings = []
  for (const row of rows) {
    const [, local, , state] = row.trim().split(/\s+/u)
    if (!local || !state) throw new Error('内核端口表读取不完整')
    const [address, portHex] = local.split(':')
    if (state !== '0A' || Number.parseInt(portHex, 16) !== port) continue
    if (address.length !== width || !/^[A-F0-9]+$/iu.test(address)) throw new Error('内核监听地址无法核对')
    const bytes = Buffer.from(address, 'hex')
    if (endianness() === 'LE') bytes.swap32()
    const ip = family === 'ipv4' ? [...bytes].join('.') : bytes.toString('hex').match(/.{4}/gu).join(':')
    bindings.push(new SocketAddress({ address: ip, family }).address)
  }
  return bindings
}

export async function observeInstanceListener({ target, port }, signal) {
  if (!isIPv4(target) || !portValid(port)) throw new Error('监听检查参数不完整')
  signal?.throwIfAborted()
  const startedAt = new Date().toISOString()
  const note = { schema: 'fault-endpoint-evidence/v1', check: 'target-listener', observed_on: hostname(),
    started_at: startedAt, protocol: 'tcp', target_ip: target, target_port: port }
  try {
    if (!Object.values(networkInterfaces()).flat().some(entry => entry?.family === 'IPv4' && entry.address === target)) {
      return { ...note, observed_at: new Date().toISOString(), state: 'target_unavailable', stage: 'local-interface' }
    }
    const read = path => readFile(path, { encoding: 'utf8', signal })
    const [tcp4, tcp6] = await Promise.all([read('/proc/net/tcp'), read('/proc/net/tcp6').catch(error => {
      if (error.code !== 'ENOENT') throw error
      return null
    })])
    const bindings = [...new Set([...kernelListenerBindings(tcp4, 'ipv4', port),
      ...(tcp6 === null ? [] : kernelListenerBindings(tcp6, 'ipv6', port))])].sort()
    const mapped = new SocketAddress({ address: `::ffff:${target}`, family: 'ipv6' }).address
    let state = bindings.length ? 'bound_elsewhere' : 'no_listener'
    if (bindings.includes(target) || bindings.includes('0.0.0.0')) state = 'listening'
    else if (bindings.includes('::') || bindings.includes(mapped)) state = 'binding_unknown'
    return { ...note, observed_at: new Date().toISOString(), state, stage: 'proc-net', bindings }
  } catch (error) {
    signal?.throwIfAborted()
    return { ...note, observed_at: new Date().toISOString(), state: 'query_failed', stage: 'proc-net',
      reason: typeof error.code === 'string' ? error.code : error.name }
  }
}

async function tcp({ target, port }, signal) {
  try {
    const { stdout } = await run('python3', [tcpScript, target, String(port)], { timeout: 8000, signal, maxBuffer: 4096 })
    const { outcome, address, sourcePort, code } = JSON.parse(stdout)
    if (!['connected', 'refused', 'timeout', 'execution_failed'].includes(outcome)) throw new Error('TCP 回执无效')
    return { outcome, ...(isIPv4(address) && { address }), ...(portValid(sourcePort) && { sourcePort }),
      ...(typeof code === 'string' && { code }) }
  } catch (error) {
    signal?.throwIfAborted()
    return { outcome: 'execution_failed', code: typeof error.code === 'string' ? error.code : 'INVALID_RECEIPT' }
  }
}

export async function observeDatagramIcmp(target, signal) {
  if (!isIPv4(target)) throw new Error('ICMP 探测参数不完整')
  try {
    // 现场脚本限制 ICMP 等待，外层预算还需覆盖实例内进程启动与 JSON 传递。
    const { stdout } = await run('python3', [icmpScript, target], { timeout: 8000, signal, maxBuffer: 4096 })
    const { outcome, address, code } = JSON.parse(stdout)
    if (!['reply', 'no_reply', 'execution_failed'].includes(outcome)) throw new Error('ICMP 回执无效')
    return { outcome, mechanism: 'icmp-datagram', ...(isIPv4(address) && { address }), ...(typeof code === 'string' && { code }) }
  } catch (error) {
    signal?.throwIfAborted()
    const code = error.killed ? 'ETIMEDOUT' : typeof error.code === 'string' ? error.code
      : Number.isInteger(error.code) ? `EXIT_${error.code}` : 'INVALID_RECEIPT'
    return { outcome: 'execution_failed', mechanism: 'icmp-datagram', code }
  }
}

async function icmp(target, signal) {
  try {
    await run('ping', ['-4', '-n', '-c', '1', '-W', '2', target], { timeout: 3000, signal, maxBuffer: 8192 })
    return { outcome: 'reply', mechanism: 'ping' }
  } catch (error) {
    if (error.code === 'ENOENT') return observeDatagramIcmp(target, signal)
    return error.code === 1 && !error.killed
      ? { outcome: 'no_reply', mechanism: 'ping' }
      : { outcome: 'execution_failed', mechanism: 'ping', code: typeof error.code === 'string' ? error.code : undefined }
  }
}

export async function readProbeNodeIp(binding, assetRoot = process.env.HARNESS_ASSET_ROOT) {
  if (binding?.agentId !== 'security-operations-expert' || !binding.runtimeGeneration || !assetRoot) return
  try {
    const { gateway } = JSON.parse(await readFile(join(assetRoot, 'config', 'business-access.json'), 'utf8'))
    // Local Docker Runtime is reached through the coordinator's loopback mapping. Auto entries use its host interface.
    if (gateway?.publicOriginMode !== 'auto' || gateway.managementUrlMode !== 'auto') return
    const business = new URL(gateway.publicOrigin)
    const management = new URL(gateway.managementUrl)
    const address = business.hostname
    if (business.protocol !== 'http:' || management.protocol !== 'http:' || management.hostname !== address
      || !isIPv4(address) || /^(?:0\.|127\.|169\.254\.)/u.test(address) || Number(address.split('.')[0]) >= 224
      || Object.values(networkInterfaces()).flat().some(item => item?.address === address)) return
    return address
  } catch { /* A missing or invalid deployment record leaves the probe location unspecified. */ }
}

export async function observeInstanceEndpoint({ mode, target, port, nodeIp }, signal) {
  if (!isIPv4(target) || !['tcp', 'icmp'].includes(mode) || mode === 'tcp' && !portValid(port)) throw new Error('探测参数不完整')
  signal?.throwIfAborted()
  const startedAt = new Date().toISOString()
  const { address, sourcePort, outcome, code, mechanism } = mode === 'tcp' ? await tcp({ target, port }, signal) : await icmp(target, signal)
  signal?.throwIfAborted()
  return { schema: 'fault-instance-observation/v1', provider: 'instance-runtime', mode, target, startedAt,
    observedAt: new Date().toISOString(), outcome,
    ...(mode === 'tcp' && { port }),
    ...(code && { code }), ...(mechanism && { mechanism }),
    observer: { hostname: hostname(), ...(address && { address }), ...(isIPv4(nodeIp) && { nodeIp }),
      ...(Number.isInteger(sourcePort) && { sourcePort }) } }
}

const label = {
  connected: 'TCP 建连成功', refused: 'TCP 建连被拒绝', timeout: 'TCP 建连超时',
  reply: '收到 ICMP 响应', no_reply: '本次未收到 ICMP 响应', execution_failed: '工具执行失败，未取得有效探测结果',
}

export function instanceProbeSummary(observation, detail, listener) {
  const { mode, observer, outcome, target, port, observedAt } = observation
  const fact = socFact(detail, mode)
  const raw = mode === 'tcp' ? fact?.status_detail ?? fact?.evidence?.status
    : fact?.online ?? fact?.evidence?.online
  const recorded = mode === 'tcp' ? {
    NO_RECORD: 'SOC 未查到该端口的记录。', NOT_OBSERVED: 'SOC 未观测到该端口监听。',
    OPEN: 'SOC 记录的端口状态为开放。', CLOSED: 'SOC 记录的端口状态为关闭。', UNKNOWN: 'SOC 记录的端口状态不明。',
  } : {
    NO_RECORD: 'SOC 未查到目标设备状态记录。', ONLINE: 'SOC 记录目标设备在线。', TRUE: 'SOC 记录目标设备在线。',
    OFFLINE: 'SOC 记录目标设备离线。', FALSE: 'SOC 记录目标设备离线。', UNKNOWN: 'SOC 记录的设备状态不明。',
  }
  const inventoryMiss = mode === 'icmp' && detail.endpoint_identities?.target?.status === 'not_found'
  const initial = recorded[String(raw).toUpperCase()] ?? (inventoryMiss
    ? 'SOC 台账未匹配该目标地址，本次未取得目标设备状态或采集信息。'
    : '本次没有可引用的 SOC 查询结果。')
  const location = observer?.nodeIp ? `安全运营实例（${observer.nodeIp}）` : '本次'
  const time = observedAt?.replace(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$/u, '$1 $2')
  const endpoint = mode === 'tcp' ? `${target}:${port}/TCP` : target
  const conclusion = ({
    connected: '端口可连接，业务状态待核查。本次进行了 TCP 建连测试。应用访问日志尚未核查。从原客户端访问实际业务地址，核对响应是否符合预期。',
    refused: '端口连接被拒绝。需核对目标监听及拒绝发生的位置。',
    timeout: '端口连接超时。需核对目标监听，并从原客户端复测。',
    reply: `${location}探测到目标地址有响应。`,
    no_reply: '本次主动探测未收到回复，设备状态待核查。',
    execution_failed: '未取得有效探测结果，状态待核查。',
  })[outcome]
  const listenState = {
    listening: '目标本机有该地址或 IPv4 通配地址的监听', no_listener: '目标本机未发现该端口的监听',
    bound_elsewhere: '目标本机的该端口仅绑定其他地址', binding_unknown: '目标本机的监听绑定仍需核实',
    target_unavailable: '缺少目标主机的采集入口，未读取监听状态', query_failed: '目标主机监听状态读取失败',
  }
  return [
    `**SOC 记录**　${initial}`,
    `**主动探测**　${time ? `${time} ` : ''}${location}测试 ${endpoint}，${label[outcome]}。`,
    ...(listener ? [`**目标监听**　${listenState[listener.state]}。`] : []),
    `**排查结论**　${conclusion}`,
  ].join('\n\n')
}
