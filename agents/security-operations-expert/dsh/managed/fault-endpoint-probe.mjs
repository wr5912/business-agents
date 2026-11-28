import { execFile } from 'node:child_process'
import { createConnection, isIPv4 } from 'node:net'
import { hostname } from 'node:os'
import { promisify } from 'node:util'

const run = promisify(execFile)
const portValid = port => Number.isSafeInteger(port) && port > 0 && port <= 65535

export function instanceProbeMode(text) {
  const match = /^(?:请\s*)?(?:按(?:刚才的?|原)(?:排故)?连接|对(?:刚才|本次)排故的目标)(?:做|进行|执行)实例侧\s*(TCP|Ping|ICMP)\s*探测[。！!]*$/iu.exec(text.trim())
  return match && (match[1].toLowerCase() === 'tcp' ? 'tcp' : 'icmp') || undefined
}

export function instanceFallbackMode(text) {
  if (/只读|不要|暂不|无需|禁止/u.test(text)) return
  const match = /[，；;]\s*(?:如|如果)\s*(?:SOC\s*)?(?:证据不足|无记录)[，,]\s*(?:允许|请)(?:从实例侧|实例侧)(?:做|执行)\s*(?:单端口\s*)?(TCP|Ping|ICMP)\s*探测[。！!\s]*$/iu.exec(text)
  return match && (match[1].toLowerCase() === 'tcp' ? 'tcp' : 'icmp') || undefined
}

function socFact(detail, mode) {
  const items = Array.isArray(detail.items) ? detail.items : []
  return items.findLast(item => item.run_id === detail.run_id && item.execution_status === 'completed'
    && item.check === (mode === 'tcp' ? 'portEvidence' : 'target-soc-state'))
}

export function instanceProbeNeeded(detail, mode) {
  const item = socFact(detail, mode)
  const status = mode === 'tcp' ? item?.status_detail ?? item?.evidence?.status
    : item?.online ?? item?.evidence?.online
  return status === undefined || ['NO_RECORD', 'UNKNOWN'].includes(String(status).toUpperCase())
    || (Array.isArray(detail.causes) ? detail.causes : []).some(cause => cause.status === 'conflict' &&
      ['service-not-listening', 'target-offline', 'policy-block'].includes(cause.id))
}

export function instanceProbeInput(detail, mode) {
  const input = detail?.input
  const target = input?.target?.ip
  const identity = detail?.endpoint_identities?.target
  if (detail?.kind !== 'business-access' || detail.identity_blocker || !isIPv4(target)
    || identity && (identity.status !== 'resolved' || identity.selected?.ip !== target)
    || mode === 'tcp' && (input.protocol !== 'tcp' || !portValid(input.port))) {
    throw new Error('原运行没有唯一核实的目标与所需协议端口，实例侧探测未执行。')
  }
  const firstOctet = Number(target.split('.')[0])
  if ([0, 127].includes(firstOctet) || firstOctet >= 224 || target.startsWith('169.254.')) {
    throw new Error('该地址不属于支持的业务目标范围，实例侧探测未执行。')
  }
  return { mode, target, ...(mode === 'tcp' ? { port: input.port } : {}) }
}

function tcp({ target, port }, signal) {
  return new Promise(resolve => {
    const socket = createConnection({ host: target, port, family: 4, signal, timeout: 3000 })
    function finish(outcome, code) {
      const address = socket.localAddress
      const sourcePort = socket.localPort
      socket.destroy()
      resolve({ outcome, address, sourcePort, code })
    }
    socket.once('connect', () => finish('connected'))
    socket.once('timeout', () => finish('timeout'))
    socket.once('error', error => finish(
      error.code === 'ECONNREFUSED' ? 'refused' : error.code === 'ETIMEDOUT' ? 'timeout' : 'execution_failed',
      error.code))
  })
}

async function icmp(target, signal) {
  try {
    await run('ping', ['-4', '-n', '-c', '1', '-W', '2', target], { timeout: 3000, signal, maxBuffer: 8192 })
    return { outcome: 'reply' }
  } catch (error) {
    return error.code === 1 && !error.killed
      ? { outcome: 'no_reply' }
      : { outcome: 'execution_failed', code: typeof error.code === 'string' ? error.code : undefined }
  }
}

export async function observeInstanceEndpoint({ mode, target, port }, signal) {
  if (!isIPv4(target) || !['tcp', 'icmp'].includes(mode) || mode === 'tcp' && !portValid(port)) throw new Error('探测参数不完整')
  signal?.throwIfAborted()
  const startedAt = new Date().toISOString()
  const { address, sourcePort, outcome, code } = mode === 'tcp' ? await tcp({ target, port }, signal) : await icmp(target, signal)
  signal?.throwIfAborted()
  return { schema: 'fault-instance-observation/v1', provider: 'instance-runtime', mode, target, startedAt,
    observedAt: new Date().toISOString(), outcome,
    ...(mode === 'tcp' && { port }),
    ...(code && { code }),
    observer: { hostname: hostname(), ...(address && { address }),
      ...(Number.isInteger(sourcePort) && { sourcePort }) } }
}

const label = {
  connected: 'TCP 建连成功', refused: 'TCP 建连被拒绝', timeout: 'TCP 建连超时',
  reply: '收到 ICMP 响应', no_reply: '本次未收到 ICMP 响应', execution_failed: '工具执行失败，未取得有效探测结果',
}

export function instanceProbeSummary(observation, detail) {
  const { mode, observer, outcome, target, port, observedAt, code } = observation
  const fact = socFact(detail, mode)
  const raw = mode === 'tcp' ? fact?.status_detail ?? fact?.evidence?.status
    : fact?.online ?? fact?.evidence?.online
  const initial = /^(?:NO_RECORD|UNKNOWN|OPEN|CLOSED|ONLINE|OFFLINE|true|false)$/iu.test(String(raw))
    ? `原运行 SOC ${mode === 'tcp' ? '端口' : '目标设备状态'}查询返回 \`${raw}\`。`
    : '原运行没有可引用的对应 SOC 查询状态。'
  const location = observer.address ? `${observer.hostname}（${observer.address}）` : observer.hostname
  const result = label[outcome] + (code && /^[A-Z_]+$/u.test(code) ? `（${code}）` : '')
  const boundary = outcome === 'connected' ? '本次仅确认实例侧能建连。'
    : outcome === 'reply' ? '本次确认目标从实例侧可达。'
    : '本次未取得从实例侧成功访问的证据。'
  return [
    `**SOC 查询阶段**　${initial}`,
    `**实例侧对照阶段**　${location} 于 ${observedAt} 对 ${mode === 'tcp' ? `${target}:${port}/TCP` : target} 实测，${result}。`,
    `**排查结论**　${boundary} 原客户端的建连状态仍未由本次对照验证。目标本机监听与业务响应以各自证据为准。`,
    `原排故运行 \`${detail.run_id}\``,
  ].join('\n\n')
}
