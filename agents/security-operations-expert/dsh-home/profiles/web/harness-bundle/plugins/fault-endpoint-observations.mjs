import { displayBusinessTime } from './business-html.mjs'

const rules = [
  ['source-interface', 'source-soc-state', 'source-interface-state', { up: 'up', down: 'down' }],
  ['target-interface', 'target-soc-state', 'target-interface-state', { up: 'up', down: 'down' }],
  ['target-listener', 'portEvidence', 'listener-state', { listening: 'listening', 'not-listening': 'no_listener' }],
  ['target-service', 'portEvidence', 'service-state', { running: 'running', stopped: 'stopped' }],
]

export function socEndpointObservations(detail, from, to) {
  const { input, run_id: runId } = detail
  if (input?.protocol !== 'tcp' || detail.identity_blocker || !input.source?.ip || !input.target?.ip) return []
  return rules.flatMap(([check, name, predicate, states]) => {
    const side = name === 'source-soc-state' ? 'source' : 'target'
    const endpoint = input[side]
    const identity = detail.endpoint_identities?.[side]
    const assetId = identity?.status === 'resolved' && identity.selected?.ip === endpoint.ip
      && !identity.secondary_address_conflicts?.length ? identity.selected.assetId : undefined
    const isPort = name === 'portEvidence'
    const objectId = isPort ? `pair:${input.source.ip}->${input.target.ip}` : `asset:${assetId}`
    const observations = (detail.items ?? []).filter(item => item.check === name && item.run_id === runId
      && item.execution_status === 'completed' && !item.conflicts?.length
      && (isPort ? !['NO_RECORD', 'UNKNOWN', 'OPEN', 'CLOSED'].includes(item.evidence?.status)
        && item.evidence?.ip === endpoint.ip && item.evidence?.protocol === input.protocol && item.evidence?.port === input.port
        : Number.isSafeInteger(assetId) && item.assetId === assetId && item.ip === endpoint.ip))
      .flatMap(item => (item.atoms ?? []).filter(atom => atom.predicate === predicate && atom.object_id === objectId
        && atom.applicability === 'applicable' && atom.result === 'observed' && atom.provenance_verified === true
        && typeof atom.source_id === 'string' && atom.source_id && typeof atom.receipt_id === 'string'
        && item.raw_receipt_refs?.some(ref => ref.run_id === runId && ref.receipt_id === atom.receipt_id)
        && typeof atom.value === 'string' && Object.hasOwn(states, atom.value)
        && typeof atom.observed_at === 'string' && /T.*(?:Z|[+-]\d{2}:\d{2})$/iu.test(atom.observed_at)
        && Date.parse(atom.observed_at) >= from && Date.parse(atom.observed_at) <= to))
    if (new Set(observations.map(atom => atom.value)).size !== 1) return []
    const atom = observations.reduce((latest, item) => Date.parse(item.observed_at) > Date.parse(latest.observed_at) ? item : latest)
    return [{ check, tool: 'endpoint-observation', observation: {
      device_ip: endpoint.ip, observed_at: atom.observed_at, state: states[atom.value],
      provider: 'SOC', receipt_id: atom.receipt_id,
      ...(isPort && { target_ip: endpoint.ip, target_port: input.port, protocol: input.protocol }),
    } }]
  })
}

export function endpointEvidenceLine(row, port) {
  const observation = row.observation
  if (row.check === 'endpoint-provider') return observation.reason
  const time = displayBusinessTime(observation.observed_at)
  const device = observation.device_ip
  const text = row.check === 'source-access' ? {
    connected: 'TCP 建连成功', refused: 'TCP 连接被拒绝',
    timeout: 'TCP 连接超时', 'no-route': '原客户端没有可用出站路径',
  }[observation.outcome] : row.check.endsWith('-interface')
    ? `访问接口${observation.state === 'up' ? '已连接' : '已断开'}`
    : row.check === 'target-service' ? `端口对应服务${observation.state === 'running' ? '正在运行' : '已停止'}`
      : { listening: `TCP/${port} 正在监听`, no_listener: `TCP/${port} 未监听` }[observation.state]
  return `${time} ${observation.provider ?? 'SOC'}在 ${device} 取证：${text}。`
}

export function accessOutcome(checks) {
  const rows = checks.filter(row => row.tool === 'endpoint-observation')
  const field = check => rows.find(row => row.check === check)?.observation ?? {}
  const access = field('source-access')
  const original = access.outcome
  const source = field('source-interface').state
  const target = field('target-interface').state
  const actual = checks.find(row => row.tool === 'local-listener' && row.observation.stage === 'proc-net'
    && row.observation.target_ip === access.target_ip && row.observation.target_port === access.target_port)?.observation?.state
  const soc = field('target-listener').state
  const listenerConflict = actual && soc && actual !== soc
  const listener = listenerConflict ? undefined : soc ?? actual
  const service = field('target-service').state
  const instanceConnected = checks.some(row => row.check === 'instance-tcp' && row.observation.outcome === 'connected')
  const sourceReplied = checks.some(row => row.check === 'source-reachability' && row.observation.outcome === 'reply')
  const targetReplied = checks.some(row => row.check === 'target-reachability' && row.observation.outcome === 'reply')
  return classifyAccess({ original, source, target, listener, service, listenerConflict, instanceConnected, sourceReplied, targetReplied })
}

function classifyAccess(context) {
  const { original, source, target, listener, service, listenerConflict, instanceConnected, sourceReplied, targetReplied } = context
  if (original === 'connected') return connectedAccess({ source, target, listenerConflict, listener })
  if (source === 'down' && !sourceReplied && target !== 'down' && ['no-route', 'timeout'].includes(original)
    && (listener === 'listening' || instanceConnected))
    return { code: 'SOURCE_ACCESS_DOWN', title: '根因已确认，原客户端网络接入中断', next: '恢复原客户端接入接口，再从原客户端复测。' }
  if (target === 'down' && source === 'up' && !targetReplied && !instanceConnected && ['timeout', 'no-route'].includes(original))
    return { code: 'TARGET_ACCESS_DOWN', title: '根因已确认，目标设备网络接入中断', next: '恢复目标设备接入接口，再从原客户端复测。' }
  if (original === 'refused' && source !== 'down' && target !== 'down' && listener === 'no_listener' && !instanceConnected)
    return service === 'stopped' ? { code: 'SERVICE_STOPPED', title: '根因已确认，目标服务已停止，端口未监听', next: '恢复目标服务，再从原客户端复测。' }
      : { code: 'PORT_NOT_LISTENING', title: '原客户端建连被拒绝，目标端口未监听', next: '核对目标服务进程和监听配置，再从原客户端复测。' }
  return uncertainAccess(original, instanceConnected)
}

function uncertainAccess(original, instanceConnected) {
  const failure = { refused: '原客户端连接被拒绝', timeout: '原客户端连接超时', 'no-route': '原客户端没有可用出站路径' }[original]
  if (failure) return { code: 'ORIGINAL_TCP_FAILED', title: instanceConnected ? `${failure}，旁路可建连` : failure,
    next: instanceConnected || original === 'no-route' ? '核对原客户端网络接入、实际去回程和本次策略命中。'
      : original === 'refused' ? '核对目标主机监听及实际返回拒绝的位置。' : '核对目标设备、端口监听和实际访问路径。' }
}

function connectedAccess({ source, target, listenerConflict, listener }) {
  if (source === 'down' || target === 'down' || listenerConflict || listener === 'no_listener' || listener === 'bound_elsewhere') return
  return { code: 'TCP_NOT_REPRODUCED', title: '原客户端 TCP 建连成功，本次未复现建连失败', next: '从原客户端核对实际业务响应。' }
}
