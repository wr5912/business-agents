function matchesObject(item, binding) {
  // 监听端返回目标身份，调用方已经固定 pair，不要求来源返回源 IP。
  if (binding.ip) return item.ip === binding.ip && item.port === binding.port && item.protocol === binding.protocol
  return item.objectId === binding.objectId
    && (binding.port === undefined || item.port === binding.port)
    && (!binding.protocol || item.protocol === binding.protocol)
}

function hasObservation(item) {
  return typeof item.sourceId === 'string' && item.sourceId.trim()
    && Number.isFinite(readTimestamp(item.observedAt))
}

/** 从实际响应中提取归属明确的诊断证据。 */
export function normalizeDiagnosticAtoms(payload, binding) {
  const items = payload?.evidence?.items ?? payload?.items ?? []
  if (!Array.isArray(items)) return []
  return items.flatMap((item, index) => {
    if (!item || !matchesObject(item, binding) || item.validity !== 'VALID' || item.applicability !== 'applicable'
      || !hasObservation(item) || typeof item.predicate !== 'string' || !Object.hasOwn(item, 'value')) return []
    return [{ id: `${binding.receiptId}:atom:${index}`, object_id: binding.objectId, predicate: item.predicate,
      value: item.value, observed_at: item.observedAt, applicability: 'applicable', result: 'observed', provenance_verified: true,
      source_id: item.sourceId, receipt_id: binding.receiptId, transport_source_id: binding.sourceId }]
  })
}

/** 复合判据要求同一对象在同一时刻的观测。 */
export const businessConfirmCriteria = {
  'source-abnormal': [{ predicate: 'source-system-state', value: 'failed' }, { predicate: 'source-interface-state', value: 'down' }],
  'target-offline': [{ predicate: 'target-power-state', value: 'off' }, { predicate: 'target-management-state', value: 'unreachable' }],
  'service-not-listening': [{ predicate: 'listener-state', value: 'not-listening' }, { predicate: 'service-state', value: 'stopped' }],
  'policy-block': [{ predicate: 'policy-match', value: 'deny' }, { predicate: 'policy-enforcement', value: 'drop' }],
  'link-abnormal': [{ predicate: 'interface-carrier', value: 'down' }, { predicate: 'adjacent-link-state', value: 'down' }],
  'authentication': [{ predicate: 'business-auth', value: 'failed' }, { predicate: 'business-auth-log', value: 'rejected' }],
}

/** 查询窗、故障开始和本次观测互不替代；未提供历史时间不阻挡当前只读观察。 */
export function diagnosticTime(input) {
  const hasFrom = input.from !== undefined, hasTo = input.to !== undefined
  if (hasFrom !== hasTo) throw new Error('历史查询窗必须同时提供from/to；可均省略以仅检查当前状态')
  if (hasFrom && (!(readTimestamp(input.from) < readTimestamp(input.to)))) throw new Error('查询窗口须带时区且from早于to')
  if (input.faultStartedAt !== undefined && input.faultStartedAt !== null && !Number.isFinite(readTimestamp(input.faultStartedAt))) throw new Error('故障起点须为带时区时间；未知可省略或为null')
  return { fault_started_at: input.faultStartedAt ?? null, query_window: hasFrom ? { from: input.from, to: input.to } : null,
    observation_requested_at: new Date().toISOString(), message: '当前时间仅为本次请求时间；源观测时间由实际证据提供，不充当故障起点或查询窗' }
}

export const candidateStates = Object.freeze(['confirmed', 'supported', 'refuted', 'unknown', 'conflict', 'insufficient_capability'])

function readTimestamp(value) {
  return typeof value === 'string' && /T.*(?:Z|[+-]\d{2}:\d{2})$/i.test(value) ? Date.parse(value) : NaN
}

function applicableAtoms(atoms, objectId, causeId, predicates, from, to) {
  return atoms.filter(atom => {
    const time = readTimestamp(atom.observed_at)
    return atom.object_id === objectId && atom.result === 'observed' && atom.applicability === 'applicable'
      && atom.provenance_verified && Number.isFinite(time) && time >= from && time <= to
      && (atom.cause_id === undefined || atom.cause_id === causeId) && predicates.has(atom.predicate)
  })
}

function matches(criterion, atom) {
  return atom.predicate === criterion.predicate && Object.is(atom.value, criterion.value)
}

function timeDistance(first, second) {
  return Math.abs(readTimestamp(first.observed_at) - readTimestamp(second.observed_at))
}

function confirmWithinSpan(confirmation, criteria, span) {
  if (!criteria.length) return []
  for (const start of confirmation) {
    const startTime = readTimestamp(start.observed_at)
    const group = confirmation.filter(atom => {
      const elapsed = readTimestamp(atom.observed_at) - startTime
      return elapsed >= 0 && elapsed <= span
    })
    if (criteria.every(criterion => group.some(atom => matches(criterion, atom)))) return group
  }
  return []
}

function matchingConflicts(atoms, span) {
  const conflicts = atoms.flatMap(atom => (atom.conflicts ?? []).filter(id => {
    const other = atoms.find(entry => entry.id === id)
    return other !== undefined && other.id !== atom.id && other.predicate === atom.predicate
      && !Object.is(other.value, atom.value) && timeDistance(other, atom) <= span
  }))
  return [...new Set(conflicts)]
}

function assessStatus(conflict, confirmation, refutation, support, blocked) {
  if (conflict) return 'conflict'
  if (confirmation.length) return 'confirmed'
  if (refutation.length) return 'refuted'
  if (support.length) return 'supported'
  return blocked.length ? 'insufficient_capability' : 'unknown'
}

/** 没有显式业务有效期时，仅合并同一观测时刻的证据。 */
export function evaluateCandidate(rule, atoms, objectId, blocked = [], options = {}) {
  const span = options.maxEvidenceSpanMs ?? rule.maxEvidenceSpanMs ?? 0
  if (!Number.isFinite(span) || span < 0) throw new Error('证据时间跨度须为非负有限毫秒数')
  const from = options.window ? readTimestamp(options.window.from) : -Infinity
  const to = options.window ? readTimestamp(options.window.to) : Infinity
  if (!(from < to)) throw new Error('候选查询窗须带时区且from早于to')
  const predicates = new Set([...rule.support, ...rule.confirm, ...rule.refute].map(criterion => criterion.predicate))
  const usable = applicableAtoms(atoms, objectId, rule.cause_id ?? rule.id, predicates, from, to)
  const collect = criteria => usable.filter(atom => criteria.some(criterion => matches(criterion, atom)))
  const support = collect(rule.support), refute = collect(rule.refute), confirmation = collect(rule.confirm)
  const confirmed = confirmWithinSpan(confirmation, rule.confirm, span)
  const conflicts = matchingConflicts(usable, span)
  const contrary = [...support, ...confirmed].some(atom => refute.some(other => timeDistance(other, atom) <= span))
  const status = assessStatus(conflicts.length || contrary, confirmed, refute, support, blocked)
  return { id: rule.id, title: rule.title, status, support_evidence_ids: support.map(atom => atom.id), confirmation_evidence_ids: confirmed.map(atom => atom.id),
    refutation_evidence_ids: refute.map(atom => atom.id), conflicts, blocked,
    missing_criteria: [...rule.support, ...rule.confirm].filter(criterion => !usable.some(atom => matches(criterion, atom))),
    temporal_confirmation_missing: rule.confirm.length > 0 && !confirmed.length && rule.confirm.every(criterion => confirmation.some(atom => matches(criterion, atom))) }
}

export const businessAccessCandidateRules = [
  { id: 'source-abnormal', title: '源端异常', support: [{ predicate: 'source-online', value: false }], refute: [{ predicate: 'source-online', value: true }] },
  { id: 'target-offline', title: '目标离线', support: [{ predicate: 'target-online', value: false }], refute: [{ predicate: 'target-online', value: true }] },
  { id: 'service-not-listening', title: '服务未监听', support: [{ predicate: 'listener-state', value: 'not-listening' }], refute: [{ predicate: 'listener-state', value: 'listening' }] },
  { id: 'policy-block', title: '策略阻挡', support: [{ predicate: 'path-verdict', value: 'BLOCKED' }, { predicate: 'path-verdict', value: 'DENY' }, { predicate: 'verified-path-event', value: 'DENY' }], refute: [{ predicate: 'path-verdict', value: 'ALLOW' }, { predicate: 'path-verdict', value: 'REACHABLE' }] },
  { id: 'link-abnormal', title: '链路异常', support: [{ predicate: 'path-verdict', value: 'UNREACHABLE' }], refute: [{ predicate: 'path-verdict', value: 'REACHABLE' }] },
  { id: 'authentication', title: '认证问题', support: [{ predicate: 'business-auth', value: 'failed' }], refute: [{ predicate: 'business-auth', value: 'passed' }] },
  { id: 'insufficient-evidence', title: '证据不足', support: [], refute: [] },
].map(rule => ({ ...rule, confirm: businessConfirmCriteria[rule.id] ?? [] }))

export const deviceOfflineCandidateRules = [
  { id: 'device-offline', title: '设备当前离线', support: [{ predicate: 'soc-online', value: false }], confirm: [], refute: [{ predicate: 'soc-online', value: true }] },
  { id: 'management-unreachable', title: '管理路径不可达', support: [{ predicate: 'management-state', value: 'unreachable' }], confirm: [], refute: [{ predicate: 'management-state', value: 'reachable' }] },
  { id: 'collection-interrupted', title: '采集链中断', support: [{ predicate: 'collection-state', value: 'interrupted' }], confirm: [], refute: [{ predicate: 'collection-state', value: 'healthy' }] },
  { id: 'network-link-abnormal', title: '网络链路异常', support: [{ predicate: 'network-state', value: 'unreachable' }], confirm: [], refute: [{ predicate: 'network-state', value: 'reachable' }] },
  { id: 'soc-data-not-updated', title: 'SOC数据未更新', support: [{ predicate: 'synchronization-state', value: 'stale' }], confirm: [], refute: [{ predicate: 'synchronization-state', value: 'current' }] },
  { id: 'identity-gap', title: '资产身份或管理对象缺口', support: [{ predicate: 'identity-state', value: 'ambiguous' }], confirm: [], refute: [{ predicate: 'identity-state', value: 'unique' }] },
]
