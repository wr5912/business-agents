function matchesObject(item, binding) {
  // 监听端返回目标身份，调用方已经固定 pair，不要求来源返回源 IP。
  if (binding.ip) return item.ip === binding.ip && item.port === binding.port && item.protocol === binding.protocol
  return item.objectId === binding.objectId
    && (binding.port === undefined || item.port === binding.port)
    && (!binding.protocol || item.protocol === binding.protocol)
}

function hasObservation(item) {
  return typeof item.sourceId === 'string' && item.sourceId.trim()
    && typeof item.observedAt === 'string' && /T.*(?:Z|[+-]\d{2}:\d{2})$/i.test(item.observedAt)
    && Number.isFinite(Date.parse(item.observedAt))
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
