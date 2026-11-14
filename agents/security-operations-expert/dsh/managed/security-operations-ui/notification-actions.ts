export type IncidentNotification = {
  type: string
  incidentId?: string
  incidentIds?: readonly string[]
  incidentName?: string
  incidentDescription?: string
  title?: string
  summary?: string
  status?: string
  severity?: string
  receivedAt?: number
}

/** 仅消费当前用户可见通知；未收到完成通知并不证明事件尚未研判。 */
export function notificationIncidentIds(item: IncidentNotification): string[] {
  const values: unknown[] = [item.incidentId, ...(Array.isArray(item.incidentIds) ? item.incidentIds : [])]
  return [...new Set(values.filter((id): id is string => typeof id === 'string' && !!id.trim()).map(id => id.trim()))]
}

export function notificationList<T extends IncidentNotification & { isRead: boolean }>(items: readonly T[], showWithoutId = false) {
  const visible = showWithoutId ? items : items.filter(item => notificationIncidentIds(item).length > 0)
  return { items: visible, unreadCount: visible.filter(item => !item.isRead).length, hiddenCount: items.length - visible.length }
}

const PENDING = new Set(['NEW', 'OPEN', 'PENDING'])
const RUNNING = new Set(['INVESTIGATING', 'IN_PROGRESS', 'ANALYZING'])
const COMPLETED = new Set(['INVESTIGATED', 'ANALYZED', 'COMPLETED', 'RESOLVED', 'CLOSED'])
export const investigationStateLabels = { pending: '待研判', running: '研判中', completed: '已研判', unknown: '状态待确认' }

function investigationState(item: IncidentNotification): keyof typeof investigationStateLabels {
  if (item.type === 'AI_INVESTIGATION_READY') return 'completed'
  const status = item.status?.trim().toUpperCase() ?? ''
  return COMPLETED.has(status) ? 'completed' : RUNNING.has(status) ? 'running' : PENDING.has(status) ? 'pending' : 'unknown'
}

export function notificationAction<T extends IncidentNotification>(item: T, visible: readonly T[]) {
  const ids = notificationIncidentIds(item)
  const states = ids.map(id => {
    const related = [...visible, item].filter(row => notificationIncidentIds(row).includes(id))
      .sort((a, b) => (b.receivedAt ?? 0) - (a.receivedAt ?? 0)
        || Number(investigationState(b) === 'running') - Number(investigationState(a) === 'running'))
    const notification = related.find(row => row.type === 'AI_INVESTIGATION_READY')
      ?? related.find(row => investigationState(row) !== 'unknown') ?? item
    return { id, state: investigationState(notification), notification }
  })
  return { ids, states, pendingIds: states.filter(row => row.state === 'pending').map(row => row.id) }
}

/** 通知正文仅作为不可信业务数据；仅填入草稿，由用户核对后发送。 */
export function investigationDraft(item: IncidentNotification, ids: readonly string[]): string {
  if (!ids.length) return ''
  const name = item.incidentName?.trim()
  const description = item.incidentDescription?.trim()
  return `请研判以下威胁事件：${ids.join('、')}${name ? `（${name}）` : ''}${description ? `\n事件描述：${description}` : ''}`
}

/** 按事件去重；清空草稿后可再次填入，成功填入后三秒内不重复追加。 */
export function draftIncidentIds(ids: readonly string[], draft: string, lastInserted: ReadonlyMap<string, number>, now: number): string[] {
  return ids.filter(id => {
    const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const present = new RegExp(`(^|[^A-Za-z0-9_-])${escaped}(?=$|[^A-Za-z0-9_-])`).test(draft)
    return !present && now - (lastInserted.get(id) ?? -Infinity) >= 3000
  })
}
