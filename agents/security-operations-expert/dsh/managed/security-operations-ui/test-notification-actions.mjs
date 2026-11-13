import assert from 'node:assert/strict'
import { test } from 'node:test'
import { draftIncidentIds, notificationIncidentIds, notificationAction, investigationDraft, notificationList } from './notification-actions.ts'

const activity = { type: 'INCIDENT_ACTIVITY', incidentId: ' INC-A ', incidentIds: ['INC-A', 'INC-B', '', null, {}], status: 'NEW' }
const completed = { type: 'AI_INVESTIGATION_READY', incidentId: 'INC-A', isRead: true }

test('事件 ID 合并去重，忽略无效值', () => {
  assert.deepEqual(notificationIncidentIds(activity), ['INC-A', 'INC-B'])
})
test('无事件 ID 的采集告警不产生研判草稿', () => {
  const item = { type: 'COLLECTION_ALERT' }
  assert.deepEqual(notificationAction(item, []).ids, [])
  assert.equal(investigationDraft(item, []), '')
})
test('已读的完成通知也阻止旧消息再次填入', () => {
  const action = notificationAction({ type: 'INCIDENT_STATE', incidentId: 'INC-A' }, [completed])
  assert.equal(action.states[0].state, 'completed')
  assert.deepEqual(action.pendingIds, [])
})
test('混合批量仅填入待研判事件', () => {
  const action = notificationAction(activity, [completed, activity])
  assert.deepEqual(action.ids, ['INC-A', 'INC-B'])
  assert.deepEqual(action.pendingIds, ['INC-B'])
  assert.equal(investigationDraft(activity, action.pendingIds), '请研判以下威胁事件：INC-B')
})
test('研判中、已研判和状态未知的事件均不填入', () => {
  for (const [status, state] of [['INVESTIGATING', 'running'], ['COMPLETED', 'completed'], ['', 'unknown']]) {
    const item = { type: 'INCIDENT_STATE', incidentId: 'INC-C', status }
    const action = notificationAction(item, [item])
    assert.equal(action.states[0].state, state)
    assert.deepEqual(action.pendingIds, [])
  }
})
test('完成通知本身仅展示已有研判', () => {
  const action = notificationAction(completed, [completed])
  assert.equal(action.states[0].state, 'completed')
  assert.deepEqual(action.pendingIds, [])
  assert.deepEqual(action.ids, ['INC-A'])
})
test('未见本人完成通知也不推断为待研判', () => {
  const item = { type: 'INCIDENT_ACTIVITY', incidentIds: ['INC-A'] }
  assert.deepEqual(notificationAction(item, [item]).pendingIds, [])
})
test('草稿使用自然文案，仅补充实际提供的名称和描述', () => {
  const item = { type: 'INCIDENT', title: 'SOC 威胁通知', summary: '收到一条 SOC 威胁通知。' }
  assert.equal(investigationDraft(item, ['INC-X']), '请研判以下威胁事件：INC-X')
  assert.equal(investigationDraft({ ...item, incidentName: ' 异常登录 ', incidentDescription: '同一账号在异地频繁登录。' }, ['INC-X']),
    '请研判以下威胁事件：INC-X（异常登录）\n事件描述：同一账号在异地频繁登录。')
})
test('旧待研判通知服从同一事件的最新状态，刷新信号不抹去状态', () => {
  const old = { type: 'INCIDENT', incidentId: 'INC-X', status: 'NEW', receivedAt: 1 }
  const running = { ...old, status: 'INVESTIGATING', receivedAt: 2 }
  const refresh = { ...old, type: 'INCIDENT_ACTIVITY', status: '', receivedAt: 3 }
  const action = notificationAction(old, [refresh, old, running])
  assert.equal(action.states[0].state, 'running')
  assert.deepEqual(action.pendingIds, [])
})
test('按事件去重，三秒后且草稿已清空才可再次填入', () => {
  const ids = ['INC-A', 'INC-B']
  const lastInserted = new Map([['INC-A', 1000]])
  assert.deepEqual(draftIncidentIds(ids, '', lastInserted, 3999), ['INC-B'])
  assert.deepEqual(draftIncidentIds(ids, '请研判以下威胁事件：INC-A', lastInserted, 5000), ['INC-B'])
  assert.deepEqual(draftIncidentIds(ids, '', lastInserted, 4000), ids)
  assert.deepEqual(draftIncidentIds(['INC-A'], '请研判以下威胁事件：INC-AB', new Map(), 5000), ['INC-A'])
})

test('默认隐藏无事件 ID 消息，计数仅包含当前可见项', () => {
  const noId = { type: 'COLLECTION_ALERT', isRead: false }
  const single = { type: 'INCIDENT_STATE', incidentId: 'INC-A', isRead: false }
  const batch = { type: 'INCIDENT_ACTIVITY', incidentIds: ['INC-B'], isRead: true }
  const result = notificationList([noId, single, batch])
  assert.deepEqual(result.items, [single, batch])
  assert.equal(result.unreadCount, 1)
  assert.equal(result.hiddenCount, 1)
})
test('开启开关后恢复全部消息和未读数，不改变顺序或已读状态', () => {
  const items = Object.freeze([
    Object.freeze({ type: 'COLLECTION_ALERT', isRead: false }),
    Object.freeze({ type: 'INCIDENT_ACTIVITY', incidentIds: ['INC-B'], isRead: true }),
  ])
  const result = notificationList(items, true)
  assert.deepEqual(result.items, items)
  assert.equal(result.unreadCount, 1)
  assert.equal(result.hiddenCount, 0)
  assert.equal(items[0].isRead, false)
})
test('事件流水和告警 ID 不替代威胁事件 ID，空白及无效值仍被隐藏', () => {
  const items = [
    { type: 'COLLECTION_ALERT', eventId: 'EV-A', alertId: 'ALT-A', isRead: false },
    { type: 'INCIDENT_ACTIVITY', incidentId: ' ', incidentIds: ['', null, {}], isRead: false },
    { type: 'INCIDENT_ACTIVITY', incidentIds: [' INC-C '], isRead: false },
  ]
  const result = notificationList(items)
  assert.deepEqual(result.items, [items[2]])
  assert.equal(result.hiddenCount, 2)
  assert.equal(result.unreadCount, 1)
})
test('全部消息被筛选掉时可见总数与未读数均为零', () => {
  const result = notificationList([{ type: 'COLLECTION_ALERT', isRead: false }])
  assert.deepEqual(result.items, [])
  assert.equal(result.unreadCount, 0)
  assert.equal(result.hiddenCount, 1)
  assert.deepEqual(notificationList([]), { items: [], unreadCount: 0, hiddenCount: 0 })
})
