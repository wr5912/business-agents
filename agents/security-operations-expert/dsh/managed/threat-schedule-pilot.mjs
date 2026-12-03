import { setTimeout as delay } from 'node:timers/promises'

export const pilotPrompt = '{"type":"threat-analysis.pending","version":2,"batchSize":1}'
export const pendingTool = 'mcp__threat-analysis-runtime__get_correlate_incident'

export function currentTurn(agent) {
  const events = agent?.session?.snapshotEvents?.() ?? []
  const boundary = events.findLast(event => event.type === 'turn/start' || event.type === 'turn/end')
  const user = events.findLast(event => event.type === 'user/message')
  if (boundary?.type === 'turn/start' && typeof user?.data?.id === 'string' && user.seq > boundary.seq)
    return { events, boundary, user }
}

export function hasQueuedHuman(agent) {
  return [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(item => item?.source?.kind === 'user')
}

function messageText(user) {
  const parts = user?.data?.content
  return parts?.length === 1 && parts[0].type === 'text' ? parts[0].text : ''
}

export function pilotConsent({ agent, parent, arguments: args }) {
  const turn = currentTurn(agent)
  if (!parent && (agent?.session?.header?.delegationDepth ?? 0) === 0 && turn?.user.data.source?.kind === 'user'
    && !hasQueuedHuman(agent) && args?.target === 'this_session' && args?.prompt === pilotPrompt
    && typeof args.rrule === 'string' && args.rrule && messageText(turn.user) === `开启自动研判\n${args.rrule}`) return turn
}

export function toolPayload(reply) {
  if (!reply || reply.isError || reply.error) return
  try {
    return reply.structuredContent ?? JSON.parse(reply.content?.filter(block => block.type === 'text').map(block => block.text).join(''))
  } catch { return }
}

export async function scheduleAuthority(ctx, sessionId, request, signal) {
  try { return await ctx.get?.('businessRuntime')?.scheduleAdmission?.(sessionId, request, signal) === true }
  catch { signal?.throwIfAborted(); return false }
}

export function scheduledOccurrence(user) {
  if (user?.data.source?.kind !== 'schedule') return
  const text = messageText(user)
  try {
    let occurrence
    if (text.startsWith('[SCHEDULE REMINDER BATCH]\n')) {
      const line = text.split('\n').at(-1)
      if (!line.startsWith('reminders_json: ')) return
      const payload = JSON.parse(line.slice('reminders_json: '.length))
      if (!Array.isArray(payload) || payload.length !== 1) return
      occurrence = payload[0]
    } else if (text.startsWith('[SCHEDULE REMINDER]\n')) {
      const lines = text.split('\n').slice(-3)
      if (!lines[0].startsWith('schedule_id_json: ') || !lines[1].startsWith('occurrence_at: ')
        || !lines[2].startsWith('reminder_prompt_json: ')) return
      occurrence = { schedule_id: JSON.parse(lines[0].slice('schedule_id_json: '.length)),
        occurrence_at: lines[1].slice('occurrence_at: '.length),
        reminder_prompt: JSON.parse(lines[2].slice('reminder_prompt_json: '.length)) }
    }
    if (occurrence?.reminder_prompt === pilotPrompt && /^schedule-[a-f0-9-]{36}$/.test(occurrence.schedule_id)
      && typeof occurrence.occurrence_at === 'string')
      return { taskId: occurrence.schedule_id, occurrenceAt: occurrence.occurrence_at, messageId: user.data.id }
  } catch { /* 未识别的提醒格式只保留原生通知行为。 */ }
}

export async function admitOccurrence(ctx, sessionId, occurrence, signal) {
  const { taskId, occurrenceAt, messageId } = occurrence
  const schedule = ctx.get?.('schedule') ?? ctx.schedule
  if (!schedule) return false
  for (let attempt = 0; attempt < 10; attempt++) {
    signal?.throwIfAborted()
    const task = await schedule.view({ id: taskId })
    if (!task || task.code || task.prompt !== pilotPrompt || task.target?.kind !== 'session' || task.target.sessionId !== sessionId) return false
    const receipt = task.lastDelivery
    if (receipt?.messageId === messageId) {
      if (receipt.targetSessionId !== sessionId || receipt.scheduledAt !== occurrenceAt) return false
      const nextAt = task.status === 'ended' && task.scheduledAt === occurrenceAt ? null
        : task.status === 'active' && task.scheduledAt > occurrenceAt ? task.scheduledAt : undefined
      if (nextAt === undefined) return false
      return scheduleAuthority(ctx, sessionId, { kind: 'admit', taskId, occurrenceAt, messageId,
        revision: task.updatedAt, deliveredAt: receipt.deliveredAt, nextAt }, signal)
    }
    await delay(50, undefined, { signal })
  }
  return false
}

export function pendingCandidates(reply) {
  const value = toolPayload(reply)
  if (Number(value?.code) !== 200 || value._truncated || value.data?._truncated) return []
  const data = value.data
  const rows = Array.isArray(data) ? data : data?.records ?? data?.items ?? data?.list ?? data?.content ?? data?.rows
  if (!Array.isArray(rows)) return []
  return rows.filter(row => /^INC-\d{8}-\d{6}$/.test(row?.incidentId)
    && (row.judgeStatus == null || row.judgeStatus === 'NONE')).map(row => row.incidentId)
}
