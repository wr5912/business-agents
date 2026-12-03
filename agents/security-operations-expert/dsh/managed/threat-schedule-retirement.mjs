import { currentTurn, hasQueuedHuman, pilotConsent, pilotPrompt, scheduleAuthority, toolPayload } from './threat-schedule-pilot.mjs'

export const name = 'threat-schedule-retirement'

const OLD_PROVIDERS = new Set(['threat-analysis-automation', 'threat-analysis-delivery'])
const object = value => !!value && typeof value === 'object' && !Array.isArray(value)

export function threatPrompt(text) {
  if (typeof text !== 'string') return false
  try {
    const value = JSON.parse(text)
    if (object(value) && value.type === 'threat-analysis.pending') return true
  } catch { /* 普通日程提示是自然语言。 */ }
  return text.split(/[。！？;；\n]/u).some(part => {
    if (/prepare_threat_evidence|submit_threat_judgement/iu.test(part)) return true
    if (/^(?:\s*(?:请|仅|只)\s*)?\s*(?:提醒|通知|提示)(?:我|我们|值班员|分析员)/u.test(part)
      && !/(?:并|然后|之后|自动).{0,12}(?:研判|认领|回写|分析|处理)/u.test(part)) return false
    return /研判|(?:认领|自动(?:分析|处理)).{0,12}(?:事件|告警)/u.test(part)
  })
}
export function enablesSchedule(patch) {
  return Object.keys(patch ?? {}).some(field => field !== 'title' && (field !== 'active' || patch.active !== false))
}

export function apply(ctx) {
  const unavailable = { kind: 'deny', reason: '当前没有可验证定时身份的研判入口，不能创建、修改周期或恢复自动研判。' }
  const check = async (patch, signal, id) => {
    if (!enablesSchedule(patch)) return
    if (threatPrompt(patch.prompt)) return unavailable
    if (!id) return
    signal?.throwIfAborted()
    const schedule = ctx.get?.('schedule') ?? ctx.schedule
    let task
    try { task = await schedule.view({ id }) }
    catch { signal?.throwIfAborted(); return { kind: 'deny', reason: '未核实该日程，未提交修改。' } }
    signal?.throwIfAborted()
    if (!task || task.code) return { kind: 'deny', reason: '未找到该日程，未提交修改。' }
    if (threatPrompt(task.prompt)) return unavailable
    return { expectedUpdatedAt: task.updatedAt ?? null }
  }
  ctx.provide?.('scheduleMutationGuard', check)
  ctx.on('tools/pre-execute', async (exec, next) => {
    const { name, arguments: args } = exec
    if (name === 'schedule_create') return pilotConsent(exec) ? next() : await check(args, exec.signal) ?? next()
    if (name === 'schedule_edit' && args?.action === 'update' && typeof args.id === 'string') {
      const { action, id, expected_updated_at, expectedUpdatedAt, ...patch } = args
      const checked = await check(patch, exec.signal, id)
      if (checked?.kind === 'deny') return checked
      if (checked) {
        const expected = checked.expectedUpdatedAt
        if ([expected_updated_at, expectedUpdatedAt].some(value => value !== undefined && value !== expected))
          return { kind: 'deny', reason: '日程版本已经变化，请查询当前状态。' }
        exec.arguments = { ...patch, action, id, expectedUpdatedAt: expected }
      }
    }
    return next()
  })
  const registrations = new WeakMap()
  ctx.on('tools/execute', async (exec, next) => {
    if (exec.name !== 'schedule_create' || exec.arguments?.prompt !== pilotPrompt) return next()
    const turn = pilotConsent(exec), { signal, agent } = exec
    const denied = message => ({ isError: true, error: { message }, content: [{ type: 'text', text: message }] })
    if (!turn || !agent.session.id || registrations.get(agent.session) === turn.user.data.id) return denied(unavailable.reason)
    const sessionId = agent.session.id
    registrations.set(agent.session, turn.user.data.id)
    if (!await scheduleAuthority(ctx, sessionId, { kind: 'check' }, signal)
      || currentTurn(agent)?.user.data.id !== turn.user.data.id || hasQueuedHuman(agent)) return denied(unavailable.reason)
    const reply = await next()
    const created = toolPayload(reply)
    if (!created?.id) return reply
    const schedule = ctx.get?.('schedule') ?? ctx.schedule
    const task = await schedule.view({ id: created.id })
    if (task?.status === 'active' && task.prompt === pilotPrompt && task.target?.kind === 'session' && task.target.sessionId === sessionId) {
      if (currentTurn(agent)?.user.data.id === turn.user.data.id && !hasQueuedHuman(agent)
        && await scheduleAuthority(ctx, sessionId, { kind: 'register', taskId: task.id, revision: task.updatedAt, nextAt: task.scheduledAt }, signal))
        return reply
      await schedule.edit({ id: task.id, action: 'update', patch: { active: false }, expectedUpdatedAt: task.updatedAt }, sessionId, signal)
    }
    return denied('日程未完成自动研判登记。请按原生任务标识核对状态。')
  })
  ctx.on('agent/created', ({ agent }) => {
    if (!OLD_PROVIDERS.has(agent.model?.current()?.provider)) return
    const native = route => route?.model && route.provider && !OLD_PROVIDERS.has(route.provider)
    const route = agent.session.snapshotEvents().findLast(event => event.type === 'request/header' && native(event.data?.header?.config))?.data.header.config
      ?? (native(agent.options) ? agent.options : undefined)
    if (route) agent.model.select(route)
  })
}
