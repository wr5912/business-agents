export const name = 'threat-schedule-retirement'

const OLD_PROVIDERS = new Set(['threat-analysis-automation', 'threat-analysis-delivery'])
const object = value => !!value && typeof value === 'object' && !Array.isArray(value)

function threatPrompt(text) {
  if (typeof text !== 'string' || text.length > 1024) return false
  try {
    const value = JSON.parse(text)
    return object(value) && Object.keys(value).length === 3 && value.type === 'threat-analysis.pending'
      && value.version === 1 && value.batchSize === 1
  } catch { return false }
}

export function apply(ctx) {
  const unavailable = { kind: 'deny', reason: '当前没有可验证定时身份的研判入口，不能创建、修改周期或恢复自动研判。' }
  ctx.on('tools/pre-execute', async (exec, next) => {
    const { name, arguments: args } = exec
    if (name !== 'schedule_create' && name !== 'schedule_edit') return next()
    if (threatPrompt(args?.prompt)) return unavailable
    // 暂停、删除及只改标题不会接通执行入口；其他任务仍由原生日程工具办理。
    if (name !== 'schedule_edit' || args?.action !== 'update' || typeof args.id !== 'string'
      || (args.active !== true && ['prompt', 'rrule', 'target'].every(field => args[field] === undefined))) return next()
    exec.signal.throwIfAborted()
    const schedule = ctx.get?.('schedule') ?? ctx.schedule
    let task
    try { task = await schedule.view({ id: args.id }) }
    catch { exec.signal.throwIfAborted(); return { kind: 'deny', reason: '未核实该日程，未提交修改。' } }
    exec.signal.throwIfAborted()
    return threatPrompt(task?.prompt) ? unavailable : next()
  })
  ctx.on('agent/created', ({ agent }) => {
    if (!OLD_PROVIDERS.has(agent.model?.current()?.provider)) return
    const native = route => route?.model && route.provider && !OLD_PROVIDERS.has(route.provider)
    const route = agent.session.snapshotEvents().findLast(event => event.type === 'request/header' && native(event.data?.header?.config))?.data.header.config
      ?? (native(agent.options) ? agent.options : undefined)
    if (route) agent.model.select(route)
  })
}
