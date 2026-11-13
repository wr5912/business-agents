import { TOOL_ROUTES } from './security-operations-guard.mjs'

export const name = 'security-operations-child-guard'
export const inject = ['tools', 'mcpSessionManager']

const faultCapabilities = TOOL_ROUTES.faultAnalysis.map(name => name.slice('mcp__sec-ops__'.length))
const roles = new Set(['fault', 'threat', 'response'])

function allowedTools(ctx, role) {
  if (role === 'response') return new Set()
  if (role === 'threat') return new Set(TOOL_ROUTES.threatAnalysis)
  const names = new Set(TOOL_ROUTES.resources)
  for (const rawName of faultCapabilities) {
    const actual = ctx.mcpSessionManager.resolveTool('sec-ops', rawName)
    if (typeof actual === 'string' && actual) names.add(actual)
  }
  return names
}

function sessionIdOf(value) {
  const session = value?.agent?.session ?? value?.session
  const id = session?.id ?? session?.session_id ?? value?.session_id ?? value?.sessionId
  return typeof id === 'string' && id.length > 0 ? id : undefined
}

function eventTypeOf(value) {
  const type = value?.type ?? value?.event?.type ?? value?.data?.type
  return typeof type === 'string' ? type : undefined
}

export function apply(ctx, config) {
  if (ctx.get?.('businessRuntime')?.requiresAuthentication?.() === false) return
  if (!roles.has(config?.role)) throw new Error('invalid security-operations child role')
  const restricted = new WeakSet()
  const threatAnalysisSessions = new Set()
  ctx.on('agent/pre-step', async ({ agent }, next) => {
    if (!restricted.has(agent)) {
      const allow = [...allowedTools(ctx, config.role)].filter(name => ctx.tools.get(name, agent) !== undefined)
      try { agent.ctx.tools.restrict({ allow }) }
      catch (error) { ctx.logger?.warn?.(`child tool restriction unavailable role=${config.role}: ${error?.message ?? error}`) }
      restricted.add(agent)
    }
    return next()
  })
  ctx.on?.('session/event', (...args) => {
    const event = args.find(value => eventTypeOf(value) !== undefined)
    if (!['turn/end', 'session/dispose'].includes(eventTypeOf(event) ?? '')) return
    const sessionId = args.map(sessionIdOf).find(Boolean)
      ?? args.flatMap(value => [value?.id, value?.session_id, value?.session?.id]).find(value => typeof value === 'string' && value.length > 0)
    if (sessionId) threatAnalysisSessions.delete(sessionId)
  })
  ctx.tools.guard(exec => {
    if (!allowedTools(ctx, config.role).has(exec.name)) return `当前 ${config.role} 子 Agent 未授权此工具`
    if (config.role !== 'threat' || exec.name !== 'analyze_threat_incident') return undefined
    const sessionId = sessionIdOf(exec)
    if (!sessionId) return 'threat_analysis_session_required: 威胁研判必须绑定 Session'
    if (threatAnalysisSessions.has(sessionId)) return 'threat_analysis_once_per_session: 当前 threat 子 Agent 同一 Session 只允许一次研判调用'
    threatAnalysisSessions.add(sessionId)
    return undefined
  })
}
