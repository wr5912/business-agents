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

export function apply(ctx, config) {
  if (ctx.get?.('businessRuntime')?.requiresAuthentication?.() === false) return
  if (!roles.has(config?.role)) throw new Error('invalid security-operations child role')
  const restricted = new WeakSet()
  const analyzed = new Set()
  ctx.on('session/event', (session, event) => {
    if (event.type === 'turn/end' || event.type === 'session/dispose') analyzed.delete(session.id)
  })
  ctx.on('agent/pre-step', async ({ agent }, next) => {
    if (!restricted.has(agent)) {
      const allow = [...allowedTools(ctx, config.role)].filter(name => ctx.tools.get(name, agent) !== undefined)
      try { agent.ctx.tools.restrict({ allow }) }
      catch (error) { ctx.logger?.warn?.(`child tool restriction unavailable role=${config.role}: ${error?.message ?? error}`) }
      restricted.add(agent)
    }
    return next()
  })
  ctx.tools.guard(exec => {
    if (!allowedTools(ctx, config.role).has(exec.name)) return `当前 ${config.role} 子 Agent 未授权此工具`
    if (config.role !== 'threat' || exec.name !== 'analyze_threat_incident') return
    const id = exec.agent?.session?.id
    if (!id) return '研判调用缺少 Session'
    if (analyzed.has(id)) return '同一轮只允许一次研判调用'
    analyzed.add(id)
  })
}
