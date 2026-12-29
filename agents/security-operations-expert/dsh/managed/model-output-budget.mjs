// Observe the native stream; model routing, retry and tool execution stay owned
// by DSH. Record only numeric usage and identities, never generated content.
export const name = 'model-output-budget'

function position(events) {
  let module = null, operation = null, context_window = null
  for (const event of events) {
    if (event.type === 'turn/start') { module = null; operation = null }
    if (event.type === 'request/context') context_window = event.data?.contextWindow ?? context_window
    if (event.type !== 'tool/call') continue
    const tool = event.data?.name ?? ''
    let args
    try { args = JSON.parse(event.data.arguments ?? '{}') ?? {} } catch { args = {} }
    if (tool === 'skill' && ['security-inspection', 'fault-analysis', 'asset-onboarding'].includes(args.name)) {
      module = args.name; operation = 'skill'
    } else if (tool === 'asset_onboarding') {
      module = 'asset-onboarding'; operation = ['status', 'inventory', 'inventory_lookup', 'inventory_evidence', 'attachments', 'read_excel', 'read_files', 'read_markdown', 'discover', 'resume', 'query', 'compound_review', 'preview', 'ui_event', 'commit', 'receipt', 'cancel'].includes(args.action) ? args.action : null
    } else if (tool.startsWith('mcp__inspection-compositions__') || tool === 'inspect_device_status') {
      module = 'security-inspection'; operation = tool.split('__').at(-1)
    } else if (tool.startsWith('mcp__troubleshooting-compositions__')) {
      module = 'fault-analysis'; operation = tool.split('__').at(-1)
    } else if (tool === 'export_security_report' && ['inspection', 'fault'].includes(args.kind)) {
      module = args.kind === 'inspection' ? 'security-inspection' : 'fault-analysis'; operation = 'export_security_report'
    }
  }
  return { module, operation: typeof operation === 'string' ? operation.slice(0, 80) : null, context_window }
}

export function apply(ctx) {
  const active = new Map()
  ctx.on('agent/request', async ({ agent, turn, step, signal }, next) => {
    const config = await next()
    active.set(agent.id, { agent, turn, step, signal })
    return config
  })
  ctx.on('agent/disposed', ({ agent }) => active.delete(agent.id))
  ctx.on('llm/stream', (request, next) => {
    const current = active.get(request.sessionId)
    if (!current || current.signal !== request.signal) return next()
    let context = { module: null, operation: null, context_window: null }
    try { context = position(current.agent.session.snapshotEvents()) } catch { /* Observation is optional. */ }
    return (async function* () {
      const started = Date.now()
      let usage = null, finish_reason = 'consumer-closed'
      try {
        for await (const chunk of next()) {
          if (chunk.type === 'usage') usage = Object.fromEntries(Object.entries(chunk.usage ?? {})
            .filter(([key, value]) => ['inputTokens', 'outputTokens', 'totalTokens', 'cacheReadTokens', 'cacheWriteTokens', 'reasoningTokens'].includes(key) && Number.isFinite(value)))
          if (chunk.type === 'finish') finish_reason = chunk.reason.kind
          yield chunk
        }
      } catch (error) {
        finish_reason = request.signal?.aborted ? 'aborted' : 'error'
        throw error
      } finally {
        try {
          ctx.logger?.info?.(JSON.stringify({ schema: 'model-output-budget/v1', session_id: request.sessionId,
            turn: current.turn, step: current.step, module: context.module, operation: context.operation,
            provider: request.provider ?? null, model: request.model ?? null,
            requested_max_tokens: request.maxTokens ?? null, context_window: context.context_window,
            usage, finish_reason, duration_ms: Date.now() - started }))
        } catch { /* Diagnostic delivery cannot interrupt the business stream. */ }
      }
    })()
  })
}
