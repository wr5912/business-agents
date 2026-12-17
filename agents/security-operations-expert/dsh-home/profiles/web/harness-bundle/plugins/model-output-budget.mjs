// Record numeric usage and identities without recording generated content.
export const name = 'model-output-budget'
const threatMaxTokens = 32768

function position(events) {
  let module = null, previousModule = null, operation = null, context_window = null
  for (const event of events) {
    if (event.type === 'turn/start') { previousModule = module ?? previousModule; module = null; operation = null }
    if (event.type === 'request/context') context_window = event.data?.contextWindow ?? context_window
    if (event.type !== 'tool/call') continue
    const tool = event.data?.name ?? ''
    let args
    try { args = JSON.parse(event.data.arguments ?? '{}') ?? {} } catch { args = {} }
    if (tool === 'skill' && ['security-inspection', 'fault-analysis', 'asset-onboarding', 'threat-analysis'].includes(args.name)) {
      module = args.name; operation = 'skill'
    } else if (tool === 'asset_onboarding') {
      module = 'asset-onboarding'; operation = ['status', 'inventory', 'inventory_lookup', 'inventory_evidence', 'attachments', 'read_excel', 'read_files', 'read_markdown', 'discover', 'resume', 'query', 'compound_review', 'preview', 'ui_event', 'commit', 'receipt', 'cancel'].includes(args.action) ? args.action : null
    } else if (tool.startsWith('mcp__inspection-compositions__') || tool === 'inspect_device_status') {
      module = 'security-inspection'; operation = tool.split('__').at(-1)
    } else if (tool.startsWith('mcp__troubleshooting-compositions__')) {
      module = 'fault-analysis'; operation = tool.split('__').at(-1)
    } else if (tool.startsWith('mcp__threat-compositions__')) {
      module = 'threat-analysis'; operation = tool.split('__').at(-1)
    } else if (tool === 'export_security_report' && ['inspection', 'fault'].includes(args.kind)) {
      module = args.kind === 'inspection' ? 'security-inspection' : 'fault-analysis'; operation = 'export_security_report'
    }
  }
  return { module, previousModule, operation: typeof operation === 'string' ? operation.slice(0, 80) : null, context_window }
}

export function apply(ctx) {
  const active = new Map()
  ctx.on('agent/request', async ({ agent, turn, step, signal }, next) => {
    const config = await next()
    const current = { agent, turn, step, signal }
    const previous = active.get(agent.id)?.budget
    active.set(agent.id, current)
    let isThreat = false
    try {
      const { module, previousModule } = position(agent.session.snapshotEvents())
      isThreat = (module ?? previousModule) === 'threat-analysis'
    } catch { /* Session can be disposed before the request. */ }
    const usesQwen = config.provider === 'local-qwen' && config.model === 'Qwen3.8-27B'
    // DSH persists explicit request controls in its header, so restore the previous value when leaving this route.
    if (previous && config.maxTokens === threatMaxTokens) {
      if (isThreat && usesQwen) {
        current.budget = previous
        return config
      }
      const restored = { ...config, maxTokens: previous.maxTokens }
      if (restored.maxTokens === undefined) delete restored.maxTokens
      return restored
    }
    if (isThreat && usesQwen && (config.maxTokens ?? Infinity) > threatMaxTokens) {
      current.budget = { maxTokens: config.maxTokens }
      return { ...config, maxTokens: threatMaxTokens }
    }
    return config
  })
  ctx.on('agent/disposed', ({ agent }) => active.delete(agent.id))
  ctx.on('llm/stream', (request, next) => {
    const current = active.get(request.sessionId)
    if (!current || current.signal !== request.signal) return next()
    let context = { module: null, operation: null, context_window: null }
    try { context = position(current.agent.session.snapshotEvents()) } catch { /* Observation is optional. */ }
    return (async function* () {
      const started = performance.now()
      let usage = null, finish_reason = 'consumer-closed'
      let first_delta_ms = null, text_bytes = 0, reasoning_bytes = 0
      const delta_counts = { reasoning: 0, text: 0, tool_call: 0 }
      try {
        for await (const chunk of next()) {
          if (chunk.type === 'text-delta' || chunk.type === 'reasoning-delta' || chunk.type === 'tool-call-delta') {
            first_delta_ms ??= Math.round(performance.now() - started)
            if (chunk.type === 'tool-call-delta') delta_counts.tool_call++
            else if (chunk.type === 'text-delta') {
              delta_counts.text++
              text_bytes += Buffer.byteLength(chunk.text ?? '')
            } else {
              delta_counts.reasoning++
              reasoning_bytes += Buffer.byteLength(chunk.text ?? '')
            }
          }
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
            usage, finish_reason, first_delta_ms, delta_counts, text_bytes, reasoning_bytes,
            duration_ms: Math.round(performance.now() - started) }))
        } catch { /* Diagnostic delivery cannot interrupt the business stream. */ }
      }
    })()
  })
}
