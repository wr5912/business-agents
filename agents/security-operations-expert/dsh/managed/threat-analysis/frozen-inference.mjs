// 仅传递已冻结的两条消息；业务输入、校验与回写由调用方负责。
export async function inferFrozen(ctx, route, payload, signal) {
  if (payload.messages?.length !== 2 || payload.messages[0].role !== 'system' || payload.messages[1].role !== 'user') {
    throw new Error('invalid frozen model input')
  }
  const prepared = await ctx.llm.prepareCall({
    provider: route.provider, model: route.model,
    ...(route.reasoningEffort === undefined ? {} : { reasoningEffort: route.reasoningEffort }),
    temperature: payload.temperature,
  }, signal)
  let content = ''
  let finished = false
  for await (const chunk of prepared.stream({
    ...prepared.config, signal,
    system: payload.messages[0].content,
    messages: [{ role: 'user', content: [{ type: 'text', text: payload.messages[1].content }] }],
  })) {
    if (chunk.type === 'text-delta') content += chunk.text
    if (chunk.type === 'finish') {
      if (chunk.reason.kind !== 'stop') throw new Error('incomplete threat-analysis model response')
      finished = true
    }
  }
  if (!finished || !content.trim()) throw new Error('empty threat-analysis model response')
  return { model: prepared.config.model, choices: [{ message: { content } }] }
}
