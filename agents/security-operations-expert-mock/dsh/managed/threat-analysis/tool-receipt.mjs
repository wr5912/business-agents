export function isThreatToolCatalogFile(name) {
  return /^\.current-ai_soc_.*-tools\.local\.json$/.test(name)
}

/** 固定目录保留 items 列表和早期按键存储的两种格式。 */
export function* threatCatalogToolNames(document) {
  const entries = document.items ?? Object.values(document)
  for (const tool of entries) yield tool.name
}

function decodedTool(value, publicErrorText) {
  if (Array.isArray(value?.content)) {
    const text = value.content.find(item => item.type === 'text')?.text
    if (value?.isError || value?.error) return {
      code: 502, data: null,
      message: `MCP 工具返回错误：${publicErrorText(text ?? value.error ?? value.message, '未提供错误详情')}`,
    }
    if (typeof text !== 'string') return { code: 502, data: null, message: 'MCP 工具未返回可解析的文本回执' }
    try { return JSON.parse(text) } catch { return { code: 502, data: null, message: 'MCP 工具返回了文本，但无法解析为结构化回执' } }
  }
  if (value?.isError || value?.error) return {
    code: 502, data: null,
    message: `MCP 工具返回错误：${publicErrorText(value.error ?? value.message, '未提供错误详情')}`,
  }
  return value
}

/** 为固定研判算法装配工具回执。 */
export function threatToolEnvelope(value, publicErrorText) {
  if (typeof value?.status === 'string' && value.result !== undefined) return value
  const body = decodedTool(value, publicErrorText)
  if (typeof body?.status === 'string' && body.result !== undefined) return body
  if (body && typeof body === 'object' && 'code' in body) return {
    status: Number(body.code) === 200 ? 'success' : 'error', status_code: Number(body.code),
    result: { ...body, code: Number(body.code) },
  }
  return { status: 'success', status_code: 200, result: { code: 200, data: body } }
}
