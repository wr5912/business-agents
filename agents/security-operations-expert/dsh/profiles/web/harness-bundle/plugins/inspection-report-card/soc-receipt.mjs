/** 读取 SOC 业务回执及兼容的 MCP 文本和结构化封装。 */
export function unpack(value) {
  const content = value?.contents ?? value?.content
  const nested = value?.structuredContent ?? (Array.isArray(content)
    ? JSON.parse(content.filter(item => item.type === 'text' || typeof item.text === 'string').map(item => item.text).join('\n'))
    : undefined)
  if (nested !== undefined) {
    const result = unpack(nested)
    if (value.isError || value.ok === false) throw new Error(String(result.msg ?? result.message ?? result.error ?? '上游调用失败'))
    return result
  }
  if (!value || typeof value !== 'object') throw new Error('上游返回格式无效')
  if (value.isError || value.ok === false || value.code !== undefined && ![0, 200, '0', '200'].includes(value.code)) {
    const details = [value.code, value.msg ?? value.message ?? value.error ?? '上游业务失败',
      value.traceId && `traceId=${value.traceId}`]
    throw new Error(details.filter(item => item !== undefined && item !== false).join(' '))
  }
  return value
}

export function data(value) { return value.data ?? value }
export function rows(value) {
  const result = value.rows ?? data(value)?.records ?? data(value)?.rows ?? data(value)?.list ?? data(value)
  if (!Array.isArray(result)) throw new Error('上游缺少列表，不能按空结果继续')
  return result
}
