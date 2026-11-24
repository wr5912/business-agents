import { publicErrorText } from './report-document.mjs'

/** 校验巡检只读操作的 MCP 封装与业务回执。 */
export function decodeInspectionReceipt(value) {
  if (value?.isError) {
    const content = value.content ?? value.contents
    const detail = Array.isArray(content)
      ? content.filter(item => typeof item?.text === 'string').map(item => item.text).join('\n')
      : value.error ?? value.message
    const message = publicErrorText(detail, 'MCP 工具返回错误，但没有提供错误详情')
    throw new Error(`上游 MCP 工具执行失败：${message}`)
  }
  if (value?.structuredContent) value = value.structuredContent
  else if (Array.isArray(value?.content) || Array.isArray(value?.contents)) {
    const text = (value.content ?? value.contents).filter(item => typeof item.text === 'string').map(item => item.text).join('\n')
    try { value = JSON.parse(text) } catch { throw new Error('上游返回了文本，但无法解析为结构化数据；请核对工具回执格式') }
  }
  if (!value || typeof value !== 'object' || value.code !== undefined && ![0, 200].includes(value.code)) throw new Error(`上游业务响应未通过：业务码=${value?.code ?? 'invalid-response'}；上游HTTP状态未提供`)
  return value
}
