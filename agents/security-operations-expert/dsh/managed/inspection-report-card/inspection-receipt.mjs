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

/** 保留可向巡检调用者展示的资产身份和失败回执。 */
export function inspectionRequestErrorText(connection, operation, args, error) {
  const asset = Number.isSafeInteger(args.assetId) ? ` assetId=${args.assetId}` : ''
  const type = typeof error.cause?.name === 'string' && error.cause.name !== 'Error' ? `；底层类型=${publicErrorText(error.cause.name)}` : ''
  const code = typeof error.cause?.code === 'string' ? `；cause=${publicErrorText(error.cause.code)}` : ''
  const status = Number.isInteger(error.status) ? `；MCP调度状态=${error.status}` : ''
  const message = publicErrorText(error.message, '运行时未提供错误详情，请查看平台日志')
  const receipt = error.receipt ? publicErrorText(error.receipt.error, '') : ''
  const receiptText = receipt && receipt !== message ? `；调度回执错误=${receipt}` : ''
  return `${connection}/${operation}${asset}：${message}${type}${code}${status}${receiptText}`
}
