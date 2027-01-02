import { buildFaultDocument } from './advice.mjs'
import { escapeHtml, renderDocument, reportFormatting, safeProjection } from './report-document.mjs'

export function renderFaultReport(result, businessAccessReasoning) {
  const html = renderDocument(buildFaultDocument(safeProjection(result), reportFormatting))
  if (businessAccessReasoning === undefined) return html
  const appendix = escapeHtml(JSON.stringify(businessAccessReasoning, null, 2))
  return html.replace('</body>', `<section><h2>本Run逐次事实、候选与下一检查记录</h2><pre>${appendix}</pre></section></body>`)
}
