import { injectJsonData, readBusinessTemplate } from '../business-html.mjs'

const templateRelative = '.agents/skills/security-inspection/assets/security-inspection.html'
function readTemplate() {
  return readBusinessTemplate(templateRelative)
}
export function renderInspectionDocument(data, { mode = 'chat' } = {}) {
  if (!data || !['routine', 'deep'].includes(data.kind) || typeof data.run_id !== 'string' || !data.run_id
    || !data.checks || typeof data.checks !== 'object' || Array.isArray(data.checks)) throw new Error('缺少本Run完整巡检数据')
  const template = readTemplate()
  const placeholder = '__SECURITY_INSPECTION_DATA__'
  if (template.split(placeholder).length !== 2) throw new Error('巡检固定模板数据入口无效')
  const json = JSON.stringify({ data, mode }).replace(/[<>&\u2028\u2029]/g, c => ({ '<': '\\u003c', '>': '\\u003e', '&': '\\u0026', '\u2028': '\\u2028', '\u2029': '\\u2029' }[c]))
  if (Buffer.byteLength(json) > 24 * 1024 * 1024) throw new Error('巡检完整展示数据超过24MiB，未截断交付')
  return injectJsonData(template, placeholder, { data, mode })
}

/** Only new composition artifacts use this layout; never rewrite a saved Run. */
export function renderNewInspectionArtifact(artifacts) {
  const details = artifacts.filter(item => item.id === 'details')
  if (details.length !== 1 || typeof details[0].body !== 'string') return null
  let data
  try { data = JSON.parse(details[0].body) } catch { return null }
  if (!['routine', 'deep'].includes(data?.kind)) return null
  return renderInspectionDocument(data, { mode: 'report' })
}
