import { createHash } from 'node:crypto'
import { injectJsonData, readBusinessTemplate } from '../business-html.mjs'

const templateRelative = '.agents/skills/security-inspection/assets/security-inspection.html'
function readTemplate() {
  return readBusinessTemplate(templateRelative)
}
function render(data, mode, template) {
  if (!data || !['routine', 'deep'].includes(data.kind) || typeof data.run_id !== 'string' || !data.run_id
    || !data.checks || typeof data.checks !== 'object' || Array.isArray(data.checks)) throw new Error('缺少本Run完整巡检数据')
  const placeholder = '__SECURITY_INSPECTION_DATA__'
  if (template.split(placeholder).length !== 2) throw new Error('巡检固定模板数据入口无效')
  const json = JSON.stringify({ data, mode }).replace(/[<>&\u2028\u2029]/g, c => ({ '<': '\\u003c', '>': '\\u003e', '&': '\\u0026', '\u2028': '\\u2028', '\u2029': '\\u2029' }[c]))
  if (Buffer.byteLength(json) > 24 * 1024 * 1024) throw new Error('巡检完整展示数据超过24MiB，未截断交付')
  return injectJsonData(template, placeholder, { data, mode })
}

export function renderInspectionDocument(data, { mode = 'chat' } = {}) {
  return render(data, mode, readTemplate())
}

/** First delivery only: both views use one business template snapshot and the same Run data. */
export function renderInspectionDelivery(data) {
  const template = readTemplate()
  const sha256 = value => createHash('sha256').update(value).digest('hex')
  const scripts = [...template.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/giu)]
    .filter(([, attrs]) => !/\btype=["']application\/json["']/iu.test(attrs))
  const head = /<head>/giu
  if (scripts.length !== 1 || /\bsrc\s*=/iu.test(scripts[0][1]) || !scripts[0][2] || scripts[0][2].includes('\r')
      || [...template.matchAll(head)].length !== 1) throw new Error('巡检模板不符合独立 HTML 交付合同')
  const script = scripts[0][2]
  const scriptCsp = createHash('sha256').update(script).digest('base64')
  const templateSha = sha256(template)
  const meta = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-${scriptCsp}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`
    + `<meta name="report-template-sha256" content="${templateSha}">`
  const preview = render(data, 'chat', template)
  return {
    preview,
    report: render(data, 'report', template).replace(head, opening => opening + meta),
    template: { path: templateRelative, sha256: templateSha, script_sha256: sha256(script) },
  }
}
