import { buildInspectionCard, EXECUTION_BOUNDARY } from './model.mjs'
import { buildAdvice } from './advice.mjs'
import { createHash } from 'node:crypto'
import { renderInspectionDocument } from './template.mjs'
import { displayBusinessTime } from '../business-html.mjs'

const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
const plain = value => displayBusinessTime(value).replace(/按\s*A[1-4]\s*[：:]?\s*/g,'').replace(/\bA[1-4][：:]\s*/g,'')

/** 小体积只读聊天视图；设备逐行数据留在同 Run 明细和原 HTML。 */
export function renderInspectionChat(result) {
  if (['routine', 'deep'].includes(result?.kind)) return renderInspectionDocument(result)
  const model = buildInspectionCard(result), counts = model.counts
  const baseline = result.checks?.baseline?.items?.filter(item => item.status === 'abnormal') ?? []
  const baselineAdvice = baseline.length ? buildAdvice('baseline',baseline[0]) : {}
  const available = [...model.groups,{key:'baseline_abnormal',title:'基线不达标',count:baseline.length,...baselineAdvice}]
  const groups = ['real_gap','offline','baseline_abnormal','vulnerabilities','interconnect','no_template','no_data','soc_unknown']
    .map(key => available.find(g => g.key === key)).filter(g => g?.count > 0).slice(0,3)
  const vulnerability = result.checks?.vulnerabilities
  const emptyVulnerabilities = vulnerability?.complete === true && vulnerability.items?.length > 0
    && vulnerability.items.every(item => item.status === 'normal') && counts.vulnerabilities === 0
  const vulnerabilityText = !['deep','vulnerabilities'].includes(result.kind) ? '本次未包含漏洞检查'
    : emptyVulnerabilities ? '已有漏洞记录完整读取：没有漏洞（仅读已有 SOC 记录）'
    : `已有漏洞观测 ${counts.vulnerabilities} 条；读取失败或未知项保留在明细`
  const state = result.execution_status === 'completed' ? '执行已完成' : '执行状态待核实'
  const business = result.complete === false ? '检查不完整' : '检查结果已完整取得'
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{margin:0;color:var(--dsw-alias-text-primary,#253345);background:var(--dsw-alias-bg-primary,#fff);font:14px/1.65 system-ui,sans-serif}main{padding:14px 16px}h2{font-size:17px;margin:0 0 8px}h3{font-size:14px;margin:12px 0 5px}p{margin:6px 0;overflow-wrap:anywhere}.state{font-weight:600}.muted{color:var(--dsw-alias-text-secondary,#536477)}details{border-top:1px solid #dce3ec;margin-top:9px;padding-top:8px}summary{cursor:pointer;font-weight:600;min-height:24px}code{overflow-wrap:anywhere}ul{margin:6px 0;padding-left:20px}</style></head><body><main data-run-id="${escape(model.runId)}">
<h2>巡检概览（30 秒速读）</h2><p class="state">${state} · ${business} · ${counts.scopeCount ?? counts.devices} 台设备 · 真实执行缺口 ${counts.realGapCount} 项</p>
<p>离线 ${counts.offline} 台；未采集状态 ${counts.socUnknown} 台；未绑定模板 ${counts.noTemplate} 台；未采集基线 ${counts.noData} 台；无适用规则 ${counts.noMatchRules} 条。</p><p>${vulnerabilityText}</p>
${groups.length ? '<h3>重点建议（尚未执行）</h3>'+groups.map(g=>`<p><strong>${escape(g.title)} ${g.count} 项：</strong>${escape(plain(g.advice))}</p>`).join('') : '<p>当前未取得需要处理的异常；完整结论及适用范围见报告。</p>'}
<details><summary>查看验证标准与证据缺口</summary>${groups.map(g=>`<p><strong>${escape(g.title)}：</strong>${escape(plain(g.verification))}</p>`).join('')}<p>${escape(EXECUTION_BOUNDARY)}</p></details>
<details><summary>查看范围与统计口径</summary><p>${result.scope?.requested?.all ? '全部纳管资产' : '本次冻结筛选范围'}，${counts.scopeCount ?? counts.devices} 台；冻结时间 ${escape(displayBusinessTime(result.scope?.frozen_at) || '未提供')}。</p><p>未绑定模板、未采集和完整无适用检查对是已取得的状态，不计正常或通过，也不计真实执行缺口。实际读取失败、未执行、主体冲突或必需证据缺失才计缺口。</p></details>
<details><summary>查看报告来源</summary><p>运行：<code>${escape(model.runId)}</code></p><p>在当前对话继续查看设备、规则或证据明细；原 HTML 使用本条回答的原生文件入口预览或下载。打印位于原报告内，均沿用本次运行。</p></details>
</main></body></html>`
}

/** 仅用于新 Run 的 Artifact 生成阶段；不读写已保存报告，保留数据和打印内容。 */
export function polishInspectionHtml(input) {
  if (!input.includes('data-report-kind="inspection"') || input.includes('data-inspection-presentation="compact-v1"')) return input
  let html = input.replace('data-report-kind="inspection"','data-report-kind="inspection" data-inspection-presentation="compact-v1"')
  const section = html.match(/<section class="card"><h2>30 秒速读<\/h2>[\s\S]*?<\/section>/)?.[0]
  let source = ''
  if (section) {
    let compact = section.replace(/<dl class="grid two">[\s\S]*?<\/dl>/, value => { source += value; return '' })
    compact = compact.replace(/<p>执行完成不等于业务通过[\s\S]*?<\/p>/,value=>{source+=value;return ''})
    compact = compact.replace('未绑定模板、未采集、完整无适用不当作通过，也不计真实缺口；实际读取失败、未执行、主体冲突或必需证据缺失才计缺口。',()=>{source+='<p>未绑定模板、未采集、完整无适用不当作通过，也不计真实缺口；实际读取失败、未执行、主体冲突或必需证据缺失才计缺口。</p>';return ''})
    html = html.replace(section, compact)
  }
  const identity = html.indexOf('<details class="card" id="inspection-identity-details">')
  if (identity >= 0) {
    let first = html.slice(0,identity)
    first = first.replace(/按\s*A[1-4]\s*[：:]?\s*/g,'')
    first = first.replace(/<p class="note">仅列已取得的真实异常[\s\S]*?<\/p>/,value=>{source+=value;return '<p class="note">建议尚未执行；完整明细可按需展开。</p>'})
    html = first + html.slice(identity)
    if (source) html = html.replace(/(id="inspection-identity-details"><summary>[\s\S]*?<\/summary>)/,(_match,summary)=>`${summary}<section class="card"><h2>执行与统计口径</h2>${source}</section>`)
  }
  html = html.replace("const selected=visible.find(row=>row.classList.contains('selected'))||visible[0];","const selected=visible.find(row=>row.classList.contains('selected'));")
  html = html.replace("else all('[data-evidence-panel]').forEach(p=>p.hidden=true);","else {all('[data-evidence-panel]').forEach(p=>p.hidden=true);rows.forEach(r=>r.classList.remove('selected'));}\n const prompt=document.getElementById('inspection-evidence-prompt');if(prompt)prompt.hidden=!!selected;")
  html = html.replace("if(!panel)return;","if(!panel)return;\n const prompt=document.getElementById('inspection-evidence-prompt');if(prompt)prompt.hidden=true;")
  html = html.replace(/(<(?:section|article|div)\b[^>]*data-evidence-panel=)/,'<p id="inspection-evidence-prompt" class="muted">请选择一条记录查看对应证据。</p>$1')
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1]
  if (script) html = html.replace(/script-src 'sha256-[A-Za-z0-9+/=]+'/, `script-src 'sha256-${createHash('sha256').update(script).digest('base64')}'`)
  html = html.replace(/(<script id="report-print-payload"[^>]*>)([\s\S]*?)(<\/script>)/, (whole,start,encoded,end) => {
    const print = Buffer.from(encoded.trim(),'base64').toString('utf8'), ids = new Set()
    const unique = print.replace(/\s+id="([^"]+)"/g,(attribute,id)=>{
      if (ids.has(id)) return ''
      ids.add(id); return attribute
    })
    return unique === print ? whole : start+Buffer.from(unique).toString('base64')+end
  })
  return html
}
