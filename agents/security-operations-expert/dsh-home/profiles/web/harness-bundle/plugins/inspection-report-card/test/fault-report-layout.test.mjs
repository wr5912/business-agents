import test from 'node:test'
import assert from 'node:assert/strict'
import { buildConclusion } from 'dsh-inspection-report-card/report-advice'
import { renderFaultReport as renderTroubleshootingReport } from 'dsh-inspection-report-card/fault-report-v1'

test('业务访问报告将固定附录安全嵌入原交互和打印文档', () => {
  const report = { kind: 'business-access', run_id: 'fixture-fault-appendix', items: [] }
  const html = renderTroubleshootingReport(report)
  const withAppendix = renderTroubleshootingReport(report, { message: '<待复核> & 已保存' })
  const expected = '<section><h2>本Run逐次事实、候选与下一检查记录</h2><pre>{\n  &quot;message&quot;: &quot;&lt;待复核&gt; &amp; 已保存&quot;\n}</pre></section>'
  assert.equal(withAppendix, html.replace('</body>', `${expected}</body>`))
})

const unknownReport = {
  kind: 'business-access', run_id: 'run-report-first-screen', status: 'incomplete', conclusion: 'inconclusive',
  scope: { source: { ip: '192.0.2.10' }, target: { ip: '192.0.2.20' }, protocol: 'tcp', port: 80 },
}

test('HTML 首屏七项可用；根因未知时显示“根因尚未确认”并分区旁路', () => {
  const report = { ...unknownReport, unified_conclusion: buildConclusion(unknownReport), generated_at: new Date(0).toISOString() }
  const html = renderTroubleshootingReport(report)
  for (const label of ['首屏结论', '当前状态', '影响等级', '故障概况', '影响范围', '当前根因判断', '首要建议', '升级条件']) assert.ok(html.includes(label), label)
  assert.ok(html.includes('根因尚未确认'))
  assert.ok(html.includes('CORROBORATION') && html.includes('PLATFORM_ONLY'))
  assert.ok(html.includes('分层核对') && html.includes('部分失败与未覆盖'))
  assert.ok(html.includes('192.0.2.20'))
})
