import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { mergeAccessChecks } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-field-verification.mjs'
import { createFaultReportArtifacts, describeFaultReportTemplate, FAULT_REPORT_TEMPLATE_PATH } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-report-artifacts.mjs'

const path = 'agents/security-operations-expert/dsh-home/skills/fault-analysis/assets/fault-diagnosis.html'
const template = await readFile(new URL('../dsh-home/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')
const hash = data => createHash('sha256').update(data).digest('hex')
const templateSource = {
  path,
  commit: 'eba2bb38701a606525e7e45cd8f51e64b33095fe',
  sha256: hash(template),
  rendererSha256: hash(template.match(/<script data-fault-renderer>([\s\S]*?)<\/script>/u)[1]),
}
const runId = 'run-fault-report-fixture'
const fixture = kind => ({
  kind, run_id: runId, generated_at: '2026-11-26T00:00:00.000Z', status: 'incomplete',
  items: [
    { id: 'observation-1', run_id: runId, check: 'soc-state', status: 'unknown',
      raw_receipt_refs: [{ run_id: runId, receipt_id: 'receipt-1' }] },
    { id: 'other-observation', run_id: 'run-unrelated', title: '其他运行的观察' },
  ],
  raw_receipts: [
    { id: 'receipt-1', raw: { status: 'observed', token: 'fixture-sensitive-token', note: '</script><img src=x>' } },
    { id: 'unrelated-receipt', raw: { note: '未引用回执标记' } },
  ],
})

function presentation(html) {
  const data = html.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)
  assert.ok(data, '固定模板应携带原 Run 的呈现数据')
  return JSON.parse(data[1])
}

test('live findings are shared by the chat and printable report of the same run', () => {
  const render = createFaultReportArtifacts(template, templateSource)
  const window = { from: '2026-11-26T00:52:00Z', to: '2026-11-26T01:02:00Z' }
  const [report, , chat] = render({ ...fixture('business-access'), scope: { time: { query_window: null, initial_log_window: window } } })
  const observations = [{ check: 'target-reachability', tool: 'instance-icmp', reason: 'SOC 未取得该端状态',
    observation: { outcome: 'reply', target: '192.0.2.21', observedAt: '2026-11-26T01:02:00Z', observer: { address: '192.0.2.2' } } }]
  const merged = mergeAccessChecks(report.body, { html: chat.body }, runId, observations)
  assert.deepEqual(presentation(merged.html).report.field_checks, observations)
  assert.deepEqual(presentation(merged.chat.html).report.field_checks, observations)
  for (const html of [merged.html, merged.chat.html]) {
    assert.deepEqual(presentation(html).report.scope.time, { query_window: null, initial_log_window: window })
  }
  assert.equal(merged.sha256, hash(merged.html))
  assert.throws(() => mergeAccessChecks(report.body, { html: chat.body }, 'another-run', observations), /不一致/u)
})

test('设备离线报告只接收同次同地址且有观测时间的 ICMP 证据', () => {
  const kind = 'device-offline'
  const ip = '192.0.2.21'
  const render = createFaultReportArtifacts(template, templateSource)
  const [report, , chat] = render({ ...fixture(kind), input: { asset: { ip } }, scope: { asset: { ip, assetId: 12 } } })
  const row = { check: 'device-reachability', tool: 'instance-icmp', reason: 'SOC 记录设备离线',
    observation: { outcome: 'no_reply', target: ip, observedAt: '2026-12-01T12:30:00+08:00',
      observer: { nodeIp: '192.0.2.3' } } }
  const merge = observations => mergeAccessChecks(report.body, { html: chat.body }, runId, observations, { kind })
  const merged = merge([row])
  for (const html of [merged.html, merged.chat.html]) {
    assert.deepEqual(presentation(html).report.field_checks, [row])
    assert.equal(presentation(html).report.endpoint_outcome, undefined)
  }
  for (const change of [{ target: '192.0.2.22' }, { observedAt: '某个时刻' }, { outcome: 'offline' }]) {
    assert.throws(() => merge([{ ...row, observation: { ...row.observation, ...change } }]), /不一致/u)
  }
})

test('发布接线可从同一业务快照取得两个排故组合的规范模板来源', () => {
  const described = describeFaultReportTemplate(template, templateSource.commit)
  assert.equal(FAULT_REPORT_TEMPLATE_PATH, path)
  assert.deepEqual(described, { source: 'business:security-operations-expert', ...templateSource })
  assert.throws(() => describeFaultReportTemplate(template, 'main'), /业务提交/u)
  assert.throws(() => describeFaultReportTemplate('<html></html>', templateSource.commit), /模板/u)

  const render = createFaultReportArtifacts(template, described)
  for (const kind of ['business-access', 'device-offline']) {
    const [report, details, chat] = render(fixture(kind))
    assert.match(report.body, /<html data-fault-view="report"/u)
    assert.doesNotMatch(chat.body, /<html data-fault-view/u)
    assert.match(report.body, /<meta name="fault-report-layout" content="2026-12-01">/u)
    assert.match(chat.body, /<meta name="fault-report-layout" content="2026-12-01">/u)
    assert.deepEqual(JSON.parse(details.body).report_template, described)
    for (const html of [report.body, chat.body]) {
      assert.ok(html.includes(`name="report-template-source" content="${described.source}@${described.commit}"`))
      assert.ok(html.includes(`name="report-template-sha256" content="${described.sha256}"`))
    }
  }
})

test('业务渲染器为两种排故生成同一模板的审计 HTML、明细和聊天 HTML', () => {
  const render = createFaultReportArtifacts(template, templateSource)
  for (const kind of ['business-access', 'device-offline']) {
    const result = fixture(kind)
    const [report, details, chat] = render(result)
    assert.deepEqual([report, details, chat].map(({ id, filename, contentType }) => ({ id, filename, contentType })), [
      { id: 'report', filename: `${kind}-report.html`, contentType: 'text/html; charset=utf-8' },
      { id: 'details', filename: `${kind}-details.json`, contentType: 'application/json' },
      { id: 'chat', filename: `${kind}-report-chat.html`, contentType: 'text/html; charset=utf-8' },
    ])
    assert.deepEqual(JSON.parse(details.body), { ...result, report_template: templateSource })
    assert.deepEqual(presentation(report.body), presentation(chat.body))
    assert.match(report.body, /Content-Security-Policy/u)
    for (const html of [report.body, chat.body]) {
      assert.ok(html.includes(`name="report-template-sha256" content="${templateSource.sha256}"`))
    }
    for (const html of [report.body, chat.body]) {
      assert.equal(presentation(html).report.run_id, runId)
      assert.deepEqual(presentation(html).report.items.map(item => item.id), ['observation-1'])
      assert.deepEqual(presentation(html).receipts.map(receipt => receipt.id), ['receipt-1'])
      assert.doesNotMatch(html, /fixture-sensitive-token|其他运行的观察|未引用回执标记|<img src=x>/u)
      for (const marker of ['data-fault-renderer', 'data-fault-runtime']) {
        const pattern = new RegExp('<script ' + marker + '>([\\s\\S]*?)<\\/script>', 'u')
        assert.equal(html.match(pattern)[1], template.match(pattern)[1])
      }
    }
  }
})

test('业务渲染拒绝模板摘要不符和未知排故类型', () => {
  assert.throws(() => createFaultReportArtifacts(template + '\n', templateSource), /模板.*摘要/u)
  const render = createFaultReportArtifacts(template, templateSource)
  assert.throws(() => render(fixture('unrelated')), /未知排故报告类型/u)
})

test('聊天只摘录长回执，原始报告保留全文和相同的诊断结论', () => {
  const render = createFaultReportArtifacts(template, templateSource)
  const result = fixture('business-access')
  result.raw_receipts[0].raw.note = '回执记录'.repeat(30_000)
  result.raw_receipts[0].operation = 'get_soc_asset_by_asset_id'
  result.raw_receipts[0].started_at = '2026-11-26T01:02:00Z'
  result.unified_conclusion = { incidentSummary: '已取得部分证据，原因待核查' }
  const [report, , chat] = render(result)
  const reportModel = presentation(report.body)
  const chatModel = presentation(chat.body)
  assert.equal(reportModel.receipts[0].content.note, result.raw_receipts[0].raw.note)
  assert.equal(chatModel.receipts[0].truncated, true)
  assert.equal(chatModel.report.unified_conclusion.incidentSummary, result.unified_conclusion.incidentSummary)
  assert.deepEqual(chatModel.report, reportModel.report)
  assert.ok(Buffer.byteLength(chat.body) <= 256 * 1024)

  const rawReceipt = { note: '同期拒绝日志'.repeat(30_000) }
  const review = { origin: 'original', state: 'confirmed',
    event: { observer: '192.0.2.10', rule: 'rule-2' }, rawReceipt }
  const delivered = mergeAccessChecks(report.body, { html: chat.body }, runId, [], { review })
  assert.equal(presentation(delivered.chat.html).receipts[0].operation, 'get_soc_asset_by_asset_id')
  assert.equal(presentation(delivered.chat.html).receipts[0].startedAt, '2026-11-26T01:02:00Z')
  const { receipt: reportReceipt, ...reportReview } = presentation(delivered.html).report.live_review
  const { receipt: chatReceipt, ...chatReview } = presentation(delivered.chat.html).report.live_review
  assert.deepEqual(reportReceipt.content, rawReceipt)
  assert.equal(chatReceipt.truncated, true)
  assert.deepEqual(reportReview, chatReview)
  assert.ok(delivered.chat.bytes <= 256 * 1024)
})
