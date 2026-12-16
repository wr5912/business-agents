import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { runInNewContext } from 'node:vm'
import test from 'node:test'
import { createFaultReportArtifacts, describeFaultReportTemplate } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-report-artifacts.mjs'
import { mergeAccessChecks } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-field-verification.mjs'

const template = await readFile(new URL('../dsh-home/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')

function render(report, receipts = [], standalone = false) {
  const payload = { textContent: JSON.stringify({ report, receipts }) }
  const result = { innerHTML: '' }
  const mount = { replaceWith() {} }
  const document = {
    documentElement: { dataset: { faultView: standalone ? 'report' : '' } },
    getElementById: id => id === 'fault-presentation-data' ? payload : id === 'fault-mount' ? mount : null,
    createElement: () => result,
  }
  runInNewContext(template.match(/<script data-fault-renderer>([\s\S]*?)<\/script>/u)[1], { document })
  return result.innerHTML
}

const heading = html => html.match(/class="(?:finding-title|report-finding)"[^>]*>([^<]*)/u)?.[1]
const overviewOf = html => html.split(/<section class="(?:records|report-section report-records)"/u)[0]
test('同一设备的 SOC 状态和 ICMP 观测进入同一展开条目，未执行的管理访问不列为排查记录', () => {
  const run_id = 'run-offline-compared'
  const ip = '192.0.2.21'
  const report = {
    run_id, kind: 'device-offline', input: { asset: { ip } },
    items: [
      { run_id, check: 'soc-state', execution_status: 'completed', ip, reported_state: 'offline' },
      { run_id, check: 'management-observation', execution_status: 'not_executed', message: '本轮未执行' },
    ],
    field_checks: [{ check: 'device-reachability', tool: 'instance-icmp', reason: 'SOC 登记为离线',
      observation: { target: ip, observer: { nodeIp: '192.0.2.100' }, outcome: 'reply', observedAt: '2026-12-02T04:09:07Z' } }],
  }
  for (const standalone of [false, true]) {
    const html = render(report, [], standalone)
    const panel = html.match(/class="evidence-panel" id="evidence-1"[\s\S]*?(?=<\/li><\/ol>|<\/ol><\/section>)/u)?.[0]
    assert.match(heading(html), /设备地址可达，SOC 显示离线/u)
    assert.match(panel ?? '', /设备状态[\s\S]*2026-12-02 04:09:07[\s\S]*ICMP 探测/u)
    assert.doesNotMatch(html, /id="evidence-2"|核对设备的管理访问|本轮未执行/u)
  }
})

test('同次端口无记录和辅助建连共用一个条目，流量零匹配保留明确的查询时段', () => {
  const run_id = 'run-grouped-port'
  const report = {
    run_id, kind: 'business-access',
    input: { source: { ip: '192.0.2.24' }, target: { ip: '198.51.100.18' }, protocol: 'tcp', port: 443 },
    scope: { source: { ip: '192.0.2.24' }, target: { ip: '198.51.100.18' }, protocol: 'tcp', port: 443,
      time: { initial_log_window: { from: '2026-12-02T04:08:00Z', to: '2026-12-02T04:09:07Z' } } },
    items: [
      { run_id, check: 'portEvidence', execution_status: 'completed', evidence: { status: 'NO_RECORD' } },
      { run_id, check: 'policyEvidence', execution_status: 'completed', flow_summary: { count: 0 } },
    ],
    field_checks: [{ check: 'instance-tcp', tool: 'instance-tcp',
      observation: { target: '198.51.100.18', port: 443, outcome: 'connected', observer: { nodeIp: '192.0.2.100' } } }],
  }
  const html = render(report)
  assert.match(html, /id="evidence-1"[\s\S]*SOC 查询成功，所查范围内无匹配记录[\s\S]*TCP 建连成功[\s\S]*id="evidence-2"/u)
  assert.match(html, /class="detail-range"><dt>查询时段<\/dt><dd>2026-12-02 04:08:00 至 2026-12-02 04:09:07/u)
  assert.doesNotMatch(html, /id="evidence-3"|目前无法从所查记录判断/u)
})
const pathsOf = html => {
  const graph = overviewOf(html)
  return [...graph.matchAll(/<div class="map" data-nodes="\d+" data-wrap="(?:true|false)">(.*?)(?=<p class="map-caption"|<div class="map"|<\/section>)/gu)]
    .map(([, map]) => [...map.matchAll(/<strong>([^<]+)<\/strong>/gu)].map(([, name]) => name).join(' → '))
}

test('排故呈现遵循定稿三章，证据与处置建议在行内展开', () => {
  const run_id = 'run-inline-evidence'
  const html = render({ kind: 'business-access', run_id, items: [
    { run_id, id: 'flow', check: 'policyEvidence', execution_status: 'completed', flow_summary: { count: 0 } },
  ] })
  assert.match(html, /1\. 排查概况[\s\S]*2\. 排查记录[\s\S]*3\. 处置建议/u)
  assert.match(html, /data-evidence="1"[\s\S]*id="evidence-1"[^>]*hidden/u)
  assert.doesNotMatch(html, /<dialog|aria-haspopup|证据目录|全量打印/u)
})

test('同次防火墙拒绝在聊天和下载中给出相同节点、规则和复测建议', () => {
  const run_id = 'run-live-policy'
  const report = { kind: 'business-access', run_id, field_checks: [], items: [],
    causes: [{ id: 'policy-block', status: 'unknown' }],
    input: { source: { ip: '192.0.2.17' }, target: { ip: '192.0.2.21' }, protocol: 'tcp', port: 443 } }
  const artifacts = createFaultReportArtifacts(template, describeFaultReportTemplate(template, 'a'.repeat(40)))(report)
  const review = { state: 'confirmed', origin: 'original', event: { observer: '192.0.2.99', rule: 'rule-42',
    observed_at: '2026-11-30T08:00:00.500Z' } }
  const delivered = mergeAccessChecks(artifacts.find(artifact => artifact.id === 'report').body,
    { html: artifacts.find(artifact => artifact.id === 'chat').body }, run_id, [], { review })
  for (const body of [delivered.html, delivered.chat.html]) {
    const { report, receipts } = JSON.parse(body.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)[1])
    const html = render(report, receipts, body === delivered.html)
    const overview = overviewOf(html)
    assert.equal(heading(html), '防火墙规则 rule-42 拒绝了本次访问')
    assert.match(overview, /class="device root"[^>]*>.*?192\.0\.2\.99/u)
    assert.match(html, /规则 rule-42 拒绝了原客户端建连/u)
    assert.match(html, /2026-11-30 08:00:00/u)
    assert.match(html, /完成处置后，从源设备访问该业务确认恢复/u)
  }
})

test('正式报告和聊天交付保留候选接入分段及接口，故障段保持待核实', () => {
  const run_id = 'run-candidate-sections'
  const step = (from, to, fromPort, toPort) => ({ from: { name: from }, to: { name: to }, fromPort, toPort, evidence: 'MAC_LEARNING' })
  const report = { kind: 'business-access', run_id, causes: [{ id: 'link-abnormal', status: 'unknown' }], items: [{
    id: 'graph-candidates', run_id, check: 'configuration-path', execution_status: 'completed',
    business_path: { complete: false, nodes: [] }, candidate_path: { candidates: [{ complete: false, sections: [
      { steps: [step('终端甲', '交换机甲', 'Ethernet1', 'GE1/0/2')] },
      { steps: [step('交换机乙', '终端乙', 'GE1/0/7', '')] },
    ] }], gaps: ['缺少可核实的三层转发链'] },
  }] }
  const artifacts = createFaultReportArtifacts(template, describeFaultReportTemplate(template, 'a'.repeat(40)))(report)
  const delivered = mergeAccessChecks(artifacts.find(artifact => artifact.id === 'report').body,
    { html: artifacts.find(artifact => artifact.id === 'chat').body }, run_id, [], { scope: 'records' })
  for (const document of [delivered.html, delivered.chat.html]) {
    const payload = JSON.parse(document.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)[1])
    const html = render(payload.report, payload.receipts)
    const overview = overviewOf(html)
    assert.match(overview, /候选链路 1（实际转发待核实）/u)
    assert.deepEqual(pathsOf(html), ['终端甲 → 交换机甲', '交换机乙 → 终端乙'])
    assert.doesNotMatch(overview, /wire clear|wire fault|详见链路状态/u)
    assert.match(html, /终端甲[^(<]*（Ethernet1）.*交换机甲（GE1\/0\/2）/u)
    assert.match(html, /交换机乙（GE1\/0\/7）.*终端乙/u)
    assert.match(html, /MAC 学习记录/u)
    assert.match(html, /候选链路 1<\/strong><\/p><ol class="numbered-path"><li>终端甲<\/li><li>交换机甲/u)
    assert.match(html, /候选链路 2<\/strong><\/p><ol class="numbered-path"><li>交换机乙<\/li><li>终端乙/u)
    assert.doesNotMatch(html, /终端甲（Ethernet1） → 交换机甲（GE1\/0\/2） → 交换机乙|根因已确认/u)
  }
})

test('概览合并同组 MAC 学习关系的共同交换机，保留源端分支与接口依据', () => {
  const run_id = 'run-candidate-relationships'
  const source = { id: 'asset:1', ip: '192.0.2.10' }, target = { id: 'asset:2', ip: '198.51.100.20' }
  const common = { id: 'asset:3', name: '接入交换机' }, other = { id: 'asset:4', name: '另一交换机' }
  const section = (from, to, fromPort, toPort) => ({ steps: [{ from, to, fromPort, toPort, evidence: 'MAC_LEARNING' }] })
  const sourceLink = section(source, common, 'Ethernet1', 'GE1/0/2')
  const targetLink = section(common, target, 'GE1/0/2', '')
  const branch = section(source, other, 'Ethernet0', 'GE1/0/8')
  const isolated = section({ id: 'asset:5', name: '独立终端' }, { id: 'asset:6', name: '独立交换机' }, 'Ethernet2', 'GE1/0/9')
  const report = { kind: 'business-access', run_id, scope: { source, target, protocol: 'tcp', port: 443 },
    causes: [{ id: 'link-abnormal', status: 'unknown' }], items: [{
      id: 'mac-path', check: 'configuration-path', run_id, execution_status: 'completed',
      business_path: { complete: false }, candidate_path: { candidates: [{ sections: [sourceLink, branch, targetLink, isolated] }] },
    }] }
  const html = render(report)
  const overview = overviewOf(html)
  assert.deepEqual(pathsOf(html), ['192.0.2.10 → 接入交换机 → 198.51.100.20', '192.0.2.10 → 另一交换机', '独立终端 → 独立交换机'])
  assert.match(overview, /候选链路 1（实际转发待核实）/u)
  assert.doesNotMatch(overview, /wire clear|wire fault|GE1\/0\/2/u)
  assert.match(html, /Ethernet1.*GE1\/0\/2/u)
  assert.match(html, /Ethernet0.*GE1\/0\/8/u)
  report.items[0].candidate_path.candidates = [{ sections: [sourceLink, branch] }, { sections: [targetLink] }]
  assert.ok(!pathsOf(render(report)).includes('192.0.2.10 → 接入交换机 → 198.51.100.20'))

  const transit = { id: 'asset:7', name: '中间交换机' }
  const middleLink = section(other, transit, '', '')
  const transitTarget = section(transit, target, '', '')
  report.items[0].candidate_path.candidates = [
    { sections: [sourceLink, targetLink, isolated] },
    { sections: [transitTarget, branch, middleLink] },
  ]
  const twoPaths = render(report)
  assert.ok(pathsOf(twoPaths).includes('192.0.2.10 → 接入交换机 → 198.51.100.20'))
  assert.ok(pathsOf(twoPaths).includes('192.0.2.10 → 另一交换机 → 中间交换机 → 198.51.100.20'))
  assert.ok(pathsOf(twoPaths).includes('独立终端 → 独立交换机'))
  report.items[0].business_path = { complete: true, nodes: [source, { id: 'router', name: '配置路由器' }, target] }
  const withConfiguredPath = render(report)
  assert.match(withConfiguredPath, /SOC 配置路径（实际转发待核实）.*配置路由器/u)
  assert.ok(pathsOf(withConfiguredPath).includes('192.0.2.10 → 另一交换机 → 中间交换机 → 198.51.100.20'))
  report.items[0].business_path = { complete: false }

  const anotherTarget = { id: 'asset:8', name: '其他终端' }
  report.items[0].candidate_path.candidates = [{ sections: [sourceLink, targetLink, section(common, anotherTarget, '', '')] }]
  const branched = render(report)
  assert.ok(pathsOf(branched).includes('192.0.2.10 → 接入交换机'))
  assert.ok(pathsOf(branched).includes('接入交换机 → 198.51.100.20'))
  assert.ok(pathsOf(branched).includes('接入交换机 → 其他终端'))
  assert.ok(!pathsOf(branched).includes('192.0.2.10 → 接入交换机 → 198.51.100.20'))

  report.items[0].candidate_path.candidates = [{
    sections: [middleLink, section(transit, anotherTarget, '', ''), section(anotherTarget, other, '', '')],
  }]
  const loop = render(report)
  assert.ok(pathsOf(loop).includes('另一交换机 → 中间交换机'))
  assert.ok(pathsOf(loop).includes('中间交换机 → 其他终端'))
  assert.ok(pathsOf(loop).includes('其他终端 → 另一交换机'))
})

test('概览按设备顺序展示配置路径，只将同次有接口异常证据的相邻段标红', () => {
  const run_id = 'run-ordered-route'
  const route = { id: 'soc-route', run_id, check: 'configuration-path', execution_status: 'completed',
    business_path: { complete: true, nodes: [...'ABCDE'].map(name => ({ id: `device-${name}`, name })) },
    link_checks: [
      { object: 'A → B', status: 'normal' },
      { object: 'B → C', status: 'unknown' },
      { object: 'C → D', status: 'abnormal', interface: 'GE1/0/7', message: 'SOC记录接口链路异常' },
      { object: 'D → E', status: 'unknown' },
      { object: 'B → D', status: 'abnormal' },
    ],
  }
  for (const path of [route, { ...route, status: 'partial', execution_status: 'failed',
    request_attempts: [{ name: 'get_reachability_acl_hit', status: 'failed', error: '逐设备策略读取失败' }] }]) {
    const html = render({ kind: 'business-access', run_id, causes: [{ id: 'link-abnormal', status: 'supported' }],
      items: [{ ...route, id: 'old-run', run_id: 'old-run', link_checks: [{ object: 'B → C', status: 'abnormal' }] }, path] })
    const overview = overviewOf(html)
    assert.deepEqual(pathsOf(html), ['A → B → C → D → E'])
    assert.match(overview, /C<\/strong>.*class="wire fault"[^>]*>.*wire-cross.*D<\/strong>/u)
    assert.equal((overview.match(/class="wire fault"/gu) ?? []).length, 1)
    assert.match(overview, /SOC 配置路径（实际转发待核实）/u)
    assert.match(html, /C → D.*GE1\/0\/7/u)
    assert.doesNotMatch(overview, /根因已确认/u)
  }
})

test('排故结论用中文，SOC 证据原值保留大小写并附中文说明', () => {
  const runId = 'run-wording-fixture'
  const report = {
    kind: 'business-access', run_id: runId,
    unified_conclusion: { rootCause: { title: 'DENY' } },
    items: [{
      check: 'configuration-path', execution_status: 'completed', run_id: runId,
      policy_checks: [
        { object: '防火墙 A', message: 'action=deny', status: 'abnormal' },
        { object: '防火墙 B', message: 'action=pass' },
      ],
      link_checks: [{ object: '交换机 C', message: 'oper_status=DOWN' }],
    }],
    causes: [{ id: 'policy-block', title: '策略阻断', status: 'supported' }, { id: 'link-abnormal', status: 'supported' }],
  }
  const html = render(report)
  assert.match(html, /class="finding-title" id="finding-title">根因尚未确认，排查范围还无法缩小</u)
  for (const original of ['deny（拒绝）', 'pass（放行）', 'DOWN（接口断开）']) assert.ok(html.includes(original))
  assert.match(html, /根因尚未确认/u)
})

test('放行记录未证实用户所述故障，策略行说明覆盖范围', () => {
  const runId = 'run-policy-window'
  const report = {
    kind: 'business-access', run_id: runId,
    unified_conclusion: { rootCause: { statusCode: 'UNKNOWN' } },
    items: [{
      id: 'flows', check: 'policyEvidence', run_id: runId, execution_status: 'completed',
      flow_summary: { passed_count: 100, failed_count: 0 },
    }],
    causes: [{ id: 'policy-block', status: 'unknown' }],
  }
  for (const count of [100, 7]) {
    report.items[0].flow_summary = { count, passed_count: count, failed_count: 0 }
    const html = render(report)
    assert.match(html, /class="finding-title" id="finding-title">根因尚未确认，排查范围还无法缩小</u)
    assert.match(html, /尚未核实该连接是否失败/u)
    assert.ok(html.includes(`SOC 返回的 ${count} 条记录均为放行，已查记录中未发现策略阻断。`))
    assert.match(html, /本次未取得源设备到目标服务的完整路径/u)
    assert.doesNotMatch(html, /data-state="refuted"|规则是否影响连接尚未确认/u)
  }
  report.items[0].flow_summary = { count: 8, passed_count: 7, failed_count: 0 }
  assert.doesNotMatch(render(report), /均为放行|已查记录未发现策略阻断/u)
})

test('无效 SOC 状态、无记录、未知和有效离线分别显示', () => {
  for (const [raw, message] of [
    ['undefine', 'SOC 返回异常，缺少有效结果'],
    ['NO_RECORD', 'SOC 未返回设备状态记录'],
    ['UNKNOWN', 'SOC 状态未知'],
    ['OFFLINE', 'SOC 记录显示设备离线'],
    ['UNRECOGNIZED', 'SOC 返回了无法识别的状态'],
  ]) {
    const runId = 'run-state-fixture'
    const html = render({
      kind: 'business-access', run_id: runId,
      items: [{ check: 'source-soc-state', online: raw, run_id: runId, execution_status: 'completed', observation_mode: 'SOC_LATEST' }],
      causes: [{ id: 'source-abnormal', status: 'unknown' }],
    })
    assert.ok(html.includes(message), raw)
  }
})

test('SOC 观测摘要直接显示来源钟面时间', () => {
  const run_id = 'run-source-clock-display'
  for (const [observed_at, source_timezone] of [
    ['2026-11-27T18:05:20.118321', 'unknown'],
    ['2026-11-27T18:05:20.118321+08:00', 'Asia/Shanghai'],
    ['2026-11-27T18:05:20.118321Z', 'UTC'],
  ]) {
    const html = render({
      kind: 'device-offline', run_id,
      items: [{ check: 'soc-state', run_id, execution_status: 'completed', online: 'offline', observed_at, source_timezone }],
      causes: [{ id: 'device-offline', status: 'unknown' }],
    })
    assert.match(html, /观测时间 2026-11-27 18:05:20/u)
    assert.doesNotMatch(html, /时区|Asia\/Shanghai|\bUTC\b/u)
  }
})

test('已确认根因优先交付并引用同次证据，未覆盖项继续如实列出', () => {
  const runId = 'run-root-fixture'
  const title = '防火墙 A 的测试规则拒绝了本次连接'
  const html = render({
    kind: 'business-access', run_id: runId,
    unified_conclusion: { rootCause: {
      statusCode: 'CONFIRMED', title, supportingFacts: ['old-fact'],
    } },
    items: [
      { id: 'block-fact', check: 'policyEvidence', execution_status: 'completed', run_id: runId,
        message: '同次连接日志记录防火墙 A 命中测试规则并拒绝连接。' },
      { id: 'old-fact', check: 'pathEvidence', execution_status: 'completed', run_id: 'run-earlier' },
    ],
    causes: [
      { id: 'policy-block', title, status: 'confirmed', confirmation: { evidence_ids: ['block-fact'] } },
      { id: 'target-offline', status: 'unknown' },
    ],
  })
  assert.equal(heading(html), title)
  assert.match(html, /同次连接日志记录防火墙 A 命中测试规则并拒绝连接。/u)
  assert.match(html, /（已核实）/u)
})

test('缺少同次证据的根因结论交付为待核对', () => {
  const runId = 'run-unbound-root-fixture'
  const html = render({
    kind: 'business-access', run_id: runId,
    unified_conclusion: { rootCause: {
      statusCode: 'CONFIRMED', title: '防火墙规则阻断', supportingFacts: ['old-fact'],
    } },
    items: [{ id: 'old-fact', check: 'policyEvidence', execution_status: 'completed', run_id: 'run-earlier' }],
    causes: [],
  })
  assert.equal(heading(html), '根因待核实，缺少本次排查的证据')
})

test('源端和目的端的同类在线记录使用同一个标题', () => {
  const run_id = 'run-same-device-state'
  const scope = { source: { ip: '192.0.2.10', assetId: 10 }, target: { ip: '192.0.2.20', assetId: 20 }, protocol: 'tcp', port: 8080 }
  const html = render({
    kind: 'business-access', run_id, scope,
    causes: ['source-abnormal', 'target-offline'].map((id, index) => ({
      id, status: 'refuted', refutation: { evidence_ids: [index === 0 ? 'source-online' : 'target-online'] },
    })),
    items: ['source', 'target'].map(side => ({ id: side, run_id, check: `${side}-soc-state`,
      execution_status: 'completed', observation_mode: 'SOC_LATEST', online: 'online',
      atoms: [{ id: `${side}-online`, object_id: `asset:${scope[side].assetId}`, predicate: `${side}-online`, value: true,
        applicability: 'applicable', result: 'observed', provenance_verified: true, observation_mode: 'SOC_LATEST' }] })),
  })
  assert.deepEqual([...html.matchAll(/<span class="step-result"[^>]*>（([^<]+)）<\/span>/gu)].map(([, status]) => status),
    ['SOC 记录显示在线', 'SOC 记录显示在线'])
  assert.equal((overviewOf(html).match(/SOC 记录显示在线/gu) ?? []).length, 4)
})

test('目标台账无精确匹配时说明 SOC 阶段停点，监听结论保留待核', () => {
  const runId = 'run-unregistered-target'
  const html = render({ kind: 'business-access', run_id: runId,
    scope: { source: { ip: '172.16.138.197' }, target: { ip: '172.16.138.210' }, protocol: 'tcp', port: 36000 },
    unified_conclusion: { rootCause: { statusCode: 'INSUFFICIENT_CAPABILITY', title: '能力不足，无法继续判定' } },
    items: [{ check: 'unique-endpoints', execution_status: 'completed', run_id: runId,
      endpoint_identities: { target: { status: 'not_found' } } },
    { id: 'flows', check: 'policyEvidence', execution_status: 'completed', run_id: runId,
      flow_summary: { count: 0, passed_count: 0, failed_count: 0 } }],
    causes: ['source-abnormal', 'target-offline', 'policy-block', 'link-abnormal', 'service-not-listening', 'authentication']
      .map(id => ({ id, status: 'unknown' })),
    field_checks: [{ check: 'target-reachability', tool: 'instance-icmp', reason: 'SOC 未取得该端状态',
      observation: { outcome: 'reply', target: '172.16.138.210', observedAt: '2026-11-26T00:05:00Z', observer: { address: '192.0.2.99', nodeIp: '192.0.2.1', hostname: '40bd4bd93584' } } },
    { check: 'instance-tcp', tool: 'instance-tcp', reason: '核对当前 TCP 建连',
      observation: { outcome: 'connected', target: '172.16.138.210', port: 36000, observedAt: '2026-11-26T00:05:00Z', observer: { address: '192.0.2.99', nodeIp: '192.0.2.1' } } },
    { check: 'target-listener', tool: 'local-listener', reason: 'SOC 端口查询无记录',
      observation: { state: 'target_unavailable', target_ip: '172.16.138.210', target_port: 36000, observed_at: '2026-11-26T00:05:00Z', observed_on: '40bd4bd93584' } }],
  })
  assert.match(html, /<strong>目标设备 172\.16\.138\.210<\/strong> SOC 台账无匹配记录/u)
  assert.match(html, /从当前节点 192\.0\.2\.1 向 172\.16\.138\.210 发起 ICMP 探测，收到回复/u)
  assert.equal(heading(html), '从当前节点未复现 TCP 建连失败')
  assert.match(html, /端口可连接，业务状态待核查/u)
  assert.match(html, /从原客户端访问实际业务地址，核对响应是否符合预期/u)
  assert.match(html, /SOC 策略流量查询成功，所查范围内匹配记录 0 条/u)
  assert.match(html, /应用访问日志尚未核查/u)
  assert.doesNotMatch(html, /没有能读取目标主机监听状态的采集入口/u)
  assert.doesNotMatch(html.replace(/<figure class="raw-evidence">[\s\S]*?<\/figure>/gu, ''), /40bd4bd93584|192\.0\.2\.99|安全运营实例|SOC 未覆盖|能力不足，无法继续判定/u)
  assert.match(html, /2026-11-26 00:05:00/u)
})

test('同一实例旁路对照区分两端有响应与源端无回复', () => {
  const run_id = 'run-endpoint-comparison'
  const source = { ip: '192.0.2.10' }, target = { ip: '192.0.2.20' }, port = 8080
  const observer = { address: '192.0.2.99', nodeIp: '192.0.2.30' }
  const report = {
    kind: 'business-access', run_id, scope: { source, target, protocol: 'tcp', port },
    unified_conclusion: { rootCause: { statusCode: 'UNKNOWN' } },
    causes: ['source-abnormal', 'target-offline', 'service-not-listening'].map(id => ({ id, status: 'unknown' })),
    items: [{ check: 'source-soc-state', run_id, execution_status: 'completed', observation_mode: 'SOC_LATEST', online: 'online' }],
    field_checks: [
      { check: 'source-reachability', tool: 'instance-icmp', observation: { outcome: 'reply', target: source.ip, observer } },
      { check: 'target-reachability', tool: 'instance-icmp', observation: { outcome: 'reply', target: target.ip, observer } },
      { check: 'instance-tcp', tool: 'instance-tcp', observation: { outcome: 'connected', target: target.ip, port, observer } },
    ],
  }
  const html = render(report)
  assert.match(html, /从当前节点 192\.0\.2\.30.*发起 ICMP 探测/u)
  assert.match(html, /如果仍失败，请记录报错和发生时间，以便核对这次访问的去程、回程和策略。/u)
  report.field_checks[2].observation.outcome = 'refused'
  const refused = render(report)
  assert.equal(heading(refused), '目标地址可达，TCP/8080 连接被拒绝')
  assert.match(refused, /目标端口建连被拒（辅助探测）。原客户端故障段待核实。/u)
  assert.match(refused, /核对 192\.0\.2\.20 上的服务监听，并从 192\.0\.2\.10 复测这条连接。/u)
  assert.match(refused, /从当前节点 192\.0\.2\.30 连接 192\.0\.2\.20:8080\/TCP，连接被拒绝。/u)
  assert.doesNotMatch(overviewOf(refused), /192\.0\.2\.99/u)
  delete report.field_checks[2].observation.observer.nodeIp
  const unknownHost = render(report)
  assert.match(unknownHost, /本次连接 192\.0\.2\.20:8080\/TCP/u)
  assert.doesNotMatch(overviewOf(unknownHost), /192\.0\.2\.99/u)
  report.field_checks[0].observation.outcome = 'no_reply'
  const sourceNoReply = render(report)
  assert.match(sourceNoReply, /未收到回复/u)
  assert.doesNotMatch(sourceNoReply, /源、目的地址均有响应/u)
})

test('概况分别写超时和明确只读，失败的流量查询不能报零匹配', () => {
  const run_id = 'run-access-overview-scope'
  const scope = { source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port: 8080 }
  const report = { kind: 'business-access', run_id, scope,
    unified_conclusion: { rootCause: { statusCode: 'INSUFFICIENT_CAPABILITY', title: '能力不足，无法继续判定' } },
    causes: [{ id: 'service-not-listening' }, { id: 'policy-block' }],
    items: [{ check: 'policyEvidence', run_id, execution_status: 'failed', flow_summary: { count: 0 } },
      { check: 'portEvidence', run_id, execution_status: 'completed', evidence: { status: 'NOT_OBSERVED' } }],
    field_checks: [{ check: 'instance-tcp', tool: 'instance-tcp',
      observation: { outcome: 'timeout', target: scope.target.ip, port: scope.port } }],
  }
  const active = render(report)
  assert.match(active, /class="finding-title" id="finding-title">根因尚未确认，排查范围还无法缩小</u)
  assert.match(active, /本次连接 192\.0\.2\.44:8080\/TCP，TCP 建连超时/u)
  assert.match(active, /核对 192\.0\.2\.44 上的服务监听/u)
  assert.doesNotMatch(active, /能力不足，无法继续判定|未查到.*连接记录/u)
  const readOnly = render({ ...report, access_read_only: true, field_checks: [] })
  assert.match(readOnly, /class="finding-title" id="finding-title">根因尚未确认，排查范围还无法缩小</u)
  assert.match(readOnly, /按本次要求，仅查询已有记录/u)
  assert.match(readOnly, /端口查询.*（端口状态待核查）/u)
  assert.match(readOnly, /SOC 未观测到该端口监听/u)
  assert.doesNotMatch(readOnly, /能力不足，无法继续判定|端口超时|未查到.*连接记录/u)
})

test('端点离线依据保留有效观测时刻与过期心跳，根因待定时给出具体核查项', () => {
  const runId = 'run-offline-evidence-fixture'
  const html = render({
    kind: 'business-access', run_id: runId,
    unified_conclusion: {
      rootCause: { statusCode: 'UNKNOWN' },
      primaryRecommendation: { title: '核对目标端接入口的运行状态和采集时间' },
    },
    items: [{
      check: 'target-soc-state', online: 'offline', run_id: runId,
      execution_status: 'completed', observation_mode: 'SOC_LATEST',
      stateEvidence: { signals: [
        { source: 'PROBE_OR_COLLECTION_CONFIRMATION', validity: 'CURRENT', supportsOnline: false, observedAt: '2026-11-23T14:32:53.020255' },
        { source: 'AGENT_HEARTBEAT', validity: 'EXPIRED', supportsOnline: false, observedAt: '2026-11-10T08:57:59.298349' },
      ] },
    }],
    causes: [{ id: 'target-offline', status: 'supported' }],
  })
  assert.match(html, /SOC 记录显示设备离线/u)
  assert.match(html, /有效观测时间 2026-11-23 14:32:53/u)
  assert.doesNotMatch(html, /时区未标明/u)
  assert.match(html, /SOC 标记代理心跳已过期.*2026-11-10 08:57:59/u)
  assert.match(html, /3\. 处置建议.*核对目标端接入口的运行状态和采集时间/u)
})

test('聊天操作集中在右上角，完整报告直接展示处置建议', () => {
  const run_id = 'run-report-actions'
  const report = { kind: 'business-access', run_id, items: [],
    unified_conclusion: { primaryRecommendation: { title: '核查目标监听', conditions: '目标可管理时',
      owner: '目标主机运维', completionCriteria: '取得监听记录', verificationMethod: '核对同端口' },
    followupRecommendations: [{ title: '检查入站规则', owner: '防火墙管理员' }] } }
  const chat = render(report)
  const full = render(report, [], true)
  assert.match(chat, /class="overview-heading".*1\. 排查概况.*data-report-preview[^>]*>预览报告/u)
  assert.match(chat, /aria-expanded="true" aria-controls="advice-panel">收起/u)
  assert.match(chat, /id="advice-panel" class="evidence-panel advice-panel">/u)
  assert.doesNotMatch(chat, /data-report-download|data-report-print|<dialog|章节目录/u)
  assert.match(full, /class="report-tools".*data-report-download[^>]*>下载.*data-report-print[^>]*>打印/u)
  assert.doesNotMatch(full, /data-report-preview|advice-panel|<details/u)
  for (const html of [chat, full]) {
    const advice = html.split('3. 处置建议')[1]
    assert.match(advice, /核查目标监听.*目标可管理时.*取得监听记录.*核对同端口.*检查入站规则/u)
    assert.doesNotMatch(advice, /维护方|目标主机运维|防火墙管理员/u)
  }
})

test('处置建议移除标题中的责任归属，保留处理对象和动作', () => {
  const report = { kind: 'device-offline', run_id: 'run-advice-action', items: [],
    unified_conclusion: {
      primaryRecommendation: { title: '请虚拟化/宿主平台责任方只读核对 192.0.2.19 的电源、客户机系统与虚拟网卡状态' },
      followupRecommendations: [
        { title: '请 SOC 采集责任方核对绑定采集设备的原始心跳时间与采集任务状态' },
        { title: '请 192.0.2.19 的系统责任方只读核对 443/tcp 的监听与主机防火墙规则' },
        { title: '请 192.0.2.19 责任团队只读补齐尚未取得的证据' },
        { title: '按已确认根因完成修复并由值班复验' },
      ],
    },
  }
  for (const standalone of [false, true]) {
    const advice = render(report, [], standalone).split('3. 处置建议')[1]
    const titles = [...advice.matchAll(/class="advice-title">([^<]+)</gu)].map(match => match[1])
    assert.deepEqual(titles, [
      '只读核对 192.0.2.19 的电源、客户机系统与虚拟网卡状态',
      '核对绑定采集设备的原始心跳时间与采集任务状态',
      '只读核对 192.0.2.19 上 443/tcp 的监听与主机防火墙规则',
      '只读补齐 192.0.2.19 尚未取得的证据',
      '按已确认根因完成修复并复验',
    ])
  }
})

test('目的端有效离线与旁路失败一致时收窄范围，可达反证保留冲突', () => {
  const run_id = 'run-target-side-narrowing'
  const source = { ip: '192.0.2.10', assetId: 10 }, target = { ip: '192.0.2.20', assetId: 20 }, port = 80
  const observer = { nodeIp: '192.0.2.30' }
  const report = {
    run_id, kind: 'business-access', scope: { source, target, protocol: 'tcp', port },
    causes: [{ id: 'source-abnormal', status: 'unknown' }, { id: 'target-offline', status: 'supported' }, { id: 'service-not-listening', status: 'unknown' }],
    unified_conclusion: { rootCause: { statusCode: 'SUPPORTED', title: '目标离线' } },
    items: [{ id: 'target-status', run_id, check: 'target-soc-state', execution_status: 'completed',
      observation_mode: 'SOC_LATEST', ip: target.ip, assetId: target.assetId, online: 'offline',
      atoms: [{ id: 'target-current-probe', object_id: 'asset:20', predicate: 'target-online', value: false,
        provenance_verified: true, result: 'observed', applicability: 'applicable', observation_mode: 'SOC_LATEST' }],
      stateEvidence: { signals: [{ source: 'PROBE_OR_COLLECTION_CONFIRMATION', outcome: 'unreachable', validity: 'CURRENT',
        supportsOnline: false, observedAt: '2026-11-30T14:30:18' }] } },
    { id: 'target-review', run_id, check: 'fixed-availability', execution_status: 'completed', status: 'unknown',
      message: '已完成目标设备复核，未取得管理侧状态。' }],
    field_checks: [
      { check: 'source-reachability', tool: 'instance-icmp', observation: { outcome: 'reply', target: source.ip, observer } },
      { check: 'target-reachability', tool: 'instance-icmp', observation: { outcome: 'no_reply', target: target.ip, observer } },
      { check: 'instance-tcp', tool: 'instance-tcp', observation: { outcome: 'timeout', target: target.ip, port, observer } },
    ],
  }
  const html = render(report)
  assert.equal(heading(html), '优先核查目的设备及其接入链路')
  assert.match(html, /SOC 当前判定目的设备离线/u)
  assert.match(html, /class="step-result"[^>]*>（设备离线（SOC 当前判定））/u)
  assert.match(html, /从当前节点 192\.0\.2\.30 发起辅助探测到源地址有响应，目标地址未回应，连接 192\.0\.2\.20:80\/TCP 超时/u)
  assert.match(html, /核对.*192\.0\.2\.20.*运行状态及接入接口/u)
  assert.match(html, /设备可用性复核/u)
  assert.doesNotMatch(html, /fixed-availability/u)
  assert.doesNotMatch(html, /根因已确认/u)
  const mismatched = render({ ...report, field_checks: report.field_checks.map((row, index) => index === 2
    ? { ...row, observation: { ...row.observation, observer: { nodeIp: '192.0.2.31' } } } : row) })
  assert.match(mismatched, /class="finding-title" id="finding-title">根因尚未确认，排查范围还无法缩小/u)
  report.field_checks[2].observation.outcome = 'connected'
  const conflict = render(report)
  assert.match(conflict, /SOC 判定离线，实测可达/u)
  assert.equal(heading(conflict), '排查证据有冲突，故障位置待核实')
  assert.doesNotMatch(conflict, /已将排查范围缩小到目的设备及其接入链路/u)
})

test('独立设备离线报告的概况明确 SOC 判定及待定位的离线原因', () => {
  const run_id = 'run-device-offline-current'
  const report = { kind: 'device-offline', run_id, causes: [{ id: 'device-offline', status: 'unknown' }],
    unified_conclusion: { rootCause: { statusCode: 'UNKNOWN' } },
    items: [{ id: 'current-state', run_id, check: 'soc-state', execution_status: 'completed', reported_state: 'offline',
      stateEvidence: { signals: [{ source: 'PROBE_OR_COLLECTION_CONFIRMATION', validity: 'CURRENT',
        outcome: 'unreachable', supportsOnline: false, observedAt: '2026-11-30T14:56:16' }] } }] }
  const current = render(report)
  assert.equal(heading(current), 'SOC 当前判定设备离线，原因待查')
  assert.match(current, /SOC 记录显示设备离线，(?:有效)?观测时间 2026-11-30 14:56:16。 SOC 在 2026-11-30 14:56:16 探测设备不可达。/u)
  assert.match(current, /核对设备的运行状态和接入接口。/u)
  report.items[0].stateEvidence.signals[0].validity = 'EXPIRED'
  assert.doesNotMatch(render(report), /设备离线（SOC 当前判定）/u)
})

test('TCP/36000 五类报障按观测点、监听和拒绝证据判定', async t => {
  const run_id = 'run-tcp36000-acceptance'
  const source = { ip: '172.16.138.197', assetId: 197 }
  const target = { ip: '172.16.138.210', assetId: 210 }
  const port = 36000
  const at = '2026-11-30T15:30:00Z'
  const observer = { nodeIp: '172.16.138.228' }
  const status = (side, endpoint, down) => ({
    id: side, run_id, check: `${side}-soc-state`, execution_status: 'completed',
    observation_mode: 'SOC_LATEST', ip: endpoint.ip, assetId: endpoint.assetId, online: down ? 'offline' : 'online',
    atoms: [{ id: `${side}-current-probe`, object_id: `asset:${endpoint.assetId}`, predicate: `${side}-online`, value: !down,
      provenance_verified: true, result: 'observed', applicability: 'applicable', observation_mode: 'SOC_LATEST', observed_at: at }],
    stateEvidence: { signals: [{ source: 'PROBE_OR_COLLECTION_CONFIRMATION', outcome: down ? 'unreachable' : 'reachable',
      validity: 'CURRENT', supportsOnline: !down, observedAt: at }] },
  })
  const sample = ({ sourceDown = false, targetDown = false, sourceReply = 'reply', targetReply = 'reply',
    outcome = 'connected', listener = 'target_unavailable' } = {}) => ({
    run_id, kind: 'business-access', scope: { source, target, protocol: 'tcp', port,
      time: { initial_log_window: { from: '2026-11-30T15:20:00Z', to: at } } },
    unified_conclusion: { rootCause: { statusCode: 'UNKNOWN' } },
    causes: ['source-abnormal', 'target-offline', 'service-not-listening', 'policy-block', 'link-abnormal'].map(id => ({ id, status: 'unknown' })),
    items: [status('source', source, sourceDown), status('target', target, targetDown),
      { id: 'port', run_id, check: 'portEvidence', execution_status: 'completed', evidence: { status: 'NO_RECORD' } },
      { id: 'flow', run_id, check: 'policyEvidence', execution_status: 'completed', flow_summary: { count: 0 } }],
    field_checks: [
      { check: 'source-reachability', tool: 'instance-icmp', observation: { outcome: sourceReply, target: source.ip, observer } },
      { check: 'target-reachability', tool: 'instance-icmp', observation: { outcome: targetReply, target: target.ip, observer } },
      { check: 'instance-tcp', tool: 'instance-tcp', observation: { outcome, target: target.ip, port, observer } },
      { check: 'target-listener', tool: 'local-listener', observation: { state: listener, target_ip: target.ip, target_port: port,
        protocol: 'tcp', stage: listener === 'no_listener' ? 'proc-net' : 'local-interface', observed_at: at } },
    ],
  })
  const overview = render

  await t.test('1 旁路正常，图上分别显示实测方向，先请用户从源设备核实', () => {
    const report = sample()
    report.unified_conclusion.primaryRecommendation = { title: '核查目标主机的监听进程。' }
    report.items.push({ run_id, check: 'endpointVerification', execution_status: 'completed',
      endpoint_verification: { source: { status: 'NO_ELIGIBLE_DEVICE' } } })
    for (const standalone of [false, true]) {
      const html = render(report, [], standalone)
      assert.equal(heading(html), '本次辅助探测未发现连通异常。请在源终端重试业务，确认是否仍无法访问')
      for (const label of ['源端 ICMP 探测', '目的端 ICMP 探测', 'TCP 建连探测']) {
        assert.ok(html.includes(`<figcaption class="raw-label">${label}</figcaption>`))
      }
      const graph = overviewOf(html)
      assert.equal((graph.match(/class="topology"/gu) ?? []).length, 1)
      assert.doesNotMatch(graph, /class="map"/u)
      assert.equal((graph.match(/data-topology-node=/gu) ?? []).length, 3)
      assert.match(graph, /实际访问路径待核实/u)
      assert.match(graph, /<g class="topology-route"[^>]*data-route-type="business" data-link-status="pending"><path marker-end="url\(#fault-arrow-pending\)"/u)
      assert.match(graph, /class="topology-route-label"[^>]*data-route-type="probe"[^>]*>ICMP 有响应</u)
      assert.match(graph, /class="topology-route-label"[^>]*data-route-type="probe"[^>]*>TCP\/36000 可连接</u)
      assert.match(html, /请在 172\.16\.138\.197 上重新访问 172\.16\.138\.210:36000，确认实际业务是否仍失败/u)
      assert.doesNotMatch(html, /核查目标主机的监听进程|用户误报|根因已确认/u)
      assert.match(html, /还需从 172\.16\.138\.197 发起原访问/u)
      assert.match(html, /SOC 可发起建连测试的候选设备中没有 172\.16\.138\.197，本轮未能从该设备重试原访问。/u)
      assert.match(html, /探测记录 · TCP[\s\S]*探测发起点[\s\S]*探测目标/u)
      assert.match(html, /2026-11-30 15:20:00 至 2026-11-30 15:30:00/u)
    }
  })

  await t.test('探测点不一致时分别显示观察结果，不判定同一次旁路正常', () => {
    const report = sample()
    report.field_checks[2].observation.observer = { nodeIp: '192.0.2.30' }
    const html = overview(report)
    assert.notEqual(heading(html), '本次辅助探测未发现连通异常。请在源终端重试业务，确认是否仍无法访问')
    assert.equal((overviewOf(html).match(/data-topology-node=/gu) ?? []).length, 4)
    assert.match(overviewOf(html), /172\.16\.138\.228[\s\S]*192\.0\.2\.30/u)
    assert.equal((overviewOf(html).match(/<g class="topology-route"[^>]*data-route-type="probe"/gu) ?? []).length, 3)
  })

  await t.test('已查到的业务链路与旁路实测共享设备节点且保留故障段', () => {
    const report = sample()
    const firewall = { ip: '192.0.2.1', name: '防火墙' }
    report.items.push({ run_id, check: 'configuration-path', execution_status: 'completed',
      business_path: { complete: true, nodes: [source, firewall, target] },
      link_checks: [{ object: '防火墙（192.0.2.1） → 172.16.138.210', status: 'abnormal' }] })
    const graph = overviewOf(render(report))
    assert.equal((graph.match(/data-topology-node=/gu) ?? []).length, 4)
    assert.equal((graph.match(/<g class="topology-route"[^>]*data-route-type="business"/gu) ?? []).length, 2)
    assert.equal((graph.match(/<g class="topology-route"[^>]*data-route-type="probe"/gu) ?? []).length, 2)
    assert.match(graph, /<g class="topology-route"[^>]*data-route-type="business" data-link-status="fault"/u)
    assert.match(graph, /防火墙/u)
  })

  await t.test('按已知设备类型映射图标，未知中间设备保持圆点', () => {
    const report = sample()
    report.scope.source.assetType = 'host'
    report.scope.target.assetType = 'server'
    report.items.push({ run_id, check: 'configuration-path', execution_status: 'completed',
      business_path: { complete: true, nodes: [source,
        { ip: '192.0.2.1', assetType: 'switch', name: '设备一' },
        { ip: '192.0.2.2', assetType: 'router', name: '设备二' },
        { ip: '192.0.2.3', assetType: 'firewall', name: '设备三' },
        { ip: '192.0.2.4', assetType: 'middlebox', name: '设备四' }, target] } })
    const graph = overviewOf(render(report))
    assert.deepEqual([...graph.matchAll(/class="glyph ([^"]+)"/gu)].map(match => match[1]),
      ['screen', 'switch', 'router', 'wall', 'node', 'server', 'node'])
  })

  await t.test('2 源端可信离线证据与对照一致时收窄到源侧', () => {
    const html = overview(sample({ sourceDown: true, sourceReply: 'no_reply' }))
    assert.match(html, /优先核查源设备及其接入链路/u)
    assert.match(html, /SOC 当前判定源设备离线/u)
    const withoutSoc = overview(sample({ sourceReply: 'no_reply' }))
    assert.match(withoutSoc, /class="finding-title" id="finding-title">目标端口可连接，优先核对源端接入和原访问路径/u)
    assert.doesNotMatch(withoutSoc, /SOC 当前判定|根因已确认/u)
  })
  await t.test('3 目标可信离线证据与对照一致时收窄到目标侧', () => {
    const html = overview(sample({ targetDown: true, targetReply: 'no_reply', outcome: 'timeout' }))
    assert.match(html, /优先核查目的设备及其接入链路/u)
    const withoutSoc = overview(sample({ targetReply: 'no_reply', outcome: 'timeout' }))
    assert.match(withoutSoc, /class="finding-title" id="finding-title">目标地址未响应且端口连接超时，优先核对目标设备和接入链路/u)
    assert.doesNotMatch(withoutSoc, /SOC 当前判定|根因已确认|优先核对目标端口监听/u)
  })
  await t.test('4 两端有回应而端口失败，监听必须单独取证', () => {
    for (const outcome of ['refused', 'timeout']) {
      assert.match(overview(sample({ outcome })), /核对 172\.16\.138\.210 上的服务监听/u)
      assert.doesNotMatch(overview(sample({ outcome })), /服务没启动|当前未监听|根因已确认/u)
    }
    assert.match(overview(sample({ outcome: 'refused' })), /class="finding-title" id="finding-title">目标地址可达，TCP\/36000 连接被拒绝<\/h3>/u)
    const actual = overview(sample({ outcome: 'refused', listener: 'no_listener' }))
    assert.match(actual, /class="finding-title" id="finding-title">目标地址可达，TCP\/36000 当前未监听<\/h3>/u)
    assert.match(actual, /已在实际目标核对，TCP\/36000 当前未监听/u)
    assert.match(actual, /目标服务监听阶段。已核实 TCP\/36000 未监听/u)
    assert.match(actual, /核对 172\.16\.138\.210 上的服务进程状态/u)
    assert.doesNotMatch(actual, /根因已确认|服务没启动/u)
  })
  await t.test('5 旁路可达仍按原客户端实际路径和规则核查', () => {
    const html = overview(sample())
    assert.match(html, /如果仍失败，请记录报错和发生时间，以便核对这次访问的去程、回程和策略/u)
    assert.doesNotMatch(html, /根因已确认|已确认策略阻断|已确认链路故障/u)
  })

  await t.test('其他端口的探测与监听结果不会成为本连接概况', () => {
    const differentPort = sample({ outcome: 'refused', listener: 'no_listener' })
    differentPort.field_checks[2].observation.port = 8080
    differentPort.field_checks[3].observation.target_port = 8080
    assert.doesNotMatch(overview(differentPort), /class="finding-title" id="finding-title">[^<]*(连接被拒绝|未监听)/u)
    assert.doesNotMatch(overview(differentPort), /<strong>故障定位<\/strong>　目标端口建连阶段/u)
  })
})

test('行内证据保留同次 Run 脱敏回执', () => {
  const runId = 'run-evidence-panel'
  const html = render({
    kind: 'business-access', run_id: runId,
    items: [
      { check: 'portEvidence', run_id: runId, execution_status: 'completed',
        raw_receipt_refs: [{ run_id: runId, receipt_id: 'current' }, { run_id: 'older', receipt_id: 'prior' }] },
    ],
  }, [
    { id: 'current', text: '<sample>已脱敏</sample>', truncated: false },
    { id: 'prior', text: '其他 Run 的回执' },
  ])
  assert.match(html, /aria-controls="evidence-1">证据 \[1\]/u)
  assert.match(html, /id="evidence-1".*hidden>.*<figcaption class="raw-label">SOC 端口查询<\/figcaption>/u)
  assert.doesNotMatch(html, /<dialog|完整证据目录/u)
  assert.match(html, /&lt;sample&gt;已脱敏&lt;\/sample&gt;/u)
  assert.doesNotMatch(html, /其他 Run 的回执/u)
})

test('链路和策略展开将重复缺口合并成两条并只高亮本次结论依赖的字段', () => {
  const run_id = 'run-understandable-path'
  const report = {
    kind: 'business-access', run_id,
    scope: { source: { ip: '192.0.2.10' }, target: { ip: '198.51.100.20' }, protocol: 'tcp', port: 443 },
    items: [
      { run_id, check: 'unique-endpoints', execution_status: 'completed', identity: { source: 'resolved', target: 'unknown' },
        endpoint_identities: { source: { status: 'resolved' }, target: { status: 'not_found' } } },
      { run_id, check: 'pathEvidence', execution_status: 'completed', related_devices: [], raw_receipt_refs: [{ run_id, receipt_id: 'path' }],
        gaps: [
          '端点未登记，未补查策略和日志', '无已返回候选设备策略，不证明无设备或无过滤', '端点未登记，未补查策略和日志',
          'SOC 未取得可核的路径流量结果，不能按零匹配解释', 'SOC 未确认请求的查询窗，或返回的查询窗与冻结范围不一致',
          '未核实路径流量观察的采集范围', '未证实路径流量结果完整；不能把已返回数量当作全部日志数量',
          '上游未提供可核观测时间；查询窗口和记录时间不替代观测时间',
        ] },
    ],
  }
  const content = { code: 200, status: 'OTHER_STATUS', data: { status: 'NOT_QUERIED', collectedPolicySearch: { status: 'NOT_QUERIED' } } }
  const receipts = [{ id: 'path', operation: 'get_graph_path_evidence', content }]
  for (const standalone of [false, true]) {
    const html = render(report, receipts, standalone)
    assert.match(html, /源设备 192\.0\.2\.10<\/strong> SOC 台账已匹配[\s\S]*目标设备 198\.51\.100\.20<\/strong> SOC 台账无匹配记录/u)
    assert.match(html, /SOC 没有返回这次访问经过设备的策略结果/u)
    const panel = html.slice(html.indexOf('id="evidence-2"'), html.indexOf('id="advice-title"'))
    assert.match(panel, /SOC 台账未匹配到目标设备，无法按设备查询相关策略和日志/u)
    assert.doesNotMatch(html, /不能按零匹配解释|查询窗口和记录时间不替代观测时间|身份 \{/u)
    const hits = [...html.matchAll(/<strong class="raw-highlight">([^]*?)<\/strong>/gu)].map(match => match[1])
    assert.equal(hits.filter(hit => hit.includes('NOT_QUERIED')).length, 2)
    assert.ok(hits.every(hit => !hit.includes('OTHER_STATUS') && !hit.includes('200')))
  }
})

test('候选链路的报文只高亮已进入报告的分段和证据类型', () => {
  const run_id = 'run-highlight-candidate'
  const shown = { from: { id: 'asset:1', name: '主机' }, to: { id: 'asset:2', name: '交换机' }, evidence: 'MAC_LEARNING' }
  const candidates = [{ sections: [{ steps: [shown] }] }]
  const rawSteps = [
    { from: 'asset:1', to: 'asset:2', evidence: 'MAC_LEARNING' },
    { from: 'ignored:1', to: 'ignored:2', evidence: 'OTHER_CLUE' },
  ]
  const html = render({
    kind: 'business-access', run_id, items: [{ run_id, check: 'configuration-path', execution_status: 'completed',
      candidate_path: { candidates }, raw_receipt_refs: [{ run_id, receipt_id: 'path' }] }],
  }, [{ id: 'path', operation: 'get_graph_path_query', content: { data: { networkPath: { candidates: [{ sections: [{ steps: rawSteps }] }] } } } }])
  const hits = [...html.matchAll(/<strong class="raw-highlight">([^]*?)<\/strong>/gu)].map(match => match[1])
  assert.equal(hits.length, 3)
  assert.match(hits.join(' '), /asset:1.*asset:2.*MAC_LEARNING/u)
  assert.doesNotMatch(hits.join(' '), /ignored|OTHER_CLUE/u)
})

test('候选策略、入站记录和告警只显示用户能行动的结果', () => {
  const run_id = 'run-candidate-wording'
  const item = (check, data) => ({ run_id, check, execution_status: 'completed', ...data })
  const source = { ip: '192.0.2.11' }, target = { ip: '198.51.100.22' }
  const field_checks = [{ check: 'instance-tcp', tool: 'instance-tcp',
    observation: { outcome: 'refused', target: target.ip, port: 443, observer: { nodeIp: '192.0.2.30' } } }]
  const unified_conclusion = { primaryRecommendation: {
    title: '核清 198.51.100.22:443/TCP 的后端和观察设备绑定',
    completionCriteria: '目标 198.51.100.22（资产 27） 未取得唯一的 edr_agent 资产来源；未检索事件。 请核原资产、采集来源和网卡，不以同 IP 代替同设备。',
  } }
  const html = render({ kind: 'business-access', run_id, scope: { source, target, port: 443, protocol: 'tcp' }, field_checks, unified_conclusion, items: [
    item('pathEvidence', { related_devices: [{ id: '1' }], gaps: [
      '仅查询 OPNsense 防火墙决策日志；无记录不代表不通，亦不证明日志采集完整',
      '日志仅证明窗口内的观测；放行或双向记录不等于握手成功，不能证明当前可通',
      '各跳记录未确认为同一会话；NAT 转换前后地址及非对称回程尚未关联',
      '已按指定历史时段查询既有日志（未发探测）；日志仍可能延迟入库，时间与地址端口匹配不等于同一会话',
      '设备 dev-f3ac76860c8b 缺少目的地址的路由证据',
      '部分已采集规则无法完整解析，未将其当作不匹配或放行',
      '候选配置及相关设备不证明实际经过顺序、规则生效或放行/阻断',
    ] }),
    item('targetConnection', { evidence: { status: 'BINDING_UNAVAILABLE' },
      message: '目标未取得唯一的 edr_agent 资产来源；未检索事件。', gaps: ['目标未取得唯一的 edr_agent 资产来源；未检索事件。'] }),
    item('target-alerts', { execution_status: 'failed',
      request_attempts: [{ status: 'failed', name: 'list_detect_alert', http_status: 200, error: '500 告警查询正在准备中，请稍后重试' }] }),
  ] })
  assert.doesNotMatch(html, /核对目标主机的入站连接/u)
  assert.match(html, /核对访问流量和策略[\s\S]*SOC 未确认是否覆盖整条路径和整个故障时段/u)
  assert.doesNotMatch(html, /targetConnection|edr_agent|dev-f3ac76860c8b|HTTP 200|list_detect_alert/u)
  assert.match(html, /告警查询正在准备中，请稍后重试/u)
  assert.match(html, /核对 198\.51\.100\.22:443\/TCP 对应的主机和日志来源/u)
})

test('同一步的查询回执在聊天节选和完整报告中保留各自的短标题和查询对象', () => {
  const run_id = 'run-multiple-receipt-labels'
  const source = { ip: '192.0.2.10' }, target = { ip: '198.51.100.20' }
  const started_at = '2026-12-01T14:36:19.123Z'
  const connection = { srcIp: source.ip, dstIp: target.ip, port: 443 }
  const raw_receipts = [
    { id: 'path', operation: 'get_graph_path_query', started_at,
      arguments: { ...connection, token: 'secret-argument' }, raw: { path: [] } },
    { id: 'acl', operation: 'get_reachability_acl_hit', started_at, arguments: connection,
      error: 'SOC 查询超时', raw: null },
    { id: 'path-retry', operation: 'get_graph_path_query', started_at: '2026-12-01T14:36:21Z',
      arguments: connection, raw: { data: { reason: 'DST_NOT_FOUND' }, description: 'A'.repeat(230_000) } },
  ]
  const items = [{ run_id, check: 'configuration-path', execution_status: 'completed',
    raw_receipt_refs: raw_receipts.map(({ id }) => ({ run_id, receipt_id: id })) }]
  const artifacts = createFaultReportArtifacts(template, describeFaultReportTemplate(template, 'a'.repeat(40)))({
    kind: 'business-access', run_id, scope: { source, target, protocol: 'tcp', port: 443 }, items, raw_receipts,
  })
  for (const id of ['chat', 'report']) {
    const body = artifacts.find(artifact => artifact.id === id).body
    const { report, receipts } = JSON.parse(body.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)[1])
    assert.equal(receipts[2].truncated, id === 'chat')
    const html = render(report, receipts, id === 'report')
    const labels = [...html.matchAll(/<figcaption class="raw-label">([^<]*)<\/figcaption>/gu)].map(match => match[1])
    assert.deepEqual(labels, ['SOC 路径查询 1', 'SOC 策略匹配', 'SOC 路径查询 2'])
    assert.match(html, /SOC 路径查询 1<\/figcaption>[^<]*(?:<[^>]+>)*192\.0\.2\.10 → 198\.51\.100\.20:443 · 2026-12-01 14:36:19/u)
    assert.match(html, /SOC 查询超时/u)
    assert.match(html, /SOC 路径查询 2<\/figcaption>[^<]*(?:<[^>]+>)*192\.0\.2\.10 → 198\.51\.100\.20:443 · 2026-12-01 14:36:21/u)
    assert.match(html, /<strong class="raw-highlight">[^]*?DST_NOT_FOUND&quot;<\/span><\/strong>/u)
    assert.doesNotMatch(html, /secret-argument/u)
  }
})

test('短依据直接显示，多条依据按同次证据和设备逐条列出', () => {
  const runId = 'run-inline-evidence'
  const report = {
    kind: 'business-access', run_id: runId,
    scope: { source: { ip: '192.0.2.10' }, target: { ip: '198.51.100.20' }, protocol: 'tcp', port: 8080 },
    items: [
      {
        id: 'port', run_id: runId, check: 'portEvidence', execution_status: 'completed',
        observation_mode: 'SOC_LATEST', message: 'SOC暂无端口记录，待核查监听状态',
        evidence: { status: 'NO_RECORD' },
      },
      { id: 'policy', run_id: runId, check: 'pathEvidence', execution_status: 'completed', candidate_policy_checks: [
        { object: '防火墙 A（192.0.2.1）', message: '有 2 条规则还没解析' },
        { object: '防火墙 B（192.0.2.2）', message: '有 1 条规则还没解析' },
        { object: '另一防火墙（192.0.2.1）', message: '另一台设备的记录' },
      ] },
      { id: 'path', run_id: runId, check: 'configuration-path', execution_status: 'completed',
        business_path: { complete: false }, gaps: [{ reason: '首跳还没查到' }, { reason: '回程还没查到' },
          { reason: '已有 NAT 生效快照，采集时间 2026-11-03T09:45:04.184181，待核对。' }] },
      { id: 'prior', run_id: 'older', check: 'routeEvidence', execution_status: 'completed' },
      { id: 'route', run_id: runId, check: 'routeEvidence', execution_status: 'completed',
        evidence: { status: 'CANDIDATES', candidates: [{}] },
        gaps: [{ reason: '首跳还没查到' }, { reason: 'SOC路由候选 status=CANDIDATES，candidates=1项' }] },
    ],
    causes: [{ id: 'service-not-listening', status: 'unknown' }, { id: 'link-abnormal', status: 'unknown' }],
    unified_conclusion: {
      primaryRecommendation: { title: '核对目标主机的监听服务', evidenceRefs: ['port'] },
      followupRecommendations: [
        {
          title: '核对 192.0.2.1 和 192.0.2.2 的规则',
          evidenceRefs: ['policy'],
          evidenceObjects: [
            { factId: 'policy', kind: 'candidate_policy_checks', object: '防火墙 A（192.0.2.1）' },
            { factId: 'policy', kind: 'candidate_policy_checks', object: '防火墙 B（192.0.2.2）' },
          ],
        },
        { title: '补齐链路证据', evidenceRefs: ['path', 'route', 'port', 'prior', 'port'] },
      ],
    },
  }
  const html = render(report)
  const advice = html.split('3. 处置建议')[1]
  assert.match(advice, /<ol class="advice-list">/u)
  assert.doesNotMatch(advice, /<details|另一防火墙|另一台设备的记录|\[F\d\]/u)
  assert.match(html, /防火墙 A（192\.0\.2\.1）.*防火墙 B（192\.0\.2\.2）/u)
  assert.match(html, /首跳还没查到.*回程还没查到.*采集时间 2026-11-03 09:45:04/u)
  assert.doesNotMatch(html, /2026-11-03T09:45:04|目标服务未监听（198\.51\.100\.20:8080\/TCP）/u)
})

test('候选路由说清查到什么，保留实际路径待核实', () => {
  const runId = 'run-route-candidates'
  const html = render({ kind: 'business-access', run_id: runId, causes: [{ id: 'link-abnormal' }],
    items: [{ id: 'route', check: 'routeEvidence', run_id: runId, execution_status: 'completed',
      evidence: { status: 'CANDIDATES', candidates: [{ id: 1 }, { id: 2 }] } }],
  })
  assert.match(html, /查到候选路由，实际走哪一条还要核实（共 2 条）/u)
  assert.doesNotMatch(html, /CANDIDATES（未定义状态）/u)
})

test('设备排故概况区分 SOC 记录与业务影响，核查依据分开保留来源和每条缺口', () => {
  const run_id = 'run-offline-render-fixture'
  const asset = { assetId: 42, ip: '192.0.2.42' }
  const base = { run_id, ...asset, execution_status: 'completed' }
  const html = render({
    kind: 'device-offline', run_id, scope: { asset },
    items: [
      { ...base, id: 'resolve', check: 'resolve' },
      { ...base, id: 'status', check: 'soc-state', reported_state: 'OFFLINE' },
      {
        ...base, id: 'alerts', check: 'alerts', message: '读取了 SOC 告警记录',
        gaps: [
          { reason: '告警保留期未经核对' },
          { reason: '应用值班交接记录尚未读取' },
          { reason: '缺少该业务的可用性回执' },
        ],
      },
      {
        ...base, id: 'management', check: 'management-observation', execution_status: 'not_executed',
        message: '本次未取得管理侧实时响应',
      },
      { ...base, id: 'old', run_id: 'older', check: 'soc-state', reported_state: 'ONLINE' },
    ],
    unified_conclusion: {
      impactScope: { confirmedImpact: false },
      primaryRecommendation: { title: '核对这台设备的现状', evidenceRefs: ['status', 'alerts', 'management', 'old'] },
    },
  })
  assert.match(html, /SOC 记录显示设备离线/u)
  assert.match(html, /核对资产纳管情况[\s\S]*设备 192\.0\.2\.42<\/strong> SOC 台账已匹配/u)
  assert.match(html, /读取了 SOC 告警记录/u)
  assert.doesNotMatch(html, /本次未取得管理侧实时响应|尚未核实设备状态是否影响业务/u)
  for (const gap of ['告警保留期未经核对', '应用值班交接记录尚未读取', '缺少该业务的可用性回执'])
    assert.ok(html.includes(gap))
  assert.doesNotMatch(html, /SOC 记录显示设备在线/u)
})

test('设备状态同步使用中性标题，只显示本次同步检查的观测', () => {
  const run_id = 'run-offline-sync-wording'
  const report = {
    kind: 'device-offline', run_id,
    scope: { asset: { assetId: 197, ip: '192.0.2.197' } },
    causes: [
      { id: 'device-offline', title: '设备离线', status: 'unknown' },
      { id: 'soc-data-not-updated', title: 'SOC数据未更新', status: 'unknown' },
    ],
    unified_conclusion: { rootCause: { statusCode: 'UNKNOWN', note: '不以证据不足填充具体根因' } },
    items: [{
      run_id, id: 'live-state', check: 'soc-state', online: 'online', execution_status: 'completed',
      stateEvidence: { signals: [{ source: 'PROBE_OR_COLLECTION_CONFIRMATION', validity: 'CURRENT', supportsOnline: true,
        outcome: 'reachable', observedAt: '2026-11-28T17:06:57' }] },
    }, {
      run_id: 'older-run', id: 'old-sync', check: 'state-synchronization', execution_status: 'completed', message: '旧运行中的同步记录',
    }],
  }
  const first = render(report)
  assert.match(first, /请核对报障时的上下线记录和告警/u)
  assert.match(first, /SOC 记录显示设备在线/u)
  assert.match(first, /本次未核实设备状态是否及时同步到 SOC/u)
  assert.doesNotMatch(first, /SOC数据未更新|旧运行中的同步记录/u)
  report.items.push({ run_id, id: 'new-sync', check: 'state-synchronization', execution_status: 'completed',
    message: '已匹配设备上报与 SOC 接收记录' })
  const withSync = render(report)
  assert.match(withSync, /核对设备状态同步.*已匹配设备上报与 SOC 接收记录/u)
  assert.doesNotMatch(withSync, /本次未核实设备状态是否及时同步到 SOC/u)
})

test('探测可达与旧心跳分别显示，候选设备不串成已确认路径', () => {
  const runId = 'run-probe-and-path'
  const fixture = {
    kind: 'business-access', run_id: runId, scope: { protocol: 'tcp', port: 8080 },
    causes: [{ id: 'target-offline', status: 'unknown' }, { id: 'authentication', status: 'unknown' }],
    items: [
      { id: 'target', run_id: runId, check: 'target-soc-state', execution_status: 'completed', online: 'online',
        stateEvidence: { signals: [
          { source: 'PROBE_OR_COLLECTION_CONFIRMATION', outcome: 'reachable', validity: 'CURRENT', supportsOnline: true, observedAt: '2026-11-26T06:28:53Z' },
          { source: 'AGENT_HEARTBEAT', validity: 'EXPIRED', observedAt: '2026-11-10T00:57:59Z' },
        ] } },
      { id: 'path', run_id: runId, check: 'configuration-path', execution_status: 'completed',
        business_path: { complete: false, nodes: [{ name: '源端', ip: '192.0.2.10' }, { name: '目标', ip: '192.0.2.20' }] },
        related_devices: [{ id: 'fw-a', name: '候选防火墙甲' }, { id: 'fw-b', name: '候选防火墙乙' }] },
    ],
  }
  const html = render(fixture)
  assert.match(html, /（地址可达）/u)
  assert.match(html, /SOC 探测记录为可达.*代理心跳已过期/u)
  assert.match(html, /TCP\/8080 是否可用仍需核实/u)
  assert.doesNotMatch(overviewOf(html), /候选防火墙甲|候选防火墙乙/u)
  const path = fixture.items[1].business_path
  path.complete = true
  path.nodes.splice(1, 0, { name: '已核对设备' })
  assert.ok(pathsOf(render(fixture)).includes('192.0.2.10 → 已核对设备 → 192.0.2.20'))
})

test('有同次探测反证时报告排除本轮目标离线，目标监听仍是独立缺口', () => {
  const runId = 'run-current-probe'
  const target = { ip: '198.51.100.10', assetId: 2 }
  const html = render({
    kind: 'business-access', run_id: runId, scope: { target, protocol: 'tcp', port: 8080 },
    causes: [
      { id: 'target-offline', status: 'refuted', refutation: { evidence_ids: ['target-current-probe'] } },
      { id: 'service-not-listening', status: 'unknown' },
    ],
    items: [
      { id: 'target', run_id: runId, check: 'target-soc-state', execution_status: 'completed',
        ...target, online: 'online', observation_mode: 'SOC_LATEST',
        atoms: [{ id: 'target-current-probe', object_id: 'asset:2', predicate: 'target-online', value: true,
          applicability: 'applicable', result: 'observed', provenance_verified: true, observation_mode: 'SOC_LATEST' }],
        stateEvidence: { timeBasis: 'DATABASE_LOCAL', signals: [
          { source: 'PROBE_OR_COLLECTION_CONFIRMATION', outcome: 'reachable', validity: 'CURRENT',
            observedAt: '2026-11-27T18:05:20.118321', supportsOnline: true },
          { source: 'AGENT_HEARTBEAT', validity: 'EXPIRED', observedAt: '2026-11-10T08:57:59.298349' },
        ] } },
      { id: 'listener', run_id: runId, check: 'portEvidence', execution_status: 'completed', evidence: { status: 'NO_RECORD' } },
    ],
  })
  assert.match(html, /已排除本轮目标设备离线假设。/u)
  assert.match(html, /SOC 查询成功，所查范围内无匹配记录/u)
  assert.match(html, /（设备在线）/u)
  assert.match(html, /SOC 探测记录为可达，观测时间 2026-11-27 18:05:20。/u)
  assert.match(html, /SOC 标记代理心跳已过期，最后心跳时间 2026-11-10 08:57:59。/u)
  assert.match(html, /端口状态待核查/u)
})

test('同一报告分别展示 SOC 路径查询的真实错误和成功查询流量零匹配', () => {
  const run = 'run-soc-path-timeout'
  const html = render({
    run_id: run, kind: 'business-access',
    input: { source: { ip: '192.0.2.13' }, target: { ip: '192.0.2.12' }, protocol: 'tcp', port: 8081 },
    items: [
      { id: 'path', run_id: run, check: 'configuration-path', execution_status: 'failed', message: '请求 HTTP 504，查询路径超时' },
      { id: 'route', run_id: run, check: 'routeEvidence', execution_status: 'failed',
        request_attempts: [{ name: 'get_reachability_route_candidates', status: 'failed', error: '读取路由候选超时' }] },
      { id: 'flows', run_id: run, check: 'policyEvidence', execution_status: 'completed', flow_summary: { count: 0, passed_count: 0, failed_count: 0 } },
    ],
    causes: [{ id: 'link-abnormal', status: 'unknown' }, { id: 'policy-block', status: 'unknown' }],
  })
  assert.match(html, /SOC 业务路径查询失败.*HTTP 504/u)
  assert.match(html, /SOC 候选路由查询失败.*读取路由候选超时/u)
  assert.match(html, /SOC 策略流量查询成功，所查范围内匹配记录 0 条/u)
  assert.doesNotMatch(html, /业务认证异常/u)
})
