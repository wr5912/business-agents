import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { runInNewContext } from 'node:vm'
import test from 'node:test'

const template = await readFile(new URL('../dsh/workspace/.agents/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')

function render(report) {
  const parts = [...template.matchAll(/<template data-fault-part="([^"]+)">([\s\S]*?)<\/template>/gu)]
    .map(([, part, innerHTML]) => ({ dataset: { faultPart: part }, innerHTML }))
  const payload = { textContent: JSON.stringify({ report, receipts: [] }) }
  const result = { innerHTML: '' }
  const mount = { replaceWith() {} }
  const document = {
    querySelectorAll: () => parts,
    getElementById: id => id === 'fault-presentation-data' ? payload : id === 'fault-mount' ? mount : null,
    createElement: () => result,
  }
  runInNewContext(template.match(/<script data-fault-renderer>([\s\S]*?)<\/script>/u)[1], { document })
  return result.innerHTML
}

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
  assert.match(html, /class="judgement-lead">拒绝</u)
  for (const original of ['deny（拒绝）', 'pass（放行）', 'DOWN（接口断开）']) assert.ok(html.includes(original))
  assert.match(html, /实际阻断待核实/u)
})

test('无效 SOC 状态、无记录、未知和有效离线分别显示', () => {
  for (const [raw, message] of [
    ['undefine', 'undefine（返回异常，缺少有效结果）'],
    ['NO_RECORD', 'NO_RECORD（无记录）'],
    ['UNKNOWN', 'UNKNOWN（状态未知）'],
    ['OFFLINE', 'OFFLINE（离线）'],
    ['UNRECOGNIZED', 'UNRECOGNIZED（未定义状态）'],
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

test('已确认根因优先交付并引用同次证据，未覆盖项继续如实列出', () => {
  const runId = 'run-root-fixture'
  const title = '防火墙 A 的测试规则拒绝了本次连接'
  const html = render({
    kind: 'business-access', run_id: runId,
    unified_conclusion: { rootCause: {
      statusCode: 'CONFIRMED', title, supportingFacts: ['old-fact'],
    } },
    items: [
      { id: 'block-fact', check: 'policyEvidence', execution_status: 'completed', run_id: runId },
      { id: 'old-fact', check: 'pathEvidence', execution_status: 'completed', run_id: 'run-earlier' },
    ],
    causes: [
      { id: 'policy-block', title, status: 'confirmed', confirmation: { evidence_ids: ['block-fact'] } },
      { id: 'target-offline', status: 'unknown' },
    ],
  })
  assert.ok(html.includes(`<strong>已确认根因 · ${title}</strong>`))
  assert.match(html, /class="reading-note">同次排查依据 F1。<\/p>/u)
  assert.match(html, /尚未覆盖/u)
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
  assert.match(html, /class="judgement-lead">根因结论待核对<\/p>/u)
  assert.match(html, /原运行缺少可核对的同次根因依据/u)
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
  assert.match(html, /offline（离线）/u)
  assert.match(html, /2026-11-23T14:32:53.020255（SOC 原值，时区未标明）/u)
  assert.match(html, /心跳已过期/u)
  assert.match(html, /class="reading-note">下一步建议核对目标端接入口的运行状态和采集时间。<\/p>/u)
})
