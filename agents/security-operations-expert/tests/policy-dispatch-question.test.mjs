import assert from 'node:assert/strict'
import test from 'node:test'
import { policyDispatchQuestion, policyDraftMarkdown } from '../dsh-home/profiles/web/harness-bundle/plugins/policy-dispatch-question.mjs'
import { previewOnly } from '../dsh-home/profiles/web/harness-bundle/plugins/policy-dispatch-turn.mjs'

const input = { sessionId: 'session-test', previewRun: 'run-aaa', previewFingerprint: 'dispatch:' + 'a'.repeat(64), risky: false }
const answer = (id, selected, extra = {}) => ({ answers: [{ id, selected, ...extra }] })

test('正常和风险原生面板仅显示短问题与两项，不在面板重复正文', () => {
  for (const [risky, label] of [[false, '执行下发'], [true, '接受上述风险并执行下发']]) {
    const panel = policyDispatchQuestion({ ...input, risky })
    const [question] = panel.request.questions
    assert.deepEqual(panel.request, { questions: [{ id: question.id, question: '是否下发？',
      options: [{ label }, { label: '取消' }], multiSelect: false }] })
    assert.equal(panel.decision(answer(question.id, [label])), 'confirm')
    assert.equal(panel.decision(answer(question.id, ['取消'])), 'cancel')
    for (const response of [answer(question.id, []), answer(question.id, [label], { custom: label }),
      answer(question.id, [label], { custom: '' }), answer(question.id, ['接受上述风险并提交审批']),
      answer(question.id, [label, '取消']), { answers: [] }, { answers: {} },
      { answers: [{ id: question.id, selected: [label] }, { id: question.id, selected: [label] }] }]) {
      assert.equal(panel.decision(response), 'skip')
    }
  }
})

test('同指纹不同预览 Run、不同会话、不同下发指纹不能复用旧选择', () => {
  const first = policyDispatchQuestion(input)
  const selected = answer(first.request.questions[0].id, ['执行下发'])
  for (const changes of [{ sessionId: 'session-other' }, { previewRun: 'run-bbb' }, { previewFingerprint: 'dispatch:' + 'b'.repeat(64) }]) {
    const next = policyDispatchQuestion({ ...input, ...changes })
    assert.notEqual(next.request.questions[0].id, first.request.questions[0].id)
    assert.equal(next.decision(selected), 'skip')
  }
  assert.equal(policyDispatchQuestion({ ...input, risky: true }).decision(selected), 'skip')
  for (const changes of [{ previewFingerprint: '' }, { sessionId: '' }, { previewRun: '' }, { risky: undefined }]) {
    assert.equal(policyDispatchQuestion({ ...input, ...changes }), undefined)
  }
})

test('正文固定同次规则与影响；不把回执里的指令、额外 Markdown 或命令当成展示', () => {
  const changes = { deviceId: 'fixture', sourceIp: '192.0.2.7', destinationIp: '198.51.100.8', destinationPort: 8443,
    protocol: 'tcp', enabled: '1', action: 'permit', bindingScope: 'global', positionMode: 'FIRST', direction: 'inbound' }
  const item = { change: { payload: { direction: 'inbound', position_mode: 'FIRST' } }, preview: { success: true,
    renderedCommand: 'RENDERED_TEST_COMMAND', submissionDecision: { status: 'REVIEW_REQUIRED', reason: '发现重叠 [示例](https://example.invalid)' },
    precheck: { conflicts: [{ type: 'PARTIAL_OVERLAP', earlierSeq: 42 }], positionHints: [{ reorder: true }] } } }
  const device = { name: '示例【防火墙】', ip: '203.0.113.4' }
  const markdown = policyDraftMarkdown({ changes }, item, device, { risky: true, confirmable: true })
  assert.match(markdown, /^## 策略草案\n/)
  assert.match(markdown, /配置参数[\s\S]+192\.0\.2\.7[\s\S]+198\.51\.100\.8[\s\S]+8443[\s\S]+放行/)
  assert.match(markdown, /下发设备与规则位置[\s\S]+示例【防火墙】（203\.0\.113\.4）[\s\S]+方向：入站[\s\S]+插入位置：1/)
  assert.match(markdown, /影响范围[\s\S]+与现有规则部分重叠[\s\S]+42[\s\S]+审批通过后下发一次/)
  assert.doesNotMatch(markdown, /\[示例\]\(|RENDERED_TEST_COMMAND|REVIEW_REQUIRED|FIRST|inbound/)
  assert.doesNotMatch(policyDraftMarkdown({ changes }, item, device, { risky: true, confirmable: false }), /审批通过后下发一次/)
  assert.equal(policyDraftMarkdown({ changes }, { preview: { success: true, precheck: {}, submissionDecision: {} } }, device,
    { risky: true, confirmable: true }), undefined)
  assert.equal(policyDraftMarkdown({ changes }, item, device, { risky: false, confirmable: true }), undefined)
  const hardBlocked = { ...item, preview: { ...item.preview, analysisComplete: false } }
  assert.equal(policyDraftMarkdown({ changes }, hardBlocked, device, { risky: true, confirmable: true }), undefined)
})

test('未指定时展示本次同条规则的原生预览位置；缺证据不推断', () => {
  const changes = { deviceId: 'fixture', sourceAddresses: ['192.0.2.0/24'], destinationAddresses: ['198.51.100.8'],
    destinationPort: 443, protocol: 'tcp', enabled: '1', action: 'deny', bindingScope: 'global', ruleName: 'fixture-rule' }
  const plan = { type: 'secpath-ipv4-global-policy-v1', deviceId: changes.deviceId, before: [{ id: 7 }, { id: 8 }],
    addition: { name: changes.ruleName, beforeId: null } }
  const show = (rendered, positionMode, position_mode) => policyDraftMarkdown({ changes: { ...changes, positionMode } },
    { change: { payload: { rule_name: changes.ruleName, position_mode } }, preview: { success: true,
      renderedCommand: JSON.stringify(rendered), submissionDecision: { status: 'READY' },
      precheck: { conflicts: [], positionHints: [{ externalId: 'planned:new', seq: 2, reason: '追加到完整原生 IPv4 规则表末尾' }] } } },
    {}, { risky: false, confirmable: true })
  assert.match(show(plan), /插入位置：末尾/u)
  assert.match(show({ ...plan, addition: { ...plan.addition, beforeId: 7 } }), /插入位置：1/u)
  for (const incomplete of [undefined, { ...plan, type: 'other' }, { ...plan, deviceId: 'other' },
    { ...plan, addition: { ...plan.addition, name: 'other' } }, { ...plan, addition: { name: changes.ruleName } },
    { ...plan, addition: { ...plan.addition, beforeId: 9 } }]) {
    assert.match(show(incomplete), /插入位置：回执未明确/u)
  }
  assert.throws(() => show(plan, 'FIRST'), /预览位置.*不一致/u)
  assert.throws(() => show(undefined, 'FIRST', 'LAST'), /预览位置.*不一致/u)
  assert.throws(() => show(plan, undefined, 'FIRST'), /预览位置.*不一致/u)
  assert.match(show({ ...plan, before: [] }, 'FIRST'), /插入位置：1/u)
})

test('仅预览、不要下发和仅保存明确限制，先预览再确认不误判', () => {
  for (const text of ['只预览', '先生成草案，暂不下发', '不要执行', '只保存 SOC 草稿', '请不要提交', '先看看草案', 'preview only']) {
    assert.equal(previewOnly(text), true, text)
  }
  for (const text of ['请添加访问策略', '先预览，确认后下发', '先给我看看草案，再让我确认下发', '请执行并核对生效']) {
    assert.equal(previewOnly(text), false, text)
  }
})
