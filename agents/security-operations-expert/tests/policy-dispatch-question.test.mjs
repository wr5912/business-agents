import assert from 'node:assert/strict'
import test from 'node:test'
import { policyDispatchQuestion } from '../dsh/managed/policy-dispatch-question.mjs'

const input = { sessionId: 'session-test', previewFingerprint: 'dispatch:' + 'a'.repeat(64), summary: '设备和规则的冻结预览', risks: [] }
const answer = (id, selected, extra = {}) => ({ answers: [{ id, selected, ...extra }] })

test('正常和风险面板都只有执行与取消，正向选择明示授权审批和下发一次', () => {
  for (const [risks, label] of [[[], '执行下发'], [['存在一条规则重叠'], '接受上述风险并执行下发']]) {
    const panel = policyDispatchQuestion({ ...input, risks })
    const [question] = panel.request.questions
    assert.equal(panel.request.questions.length, 1)
    assert.equal(question.multiSelect, false)
    assert.match(question.question, /授权 SOC 指定服务账号审批本次变更，并在审批通过后下发一次/)
    assert.deepEqual(question.options.map(option => option.label), [label, '取消'])
    if (risks.length) assert.match(question.question, /存在一条规则重叠/)
    assert.equal(panel.confirmed(answer(question.id, [label])), true)
    for (const response of [answer(question.id, ['取消']), answer(question.id, []), answer(question.id, [label], { custom: label }),
      answer(question.id, ['接受上述风险并提交审批']), answer(question.id, [label, '取消']), { answers: [] },
      { answers: [{ id: question.id, selected: [label] }, { id: question.id, selected: [label] }] }]) {
      assert.equal(panel.confirmed(response), false)
    }
  }
})

test('会话、预览或风险改变时旧按钮回执不能匹配', () => {
  const first = policyDispatchQuestion(input)
  const selected = answer(first.request.questions[0].id, ['执行下发'])
  for (const changes of [{ sessionId: 'session-other' }, { previewFingerprint: 'dispatch:' + 'b'.repeat(64) }, { summary: '不同规则' }, { risks: ['变化的风险'] }]) {
    const next = policyDispatchQuestion({ ...input, ...changes })
    assert.notEqual(next.request.questions[0].id, first.request.questions[0].id)
    assert.equal(next.confirmed(selected), false)
  }
  for (const changes of [{ previewFingerprint: '' }, { summary: '' }, { risks: [''] }, { risks: ['a'.repeat(601)] }]) {
    assert.equal(policyDispatchQuestion({ ...input, ...changes }), undefined)
  }
})
