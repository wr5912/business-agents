import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const packageRoot = new URL('../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/', import.meta.url)
const { exports } = JSON.parse(readFileSync(new URL('package.json', packageRoot)))
const { decodeInspectionReceipt, inspectionRequestErrorText } = await import(new URL(exports['./inspection-receipt-v1'], packageRoot).href)
const block = value => ({ type: 'text', text: JSON.stringify(value) })

test('巡检回执优先使用结构化内容，兼容两种文本封装并返回完整业务对象', () => {
  const reply = { code: 0, data: { rows: [{ assetId: 1 }] }, observedAt: '2026-11-20T00:00:00Z' }
  assert.equal(decodeInspectionReceipt(reply), reply)
  assert.equal(decodeInspectionReceipt({ structuredContent: reply, content: [block({ code: 500 })] }), reply)
  assert.deepEqual(decodeInspectionReceipt({ content: [block(reply)], contents: [block({ code: 500 })] }), reply)
  assert.deepEqual(decodeInspectionReceipt({ contents: [block(reply)] }), reply)
  assert.deepEqual(decodeInspectionReceipt({ content: [{ text: '{"code":200,' }, {}, { text: '"data": []}' }] }), { code: 200, data: [] })
  assert.deepEqual(decodeInspectionReceipt({ structuredContent: null, contents: [block(reply)] }), reply)
  assert.deepEqual(decodeInspectionReceipt({ data: [], ok: false }), { data: [], ok: false })
  assert.deepEqual(decodeInspectionReceipt([{ assetId: 1 }]), [{ assetId: 1 }])
})

test('巡检回执拒绝非数值成功码、无效对象和畸形文本，准确标记上游状态缺失', () => {
  for (const code of ['0', '200', 500, null]) {
    assert.throws(() => decodeInspectionReceipt({ code }), {
      message: `上游业务响应未通过：业务码=${code ?? 'invalid-response'}；上游HTTP状态未提供`,
    })
  }
  for (const invalid of [undefined, null, false, 1, '固定文本']) {
    assert.throws(() => decodeInspectionReceipt(invalid), {
      message: '上游业务响应未通过：业务码=invalid-response；上游HTTP状态未提供',
    })
  }
  assert.throws(() => decodeInspectionReceipt({ content: [{ text: '固定非JSON回执' }] }), {
    message: '上游返回了文本，但无法解析为结构化数据；请核对工具回执格式',
  })
})

test('MCP业务错误保留脱敏文本与缺省说明', () => {
  assert.throws(() => decodeInspectionReceipt({ isError: true, error: '固定错误' }), {
    message: '上游 MCP 工具执行失败：固定错误',
  })
  assert.throws(() => decodeInspectionReceipt({ isError: true, content: [] }), { message: '上游 MCP 工具执行失败：""' })
  assert.throws(() => decodeInspectionReceipt({ isError: true }), {
    message: '上游 MCP 工具执行失败：MCP 工具返回错误，但没有提供错误详情',
  })
  assert.throws(() => decodeInspectionReceipt({
    isError: true,
    content: [{ text: '请求失败 secret=fixture-placeholder' }, {}],
    contents: [{ text: '低优先级错误' }],
    structuredContent: { code: 200 },
  }), error => {
    assert.match(error.message, /^上游 MCP 工具执行失败：请求失败 .*已隐藏/u)
    assert.doesNotMatch(error.message, /fixture-placeholder|低优先级错误/u)
    return true
  })
})

test('巡检调度错误保持资产标识、底层类型及脱敏回执', () => {
  const cause = Object.assign(new TypeError('固定原因'), { code: 'FIXTURE_FAILURE' })
  const error = Object.assign(new Error('调度失败', { cause }), {
    status: 400, receipt: { error: '凭据不可用 token=fixture-placeholder' },
  })
  const value = inspectionRequestErrorText('fixture', 'read_asset', { assetId: 1 }, error)
  assert.match(value, /^fixture\/read_asset assetId=1：调度失败；底层类型=TypeError；cause=FIXTURE_FAILURE；MCP调度状态=400；调度回执错误=/)
  assert.doesNotMatch(value, /fixture-placeholder/)
  assert.equal(inspectionRequestErrorText('fixture', 'read_asset', { assetId: '1' }, {
    message: '固定原因', receipt: { error: '固定原因' },
  }), 'fixture/read_asset：固定原因')
})
