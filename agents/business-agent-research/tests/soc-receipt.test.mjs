import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const packageRoot = new URL('../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/', import.meta.url)
const { exports } = JSON.parse(await readFile(new URL('package.json', packageRoot), 'utf8'))
const { unpack, data, rows } = await import(new URL(exports['./soc-receipt-v1'], packageRoot).href)

test('SOC 回执保留业务主体，并支持原有包装和数字或字符串状态', () => {
  for (const code of [0, 200, '0', '200']) {
    const receipt = { code, traceId: 'fixture' }
    assert.equal(unpack(receipt), receipt)
    assert.equal(unpack({ structuredContent: receipt, content: [{ type: 'text', text: '不消费的显示文本' }] }), receipt)
  }
  const split = [{ type: 'text', text: '{"code":200,' }, { type: 'text', text: '"data":{"list":[1]}}' }]
  assert.deepEqual(rows(unpack({ contents: split, content: [{ type: 'text', text: '旧字段优先' }] })), [1])
  assert.deepEqual(unpack({ content: [{ type: 'text', text: '{"code":0}' }] }), { code: 0 })
})

test('SOC 内层错误、外层拒绝及 JSON 解析失败保持原错误合同', () => {
  const reason = { code: 503, msg: '固定上游繁忙', traceId: 'fixture-trace' }
  assert.throws(() => unpack({ isError: true, structuredContent: reason }), { message: '503 固定上游繁忙 traceId=fixture-trace' })
  assert.throws(() => unpack({ ok: false, structuredContent: { code: 200, message: '拒绝交付' } }), { message: '拒绝交付' })
  assert.throws(() => unpack({ content: [{ type: 'text', text: '无法解析' }] }), SyntaxError)
  assert.throws(() => unpack('不是回执对象'), { message: '上游返回格式无效' })
})

test('SOC 列表保留字段优先级，缺失或类型错误不能作为空结果', () => {
  assert.deepEqual(rows({ rows: [1], data: { records: [2], rows: [3], list: [4] } }), [1])
  assert.deepEqual(rows({ data: { records: [2], rows: [3], list: [4] } }), [2])
  assert.deepEqual(rows({ data: { rows: [3], list: [4] } }), [3])
  assert.deepEqual(rows({ data: { list: [4] } }), [4])
  assert.deepEqual(rows({ data: [] }), [])
  assert.deepEqual(rows([5]), [5])
  assert.equal(data({ data: 0 }), 0)
  assert.throws(() => rows({ data: {} }), { message: '上游缺少列表，不能按空结果继续' })
  assert.throws(() => rows({ rows: '不是列表', data: [1] }), { message: '上游缺少列表，不能按空结果继续' })
})
