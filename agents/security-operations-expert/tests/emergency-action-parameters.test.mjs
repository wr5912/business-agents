import assert from 'node:assert/strict'
import test from 'node:test'
import { validateEmergencyActionParameters } from '../dsh-home/profiles/web/harness-bundle/plugins/emergency-action-contract/parameters.mjs'

const schema = {
  required: ['name', 'count'],
  properties: {
    name: { type: 'string' },
    count: { type: 'integer', minimum: 0, maximum: 4 },
    options: { type: 'array' },
    mode: { enum: ['draft', 'review'] },
  },
}

test('接受当前动作允许的类型与边界值', () => {
  for (const count of [0, 4]) {
    assert.doesNotThrow(() => validateEmergencyActionParameters(schema, { name: '示例', count, options: [], mode: 'draft' }))
  }
  assert.doesNotThrow(() => validateEmergencyActionParameters(undefined, {}))
})

test('按原回执顺序报告必填、类型、枚举和范围问题', () => {
  assert.throws(() => validateEmergencyActionParameters(schema, {
    name: '', count: 4.5, options: '示例', mode: '其他',
  }), { message: '缺少 name；count 类型不符；count 超出允许范围；options 类型不符；mode 不在当前枚举中' })
  assert.throws(() => validateEmergencyActionParameters(schema, { name: '示例' }), { message: '缺少 count' })
})
