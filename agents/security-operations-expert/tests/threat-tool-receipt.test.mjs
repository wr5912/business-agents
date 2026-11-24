import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const packageRoot = new URL('../dsh/managed/threat-analysis/', import.meta.url)
const { exports } = JSON.parse(await readFile(new URL('package.json', packageRoot), 'utf8'))
const { isThreatToolCatalogFile, threatCatalogToolNames, threatToolEnvelope } = await import(new URL(exports['./tool-receipt-v1'], packageRoot).href)

test('固定研判目录按 SOC 文件名选取工具，并保留历史条目形态', () => {
  const tool = { name: 'ai_soc_sample__read_asset' }
  assert.equal(isThreatToolCatalogFile('.current-ai_soc_sample-tools.local.json'), true)
  assert.equal(isThreatToolCatalogFile('.current-resources.local.json'), false)
  assert.equal(isThreatToolCatalogFile('ai_soc_sample-tools.local.json'), false)
  assert.deepEqual([...threatCatalogToolNames({ items: [tool] })], [tool.name])
  assert.deepEqual([...threatCatalogToolNames({ sample: tool })], [tool.name])
})
const text = value => ({ type: 'text', text: JSON.stringify(value) })
const display = (value, fallback) => typeof value === 'string' ? value : fallback

test('已有研判回执保持完整，数值和字符串业务码沿用固定算法口径', () => {
  const existing = { status: 'success', status_code: 200, result: { code: 200, data: [1] } }
  assert.equal(threatToolEnvelope(existing, display), existing)
  assert.deepEqual(threatToolEnvelope({ content: [text(existing)] }, display), existing)
  assert.deepEqual(threatToolEnvelope({ code: '200', data: [1] }, display), existing)
  assert.deepEqual(threatToolEnvelope({ code: 0 }, display), { status: 'error', status_code: 0, result: { code: 0 } })
})

test('MCP 错误优先使用工具正文的可展示结果，畸形文本保留错误回执', () => {
  const input = { isError: true, error: '备用错误', content: [{ type: 'text', text: '工具正文' }] }
  let detail
  const result = threatToolEnvelope(input, value => { detail = value; return '已脱敏' })
  assert.equal(detail, '工具正文')
  assert.deepEqual(result, {
    status: 'error', status_code: 502, result: { code: 502, data: null, message: 'MCP 工具返回错误：已脱敏' },
  })
  assert.deepEqual(threatToolEnvelope({ content: [{ type: 'text', text: '固定非 JSON 回执' }] }, display), {
    status: 'error', status_code: 502, result: { code: 502, data: null, message: 'MCP 工具返回了文本，但无法解析为结构化回执' },
  })
})
