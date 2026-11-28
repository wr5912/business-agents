import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { assetSummary, name, registerAssetSummaryDelivery } from '../dsh/managed/mock-asset-summary-delivery.mjs'
import { controlledContextMessage, deliveryMarkdown } from '../dsh/managed/operation-result-delivery.mjs'

const tool = 'mcp__ai-soc-master__get_soc_asset_by_asset_id'
const request = `请仅通过工具 ${tool} 查询一次本地模拟台账中的资产 9106，参数为 {"assetId":9106}。根据回执简短回复资产编号、主机名和是否为模拟数据。无需调用其他工具或读取文件。`
const receipt = { code: 200, simulated: true, sideEffect: false, data: { assetId: 9106, hostname: 'mock-app',
  ip: '192.0.2.10', assetType: 'SERVER', online: 'online', onlineBasis: 'FIXED_TEST_DATA' } }
const expected = '资产编号：9106\n主机名：mock-app\n是否为模拟数据：是'
const project = (events, turn = 1) => assetSummary(events, turn, tool)

test('只询问资产编号和主机名时，同一只读回执仅投递这两项', () => {
  const identity = '请只读查询资产 ID 9106 的详情，告诉我资产编号和主机名。'
  assert.equal(project(mockTurn(identity)), '资产编号：9106\n主机名：mock-app')
  assert.equal(project(mockTurn(identity.replace('9106', '9107'))), undefined)
  assert.equal(project(mockTurn(identity.replace('主机名', '主机名和 IP'))), undefined)
  assert.equal(project(mockTurn(identity, { ...receipt, code: 503 })), undefined)
})

function mockTurn(input = request, value = receipt) {
  return [
    { seq: 8, type: 'user/message', data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: input }] } },
    { seq: 9, type: 'user/message', data: { role: 'user', source: { kind: 'runtime-context' }, content: [{ type: 'text', text: '本机模拟环境' }] } },
    { seq: 22, type: 'tool/call', data: { name: tool, turn: 1, step: 1, callId: 'fixture-call', arguments: '{"assetId":9106}' } },
    { seq: 23, type: 'tool/result', data: { turn: 1, step: 1, message: { role: 'tool', toolCallId: 'fixture-call', isError: false,
      content: [{ type: 'text', text: JSON.stringify(value) }] } } },
  ]
}

test('原生单次 Mock 资产查询只投影明确请求的三项，保留原生事件及回执', () => {
  const events = mockTurn()
  const original = structuredClone(events)
  assert.equal(project(events), expected)
  assert.deepEqual(events, original)
  assert.equal(project(mockTurn('请查询一次本地模拟台账中的资产 9106。仅报告模拟来源、资产 ID 与主机名。')), expected)
})

test('普通详情、更多字段及未知意图继续走原模型', () => {
  for (const input of ['请查看资产 9106 的详情。', request.replace('主机名和', 'IP、主机名和'),
    request.replace('本地模拟台账', '正式台账'), request + '再补充全部回执。']) {
    assert.equal(project(mockTurn(input)), undefined)
  }
})

test('错误、非模拟、可能有副作用或不匹配的回执不能进入确定性投影', () => {
  for (const value of [{ ...receipt, simulated: false }, { ...receipt, sideEffect: true }, { ...receipt, code: 500 },
    { ...receipt, code: undefined },
    { ...receipt, data: { ...receipt.data, assetId: 9107 } }, { ...receipt, data: { ...receipt.data, hostname: '未知\n额外字段' } }]) {
    assert.equal(project(mockTurn(request, value)), undefined)
  }
  const events = mockTurn()
  events.at(-1).data.message.isError = true
  assert.equal(project(events), undefined)
})

test('不同调用、上一轮结果和追加工具不进入三字段投影', () => {
  const wrong = mockTurn()
  wrong[2].data.name = 'mcp__other__get_soc_asset_by_asset_id'
  assert.equal(project(wrong), undefined)
  const repeated = mockTurn()
  repeated.splice(2, 0, structuredClone(repeated[2]))
  assert.equal(project(repeated), undefined)
  const stale = mockTurn()
  stale[2].data.step = 3
  assert.equal(project(stale), undefined)
  assert.equal(project(mockTurn(), 2), undefined)
})

test('已有固定模板交付与原生工具调用形状兼容', () => {
  const prior = { type: 'user/message', data: controlledContextMessage('policy-confirmation-runtime', '已有模板渲染结果') }
  assert.equal(deliveryMarkdown([prior], 1), '已有模板渲染结果')
  assert.equal(project([prior]), undefined)
  const events = mockTurn()
  const message = events.at(-1).data.message
  message.source = { callId: message.toolCallId }
  message.content = [{ type: 'tool-result', content: message.content }]
  delete message.toolCallId
  assert.equal(project(events), expected)
})

function nativeHooks(resolveTool, recordLocalOutput = () => false) {
  const handlers = new Map()
  registerAssetSummaryDelivery({ on(name, handler) { handlers.set(name, handler) }, mcpSessionManager: { resolveTool } }, recordLocalOutput)
  return handlers
}

test('Preset 原生流按同一工具回执交付三项，不向后续模型转发回执', async () => {
  const agent = { id: 'session-mock', session: { snapshotEvents: mockTurn } }
  const model = { provider: 'deepseek-official', model: 'deepseek-flash', reasoningEffort: 'off' }
  const receipts = []
  const handlers = nativeHooks((source, name) => source === 'ai-soc-master' && name === 'get_soc_asset_by_asset_id' ? tool : undefined,
    (session, receipt) => { assert.equal(session, agent.session); receipts.push(receipt); return true })
  const { signal } = new AbortController()
  const result = await handlers.get('agent/request')({ agent, turn: 1, step: 2, signal }, () => model)
  assert.deepEqual(result, model)
  assert.equal(handlers.get('llm/stream')({ sessionId: agent.id }, () => '其他原生流'), '其他原生流')
  const output = []
  for await (const chunk of handlers.get('llm/stream')({ ...model, sessionId: agent.id, signal }, () => assert.fail('不应再调用模型生成三个固定字段'))) output.push(chunk)
  assert.deepEqual(output.filter(chunk => chunk.type === 'text-delta').map(chunk => chunk.text), [expected])
  assert.deepEqual(output.at(-1), { type: 'finish', reason: { kind: 'stop' } })
  assert.deepEqual(receipts, [{ turn: 1, step: 2, provider: model.provider, model: model.model,
    reply_sha256: createHash('sha256').update(expected).digest('hex') }])
  assert.equal(handlers.get('llm/stream')({ sessionId: agent.id, signal }, () => '原模型'), '原模型')
  handlers.get('agent/disposed')({ agent })
})

test('原生回执无法保存时走原模型流', async () => {
  const handlers = nativeHooks(() => tool)
  const agent = { id: 'session-no-meter', session: { snapshotEvents: mockTurn } }
  const model = { provider: 'deepseek-official', model: 'deepseek-flash' }
  await handlers.get('agent/request')({ agent, turn: 1, step: 2 }, () => model)
  const fallback = [{ type: 'finish', reason: { kind: 'stop' } }]
  assert.deepEqual(await Array.fromAsync(handlers.get('llm/stream')({ ...model, sessionId: agent.id }, () => fallback)), fallback)
})

test('Mock Preset 显式装载候选，未知工具及现有投递模板继续原流程', async () => {
  const preset = readFileSync(new URL('../dsh/presets/security-operations-expert-mock/agent.cordis.yml', import.meta.url), 'utf8')
  assert.ok(preset.includes(`- id: ${name}\n  name: /opt/dsh-managed/${name}.mjs\n`))
  const model = { provider: 'deepseek-official', model: 'deepseek-flash' }
  const agent = { id: 'session-unbound', session: { snapshotEvents: mockTurn } }
  const unbound = nativeHooks(() => undefined)
  await unbound.get('agent/request')({ agent, turn: 1 }, () => model)
  assert.equal(unbound.get('llm/stream')({ sessionId: agent.id }, () => '原模型'), '原模型')
  unbound.get('agent/disposed')({ agent })
  const bound = nativeHooks(() => tool)
  agent.session.snapshotEvents = () => [{ type: 'user/message', data: controlledContextMessage('policy-confirmation-runtime', '已有模板渲染结果') }]
  await bound.get('agent/request')({ agent, turn: 1 }, () => model)
  assert.equal(bound.get('llm/stream')({ sessionId: agent.id }, () => '原模板流程'), '原模板流程')
  bound.get('agent/disposed')({ agent })
})
