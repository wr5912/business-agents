import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import * as preparation from '../../inspection-preparation-runtime.mjs'
import { runtimeRequire } from '../../runtime-require.mjs'

const sourcePath = fileURLToPath(new URL('../src/speech-summary.ts', import.meta.url))
const compiled = await build({ entryPoints: [sourcePath], bundle: true, write: false, platform: 'node', format: 'esm', logLevel: 'silent' })
const { SpeechSummaryQueue, summarySource, SUMMARY_DEFAULTS } = await import('data:text/javascript;base64,' + Buffer.from(compiled.outputFiles[0].text).toString('base64'))
const header = (provider, model) => ({ type: 'request/header', data: { header: { config: { provider, model } } } })
const text = '基础健康巡检已完成，详细结果待人工查看。'
const finish = { type: 'finish', reason: { kind: 'stop' } }
const message = (provider, model, stream = [finish], body = text) => ({
  type: 'assistant/message', surfaceOp: 'append',
  data: { turn: 1, step: 2, message: { id: 'basic-delivery', source: { kind: 'model', provider, model }, content: [{ type: 'text', text: body }] },
    stream: stream.map(chunk => ({ type: 'chunk', chunk })) },
})
const waitFor = async check => {
  const until = Date.now() + 2000
  while (!check()) { assert.ok(Date.now() < until, '摘要队列未完成'); await new Promise(resolve => setTimeout(resolve, 5)) }
}
const job = (source, settings = SUMMARY_DEFAULTS) => ({ sessionId: 'basic-session', sourceMessageId: 'basic-delivery', turn: 1, step: 2, targetTabId: 'basic-tab', ...source, settings })

test('实际巡检流中间件交付完整正文，语音摘要沿原生模型路由独立发送', async t => {
  const history = [header('previous-native', 'old-model'), header('selected-native', 'current-model')]
  const require = runtimeRequire()
  const { Context } = require('@deepseek-ai/cordis')
  const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
  const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
  const { apply: applyNative } = require('@deepseek-ai/dsh-tool-registry-native')
  const { createScope, scopeTarget } = require('@deepseek-ai/dsh-scope')
  const { markAgentLoopRequest } = require('@deepseek-ai/dsh-llm')
  const ctx = new Context()
  const services = await ctx.plugin({ name: 'summary-delivery-native-services', apply(inner) {
    new SystemPrompt(inner, SystemPrompt.Config({}))
    new ToolRuntime(inner)
    applyNative(inner)
    inner.provide('mcpSessionManager', {})
  } })
  const preparationPlugin = await ctx.plugin(preparation)
  const agent = { id: 'basic-session', session: { id: 'basic-session', header: { delegationDepth: 0 } } }
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  t.after(async () => { await preparationPlugin.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() })
  const { signal } = new AbortController()
  const target = scopeTarget(agent, agent)
  await ctx.serial(target, 'agent/created', { agent, signal, source: 'startup' })
  const user = { id: 'request', source: { kind: 'user' }, content: [{ type: 'text', text: '请做一次常规巡检' }] }
  await ctx.waterfall(target, 'agent/pre-step', { agent, step: 1, signal }, async () => ({ kind: 'enter', messages: [user] }))
  const route = { provider: 'selected-native', model: 'current-model' }
  const request = markAgentLoopRequest({ ...route, sessionId: agent.id, signal })
  const stream = (options, next) => ctx.waterfall('llm/stream', options, next)
  const chunks = []
  for await (const chunk of stream(request, () => assert.fail('巡检状态须由已装载的流中间件交付'))) chunks.push(chunk)
  assert.deepEqual(chunks.at(-1), finish)
  const deliveredText = chunks.filter(chunk => chunk.type === 'text-delta').map(chunk => chunk.text).join('')
  assert.match(deliveredText, /本次巡检未启动/u)
  const event = message(route.provider, route.model, chunks, deliveredText)
  const source = summarySource(event, history)
  assert.deepEqual(source, { text: deliveredText, ...route })

  const requests = [], spoken = [], emitted = []
  const summary = '本次巡检尚未启动。'
  const queue = new SpeechSummaryQueue(options => stream(options, async function* () {
    requests.push(options)
    assert.equal(options.provider, route.provider)
    assert.equal(options.model, route.model)
    assert.equal(options.sessionId, undefined)
    assert.equal(options.tools, undefined)
    assert.equal(options.messages.length, 1)
    assert.equal(options.messages[0].content[0].text, deliveredText)
    yield { type: 'text-delta', text: summary }
    yield finish
  }), value => emitted.push(value), (_sessionId, value) => spoken.push(value), () => assert.fail('摘要使用原生模型'))
  try {
    queue.enqueue(job(source))
    await waitFor(() => emitted.length === 1)
    assert.equal(requests.length, 1)
    assert.deepEqual(spoken, [summary])
    assert.equal(emitted[0].sourceMessageId, event.data.message.id)
  } finally { queue.dispose() }
})

test('显式摘要模型优先；固定交付没有历史原生模型时也能独立使用', async () => {
  const source = summarySource(message('security-operation-delivery', 'fixed-operation-result'), [])
  assert.deepEqual(source, { text })
  const requests = [], emitted = []
  const queue = new SpeechSummaryQueue(async function* (options) {
    requests.push(options)
    yield { type: 'text-delta', text: '结果待查看。' }; yield finish
  }, value => emitted.push(value), () => {}, () => assert.fail('显式摘要模型不应依赖固定交付路由'))
  try {
    queue.enqueue(job(source, { ...SUMMARY_DEFAULTS, summaryModel: { provider: 'explicit-native', model: 'summary-model' } }))
    await waitFor(() => emitted.length === 1)
    assert.equal(requests[0].provider, 'explicit-native')
    assert.equal(requests[0].model, 'summary-model')
    assert.equal(requests[0].sessionId, undefined)
    assert.equal(requests[0].tools, undefined)
  } finally { queue.dispose() }
})

test('没有真实原生路由时受控失败，不猜默认模型、不调用一次性交付或自动工具适配器', async () => {
  const failures = []
  const history = [header('threat-analysis-delivery', 'fixed-summary'), header('threat-analysis-automation', 'scheduled-batch'), header('security-operation-delivery', 'fixed-operation-result')]
  const source = summarySource(message('threat-analysis-delivery', 'fixed-summary'), history)
  assert.deepEqual(source, { text })
  assert.deepEqual(summarySource(message('threat-analysis-delivery', 'fixed-summary'), history,
    { provider: 'security-operation-delivery', model: 'fixed-operation-result' }), { text })
  const queue = new SpeechSummaryQueue(async function* () { assert.fail('缺少原生路由不应请求模型') }, () => assert.fail(), () => assert.fail(), (...args) => failures.push(args), async () => assert.fail('缺少原生路由不应解析适配器'))
  try {
    queue.enqueue(job(source))
    await waitFor(() => failures.length === 1)
    assert.equal(failures[0][2], '摘要生成失败')
    assert.deepEqual(summarySource(message('another-native', 'another-model')), { text, provider: 'another-native', model: 'another-model' })
  } finally { queue.dispose() }
})

test('切换原生模型后采用最近实际设置，未正常完成正文仍不允许摘要', () => {
  const history = [header('native-one', 'model-one'), header('threat-analysis-automation', 'scheduled-batch'), header('native-two', 'model-two'), header('threat-analysis-delivery', 'fixed-summary')]
  assert.deepEqual(summarySource(message('threat-analysis-delivery', 'fixed-summary'), history), { text, provider: 'native-two', model: 'model-two' })
  assert.deepEqual(summarySource(message('security-operation-delivery', 'fixed-operation-result'), history,
    { provider: 'native-three', model: 'model-three' }), { text, provider: 'native-three', model: 'model-three' })
  assert.equal(summarySource(message('threat-analysis-delivery', 'fixed-summary', [{ type: 'finish', reason: { kind: 'max-tokens' } }]), history), null)
  assert.equal(summarySource(message('security-operation-delivery', 'fixed-operation-result', []), history), null)
})
