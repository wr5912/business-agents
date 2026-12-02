import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const packageRoot = new URL('../dsh/managed/threat-analysis/', import.meta.url)
const { exports } = JSON.parse(await readFile(new URL('package.json', packageRoot), 'utf8'))
const { inferFrozen } = await import(new URL(exports['./frozen-inference'], packageRoot))
const route = { provider: 'fixture-provider', model: 'fixture-selected', reasoningEffort: 'off' }
const payload = {
  model: 'not-a-route', temperature: 0.1,
  messages: [{ role: 'system', content: '只依据本次已固定的记录。\n' }, { role: 'user', content: '{"asset":"运维夹具"}\n' }],
  tools: [{ name: 'fixture_unused' }],
}
const stopped = { type: 'finish', reason: { kind: 'stop' } }

function model(chunks) {
  const prepares = [], requests = []
  return { prepares, requests, llm: {
    async prepareCall(config, signal) {
      prepares.push({ config, signal })
      signal.throwIfAborted()
      return { config: { ...config, model: 'fixture-resolved' }, async *stream(request) {
        requests.push(request)
        for (const chunk of chunks) { request.signal.throwIfAborted(); yield chunk }
      } }
    },
  } }
}

function active() { return new AbortController().signal }

test('公开模块一字不改地交接同一系统消息和案内证据，只采样一次', async () => {
  const fixture = model([{ type: 'text-delta', text: ' {"状态":' }, { type: 'text-delta', text: '"可核"}\n' }, stopped])
  const signal = active()
  const result = await inferFrozen(fixture, route, payload, signal)
  assert.deepEqual(fixture.prepares, [{ config: { ...route, temperature: 0.1 }, signal }])
  assert.deepEqual(fixture.requests, [{ ...route, model: 'fixture-resolved', temperature: 0.1, signal,
    system: payload.messages[0].content, messages: [{ role: 'user', content: [{ type: 'text', text: payload.messages[1].content }] }],
  }])
  assert.deepEqual(result, { model: 'fixture-resolved', choices: [{ message: { content: ' {"状态":"可核"}\n' } }] })
})

test('错误的消息角色或夹带附加消息时不进入模型', async () => {
  const fixture = model([])
  for (const messages of [[], payload.messages.toReversed(), [...payload.messages, { role: 'assistant', content: '夹具' }]]) {
    await assert.rejects(inferFrozen(fixture, route, { ...payload, messages }, active()), /invalid frozen model input/)
  }
  assert.deepEqual(fixture.prepares, [])
})

test('未完整停止、只有空白或未完成时拒绝部分响应且不重采样', async () => {
  for (const chunks of [
    [{ type: 'text-delta', text: '片段' }],
    [{ type: 'text-delta', text: '片段' }, { type: 'finish', reason: { kind: 'length' } }],
    [{ type: 'text-delta', text: ' \n' }, stopped],
  ]) {
    const fixture = model(chunks)
    await assert.rejects(inferFrozen(fixture, route, payload, active()), /(?:empty|incomplete) threat-analysis model response/)
    assert.equal(fixture.prepares.length, 1)
    assert.equal(fixture.requests.length, 1)
  }
})

test('原取消信号交给模型，不捕获后重采样', async () => {
  const fixture = model([]), controller = new AbortController()
  controller.abort()
  await assert.rejects(inferFrozen(fixture, route, payload, controller.signal), { name: 'AbortError' })
  assert.equal(fixture.prepares.length, 1)
  assert.equal(fixture.prepares[0].signal, controller.signal)
  assert.deepEqual(fixture.requests, [])
})
