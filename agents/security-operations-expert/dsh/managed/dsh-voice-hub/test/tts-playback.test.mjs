// 以固定的 TTS 引擎和 Web Audio 桩验证跳句通知、坏帧隔离与恢复播放。
import assert from 'node:assert/strict'
import { build } from './build-fixture.mjs'
import { audioFrame, mountClient, sessionId, statusEvent } from './voice-client-fixture.mjs'
import { mountHost } from './voice-host-fixture.mjs'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
const tmp = mkdtempSync(join(tmpdir(), 'dsh-vm-ttsq-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

// ---------------- C1：真实 TtsQueue 行为 ----------------
// Stub: Edge TTS 兼容层（本测试只用 TtsQueue 编排逻辑，不实例化 Edge 引擎）
const msedgeStub = join(tmp, 'msedge-stub.mjs')
writeFileSync(
  msedgeStub,
  `export const OUTPUT_FORMAT = { AUDIO_24KHZ_48KBITRATE_MONO_MP3: 'audio-24khz-48kbitrate-mono-mp3' }\nexport class MsEdgeTTS {}\nexport default { MsEdgeTTS, OUTPUT_FORMAT }\n`,
)
const bundle = join(tmp, 'tts-queue.mjs')
await build({
  entryPoints: [join(here, '..', 'src', 'tts-queue.ts')],
  outfile: bundle,
  bundle: true,
  format: 'esm',
  platform: 'node',
  plugins: [
    { name: 'stub-msedge', setup(b) { b.onResolve({ filter: /msedge-tts-compat\.ts$/ }, () => ({ path: msedgeStub })) } },
  ],
  logLevel: 'silent',
})
const { TtsQueue } = await import(pathToFileURL(bundle).href)

async function advanceRetries(clock, calls, skipped, text) {
  // 清空本轮队列的 Promise 回调，确保下次重试已经登记了计时器。
  await setImmediate()
  assert.deepEqual(calls, [text])
  for (const delay of [400, 800]) {
    const attempts = calls.length
    clock.tick(delay - 1)
    await setImmediate()
    assert.equal(calls.length, attempts, '退避到期前不应重试')
    assert.equal(skipped.length, 0, '所有尝试结束前不应跳句')
    clock.tick(1)
    await setImmediate()
    assert.equal(calls.length, attempts + 1, '退避到期应立即重试一次')
  }
}

function makeStubEngine(failTexts) {
  const calls = []
  return {
    calls,
    mime: 'audio/mpeg',
    synthesize: async (text) => {
      calls.push(text)
      if (failTexts.includes(text)) throw new Error('ETIMEDOUT (stub)')
      return Buffer.from([0xff, 0xfb, 0x90, 0x00])
    },
    updateVoice: () => {},
    close: async () => {},
  }
}

test('失败句尝试 3 次后跳过，且触发 onSkip（带原句文本）', async t => {
  const clock = t.mock.timers
  clock.enable({ apis: ['setTimeout'] })
  const engine = makeStubEngine(['会失败的句子'])
  const skipped = []
  const q = new TtsQueue({ engine, onError: () => {}, onSkip: (sid, text) => skipped.push({ sid, text }) })
  t.after(() => q.close())
  q.enqueue('s1', '会失败的句子')
  await advanceRetries(clock, engine.calls, skipped, '会失败的句子')
  assert.equal(skipped.length, 1, 'onSkip 未被调用——静默丢句回归')
  assert.equal(skipped[0].sid, 's1')
  assert.equal(skipped[0].text, '会失败的句子')
  assert.equal(
    engine.calls.filter((c) => c === '会失败的句子').length,
    3,
    `应为有界重试 3 次（实际 ${engine.calls.filter((c) => c === '会失败的句子').length}）`,
  )
})

test('丢句不阻塞队列：后续句子正常出帧（data+final）', async t => {
  const clock = t.mock.timers
  clock.enable({ apis: ['setTimeout'] })
  const engine = makeStubEngine(['会失败的句子'])
  const skipped = []
  const frames = []
  const q = new TtsQueue({ engine, onError: () => {}, onSkip: (_sid, text) => skipped.push(text) })
  t.after(() => q.close())
  q.subscribe((f) => frames.push(f))
  q.enqueue('s1', '会失败的句子')
  await advanceRetries(clock, engine.calls, skipped, '会失败的句子')
  assert.equal(skipped.length, 1, 'onSkip 未触发')
  q.enqueue('s1', '第二句正常')
  await setImmediate()
  assert.ok(
    frames.some((f) => f.final && f.text === '第二句正常'),
    `后续句子应正常合成出帧（实际帧：${JSON.stringify(frames.map((f) => f.text ?? '(data)'))}）`,
  )
  assert.ok(!frames.some((f) => f.text === '会失败的句子'), '失败句不应产出 final 帧')
  assert.deepEqual(frames.map(frame => frame.final), [false, true])
})

test('成功句不触发 onSkip（不误报）', async t => {
  const engine = makeStubEngine([])
  const skipped = []
  const frames = []
  const q = new TtsQueue({ engine, onError: () => {}, onSkip: (_sid, text) => skipped.push(text) })
  t.after(() => q.close())
  q.subscribe((f) => frames.push(f))
  q.enqueue('s1', '正常句')
  await setImmediate()
  assert.ok(frames.some((f) => f.final), '正常句应出帧')
  assert.deepEqual(skipped, [], '正常句不应触发 onSkip')
})

test('单次朗读耗尽重试后向订阅客户端发送本会话的跳句通知', { timeout: 2000 }, async t => {
  const clock = t.mock.timers
  clock.enable({ apis: ['setTimeout'] })
  const text = '例行提醒。'
  const endpoint = 'http://127.0.0.1/fixture/tts'
  const sessions = new Map([[sessionId, { deriveMessages: () => [
    { id: 'reply-1', role: 'assistant', content: [{ type: 'text', text }] },
  ] }]])
  const host = mountHost(t, { ttsStreamUrl: endpoint, ttsCancelUrl: '' }, { sessions })
  const attempts = []
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url, endpoint)
    assert.equal(options.method, 'POST')
    attempts.push(JSON.parse(options.body).text)
    return new Response('固定合成服务错误', { status: 503 })
  })
  const skipped = []
  const unsubscribe = host.subscribe('read-tab', event => {
    if (event.event === 'tts-skip') skipped.push(event)
  })
  t.after(unsubscribe)
  const response = await host.fetch(new URL('http://127.0.0.1/voice-mode/read-once'), {
    method: 'POST', body: JSON.stringify({ sessionId, messageId: 'reply-1', tabId: 'read-tab', on: true }),
  })
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { playing: true })
  await advanceRetries(clock, attempts, skipped, text)
  assert.deepEqual(skipped, [statusEvent('tts-skip', { sessionId, text })])
})

test('收到当前会话的跳句事件后，状态条以可访问提示告知用户', async t => {
  const { bus, send, status } = await mountClient(t)
  const notices = []
  t.after(bus.subscribe(({ ui }) => notices.push(ui.ttsNotice)))
  await send(statusEvent('tts-skip', { sessionId: 'other-session', text: '其他会话的提醒' }))
  assert.deepEqual(notices, [null])
  assert.deepEqual(status().children, [])

  await send(statusEvent('tts-skip', { sessionId, text: '本会话的提醒' }))
  assert.match(notices.at(-1), /有一句播报失败，已跳过/)
  const rendered = status()
  assert.equal(rendered.props.role, 'status')
  assert.equal(rendered.props['aria-live'], 'polite')
  assert.deepEqual(rendered.children, [notices.at(-1)])

  await send(audioFrame(1, 0))
  await send(audioFrame(1, 1, { final: true }))
  assert.equal(notices.at(-1), null, '恢复播放后应清除跳句提示')
  assert.deepEqual(status().children, ['正在播报…'])
})

test('分块出现缺口时丢弃坏句并留下诊断，随后可播放完整新句', async t => {
  const { diagnostics, transitions, send, bus } = await mountClient(t)
  await send(audioFrame(1, 1))
  assert.deepEqual(diagnostics.find(([event]) => event === 'tts-drop-sentence'), [
    'tts-drop-sentence', { sessionId, sentenceId: 1, got: 1, have: 0 },
  ])
  await send(audioFrame(1, 0))
  await send(audioFrame(1, 1, { final: true }))
  assert.deepEqual(transitions, [])

  await send(audioFrame(2, 0))
  await send(audioFrame(2, 1, { final: true }))
  assert.deepEqual(transitions, ['resume', 'start'])
  assert.equal(bus.ui.playingCaption, '例行提醒')
})

test('恢复挂起的 AudioContext 后才调度新音频', async t => {
  const { document, contexts, transitions, send } = await mountClient(t)
  document.dispatchEvent(new Event('pointerdown'))
  assert.equal(contexts.length, 1)
  contexts[0].state = 'suspended'
  transitions.length = 0

  await send(audioFrame(1, 0))
  assert.deepEqual(transitions, ['resume', 'start'])
  assert.equal(contexts.length, 1)
})

test('页面点击与键盘手势均可恢复同一个 AudioContext', async t => {
  const { document, contexts, transitions } = await mountClient(t)
  document.dispatchEvent(new Event('pointerdown'))
  assert.equal(contexts.length, 1)
  assert.equal(contexts[0].state, 'running')

  contexts[0].state = 'suspended'
  document.dispatchEvent(new Event('keydown'))
  assert.equal(contexts[0].state, 'running')
  assert.equal(contexts.length, 1)
  assert.deepEqual(transitions, ['resume', 'resume'])
})
