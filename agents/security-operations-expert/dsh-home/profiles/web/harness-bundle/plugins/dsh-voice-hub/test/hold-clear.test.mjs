import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { build } from './build-fixture.mjs'
import { audioFrame, mountClient, sessionId } from './voice-client-fixture.mjs'

const artifact = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')
const final = (sentenceId, chunkId, overrides = {}) =>
  audioFrame(sentenceId, chunkId, { final: true, audio: '', ...overrides })
const starts = transitions => transitions.filter(transition => transition === 'start').length

async function startPlayback(t, now) {
  const client = await mountClient(t, {
    artifact, now,
    fetch: async url => {
      assert.equal(url.pathname, '/voice-mode/toggle')
      return Response.json({ active: sessionId })
    },
  })
  assert.equal((await client.bus.enter(sessionId)).ok, true)
  await client.send(audioFrame(1, 0, { epoch: 1 }))
  assert.equal(starts(client.transitions), 1)
  assert.equal(client.bus.ui.playing, true)
  return client
}

test('打包客户端在让位期保持静音，收到句尾后恢复播放下一句', async t => {
  const { bus, send, transitions } = await startPlayback(t)
  bus.setBackchannelHold(Date.now() + 10000)
  bus.skipAudio({ preserveSentenceBoundary: true })
  assert.equal(bus.ui.playing, false)
  await send(final(1, 1, { epoch: 1, sessionId: 'other' }))
  await send(final(1, 1, { epoch: 0 }))
  for (let chunkId = 1; chunkId <= 8; chunkId++) await send(audioFrame(1, chunkId, { epoch: 1 }))
  assert.equal(starts(transitions), 1)
  await send(final(1, 9, { epoch: 1 }))
  await send(audioFrame(2, 0, { epoch: 1 }))
  assert.equal(starts(transitions), 2)
  await send(final(2, 1, { epoch: 1 }))
})

test('让位超时后，打包客户端跳过残句并播放下一完整句', async t => {
  let now = 10000
  const { bus, send, transitions } = await startPlayback(t, () => now)
  bus.setBackchannelHold(now + 1500)
  bus.skipAudio({ preserveSentenceBoundary: true })
  now += 1501
  await send(audioFrame(1, 1, { epoch: 1 }))
  assert.equal(starts(transitions), 1)
  await send(audioFrame(2, 0, { epoch: 1 }))
  await send(final(2, 1, { epoch: 1 }))
  assert.equal(starts(transitions), 2)
})

test('让位期间收到后续句尾，迟到的同句首帧不会重新播放', async t => {
  const { bus, send, transitions } = await startPlayback(t)
  bus.setBackchannelHold(Date.now() + 10000)
  bus.skipAudio({ preserveSentenceBoundary: true })
  await send(audioFrame(2, 0, { epoch: 1 }))
  assert.equal(starts(transitions), 1, '让位期间的下一句首帧保持静音')
  await send(final(2, 1, { epoch: 1 }))
  await send(audioFrame(2, 0, { epoch: 1 }))
  await send(final(2, 1, { epoch: 1 }))
  assert.equal(starts(transitions), 1, '已结束的受抑制句不能被迟到首帧重播')
  await send(audioFrame(3, 0, { epoch: 1 }))
  await send(final(3, 1, { epoch: 1 }))
  assert.equal(starts(transitions), 2, '下一完整句继续播放')
})

test('较早的句尾不能解除当前让位', async t => {
  const { bus, send, transitions } = await startPlayback(t)
  bus.setBackchannelHold(Date.now() + 10000)
  bus.skipAudio({ preserveSentenceBoundary: true })
  await send(final(0, 1, { epoch: 1 }))
  await send(audioFrame(2, 0, { epoch: 1 }))
  assert.equal(starts(transitions), 1)
})

test('主动打断解除让位，继续拒收在途旧句', async t => {
  const { bus, send, transitions } = await startPlayback(t)
  bus.setBackchannelHold(Date.now() + 10000)
  bus.skipAudio({ preserveSentenceBoundary: true })
  bus.skipAudio()
  bus.setBackchannelHold(0)
  await send(audioFrame(1, 1, { epoch: 1 }))
  await send(final(1, 2, { epoch: 1 }))
  assert.equal(starts(transitions), 1)
  await send(audioFrame(2, 0, { epoch: 1 }))
  await send(final(2, 1, { epoch: 1 }))
  assert.equal(starts(transitions), 2)
})

const { outputFiles: [compiled] } = await build({
  entryPoints: [fileURLToPath(new URL('../src/audio-receiver.ts', import.meta.url))],
  bundle: true, write: false, format: 'esm', platform: 'node',
})
const { AudioFrameReceiver } = await import('data:text/javascript;base64,' + Buffer.from(compiled.text).toString('base64'))

function createReceiver() {
  const played = [], ended = [], discarded = [], dropped = []
  const receiver = new AudioFrameReceiver({
    push: frame => played.push(frame),
    finish: (...args) => ended.push(args),
    discardSession: sid => discarded.push(sid),
  }, { dropped: (frame, received) => dropped.push([frame.sentenceId, received]) })
  return { receiver, played, ended, discarded, dropped }
}

test('压缩音频收齐句尾后整句入队，缺块留下诊断', () => {
  const { receiver, played, dropped } = createReceiver()
  const first = Buffer.from([255, 251])
  const second = Buffer.from([144, 0])
  receiver.receive(audioFrame(1, 0, { encoding: undefined, audio: first.toString('base64') }).data)
  receiver.receive(audioFrame(1, 1, { encoding: undefined, audio: second.toString('base64') }).data)
  assert.equal(played.length, 0)
  receiver.receive(final(1, 2).data)
  assert.deepEqual([...played[0].audio], [255, 251, 144, 0])
  receiver.receive(final(2, 1).data)
  assert.deepEqual(dropped, [[2, 0]])
})

test('重置会话后丢弃旧代次帧，接受新代次的第一句', () => {
  const { receiver, played, discarded } = createReceiver()
  assert.equal(receiver.resetSession(sessionId, 2), true)
  receiver.receive(audioFrame(1, 0, { epoch: 1 }).data)
  receiver.receive(final(1, 1, { epoch: 1 }).data)
  assert.equal(played.length, 0)
  receiver.receive(audioFrame(2, 0, { epoch: 2 }).data)
  assert.deepEqual(played.map(frame => frame.seq), [2])
  assert.deepEqual(discarded, [sessionId])
})

test('不同会话相同句号分别处理分块和句尾', () => {
  const { receiver, played, ended } = createReceiver()
  receiver.receive(audioFrame(1, 0).data)
  receiver.receive(audioFrame(1, 0, { sessionId: 'other' }).data)
  receiver.receive(final(1, 1).data)
  receiver.receive(final(1, 1, { sessionId: 'other' }).data)
  assert.deepEqual(played.map(frame => frame.sessionId), [sessionId, 'other'])
  assert.deepEqual(ended, [[sessionId, 1], ['other', 1]])
})

test('缺块或失败流丢弃坏句，后续完整句继续', () => {
  const { receiver, ended, dropped } = createReceiver()
  receiver.receive(audioFrame(1, 0).data)
  receiver.receive(audioFrame(1, 2).data)
  receiver.receive(audioFrame(2, 0).data)
  receiver.receive(final(2, 1, { failed: true }).data)
  receiver.receive(audioFrame(3, 0).data)
  receiver.receive(final(3, 1).data)
  assert.deepEqual(dropped, [[1, 1], [2, 1]])
  assert.deepEqual(ended, [[sessionId, 1, true], [sessionId, 2, true], [sessionId, 3]])
})

test('新代次的句号可从零开始', () => {
  const { receiver, played, ended } = createReceiver()
  receiver.receive(audioFrame(4, 0, { epoch: 1 }).data)
  receiver.receive(audioFrame(4, 2, { epoch: 1 }).data)
  receiver.receive(audioFrame(0, 0, { epoch: 2 }).data)
  receiver.receive(final(0, 1, { epoch: 2 }).data)
  assert.deepEqual(played.map(frame => frame.seq), [4, 0])
  assert.deepEqual(ended, [[sessionId, 4, true], [sessionId, 0]])
})
