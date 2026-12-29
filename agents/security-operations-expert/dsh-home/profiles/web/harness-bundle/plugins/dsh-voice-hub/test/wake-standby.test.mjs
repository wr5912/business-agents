import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { mountAsr } from './voice-asr-fixture.mjs'

const wakeWord = '你好小李'
const partials = asr => asr.requests.filter(request => request.kind === 'partial')

test('待机先显示临时转写，并从已上传水位接续到唤醒', async t => {
  const asr = await mountAsr(t, {
    config: { wakeWord },
    respond: request => ({ text: request.offset === 0 ? '检查一下' : wakeWord }),
  })
  await asr.frames(0.06, 8)
  const [first] = partials(asr)
  assert.equal(first.offset, 0)
  assert.deepEqual(asr.partials, ['检查一下'])
  assert.equal(asr.engine.state, 'wake')

  await asr.frames(0.06, 2)
  const [, second] = partials(asr)
  assert.equal(second.offset, first.samples.length)
  assert.equal(second.epoch, first.epoch)
  assert.deepEqual(asr.partials, ['检查一下', wakeWord])
  assert.equal(asr.engine.state, 'listening')
})

test('短暂停顿的静音继续上传，满阈值后新段从零上传', async t => {
  const asr = await mountAsr(t, { config: { wakeWord, silenceMs: 256 } })
  await asr.frames(0.06, 8)
  await asr.frames(0, 2)
  assert.equal(asr.requests.filter(request => request.kind === 'reset').length, 0)
  assert.equal(partials(asr).at(-1).samples.at(-1), 0)
  assert.ok(partials(asr).at(-1).offset > 0)

  await asr.frames(0, 2)
  assert.equal(asr.requests.filter(request => request.kind === 'reset').length, 1)
  const before = partials(asr).length
  await asr.frames(0.07, 8)
  const next = partials(asr)[before]
  assert.equal(next.offset, 0)
  assert.ok(next.epoch > partials(asr)[0].epoch)
  assert.equal(asr.engine.state, 'wake')
})

test('待机清场先于下一段上传，旧段迟到的唤醒词不生效', async t => {
  const oldPartial = Promise.withResolvers()
  const reset = Promise.withResolvers()
  let sentOldPartial = false
  const asr = await mountAsr(t, {
    config: { wakeWord, silenceMs: 256 },
    respond(request) {
      if (request.kind === 'reset') return reset.promise
      if (!sentOldPartial) {
        sentOldPartial = true
        return oldPartial.promise
      }
      return { text: '新段正文' }
    },
  })
  await asr.frames(0.05, 8)
  await asr.frames(0, 4)
  assert.deepEqual(asr.requests.map(request => request.kind), ['partial', 'reset'])
  oldPartial.resolve({ text: wakeWord })
  await setImmediate()
  assert.deepEqual(asr.partials, [])
  assert.equal(asr.engine.state, 'wake')

  await asr.frames(0.09, 8)
  assert.equal(partials(asr).length, 1)
  reset.resolve({})
  await setImmediate()
  await asr.frames(0.09, 2)
  const [old, next] = partials(asr)
  assert.equal(next.offset, 0)
  assert.ok(next.epoch > old.epoch)
  assert.ok(next.samples.every(sample => sample > 0.08))
  assert.ok(asr.partials.includes('新段正文'))
  assert.equal(asr.engine.state, 'wake')
})

test('播放开始和待机长段滚动分别作废上一段的上传水位', async t => {
  let playing = false
  const asr = await mountAsr(t, { config: { wakeWord, isPlaying: () => playing } })
  await asr.frames(0.06, 8)
  const [first] = partials(asr)
  playing = true
  await asr.frames(0.3)
  assert.equal(asr.requests.filter(request => request.kind === 'reset').length, 1)
  playing = false

  const beforeSpeech = partials(asr).length
  await asr.frames(0.07, 8)
  const afterPlayback = partials(asr)[beforeSpeech]
  assert.equal(afterPlayback.offset, 0)
  assert.ok(afterPlayback.epoch > first.epoch)

  await asr.frames(0.07, 480)
  assert.equal(asr.requests.filter(request => request.kind === 'reset').length, 2)
  await asr.frames(0.07, 8)
  const afterRollover = partials(asr).find(request => request.epoch > afterPlayback.epoch)
  assert.equal(afterRollover.offset, 0)
})

test('纯静音待机不打开宿主转写段', async t => {
  const asr = await mountAsr(t, { config: { wakeWord } })
  await asr.frames(0, 64)
  assert.deepEqual(asr.requests, [])
  assert.equal(asr.engine.state, 'wake')
})
