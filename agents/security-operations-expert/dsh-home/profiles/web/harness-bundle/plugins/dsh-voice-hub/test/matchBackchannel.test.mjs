import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { mountAsr } from './voice-asr-fixture.mjs'

const cases = [
  { name: '默认情况下短应答触发让位', playing: true, transcript: '嗯', expected: 1 },
  { name: '显式开启时英语短应答触发让位', config: { backchannelYield: true }, playing: true, transcript: 'ok', expected: 1 },
  { name: '关闭让位时忽略短应答', config: { backchannelYield: false }, playing: true, transcript: '嗯', expected: 0 },
  { name: '未播放时短应答保留为普通识别结果', playing: false, transcript: '嗯', expected: 0 },
  { name: '播放期的普通短句不会触发让位', playing: true, transcript: '请继续', expected: 0 },
  { name: '空转写不会触发让位', playing: true, transcript: '', expected: 0 },
  { name: '待机时的试探转写不会触发让位', config: { wakeWord: '你好小李' }, playing: true, transcript: '嗯', expected: 0 },
]

for (const scenario of cases) {
  test(scenario.name, async t => {
    let playing = false
    const onBackchannel = t.mock.fn()
    const transcription = Promise.withResolvers()
    const asr = await mountAsr(t, {
      config: { ...scenario.config, isPlaying: () => playing, onBackchannel },
      respond: request => request.kind === 'partial' ? transcription.promise : {},
    })
    await asr.frames(0.06, 8)
    assert.deepEqual(asr.requests.map(request => request.kind), ['partial'])
    // 人声段已经上行，播放状态可能在宿主转写返回前变化。
    playing = scenario.playing
    transcription.resolve({ text: scenario.transcript, isSpeech: true })
    await setImmediate()
    assert.deepEqual(asr.errors, [])
    assert.deepEqual(asr.partials, scenario.transcript ? [scenario.transcript] : [])
    assert.equal(onBackchannel.mock.callCount(), scenario.expected)
  })
}
