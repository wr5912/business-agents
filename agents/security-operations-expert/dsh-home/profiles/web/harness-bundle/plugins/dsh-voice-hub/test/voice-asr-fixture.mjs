import assert from 'node:assert/strict'
import { setImmediate } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { runInNewContext } from 'node:vm'
import { build } from './build-fixture.mjs'

const sampleRate = 16000
export const frameSamples = 1024
const { outputFiles: [asr] } = await build({
  entryPoints: [fileURLToPath(new URL('../src/asr.ts', import.meta.url))],
  bundle: true, write: false, format: 'cjs', platform: 'browser',
  define: { __AUDIO_WORKLET__: JSON.stringify('') },
})

/** 通过麦克风帧驱动 ASR，只替换时钟、设备和宿主响应。 */
export async function mountAsr(t, { config = {}, respond = () => ({}) } = {}) {
  let now = 1_000_000
  let worklet
  class ClockDate extends Date {
    static now() { return now }
  }
  class AudioWorkletNode {
    port = { onmessage: null }
    constructor() { worklet = this }
    connect() {}
    disconnect() {}
  }
  class AudioContext {
    sampleRate = sampleRate
    audioWorklet = { addModule: async () => {} }
    createMediaStreamSource() { return { connect() {}, disconnect() {} } }
    async resume() {}
    async close() {}
  }
  const track = { getSettings: () => ({ echoCancellation: true }), stop() {} }
  const microphone = { getTracks: () => [track], getAudioTracks: () => [track] }
  const settings = { silenceMs: 1500, basePath: '/voice-mode', ...config }
  const requests = [], partials = [], errors = []
  const module = { exports: {} }
  runInNewContext(asr.text, {
    module, Date: ClockDate, performance: { now: () => now }, AudioWorkletNode, AudioContext,
    window: { AudioContext }, navigator: { mediaDevices: { getUserMedia: async () => microphone } },
    document: { baseURI: 'http://127.0.0.1/' }, localStorage: { getItem: () => null },
    AbortSignal, Blob, URL, Response, setTimeout, clearTimeout,
    async fetch(href, options) {
      const { pathname, searchParams } = new URL(href)
      assert.equal(pathname, settings.basePath + '/asr')
      assert.equal(options.method, 'POST')
      assert.equal(searchParams.get('sessionId'), 'session-asr')
      const kind = searchParams.has('reset') ? 'reset'
        : searchParams.has('vadOnly') ? 'detect'
        : searchParams.get('final') === '1' ? 'final' : 'partial'
      const request = {
        kind, offset: Number(searchParams.get('offset')), epoch: Number(searchParams.get('epoch')),
        samples: new Float32Array(options.body),
      }
      requests.push(request)
      return Response.json(await respond(request))
    },
  })
  const engine = module.exports.createAsrEngine(settings, 'session-asr')
  engine.onPartial(text => partials.push(text))
  engine.onError(error => errors.push(error))
  t.after(() => engine.stop())
  await engine.start()
  return {
    engine, requests, partials, errors,
    async frames(amplitude, count = 1) {
      for (let index = 0; index < count; index++) {
        now += frameSamples / sampleRate * 1000
        worklet.port.onmessage({ data: new Float32Array(frameSamples).fill(amplitude) })
        await setImmediate()
      }
    },
  }
}
