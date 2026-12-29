import assert from 'node:assert/strict'
import { EventEmitter, on } from 'node:events'
import { readFileSync } from 'node:fs'
import { setImmediate } from 'node:timers/promises'
import { runInNewContext } from 'node:vm'

const sessionId = 'voice-playback-session'
const tabId = 'voice-playback-tab'

export function createBackchannelCallback(client, cfg, bus, now = Date.now) {
  const match = /\bonBackchannel:\s*(cfg\.backchannelYield\s*\?\s*\(\s*\)\s*=>\s*\{[\s\S]*?\}\s*:\s*void\s*0)/.exec(client)
  assert.ok(match, '打包客户端缺少短应答回调')
  return runInNewContext(`(${match[1]})`, { cfg, bus, Date: { now } })
}

/** 装载真实浏览器插件，在音频设备和 DSH 消息流边界提供测试对象。 */
export async function mountPlayback(t, now) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const client = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')
  let started = 0
  let stopped = 0
  class AudioContext {
    state = 'suspended'
    currentTime = 0
    destination = {}
    createGain() { return { gain: { value: 0 }, connect() {} } }
    async resume() { this.state = 'running' }
    createBuffer(_channels, length, sampleRate) {
      return { duration: length / sampleRate, getChannelData: () => new Float32Array(length) }
    }
    createBufferSource() {
      return {
        connect() {},
        start() { started++ },
        stop() { stopped++ },
      }
    }
  }
  const document = Object.assign(new EventTarget(), { baseURI: 'http://127.0.0.1/' })
  const modules = { react: {}, 'react/jsx-runtime': {} }
  let plugin
  const window = Object.assign(new EventTarget(), {
    AudioContext,
    __ModuleLoader__: {
      load({ id, factory }) {
        assert.equal(id, '@aisoc/dsh-voice-hub')
        plugin = factory(name => {
          assert.ok(Object.hasOwn(modules, name), `浏览器夹具没有模块 ${name}`)
          return modules[name]
        })
      },
    },
  })
  class ClientDate extends Date {
    static now() { return now() }
  }
  runInNewContext(client, {
    window, document, Date: ClientDate, URL, atob, Audio: class { pause() {} },
    localStorage: { getItem: () => null }, sessionStorage: { getItem: () => tabId },
    setTimeout, clearTimeout, queueMicrotask, performance, console: { error: console.error, log() {} },
    async fetch(url) {
      assert.equal(url.pathname, '/voice-mode/toggle')
      return Response.json({ active: sessionId })
    },
  })

  const events = new EventEmitter()
  const stream = new AbortController()
  let bus
  const ctx = {
    inject: (_services, apply) => apply(ctx),
    effect: setup => t.after(setup()),
    slots: {
      inject: (_name, register) => register(),
      register(slot) {
        if (slot.id === 'voice-mode-status') bus = slot.inject().bus
      },
    },
    remote: {
      $mount: async () => () => {},
      $stream: ({ open }) => ({
        [Symbol.asyncIterator]: () => open(stream.signal),
        dispose: () => events.emit('close'),
      }),
      voiceMode: {
        async *follow(tab, signal) {
          assert.equal(tab, tabId)
          assert.equal(signal, stream.signal)
          for await (const [frame] of on(events, 'frame', { close: ['close'] })) yield frame
        },
      },
    },
  }
  await plugin.apply(ctx)
  assert.equal((await bus.enter(sessionId)).ok, true)
  return {
    bus,
    get started() { return started },
    get stopped() { return stopped },
    acknowledge: createBackchannelCallback(client, { backchannelYield: true, yieldMs: 1500 }, bus, now),
    async send(sentenceId, chunkId, options = {}) {
      const accept = t.mock.fn()
      events.emit('frame', {
        value: {
          type: 'voice-status', event: 'audio',
          data: {
            targetTabId: tabId, sessionId, sentenceId, chunkId, epoch: 1, final: false,
            encoding: 'pcm-s16le', sampleRate: 24000, audio: 'AAA=', text: '例行提醒', ...options,
          },
        },
        accept,
      })
      await setImmediate()
      assert.equal(accept.mock.callCount(), 1)
    },
  }
}
