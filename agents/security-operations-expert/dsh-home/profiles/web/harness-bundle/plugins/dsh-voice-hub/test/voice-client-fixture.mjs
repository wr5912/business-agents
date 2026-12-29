import assert from 'node:assert/strict'
import { EventEmitter, on } from 'node:events'
import { join } from 'node:path'
import { setImmediate } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { runInNewContext } from 'node:vm'
import { build } from './build-fixture.mjs'

const here = fileURLToPath(new URL('.', import.meta.url))
const { outputFiles: [client] } = await build({
  entryPoints: [join(here, '..', 'src', 'client.tsx')],
  bundle: true, write: false, format: 'cjs', platform: 'browser',
  external: ['react'],
  jsx: 'transform',
  define: { __BUILD_TAG__: JSON.stringify('tts-test'), __AUDIO_WORKLET__: JSON.stringify('') },
})

export const sessionId = 'session-playback'
const tabId = 'tab-playback'
export const statusEvent = (event, data) => ({ type: 'voice-status', event, data })

export async function mountClient(t, { fetch, artifact, now = Date.now } = {}) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const styleSheets = []
  const document = Object.assign(new EventTarget(), {
    baseURI: 'http://127.0.0.1/',
    createElement: tagName => ({ tagName, textContent: '' }),
    head: { appendChild: element => styleSheets.push(element) },
  })
  const diagnostics = [], transitions = [], contexts = []
  class AudioContext {
    state = 'suspended'
    currentTime = 0
    destination = {}
    constructor() { contexts.push(this) }
    createGain() { return { gain: { value: 0 }, connect() {} } }
    resume() {
      this.state = 'running'
      transitions.push('resume')
      return Promise.resolve()
    }
    createBuffer(_channels, length, sampleRate) {
      const samples = new Float32Array(length)
      return { duration: length / sampleRate, sampleRate, getChannelData: () => samples }
    }
    createBufferSource() {
      return { connect() {}, start: () => transitions.push(this.state === 'running' ? 'start' : 'silent'), stop() {} }
    }
  }
  let effects
  const React = {
    Fragment: Symbol('Fragment'),
    createElement: (type, props, ...children) => ({ type, props, children }),
    useState: initial => [typeof initial === 'function' ? initial() : initial, () => {}],
    useCallback: callback => callback,
    useEffect: effect => effects?.push(effect),
    useRef: current => ({ current }),
  }
  const module = { exports: {} }
  const jsx = (type, { children, ...props }) =>
    React.createElement(type, props, ...(Array.isArray(children) ? children : children === undefined ? [] : [children]))
  const modules = { react: React, 'react/jsx-runtime': { Fragment: React.Fragment, jsx, jsxs: jsx } }
  const require = name => {
    assert.ok(Object.hasOwn(modules, name), `浏览器夹具没有模块 ${name}`)
    return modules[name]
  }
  const window = Object.assign(new EventTarget(), {
    AudioContext,
    __ModuleLoader__: {
      load({ id, factory }) {
        assert.equal(id, '@aisoc/dsh-voice-hub')
        module.exports = factory(require)
      },
    },
  })
  class ClientDate extends Date {
    static now() { return now() }
  }
  runInNewContext(artifact ?? client.text, {
    module, require, document, window, URL, fetch, Date: ClientDate, Audio: class { pause() {} },
    localStorage: { getItem: key => key === 'dsh-voice-mode.telemetry' ? '1' : null },
    sessionStorage: { getItem: () => tabId },
    console: { error: console.error, log: (_, event, json) => { if (json) diagnostics.push([event, JSON.parse(json)]) } },
    setTimeout, clearTimeout, queueMicrotask, performance, atob,
  })
  const events = new EventEmitter()
  const abort = new AbortController()
  const slots = new Map()
  const ctx = {
    inject: (_services, apply) => apply(ctx),
    effect: setup => t.after(setup()),
    slots: {
      inject: (_name, register) => register(),
      register: (config, view) => slots.set(config.id ?? config.name, { config, view }),
    },
    remote: {
      $mount: async () => () => {},
      $stream: ({ open }) => ({ [Symbol.asyncIterator]: () => open(abort.signal), dispose: () => events.emit('close') }),
      voiceMode: {
        async *follow(tab, signal) {
          assert.equal(tab, tabId)
          assert.equal(signal, abort.signal)
          for await (const [frame] of on(events, 'frame', { close: ['close'] })) yield frame
        },
      },
    },
  }
  await module.exports.apply(ctx)
  const { bus } = slots.get('voice-mode-status').config.inject()
  bus.setVisibleSession(sessionId)
  const render = (slot, mount = false) => {
    const { view, config } = slots.get(slot)
    effects = mount ? [] : undefined
    const element = view({ ...config.inject(), sessionId })
    for (const install of effects ?? []) {
      const dispose = install()
      if (dispose) t.after(dispose)
    }
    effects = undefined
    return element
  }
  return {
    document, diagnostics, transitions, contexts, bus, styleSheets, render,
    status: () => render('voice-mode-status'),
    async send(value) {
      const accept = t.mock.fn()
      events.emit('frame', { value, accept })
      await setImmediate()
      assert.equal(accept.mock.callCount(), 1, '客户端应消费并确认收到的语音事件')
    },
  }
}

export const audioFrame = (sentenceId, chunkId, options = {}) => statusEvent('audio', {
  targetTabId: tabId, sessionId, sentenceId, chunkId, final: false,
  encoding: 'pcm-s16le', sampleRate: 24000, audio: 'AAA=', text: '例行提醒', ...options,
})
