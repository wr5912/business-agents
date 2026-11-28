import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after } from 'node:test'
import { fileURLToPath } from 'node:url'
import { build } from './build-fixture.mjs'

const tmp = mkdtempSync(join(tmpdir(), 'dsh-voice-host-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
const outfile = join(tmp, 'index.cjs')
const asrBoundary = join(tmp, 'asr-host.cjs')
writeFileSync(asrBoundary, `
let runtime
exports.setRuntime = value => { runtime = value }
exports.createAsrRuntime = () => {
  if (!runtime) throw Error('夹具未启用本地语音模型')
  return runtime
}
exports.handleAsrRequest = () => { throw Error('夹具禁止录音') }
`)
const boundaries = {
  'msedge-tts-compat.ts': 'export class MsEdgeTTS {} export const OUTPUT_FORMAT = {}',
  'voice-remote.ts': 'export class VoiceModeRemote { constructor(ctx, subscribe) { ctx.subscribeVoice = subscribe } }',
}
await build({
  entryPoints: [fileURLToPath(new URL('../src/index.ts', import.meta.url))],
  outfile, bundle: true, format: 'cjs', platform: 'node', logLevel: 'silent',
  plugins: [{
    name: 'voice-host-boundaries',
    setup(builder) {
      builder.onResolve({ filter: /\/asr-host\.ts$/ }, () => ({ path: asrBoundary, external: true }))
      builder.onLoad({ filter: /\/(?:msedge-tts-compat|voice-remote)\.ts$/ }, ({ path }) => ({
        contents: boundaries[path.split('/').at(-1)], loader: 'js',
      }))
    },
  }],
})

const require = createRequire(import.meta.url)
const host = require(outfile)
const { setRuntime } = require(asrBoundary)
export const { Config, createVoiceSettingsSchema } = host

export function mountHost(t, overrides, { sessions = new Map(), asr } = {}) {
  const routes = new Map()
  const ctx = {
    effect(setup) {
      const dispose = setup()
      if (dispose) t.after(dispose)
    },
    get: name => name === 'sessions' ? sessions : undefined,
    on() {},
    typert: { register() {} },
    webServer: {
      register(route) {
        if (route.kind === 'exact') routes.set(route.path, route.handler)
      },
    },
  }
  const home = mkdtempSync(join(tmp, 'home-'))
  const previous = process.env.DSH_HOME
  process.env.DSH_HOME = home
  setRuntime(asr)
  try { host.apply(ctx, Config(overrides)) }
  finally {
    setRuntime(undefined)
    if (previous === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previous
  }
  return {
    subscribe: ctx.subscribeVoice,
    fetch(url, { method = 'GET', body } = {}) {
      assert.equal(url.origin, 'http://127.0.0.1')
      const handle = routes.get(url.pathname)
      assert.equal(typeof handle, 'function', '客户端读取已登记的宿主路径')
      const request = Object.assign(new EventEmitter(), {
        method, socket: { remoteAddress: '127.0.0.1' }, headers: {},
      })
      return new Promise(resolve => {
        handle(request, {
          writeHead(status, headers) { this.responseInit = { status, headers } },
          end(body) { resolve(new Response(body, this.responseInit)) },
        })
        if (body !== undefined) request.emit('data', Buffer.from(body))
        request.emit('end')
      })
    },
  }
}
