import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after } from 'node:test'
import { fileURLToPath } from 'node:url'
import { build } from './build-fixture.mjs'

const tmp = mkdtempSync(join(tmpdir(), 'dsh-voice-host-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
const outfile = join(tmp, 'index.cjs')
const boundaries = {
  'asr-host.ts': 'export function createAsrRuntime() { throw Error("夹具未启用本地语音模型") } export function handleAsrRequest() { throw Error("夹具禁止录音") }',
  'msedge-tts-compat.ts': 'export class MsEdgeTTS {} export const OUTPUT_FORMAT = {}',
  'voice-remote.ts': 'export class VoiceModeRemote {}',
}
await build({
  entryPoints: [fileURLToPath(new URL('../src/index.ts', import.meta.url))],
  outfile, bundle: true, format: 'cjs', platform: 'node', logLevel: 'silent',
  plugins: [{
    name: 'voice-host-boundaries',
    setup(builder) {
      builder.onLoad({ filter: /\/(?:asr-host|msedge-tts-compat|voice-remote)\.ts$/ }, ({ path }) => ({
        contents: boundaries[path.split('/').at(-1)], loader: 'js',
      }))
    },
  }],
})

const host = createRequire(import.meta.url)(outfile)
export const { Config, createVoiceSettingsSchema } = host

export function mountHost(t, overrides) {
  const routes = new Map()
  const ctx = {
    effect(setup) {
      const dispose = setup()
      if (dispose) t.after(dispose)
    },
    get() {},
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
  try { host.apply(ctx, Config(overrides)) }
  finally {
    if (previous === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previous
  }
  return {
    fetch(url) {
      assert.equal(url.origin, 'http://127.0.0.1')
      const handle = routes.get(url.pathname)
      assert.equal(typeof handle, 'function', '客户端读取已登记的宿主路径')
      let response
      handle({ method: 'GET', socket: { remoteAddress: '127.0.0.1' }, headers: {} }, {
        writeHead(status, headers) { this.responseInit = { status, headers } },
        end(body) { response = new Response(body, this.responseInit) },
      })
      assert.ok(response, '宿主应返回配置响应')
      return Promise.resolve(response)
    },
  }
}
