// 运行实际宿主和 Worker 入口，记录提交给识别器的固定配置。
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import { build } from './build-fixture.mjs'

const tmp = mkdtempSync(join(tmpdir(), 'dsh-sense-lang-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
const records = join(tmp, 'recognizers.jsonl')
const sherpa = join(tmp, 'node_modules/sherpa-onnx')
mkdirSync(sherpa, { recursive: true })
writeFileSync(join(sherpa, 'package.json'), JSON.stringify({ type: 'module', exports: './index.js' }))
writeFileSync(join(sherpa, 'index.js'), `
import { appendFileSync } from 'node:fs'
import { threadId } from 'node:worker_threads'
export default {}
export function createOfflineRecognizer({ modelConfig: { senseVoice } }) {
  appendFileSync(${JSON.stringify(records)}, JSON.stringify({
    threadId, language: senseVoice.language, itn: senseVoice.useInverseTextNormalization,
  }) + '\\n')
  return {}
}
`)
const readRecognizers = () => readFileSync(records, 'utf8').trim().split('\n').map(line => JSON.parse(line))
const workerFile = join(tmp, 'sense-worker.mjs')
const hostFile = join(tmp, 'asr-host.mjs')
const options = { bundle: true, format: 'esm', platform: 'node', logLevel: 'silent' }
await build({
  ...options,
  entryPoints: [fileURLToPath(new URL('../src/sense-worker.ts', import.meta.url))],
  outfile: workerFile,
})
const { metafile } = await build({
  ...options,
  entryPoints: [fileURLToPath(new URL('../src/asr-host.ts', import.meta.url))],
  outfile: hostFile,
  external: ['sherpa-onnx'],
  metafile: true,
  plugins: [{
    name: 'local-model-files',
    setup(builder) {
      builder.onLoad({ filter: /\/models\.ts$/ }, () => ({
        contents: `
export const HOST_PRIMARY = 'https://model-fixture.invalid'
export const validateModelHost = host => host
export const ensureModelFile = async () => true
`,
        loader: 'js',
      }))
    },
  }],
})
const { createAsrRuntime } = await import(pathToFileURL(hostFile).href)
const { createSenseWorkerClient } = await import(pathToFileURL(workerFile).href)

test('ASR 宿主在 ITN 不变时复用 Worker，变化时以 auto 与新设置重建', { timeout: 2000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  let itn = true
  const runtime = createAsrRuntime({
    cacheDir: tmp, modelHost: () => 'https://model-fixture.invalid', senseVoice: () => true,
    silenceMs: () => 1500, senseITN: () => itn, allowCustomHost: false, broadcast() {},
  })
  t.after(() => runtime.dispose())
  await runtime.warmupSense()
  const [first] = readRecognizers()
  assert.ok(first.threadId > 0)
  assert.deepEqual({ language: first.language, itn: first.itn }, { language: 'auto', itn: 1 })

  await runtime.warmupSense()
  assert.deepEqual(readRecognizers(), [first])

  itn = false
  await runtime.warmupSense()
  const recognizers = readRecognizers()
  assert.equal(recognizers.length, 2, 'ITN 变化应启动且只启动一个新 Worker')
  const [initial, rebuilt] = recognizers
  assert.deepEqual(initial, first)
  assert.notEqual(rebuilt.threadId, first.threadId)
  assert.deepEqual({ language: rebuilt.language, itn: rebuilt.itn }, { language: 'auto', itn: 0 })
  assert.ok(!Object.keys(metafile.inputs).some(path => path.endsWith('/asr-sense-key.ts')), '宿主制品不依赖已移除的指纹模块')
})

test('Worker 将启动参数中的非默认语言和 ITN 交给识别器', { timeout: 2000 }, async t => {
  const worker = new Worker(workerFile, {
    workerData: { sherpaModule: 'sherpa-onnx', modelDir: tmp, language: 'zh', useITN: 0 },
  })
  const client = createSenseWorkerClient(worker)
  t.after(() => client.terminate())
  assert.equal(await client.request('create'), true)
  assert.ok(readRecognizers().some(record => record.threadId === worker.threadId && record.language === 'zh' && record.itn === 0))
})
