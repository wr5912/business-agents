// dsh-voice-hub build: esbuild-based, replicating the official tsdown.client.ts
// artifact shape for the client half; the host half is a plain ESM bundle
// with native runtime deps (sherpa-onnx) external.

import { build } from 'esbuild'
import { mkdirSync, readFileSync, renameSync, writeFileSync, mkdtempSync, copyFileSync, cpSync, symlinkSync, rmSync, lstatSync, realpathSync, statSync } from 'node:fs'
import { execSync } from 'node:child_process'
import { basename, isAbsolute, join, sep } from 'node:path'

import { WorkspaceAnalyzer, FaceModelEmitter } from '@deepseek-ai/dsh-typert-generator'

const PKG_ID = '@aisoc/dsh-voice-hub'

// 托管构建版本使用插件输入摘要，手工构建继续显示工作树的 Git 信息。
const packageManifest = JSON.parse(readFileSync('package.json', 'utf8'))
const pluginVersion = packageManifest.version
const inputSha256 = process.env.HEP_BUSINESS_BUILD_INPUT_SHA256
if (inputSha256 && !/^[a-f0-9]{64}$/.test(inputSha256)) throw new Error('业务构建输入摘要必须是完整 SHA-256')
let BUILD_TAG = `${pluginVersion}+unknown`
if (inputSha256) BUILD_TAG = `${pluginVersion}+inputs.${inputSha256.slice(0, 12)}`
else try {
  const hash = execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim()
  const dirty = execSync('git status --porcelain -- .', { encoding: 'utf8' }).trim() !== ''
  BUILD_TAG = `${pluginVersion}+${hash}${dirty ? '-dirty' : ''}`
} catch {
  // 非 git 环境：保持 unknown
}

function checkOutputDirectory(temporary) {
  const library = lstatSync('lib', { throwIfNoEntry: false })
  if (library && !library.isDirectory()) throw new Error('语音构建输出 lib 须为实体目录')
  if ((library ?? statSync('.')).dev !== statSync(temporary).dev) {
    throw new Error('语音构建的 .tmp 暂存与 lib 须在同一文件系统')
  }
}

function createStaging() {
  const temporary = process.env.TMPDIR ?? ''
  if (!isAbsolute(temporary) || !temporary.split(sep).includes('.tmp')
    || !lstatSync(temporary, { throwIfNoEntry: false })?.isDirectory() || realpathSync(temporary) !== temporary) {
    throw new Error('语音构建须使用已分配的实体 .tmp 暂存。请使用平台业务插件准备入口或业务仓 tools/with-env.sh。')
  }
  checkOutputDirectory(temporary)
  return mkdtempSync(join(temporary, 'voice-build-'))
}

// 宿主与浏览器构建读取本次生成的 Remote 契约。
function stagedRemoteModules(staging) {
  const namespace = 'voice-remote'
  return {
    name: namespace,
    setup(builder) {
      builder.onResolve({ filter: /^\.\.\/lib\/typert\.(?:host|remote-client)\.js$/ }, ({ path }) => ({
        path: basename(path), namespace,
      }))
      builder.onLoad({ filter: /^typert\.(?:host|remote-client)\.js$/, namespace }, ({ path }) => ({
        contents: readFileSync(join(staging, path), 'utf8'), resolveDir: process.cwd(), loader: 'js',
      }))
    },
  }
}

// esbuild 使用正式输出路径生成引用，字节先写入本次构建的暂存。
async function stageBundle(staging, options) {
  const { outputFiles } = await build({ ...options, write: false, plugins: [stagedRemoteModules(staging)] })
  if (outputFiles.length !== 1) throw new Error('语音插件单项构建须返回一个文件')
  writeFileSync(join(staging, basename(options.outfile)), outputFiles[0].contents, { flag: 'wx' })
}

function publishBuild(staging) {
  checkOutputDirectory(staging)
  const files = packageManifest.hep.build.outputs.map(output => {
    const name = basename(output), candidate = join(staging, name)
    if (output !== 'lib/' + name || !lstatSync(candidate, { throwIfNoEntry: false })?.isFile()) {
      throw new Error('缺少声明的语音插件构建制品：' + output)
    }
    const existing = lstatSync(output, { throwIfNoEntry: false })
    if (existing && !existing.isFile()) throw new Error('语音构建输出须为普通文件：' + output)
    return { candidate, output }
  })
  mkdirSync('lib', { recursive: true })
  for (const { candidate, output } of files) renameSync(candidate, output)
}

const PLATFORM_EXTERNALS = [
  'react',
  'react/jsx-runtime',
  'react-dom',
  'react-dom/client',
  '@deepseek-ai/cordis',
  '@deepseek-ai/dsh-client-ui-slots',
  '@deepseek-ai/dsh-client-web-react',
  '@deepseek-ai/dsh-client-ui-primitives',
  '@deepseek-ai/dsh-client-ui-attachment',
  '@deepseek-ai/dsh-client-schema-form',
]

// 原生 Remote 契约与其它输出使用同一份构建暂存。
function stageRemote(staging) {
  const workspace = join(staging, 'typert')
  const project = join(workspace, 'packages/voice')
  const protocol = join(workspace, 'packages/protocol')
  mkdirSync(protocol, { recursive: true })
  cpSync('node_modules/@deepseek-ai/dsh-typert-protocol/lib/types', join(protocol, 'types'), { recursive: true })
  writeFileSync(join(protocol, 'package.json'), JSON.stringify({ name: '@deepseek-ai/dsh-typert-protocol', exports: {} }))
  writeFileSync(join(protocol, 'tsconfig.json'), JSON.stringify({ include: ['types/**/*.d.ts'] }))
  symlinkSync(join(process.cwd(), 'node_modules'), join(workspace, 'node_modules'), 'dir')
  mkdirSync(join(project, 'src'), { recursive: true })
  const remoteInputs = ['src/voice-remote.ts', 'src/audio-frame.ts']
  for (const input of remoteInputs) copyFileSync(input, join(project, input))
  const manifest = { ...packageManifest, exports: { './voice-remote': packageManifest.exports['./voice-remote'] } }
  writeFileSync(join(project, 'package.json'), JSON.stringify(manifest))
  symlinkSync(join(process.cwd(), 'node_modules'), join(project, 'node_modules'), 'dir')
  const config = JSON.parse(readFileSync('tsconfig.json', 'utf8'))
  config.include = remoteInputs
  config.compilerOptions.paths = { '@deepseek-ai/dsh-typert-protocol': [join(protocol, 'types/index.d.ts')] }
  writeFileSync(join(project, 'tsconfig.json'), JSON.stringify(config))
  writeFileSync(join(workspace, 'tsconfig.host.json'), JSON.stringify({ compilerOptions: config.compilerOptions, references: [{ path: './packages/voice' }, { path: './packages/protocol' }] }))
  const model = new WorkspaceAnalyzer({ root: workspace, packages: [PKG_ID], faces: ['host'], checkDiagnostics: false }).analyze()
  const artifact = new FaceModelEmitter(model.faces[0]).emit(PKG_ID)
  if (!artifact.remote) throw new Error('未生成语音 Remote 契约')
  writeFileSync(join(staging, 'typert.host.js'), artifact.js)
  writeFileSync(join(staging, 'typert.host.d.ts'), artifact.dts)
  writeFileSync(join(staging, 'typert.remote-client.js'), artifact.remote.js)
  writeFileSync(join(staging, 'typert.remote-client.d.ts'), artifact.remote.dts)
}

async function stageHost(staging) {
  // Edge TTS 作为 CJS 单独打包：DSH profile 对依赖的 buffer/index 子路径解析有缺陷。
  await stageBundle(staging, {
    entryPoints: ['msedge-tts'],
    outfile: 'lib/msedge-tts.cjs',
    bundle: true,
    format: 'cjs',
    platform: 'node',
    external: ['node:*'],
    logLevel: 'info',
  })

  // --- host half: plain ESM cordis plugin; runtime deps stay external ---
  await stageBundle(staging, {
    entryPoints: ['src/index.ts'],
    outfile: 'lib/index.js',
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    external: [
      '@deepseek-ai/cordis',
      '@deepseek-ai/schemastery',
      '@deepseek-ai/dsh-host-webserver',
      '@deepseek-ai/dsh-llm',
      '@deepseek-ai/dsh-settings',
      '@deepseek-ai/dsh-typert-protocol',
      'ws',
      'sherpa-onnx',
      'sherpa-onnx-node',
      'node:*',
    ],
    logLevel: 'info',
  })

  // --- SenseVoice 定稿解码 worker（P4-1 离主线程）：独立 ESM，主线程 new Worker 加载 ---
  await stageBundle(staging, {
    entryPoints: ['src/sense-worker.ts'],
    outfile: 'lib/sense-worker.mjs',
    bundle: true,
    format: 'esm',
    platform: 'node',
    external: [
      'sherpa-onnx',
      'node:*',
    ],
    logLevel: 'info',
  })

  await stageBundle(staging, {
    entryPoints: ['src/model-prefetch.ts'],
    outfile: 'lib/model-prefetch.mjs',
    bundle: true,
    format: 'esm',
    platform: 'node',
    logLevel: 'info',
  })

  // --- 本地 TTS 合成子进程（child_process.fork，CJS 以获得 IPC 通道）---
  await stageBundle(staging, {
    entryPoints: ['src/tts-vits-worker.ts'],
    outfile: 'lib/tts-vits-worker.cjs',
    bundle: true,
    format: 'cjs',
    platform: 'node',
    external: ['sherpa-onnx', 'sherpa-onnx-node', 'node:*'],
    logLevel: 'info',
  })
}

async function stageBrowser(staging) {
  // --- AudioWorklet（客户端采集）：独立 IIFE 字符串，经 define 注入 client bundle，
  //     运行时用 Blob URL 交给 audioCtx.audioWorklet.addModule 加载（浏览器仅服务 client.js）。 ---
  const workletBuild = await build({
    entryPoints: ['src/audio-worklet.ts'],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    logLevel: 'info',
  })
  const AUDIO_WORKLET_SOURCE = workletBuild.outputFiles[0].text

  // 按需加载 Talk SDK，普通会话和听写使用原有启动包。
  await stageBundle(staging, {
    entryPoints: ['src/talk-sdk.ts'],
    outfile: 'lib/talk-sdk.mjs',
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    logLevel: 'info',
  })

  // --- client half: module-loader closure artifact ---
  await stageBundle(staging, {
    entryPoints: ['src/client.tsx'],
    outfile: 'lib/client.js',
    bundle: true,
    format: 'cjs',
    platform: 'browser',
    jsx: 'automatic',
    // Keep the native import() for the transformers.js CDN ESM bundle.
    supported: { 'dynamic-import': true },
    external: PLATFORM_EXTERNALS,
    define: {
      __BUILD_TAG__: JSON.stringify(BUILD_TAG),
      __AUDIO_WORKLET__: JSON.stringify(AUDIO_WORKLET_SOURCE),
    },
    banner: {
      js:
        `window.__ModuleLoader__.load({ id: ${JSON.stringify(PKG_ID)}, factory: (require) => {\n` +
        'var module = { exports: {} }; var exports = module.exports;',
    },
    footer: {
      js: 'return module.exports; } });',
    },
    logLevel: 'info',
  })
}

const staging = createStaging()
try {
  stageRemote(staging)
  await stageHost(staging)
  await stageBrowser(staging)
  publishBuild(staging)
} finally {
  rmSync(staging, { recursive: true, force: true })
}

console.log('[dsh-voice-hub] 构建完成：宿主端 lib/index.js、浏览器端 lib/client.js 和语音工作线程')
