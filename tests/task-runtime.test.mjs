import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import { link, mkdtemp, mkdir, readFile, rename, rm, symlink, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import test from 'node:test'
import { Context } from '@deepseek-ai/cordis'
import { DEFAULT_SCHEMA, load, Type } from 'js-yaml'
import { createArtifactStore, taskArtifactUrl } from '../shared/task-runtime.mjs'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const program = process.env.HARNESS_PROGRAM_ROOT || resolve(root, '../../harness-engineering-platform')
const adapter = join(program, 'runtime/adapters/dsh-web/src/index.ts')
const createMountedWebServer = existsSync(adapter) ? (await import(pathToFileURL(adapter).href)).createMountedWebServer : undefined
const mountedPrefix = createMountedWebServer ? '/agents/fixture/instances/task-check/' : ''
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const assets = Array.from({ length: 5 }, (_, i) => ({ asset_id: `asset-000${i + 1}`, hostname: `固定台账${i + 1}`, asset_type: 'server', risk_score: i }))

const presets = {
  inspection: 'daily-inspection-assistant',
  research: 'multi-step-research-analyst',
  training: 'autonomous-training-researcher',
}
const inspectionDemo = 'inspection-delivery-demo'
const profileSchema = DEFAULT_SCHEMA.extend(new Type('tag:yaml.org,2002:js', { kind: 'scalar' }))

async function profileRuntime(preset) {
  const harness = join(root, 'agents', preset, 'dsh')
  const patch = load(await readFile(join(harness, 'managed', preset + '.patch.yml'), 'utf8'), { schema: profileSchema })
  assert.equal(patch.find(entry => entry.id === 'agent-preset-registry').config.default, preset)
  const [registration, ...duplicates] = patch.flatMap(entry => entry.insert ?? []).filter(entry => entry.id === 'task-example-tools')
  assert.equal(duplicates.length, 0)
  assert.equal(registration.name, '/opt/dsh-managed/task-runtime.mjs')
  const file = join(harness, 'managed', 'task-runtime.mjs')
  const runtime = await import(pathToFileURL(file).href)
  return { harness, registration, runtime }
}

async function fixture(t, kind, prefix = mountedPrefix, config = {}, withoutWebServer = false) {
  const preset = config.presetId ?? presets[kind]
  const { registration, runtime } = await profileRuntime(preset)
  assert.equal(registration.config.kind, kind)
  const directory = await mkdtemp(join(tmpdir(), 'business-task-runtime-'))
  const home = join(directory, 'home'), workspace = join(directory, 'workspace')
  await mkdir(home); await mkdir(workspace)
  const prior = { home: process.env.DSH_HOME, cwd: process.cwd() }
  process.env.DSH_HOME = home; process.chdir(workspace)
  const cleanups = []
  class NativeRoutes {
    routes = []
    register(route) { this.routes.push(route); return () => { this.routes = this.routes.filter(value => value !== route) } }
    async read(request) {
      const path = new URL(request.url).pathname
      const route = this.routes.find(value => value.path === path)
      return route ? route.resource(request) : new Response('not found', { status: 404 })
    }
  }
  assert.ok(!prefix || createMountedWebServer, '多前缀集成测试需HARNESS_PROGRAM_ROOT提供实际Web挂载器')
  const Host = prefix ? createMountedWebServer(NativeRoutes, prefix) : NativeRoutes
  const host = new Host({ effect(effect) { cleanups.push(effect()) } }, {})
  const sourceRequests = new Map(), sourceBodies = new Map([['/fixture/assets', JSON.stringify(assets)]])
  const server = createServer(async (request, response) => {
    if (sourceBodies.has(request.url)) {
      sourceRequests.set(request.url, (sourceRequests.get(request.url) ?? 0) + 1)
      response.end(sourceBodies.get(request.url))
      return
    }
    try {
      const value = await host.read(new Request(`http://127.0.0.1:${server.address().port}${request.url}`, { method: request.method }))
      response.writeHead(value.status, Object.fromEntries(value.headers)); response.end(Buffer.from(await value.arrayBuffer()))
    } catch (error) { response.statusCode = 500; response.end(error.message) }
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  const origin = `http://127.0.0.1:${server.address().port}`
  const clean = async () => {
    try {
      await new Promise(done => server.close(done))
      for (const unregister of routeCleanups) unregister()
      for (const cleanup of cleanups) await cleanup?.()
    } finally {
      process.chdir(prior.cwd)
      if (prior.home === undefined) delete process.env.DSH_HOME; else process.env.DSH_HOME = prior.home
      await rm(directory, { recursive: true, force: true })
    }
  }
  t.after(clean)
  let tool, guard, preStep
  const tools = { guard(value) { guard = value }, register(value) { tool = value } }
  const routeCleanups = []
  const connection = { fetch: { register(route) { routeCleanups.push(host.register({ kind: 'exact', path: route.path, resource: route.fetch })) } } }
  const configuration = { ...registration.config, ...config }
  if (registration.config.assetUrl === 'process.env.INSPECTION_ASSET_URL' && !Object.hasOwn(config, 'assetUrl')) {
    configuration.assetUrl = `${origin}/fixture/assets`
  }
  const install = next => runtime.apply({
    get(name) { return name === 'webServer' ? host : undefined },
    on(event, handler) { if (event === 'agent/pre-step') preStep = handler },
    tools,
    connection,
  }, next)
  const reinstall = overrides => {
    for (const unregister of routeCleanups.splice(0)) unregister()
    install({ ...configuration, ...overrides })
  }
  if (withoutWebServer) {
    const context = new Context()
    cleanups.push(() => context.fiber.dispose())
    const services = await context.plugin({ name: 'task-native-service-fixture', apply(inner) {
      inner.provide('tools', tools); inner.provide('connection', connection)
    } })
    cleanups.unshift(() => services.dispose())
    const active = await context.plugin({ name: registration.id, inject: runtime.inject, apply: runtime.apply }, configuration)
    cleanups.unshift(() => active.dispose())
    assert.equal(active.state, 2, '真实Cordis未提供webServer时也启动任务模块')
    assert.equal(context.get('webServer'), undefined); assert.ok(tool, '真实插件装载已注册任务工具')
  } else install(configuration)
  const execute = (args, session = 'native-fixture-session', signal = new AbortController().signal) => tool.execute(args, { signal,
    agent: { session: { header: { id: session, agentPreset: preset } } } })
  const download = async (url, expected, type) => {
    const response = await fetch(new URL(url, origin))
    assert.equal(response.status, 200, url); assert.match(response.headers.get('content-type'), type)
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), Buffer.from(expected))
    return response
  }
  return { directory, home, workspace, origin, host, execute, download, tool, guard, preStep, sourceBodies, sourceRequests, reinstall }
}

test('构建检查确保四个原生Harness自包含产物来自同一共享源码', () => {
  execFileSync(process.execPath, [join(root, 'tools/build-task-runtime.mjs'), '--check'])
})

for (const [kind, presetId] of [['inspection', presets.inspection], ['inspection', inspectionDemo], ['research', presets.research], ['training', presets.training]]) {
  test(`原生Profile装载生成的任务模块并注册正确工具：${presetId}`, async t => {
    const f = await fixture(t, kind, '', presetId === inspectionDemo ? { presetId } : {}, true)
    assert.equal(f.tool.name, 'task_' + kind)
  })
}

for (const prefix of ['/agents/fixture/instances/task-check/', '/assistant/', '']) {
  test(`巡检完整分页、Markdown/CSV通过实际HTTP路由下载：${prefix || '/'}`, { skip: prefix && !createMountedWebServer ? '未提供平台Web挂载器，独立业务仓仍验证原生根路由' : false }, async t => {
    const f = await fixture(t, 'inspection', prefix, prefix === '/assistant/' ? { presetId: inspectionDemo } : {})
    const started = await f.execute({ action: 'start' })
    assert.equal(started.next_cursor, 0)
    await assert.rejects(f.execute({ action: 'report', run_id: started.run_id }), /未读取全部设备/)
    await assert.rejects(f.execute({ action: 'page', run_id: started.run_id, cursor: 0 }, 'another-session'), /另一 Session/)
    const pages = await Promise.all([0, 2, 4].map(cursor => f.execute({ action: 'page', run_id: started.run_id, cursor })))
    assert.deepEqual(pages.map(page => page.next_cursor), [2, 4, null])
    assert.deepEqual(pages.flatMap(page => page.rows.map(row => row.asset_id)), assets.map(row => row.asset_id))
    const report = await f.execute({ action: 'report', run_id: started.run_id })
    assert.equal(report.device_count, 5); assert.equal(digest(report.markdown), report.report_sha256)
    assert.equal(report.source_kind, 'basic_mock')
    for (const [url, file, bytes, contentType] of [[report.download_url, 'report.md', report.markdown, /markdown/], [report.csv_url, 'devices.csv', report.csv, /csv/]]) {
      const target = new URL(url, f.origin)
      assert.equal(target.pathname, (prefix || '/') + 'api/task-examples/artifact')
      assert.equal(target.searchParams.get('run_id'), started.run_id)
      assert.equal(target.searchParams.get('file'), file)
      await f.download(url, bytes, contentType)
    }
    assert.match(report.markdown, /未连接或检测真实设备/)
    await assert.rejects(f.execute({ action: 'status', run_id: started.run_id }, 'another-session'), /另一 Session/)
    const invalid = await fetch(new URL(taskArtifactUrl(f.host, started.run_id, '../state.json'), f.origin))
    assert.equal(invalid.status, 400)
  })
}

test('巡检缺少连接参数时明确提示名称，不回落到容器localhost', async t => {
  const f = await fixture(t, 'inspection', mountedPrefix, { assetUrl: undefined })
  await assert.rejects(f.execute({ action: 'start' }), /INSPECTION_ASSET_URL/)
})

test('巡检上游设备不全时拒绝生成报告', async t => {
  const f = await fixture(t, 'inspection')
  f.sourceBodies.set('/fixture/assets', '[]')
  await assert.rejects(f.execute({ action: 'start' }), /范围不完整/)
})

test('任务工具提供合法Schema并限制绑定的业务Preset，Judge独立', async t => {
  const presetId = inspectionDemo
  const { registration } = await profileRuntime(presetId)
  assert.equal(registration.config.presetId, presetId)
  const f = await fixture(t, 'inspection', '', { presetId })
  assert.deepEqual(f.tool.parameters.required, ['action'])
  assert.equal(f.tool.parameters.properties.action.required, undefined)
  const restrict = []
  const agent = agentPreset => ({ session: { header: { agentPreset } }, ctx: { tools: { restrict(value) { restrict.push(value.allow) } } } })
  for (const [id, restricted] of [[presetId, true], [presets.inspection, false], ['harness-eval-judge', false]]) {
    const subject = agent(id)
    const callsBefore = restrict.length
    let proceeded = false
    await f.preStep({ agent: subject }, () => { proceeded = true })
    assert.equal(proceeded, true)
    assert.equal(restrict.length, callsBefore + Number(restricted))
    assert.equal(f.guard({ name: 'task_inspection', agent: subject }), undefined)
    const denied = f.guard({ name: 'write', agent: subject })
    if (restricted) {
      assert.deepEqual(restrict.at(-1), ['task_inspection'])
      assert.match(denied, /只允许/)
    } else assert.equal(denied, undefined)
  }
})

test('在线资料经本地HTTP首次读取后固定，重装运行模块仍能恢复并核对报告摘要', async t => {
  const routes = ['/fixture/one', '/fixture/two']
  const f = await fixture(t, 'research', mountedPrefix, { sourceDocuments: undefined, sourceUrls: undefined })
  const sources = routes.map(route => f.origin + route)
  for (const [index, route] of routes.entries()) f.sourceBodies.set(route, `资料${index + 1}说明任务机制。`)
  f.reinstall({ sourceUrls: sources })
  const started = await f.execute({ action: 'start' })
  assert.equal(started.source_kind, 'live_public_documents')
  const run = { run_id: started.run_id }
  const summary = '固定测试资料用于讨论任务范围。'
  const summaries = Object.fromEntries(sources.map(source => [source, summary]))
  const first = await f.execute({ ...run, action: 'collect', source: sources[0] })
  f.sourceBodies.set(routes[0], '更新后的上游正文')
  const reused = await f.execute({ ...run, action: 'collect', source: sources[0] })
  assert.equal(reused.content, first.content); assert.equal(reused.sha256, first.sha256)
  assert.equal(reused.reused_snapshot, true); assert.equal(f.sourceRequests.get(routes[0]), 1)
  await assert.rejects(f.execute({ ...run, action: 'report', summaries, comparison: '固定测试比较' }), /还有资料未读取/)
  await f.execute({ ...run, action: 'collect', source: sources[1] })
  for (const comparison of [undefined, '', '   ']) {
    await assert.rejects(f.execute({ ...run, action: 'report', summaries, comparison }), /跨来源比较结论/)
  }
  const comparison = '两份资料的任务范围相同，实施前提因来源而异。'
  const report = await f.execute({ ...run, action: 'report', summaries, comparison })
  assert.equal(report.source_count, 2); assert.match(report.markdown, /读取时间/)
  assert.ok(report.markdown.indexOf(comparison) < report.markdown.indexOf(summary))
  const saved = JSON.parse(await readFile(join(f.home, 'task-example-artifacts', started.run_id, 'state.json'), 'utf8'))
  assert.equal(saved.comparison, comparison); assert.deepEqual(saved.summaries, summaries)
  f.reinstall({ sourceUrls: sources })
  assert.equal((await f.execute({ ...run, action: 'status' })).completed, true)
  assert.equal(digest(report.markdown), report.report_sha256)
  await f.download(report.download_url, report.markdown, /markdown/)
  assert.deepEqual(routes.map(route => f.sourceRequests.get(route)), [1, 1])
})

test('原生研究Profile读取两份固定原文，报告保留来源顺序、比较、摘要和实际文件', async t => {
  const { harness, registration } = await profileRuntime(presets.research)
  const documents = registration.config.sourceDocuments
  assert.equal(documents.length, 2)
  const f = await fixture(t, 'research')
  assert.equal(f.tool.parameters.properties.comparison.type, 'string')
  await mkdir(join(f.workspace, 'references'))
  const fixed = new Map()
  for (const document of documents) {
    const content = await readFile(join(harness, 'workspace', document.path), 'utf8')
    assert.equal(digest(content), document.sha256)
    fixed.set(document.url, content)
    await writeFile(join(f.workspace, document.path), content)
  }
  const nativeFetch = globalThis.fetch
  let outsideRequests = 0
  globalThis.fetch = (input, options) => {
    if (new URL(input.url ?? input).origin === f.origin) return nativeFetch(input, options)
    outsideRequests++
    throw new Error('固定资料测试禁止外部请求')
  }
  t.after(() => { globalThis.fetch = nativeFetch })
  const started = await f.execute({ action: 'start' })
  assert.equal(started.source_kind, 'fixed_public_document_snapshot')
  const summaries = Object.fromEntries(documents.map((value, index) => [value.url, `固定资料${index + 1}的测试摘要`]))
  const comparison = '两份资料的任务范围和采用前提各有区别。'
  await assert.rejects(f.execute({ action: 'report', run_id: started.run_id, summaries, comparison }), /还有资料未读取/)
  for (const document of documents) {
    const read = await f.execute({ action: 'collect', run_id: started.run_id, source: document.url })
    assert.equal(read.content, fixed.get(document.url)); assert.equal(read.sha256, document.sha256)
    assert.equal(read.source_kind, 'fixed_public_document_snapshot')
  }
  await assert.rejects(f.execute({ action: 'report', run_id: started.run_id, summaries }), /跨来源比较结论/)
  const report = await f.execute({ action: 'report', run_id: started.run_id, summaries, comparison })
  assert.equal(report.source_count, 2); assert.equal(report.source_kind, 'fixed_public_document_snapshot')
  assert.match(report.markdown, /没有实时访问网站/)
  assert.ok(report.markdown.indexOf(comparison) < report.markdown.indexOf('### 来源 1'))
  for (const document of documents) {
    assert.ok(report.markdown.includes(document.url))
    assert.ok(report.markdown.includes(document.sha256))
  }
  await f.download(report.download_url, report.markdown, /markdown/)
  assert.equal(digest(report.markdown), report.report_sha256)
  const second = await f.execute({ action: 'start' })
  await writeFile(join(f.workspace, documents[0].path), '已经改变的固定资料')
  await assert.rejects(f.execute({ action: 'collect', run_id: second.run_id, source: documents[0].url }), /固定资料摘要不匹配/)
  await assert.rejects(f.execute({ action: 'report', run_id: second.run_id, summaries }), /还有资料未读取/)
  assert.equal(outsideRequests, 0)
})

test('拒绝混合在线与固定来源以及越界的固定资料路径', async t => {
  const f = await fixture(t, 'research')
  const document = { url: 'https://example.invalid/fixed/README.md', path: 'references/source.md', sha256: '0'.repeat(64) }
  f.reinstall({ sourceUrls: [document.url], sourceDocuments: [document] })
  await assert.rejects(f.execute({ action: 'start' }), /不能与在线来源同时配置/)
  f.reinstall({ sourceDocuments: [{ ...document, path: '../outside.md' }] })
  await assert.rejects(f.execute({ action: 'start' }), /配置无效/)
})

function trainingEnvironment(t, f, path) {
  const before = { HOME: process.env.HOME, PATH: process.env.PATH }
  process.env.HOME = join(f.directory, 'training-home')
  process.env.PATH = path
  t.after(() => {
    for (const [key, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value
    }
  })
}

async function trainingFixture(t) {
  const f = await fixture(t, 'training')
  const bin = join(f.directory, 'bin')
  trainingEnvironment(t, f, bin)
  const workspace = join(f.home, 'autoresearch')
  const artifacts = join(f.home, 'task-example-artifacts')
  const cache = join(process.env.HOME, '.cache/autoresearch')
  const original = '# fixture metric: 1.5\n'
  const trainPath = join(workspace, 'train.py')
  await mkdir(bin)
  await mkdir(workspace)
  for (const file of ['prepare.py', 'pyproject.toml', 'uv.lock']) await writeFile(join(workspace, file), '固定测试输入\n')
  await writeFile(trainPath, original)
  await writeFile(join(workspace, 'upstream-train.fixture'), original)
  for (const folder of ['tokenizer', 'data']) await mkdir(join(cache, folder), { recursive: true })
  for (const file of ['tokenizer/tokenizer.pkl', 'tokenizer/token_bytes.pt', 'data/shard_00000.parquet', 'data/shard_06542.parquet']) {
    await writeFile(join(cache, file), '固定测试夹具\n')
  }
  // 进程执行、超时、文件持久化和比较走真实模块。外部 GPU 与训练命令使用固定输出。
  const runner = `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
const command = path.basename(process.argv[1]);
const args = process.argv.slice(2);
if (command === 'nvidia-smi') {
  console.log('FIXTURE-GPU');
} else if (command === 'git') {
  if (args[0] === 'rev-parse') console.log('228791fb499afffb54b46200aca536f79142f117');
  if (args[0] === 'show') process.stdout.write(fs.readFileSync('upstream-train.fixture'));
} else if (args[0] === '--version') {
  console.log('uv-test-fixture');
} else if (args.includes('train.py')) {
  const text = fs.readFileSync('train.py', 'utf8');
  if (text.includes('change-fixed')) fs.appendFileSync('prepare.py', '夹具变更');
  if (text.includes('fail')) {
    console.log('partial fixture output');
    console.error('token=fixture-placeholder');
    process.exitCode = 1;
  } else {
    console.log('val_bpb: ' + (/metric: ([0-9.]+)/.exec(text) ?? [])[1]);
  }
}
`
  for (const command of ['nvidia-smi', 'git', 'uv']) await writeFile(join(bin, command), runner, { mode: 0o700 })
  const currentMetric = () => execFileSync(join(bin, 'uv'), ['run', 'train.py'], { cwd: workspace, encoding: 'utf8' }).trim()
  return { ...f, artifacts, cache, trainPath, currentMetric }
}

test('训练基线与三个候选保留最佳代码，失败回退且下载日志已脱敏', async t => {
  const f = await trainingFixture(t)
  const baseline = await f.execute({ action: 'baseline' })
  assert.equal(baseline.attempt.status, 'keep')
  const directory = join(f.artifacts, baseline.run_id)
  for (const [url, file] of [[baseline.results_url, 'results.tsv'], [baseline.best_code_url, 'best-train.py']]) {
    const target = new URL(url, f.origin)
    assert.equal(target.pathname, (mountedPrefix || '/') + 'api/task-examples/artifact')
    assert.equal(target.searchParams.get('run_id'), baseline.run_id)
    assert.equal(target.searchParams.get('file'), file)
    await f.download(url, await readFile(join(directory, file)), /text\//)
  }
  await assert.rejects(f.execute({ action: 'baseline' }), /已使用一次基线/)
  const candidate = train_py => f.execute({ action: 'candidate', run_id: baseline.run_id, train_py })
  const kept = await candidate('# fixture metric: 1.2\n')
  assert.equal(kept.attempt.status, 'keep')
  const discarded = await candidate('# fixture metric: 1.7\n')
  assert.equal(discarded.attempt.status, 'discard')
  assert.equal(f.currentMetric(), 'val_bpb: 1.2')
  const failed = await candidate('# fixture fail\n')
  assert.equal(failed.attempt.status, 'failed'); assert.equal(failed.candidates_used, 3)
  assert.equal(f.currentMetric(), 'val_bpb: 1.2')
  const stdout = await readFile(join(directory, 'attempt-3/stdout.log'), 'utf8')
  const stderr = await readFile(join(directory, 'attempt-3/stderr.log'), 'utf8')
  assert.match(stdout, /partial fixture output/)
  assert.doesNotMatch(stderr, /fixture-placeholder/)
  for (const [file, bytes] of [['stdout.log', stdout], ['stderr.log', stderr]]) {
    await f.download(taskArtifactUrl(f.host, baseline.run_id, 'attempt-3/' + file), bytes, /text\//)
  }
  await assert.rejects(candidate('# fixture metric: 0.1\n'), /最多三次/)
  await assert.rejects(f.execute({ action: 'baseline' }), /已使用一次基线/)
})

test('跨轮次固定输入发生变化时拒绝接受候选指标并回退', async t => {
  const f = await trainingFixture(t)
  const baseline = await f.execute({ action: 'baseline' })
  const tokenizer = join(f.cache, 'tokenizer/tokenizer.pkl')
  const original = await readFile(tokenizer)
  await writeFile(tokenizer, '已改变的夹具')
  const candidate = train_py => f.execute({ action: 'candidate', run_id: baseline.run_id, train_py })
  await assert.rejects(candidate('# fixture metric: 1.0\n'), /与基线不一致/)
  await writeFile(tokenizer, original)
  const result = await candidate('# fixture change-fixed metric: 1.0\n')
  assert.equal(result.attempt.status, 'failed'); assert.equal(result.attempt.val_bpb, undefined)
  assert.equal(result.fixed_inputs_changed, true); assert.equal(f.currentMetric(), 'val_bpb: 1.5')
  await assert.rejects(candidate('# fixture metric: 0.5\n'), /状态未确认/)
})

test('训练总时限跨轮次保留，时限已到时拒绝新候选', async t => {
  const f = await trainingFixture(t)
  const baseline = await f.execute({ action: 'baseline' })
  const stateFile = join(f.artifacts, baseline.run_id, 'state.json')
  const state = JSON.parse(await readFile(stateFile, 'utf8'))
  state.created_at = new Date(Date.now() - 60 * 60_000 - 1).toISOString()
  await writeFile(stateFile, JSON.stringify(state))
  await assert.rejects(f.execute({ action: 'candidate', run_id: baseline.run_id, train_py: '# fixture metric: 1.0\n' }), /总时限已到/)
})

test('训练执行器超时或取消时终止子进程组并保留部分输出', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'business-task-process-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const { runtime } = await profileRuntime(presets.training)
  const code = `
const { spawn } = require('node:child_process');
const child = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: 'ignore' });
process.stdout.write(String(child.pid) + ' started');
setInterval(() => {}, 1000);
`
  for (const reason of ['timeout', 'cancelled']) {
    const controller = new AbortController()
    const timer = reason === 'cancelled' ? setTimeout(() => controller.abort(), 600) : undefined
    let childPid
    try {
      await assert.rejects(runtime.runTrainingProcess(process.execPath, ['-e', code], {
        cwd: directory, timeout: reason === 'timeout' ? 600 : 5000, signal: controller.signal,
      }), error => {
        assert.equal(error.code, reason)
        assert.match(error.stdout, /^\d+ started$/)
        childPid = Number.parseInt(error.stdout, 10)
        return true
      })
    } finally { clearTimeout(timer) }
    // /proc 允许区分已终止的僵尸进程与仍在执行的进程。
    for (let attempt = 0; attempt < 20; attempt++) {
      const stat = await readFile(`/proc/${childPid}/stat`, 'utf8').catch(error => {
        if (error.code !== 'ENOENT' && error.code !== 'ESRCH') throw error
      })
      if (!stat || stat.split(' ')[2] === 'Z') { childPid = undefined; break }
      await delay(25)
    }
    assert.equal(childPid, undefined, '训练执行器遗留了运行中的子进程')
  }
})

test('中断后恢复最佳代码和预算，不重复启动训练', async t => {
  const f = await trainingFixture(t)
  const baseline = await f.execute({ action: 'baseline' })
  const directory = join(f.artifacts, baseline.run_id)
  const stateFile = join(directory, 'state.json'), lock = join(f.artifacts, 'training.lock')
  const state = JSON.parse(await readFile(stateFile, 'utf8'))
  const exitedPid = 2147483000
  state.candidates_used = 1
  state.attempts.push({ index: 1, kind: 'candidate', status: 'running', owner_pid: exitedPid, process_id: exitedPid })
  await writeFile(stateFile, JSON.stringify(state))
  await writeFile(f.trainPath, '# interrupted fixture code\n')
  await writeFile(lock, JSON.stringify({ run_id: baseline.run_id, owner_pid: exitedPid }))
  const status = await f.execute({ action: 'status', run_id: baseline.run_id })
  assert.equal(status.candidates_used, 1); assert.equal(status.attempts[1].status, 'interrupted')
  assert.equal(status.attempts[1].rollback, 'restored'); assert.equal(f.currentMetric(), 'val_bpb: 1.5')
  assert.equal(existsSync(lock), false)
  assert.match(await readFile(join(directory, 'results.tsv'), 'utf8'), /interrupted/)
  await assert.rejects(f.execute({ action: 'baseline' }), /已使用一次基线/)
})

test('训练目录已有其他Session的锁时不改写原训练代码', async t => {
  const f = await trainingFixture(t)
  const lock = join(f.artifacts, 'training.lock')
  await mkdir(f.artifacts)
  await writeFile(lock, JSON.stringify({ run_id: 'other-task', owner_pid: process.pid }))
  await assert.rejects(f.execute({ action: 'baseline' }), /工作区已占用/)
  assert.equal(JSON.parse(await readFile(lock, 'utf8')).run_id, 'other-task')
  assert.equal(f.currentMetric(), 'val_bpb: 1.5')
})

test('训练资源缺口不伪造指标；既有TSV/代码产物通过实际HTTP路由下载', async t => {
  const f = await fixture(t, 'training', createMountedWebServer ? '/assistant/' : '')
  const emptyBin = join(f.directory, 'empty-bin')
  await mkdir(emptyBin)
  trainingEnvironment(t, f, emptyBin)
  const preflight = await f.execute({ action: 'preflight' })
  assert.equal(preflight.ready, false); assert.equal(preflight.status, 'training-resource-unavailable')
  assert.equal(preflight.inference_api_is_training_backend, false)
  assert.equal(preflight.checks.nvidia_gpu, false)
  const unavailable = await f.execute({ action: 'baseline' })
  assert.equal(unavailable.ready, false); assert.equal(unavailable.status, 'training-resource-unavailable')
  assert.equal(Object.hasOwn(unavailable, 'run_id'), false); assert.equal(Object.hasOwn(unavailable, 'val_bpb'), false)
  assert.equal(Object.hasOwn(unavailable, 'best'), false)
  const id = 'task-11111111-1111-4111-8111-111111111111', directory = join(f.home, 'task-example-artifacts', id)
  await mkdir(directory, { recursive: true })
  await writeFile(join(directory, 'state.json'), JSON.stringify({ run_id: id, session_id: 'native-fixture-session' }))
  for (const [file, bytes] of [['results.tsv', 'source_sha256\tval_bpb\n'], ['best-train.py', '# 固定无害产物\n'], ['attempt-0/stdout.log', '固定训练日志产物\n']]) {
    await mkdir(dirname(join(directory, file)), { recursive: true })
    await writeFile(join(directory, file), bytes)
    await f.download(taskArtifactUrl(f.host, id, file), bytes, /text\//)
  }
})


test('原生Cordis无WebServer仍注册任务工具并交付逻辑API路径报告', async t => {
  const f = await fixture(t, 'inspection', '', {}, true)
  const started = await f.execute({ action: 'start' })
  for (const cursor of [0, 2, 4]) await f.execute({ action: 'page', run_id: started.run_id, cursor })
  const report = await f.execute({ action: 'report', run_id: started.run_id })
  assert.ok(report.completed); assert.ok(report.download_url.startsWith('/api/task-examples/artifact?'))
  assert.ok(report.csv_url.startsWith('/api/task-examples/artifact?'))
  assert.equal(await readFile(join(f.home, 'task-example-artifacts', started.run_id, 'report.md'), 'utf8'), report.markdown)
})

for (const attack of ['file-symlink', 'file-hardlink', 'state-symlink', 'state-hardlink', 'run-directory', 'attempt-directory']) {
  test(`实际HTTP下载拒绝受限目录之外的链接：${attack}`, async t => {
    const f = await fixture(t, 'inspection', mountedPrefix)
    const id = 'task-11111111-1111-4111-8111-111111111111', base = join(f.home, 'task-example-artifacts'), run = join(base, id)
    const outside = join(f.directory, 'outside'); await mkdir(outside); await mkdir(run, { recursive: true })
    const metadata = JSON.stringify({ run_id: id, session_id: 'native-fixture-session' }), privateBytes = '只属于HOME之外的固定私有内容'
    await writeFile(join(outside, 'private.txt'), privateBytes); await writeFile(join(outside, 'state.json'), metadata)
    await writeFile(join(outside, 'report.md'), privateBytes); await writeFile(join(outside, 'stdout.log'), privateBytes)
    await writeFile(join(run, 'state.json'), metadata); await writeFile(join(run, 'report.md'), '合法固定报告')
    let file = 'report.md'
    if (attack === 'file-symlink' || attack === 'file-hardlink') {
      await unlink(join(run, file)); await (attack === 'file-hardlink' ? link : symlink)(join(outside, 'private.txt'), join(run, file))
    } else if (attack === 'state-symlink' || attack === 'state-hardlink') {
      await unlink(join(run, 'state.json')); await (attack === 'state-hardlink' ? link : symlink)(join(outside, 'state.json'), join(run, 'state.json'))
    } else if (attack === 'run-directory') {
      await rm(run, { recursive: true }); await symlink(outside, run)
    } else {
      await symlink(outside, join(run, 'attempt-0')); file = 'attempt-0/stdout.log'
    }
    const response = await fetch(new URL(taskArtifactUrl(f.host, id, file), f.origin))
    assert.equal(response.status, 404); assert.notEqual(await response.text(), privateBytes)
    const store = createArtifactStore(base)
    const target = attack.startsWith('state-') ? join(run, 'state.json') : join(run, file)
    await assert.rejects(store.write(target, '不得写入私有目标'))
    assert.equal(await readFile(join(outside, 'private.txt'), 'utf8'), privateBytes)
    assert.equal(await readFile(join(outside, 'state.json'), 'utf8'), metadata)
    assert.equal(await readFile(join(outside, 'stdout.log'), 'utf8'), privateBytes)
  })
}

test('受限根目录链接不会创建或读取HOME之外的任务文件', async t => {
  const f = await fixture(t, 'inspection', '')
  const outside = join(f.directory, 'outside'); await mkdir(outside)
  const base = join(f.home, 'task-example-artifacts'), store = createArtifactStore(base)
  await assert.rejects(store.write(join(outside, 'private.txt'), '越界写入'), /越界/)
  await assert.rejects(store.readMany(join(base, 'run'), ['../another-run/state.json']), /越界|ENOENT/)
  await symlink(outside, base)
  await assert.rejects(f.execute({ action: 'start' }))
  assert.deepEqual(await (await import('node:fs/promises')).readdir(outside), [])
})

test('HTTP读取期间替换run目录为外部链接，持有目录FD仍不泄漏外部内容', async t => {
  const f = await fixture(t, 'inspection', mountedPrefix)
  const id = 'task-11111111-1111-4111-8111-111111111111', run = join(f.home, 'task-example-artifacts', id), parked = run + '-parked'
  const outside = join(f.directory, 'outside'), publicBytes = '本次合法任务报告', privateBytes = '外部私有内容不可读取'
  await mkdir(run, { recursive: true }); await mkdir(outside)
  for (const directory of [run, outside]) await writeFile(join(directory, 'state.json'), JSON.stringify({ run_id: id, session_id: 'native-fixture-session' }))
  await writeFile(join(run, 'report.md'), publicBytes); await writeFile(join(outside, 'report.md'), privateBytes)
  const changes = (async () => {
    for (let i = 0; i < 80; i++) {
      await rename(run, parked); await symlink(outside, run); await new Promise(done => setImmediate(done)); await unlink(run); await rename(parked, run)
    }
  })()
  for (let i = 0; i < 40; i++) {
    const response = await fetch(new URL(taskArtifactUrl(f.host, id, 'report.md'), f.origin)), body = await response.text()
    assert.notEqual(body, privateBytes)
    assert.ok(response.status === 404 || response.status === 200 && body === publicBytes)
  }
  await changes
  assert.equal(await readFile(join(outside, 'report.md'), 'utf8'), privateBytes)
  const response = await fetch(new URL(taskArtifactUrl(f.host, id, 'report.md'), f.origin))
  assert.equal(response.status, 200); assert.equal(await response.text(), publicBytes)
})


test('同一受限边界保留训练index与排他锁语义，并支持正常attempt写入', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'business-task-store-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const base = join(directory, 'artifacts'), store = createArtifactStore(base)
  const index = join(base, 'training-session-fixture.json')
  await store.write(index, '{"run_id":"fixture"}', { flag: 'wx' })
  await assert.rejects(store.write(index, '{}', { flag: 'wx' }), { code: 'EEXIST' })
  assert.equal(await store.read(index, 'utf8'), '{"run_id":"fixture"}')
  const lockPath = join(base, 'training.lock'), lock = await store.exclusive(lockPath)
  await lock.writeFile('{"owner_pid":1}'); await lock.close()
  await assert.rejects(store.exclusive(lockPath), { code: 'EEXIST' })
  assert.equal(await store.read(lockPath, 'utf8'), '{"owner_pid":1}')
  await store.unlink(lockPath)
  const attempt = join(base, 'task-fixture', 'attempt-0', 'stdout.log')
  await store.write(attempt, '合法训练日志')
  assert.equal(await store.read(attempt, 'utf8'), '合法训练日志')
})


test('原子写入期间替换最终文件为外部链接，不改写外部inode', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'business-task-write-race-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const base = join(directory, 'artifacts'), store = createArtifactStore(base), target = join(base, 'run/report.md')
  const outside = join(directory, 'private.txt'), privateBytes = '固定私有文件不得改写'
  await writeFile(outside, privateBytes); await store.write(target, '合法报告')
  const changes = (async () => {
    for (let i = 0; i < 80; i++) {
      try { await unlink(target) } catch (error) { if (error.code !== 'ENOENT') throw error }
      try { await symlink(outside, target) } catch (error) { if (error.code !== 'EEXIST') throw error }
      await new Promise(done => setImmediate(done))
      try { await unlink(target) } catch (error) { if (error.code !== 'ENOENT') throw error }
    }
  })()
  const writes = (async () => {
    for (let i = 0; i < 80; i++) try { await store.write(target, '合法报告') }
    catch (error) { assert.ok(['ENOENT', 'ELOOP', 'ENOTDIR'].includes(error.code) || /独立普通文件/.test(error.message), error.message) }
  })()
  await Promise.all([changes, writes])
  assert.equal(await readFile(outside, 'utf8'), privateBytes)
  await store.write(target, '合法最终报告')
  assert.equal(await store.read(target, 'utf8'), '合法最终报告')
})
