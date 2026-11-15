import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import { link, mkdtemp, mkdir, readFile, rename, rm, symlink, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL, fileURLToPath } from 'node:url'
import test from 'node:test'
import { Context } from '@deepseek-ai/cordis'
import { apply, createArtifactStore, inject, taskArtifactUrl } from '../shared/task-runtime.mjs'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const program = process.env.HARNESS_PROGRAM_ROOT || resolve(root, '../../harness-engineering-platform')
const adapter = join(program, 'runtime/adapters/dsh-web/src/index.ts')
const createMountedWebServer = existsSync(adapter) ? (await import(pathToFileURL(adapter).href)).createMountedWebServer : undefined
const mountedPrefix = createMountedWebServer ? '/agents/fixture/instances/task-check/' : ''
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const assets = Array.from({ length: 5 }, (_, i) => ({ asset_id: `asset-000${i + 1}`, hostname: `固定台账${i + 1}`, asset_type: 'server', risk_score: i }))

async function fixture(t, kind, prefix = mountedPrefix, config = {}, withoutWebServer = false) {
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
  const server = createServer(async (request, response) => {
    if (request.url === '/fixture/assets') { response.setHeader('content-type', 'application/json'); response.end(JSON.stringify(assets)); return }
    try {
      const value = await host.read(new Request(`http://127.0.0.1:${server.address().port}${request.url}`, { method: request.method }))
      response.writeHead(value.status, Object.fromEntries(value.headers)); response.end(Buffer.from(await value.arrayBuffer()))
    } catch (error) { response.statusCode = 500; response.end(error.message) }
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  const origin = `http://127.0.0.1:${server.address().port}`
  let tool
  const tools = { guard() {}, register(value) { tool = value } }, connection = { fetch: {
    register(route) { host.register({ kind: 'exact', path: route.path, resource: route.fetch }) },
  } }
  const configuration = { kind, ...(kind === 'inspection' ? { assetUrl: `${origin}/fixture/assets` } : {}), ...config }
  if (withoutWebServer) {
    const context = new Context()
    const services = await context.plugin({ name: 'task-native-service-fixture', apply(inner) {
      inner.provide('tools', tools); inner.provide('connection', connection)
    } })
    const runtime = await context.plugin({ name: 'task-native-headless-fixture', inject, apply }, configuration)
    assert.equal(runtime.state, 2, '真实Cordis未提供webServer时也启动任务模块')
    assert.equal(context.get('webServer'), undefined); assert.ok(tool, '真实插件装载已注册任务工具')
    cleanups.push(async () => { await runtime.dispose(); await services.dispose(); await context.fiber.dispose() })
  } else apply({ get(name) { return name === 'webServer' ? host : undefined }, on() {}, tools, connection }, configuration)
  t.after(async () => {
    await new Promise(done => server.close(done)); server.closeAllConnections()
    for (const cleanup of cleanups) await cleanup?.()
    process.chdir(prior.cwd); if (prior.home === undefined) delete process.env.DSH_HOME; else process.env.DSH_HOME = prior.home
    await rm(directory, { recursive: true, force: true })
  })
  const preset = { inspection: 'daily-inspection-assistant', research: 'multi-step-research-analyst', training: 'autonomous-training-researcher' }[kind]
  const execute = (args, session = 'native-fixture-session') => tool.execute(args, { signal: new AbortController().signal,
    agent: { session: { header: { id: session, agentPreset: preset } } } })
  const download = async (url, expected, type) => {
    const response = await fetch(new URL(url, origin))
    assert.equal(response.status, 200, url); assert.match(response.headers.get('content-type'), type)
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), Buffer.from(expected))
    return response
  }
  return { directory, home, workspace, origin, host, execute, download }
}

test('构建检查确保四个原生Harness自包含产物来自同一共享源码', () => {
  execFileSync(process.execPath, [join(root, 'tools/build-task-runtime.mjs'), '--check'])
})

for (const prefix of ['/agents/fixture/instances/task-check/', '/assistant/', '']) {
  test(`巡检完整分页、Markdown/CSV通过实际HTTP路由下载：${prefix || '/'}`, { skip: prefix && !createMountedWebServer ? '未提供平台Web挂载器，独立业务仓仍验证原生根路由' : false }, async t => {
    const f = await fixture(t, 'inspection', prefix)
    const started = await f.execute({ action: 'start' })
    await assert.rejects(f.execute({ action: 'report', run_id: started.run_id }), /未读取全部设备/)
    await assert.rejects(f.execute({ action: 'page', run_id: started.run_id, cursor: 0 }, 'another-session'), /另一 Session/)
    let cursor = started.next_cursor, count = 0
    while (cursor !== null) { const page = await f.execute({ action: 'page', run_id: started.run_id, cursor }); count += page.rows.length; cursor = page.next_cursor }
    assert.equal(count, 5)
    const report = await f.execute({ action: 'report', run_id: started.run_id })
    assert.equal(report.device_count, 5); assert.equal(digest(report.markdown), report.report_sha256)
    assert.ok(report.download_url.startsWith(prefix || '/')); assert.ok(report.csv_url.startsWith(prefix || '/'))
    await f.download(report.download_url, report.markdown, /markdown/)
    await f.download(report.csv_url, report.csv, /csv/)
    assert.match(report.markdown, /模拟/)
    const invalid = await fetch(new URL(taskArtifactUrl(f.host, started.run_id, '../state.json'), f.origin))
    assert.equal(invalid.status, 400)
  })
}

test('巡检缺少连接参数时明确提示名称，不回落到容器localhost', async t => {
  const f = await fixture(t, 'inspection', mountedPrefix, { assetUrl: undefined })
  await assert.rejects(f.execute({ action: 'start' }), /INSPECTION_ASSET_URL/)
})

test('研究使用两份固定原文并保留比较结论、SHA和真实下载', async t => {
  const documents = [
    { url: 'https://example.invalid/pinned-source-a', path: 'references/source-a.md', text: '# 固定资料A\n用途与许可均须以本原文为准。\n' },
    { url: 'https://example.invalid/pinned-source-b', path: 'references/source-b.md', text: '# 固定资料B\n另一种只读任务机制。\n' },
  ].map(value => ({ ...value, sha256: digest(value.text) }))
  const f = await fixture(t, 'research', mountedPrefix, { sourceDocuments: documents })
  await mkdir(join(f.workspace, 'references'))
  for (const document of documents) await writeFile(join(f.workspace, document.path), document.text)
  const started = await f.execute({ action: 'start' })
  const summaries = Object.fromEntries(documents.map(value => [value.url, `${value.text.trim()}\n固定测试摘要`]))
  await assert.rejects(f.execute({ action: 'report', run_id: started.run_id, summaries, comparison: '测试对比' }), /还有资料未读取/)
  for (const document of documents) {
    const read = await f.execute({ action: 'collect', run_id: started.run_id, source: document.url })
    assert.equal(read.content, document.text); assert.equal(read.sha256, document.sha256)
  }
  await assert.rejects(f.execute({ action: 'report', run_id: started.run_id, summaries }), /跨来源比较/)
  const report = await f.execute({ action: 'report', run_id: started.run_id, summaries, comparison: 'A和B的任务机制与采用前提不同；这是固定测试比较。' })
  assert.equal(report.source_count, 2); assert.match(report.markdown, /比较结论/)
  await f.download(report.download_url, report.markdown, /markdown/)
  const state = JSON.parse(await readFile(join(f.home, 'task-example-artifacts', started.run_id, 'state.json'), 'utf8'))
  assert.match(state.comparison, /任务机制/); assert.deepEqual(state.summaries, summaries)
  await writeFile(join(f.workspace, documents[0].path), '被修改的快照')
  const second = await f.execute({ action: 'start' })
  await assert.rejects(f.execute({ action: 'collect', run_id: second.run_id, source: documents[0].url }), /固定资料摘要不匹配/)
})

test('训练资源缺口不伪造指标；既有TSV/代码产物通过实际HTTP路由下载', async t => {
  const f = await fixture(t, 'training', createMountedWebServer ? '/assistant/' : '')
  const preflight = await f.execute({ action: 'preflight' })
  assert.equal(preflight.ready, false); assert.equal(preflight.status, 'training-resource-unavailable')
  assert.equal(preflight.inference_api_is_training_backend, false)
  const unavailable = await f.execute({ action: 'baseline' })
  assert.equal(unavailable.ready, false); assert.equal(unavailable.status, 'training-resource-unavailable')
  assert.equal(Object.hasOwn(unavailable, 'run_id'), false); assert.equal(Object.hasOwn(unavailable, 'val_bpb'), false)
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
