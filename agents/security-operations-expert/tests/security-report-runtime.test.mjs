import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runtimeRequire } from '../dsh/managed/mcp-manager/runtime.mjs'
import { apply, inject } from '../dsh/managed/security-report-runtime.mjs'

const require = runtimeRequire()
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
const { apply: applyNative } = require('@deepseek-ai/dsh-tool-executor-native')
const { createMcpToolDefinition } = require('@deepseek-ai/dsh-mcp-client')
const { createScope } = require('@deepseek-ai/dsh-scope')
const html = '<!doctype html>\r\n<html><body>固定无害报告 · 中文 &amp; 台账</body></html>\r\n'
const bytes = Buffer.byteLength(html), sha256 = createHash('sha256').update(html).digest('hex')
const runId = 'run-report-fixture'

async function fixture(t, kind = 'inspection', options = {}) {
  const group = kind === 'inspection' ? 'inspection-compositions' : 'troubleshooting-compositions'
  const start = kind === 'inspection' ? 'inspection_routine' : 'diagnose_business_access'
  const workflow = kind === 'inspection' ? 'inspection-routine' : 'troubleshooting-business-access'
  const name = raw => `mcp__${group}__${raw}`
  const events = [
    { seq: 0, time: 0, type: 'turn/start', data: { turn: 1 } },
    { seq: 1, time: 1, type: 'user/message', data: { id: 'request-source', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: options.request ?? '导出本次原HTML报告' }] } },
    { seq: 2, time: 2, type: 'tool/call', data: { callId: 'start-source', name: name(start), arguments: '{}', turn: 1, step: 1 } },
    { seq: 3, time: 3, type: 'tool/result', data: { turn: 1, step: 1, message: { role: 'tool', toolCallId: 'start-source',
      source: { kind: 'tool', callId: 'start-source' }, content: [{ type: 'text', text: JSON.stringify({ run_id: runId, composition_id: workflow, workflow, status: options.states ? 'accepted' : 'completed' }) }] } } },
  ]
  const saved = [], readCalls = [], nested = [], roots = [], groupCalls = [], nativeReads = new Map(), controller = new AbortController(), ctx = new Context()
  const targetDigest = 'd'.repeat(64)
  const agent = { id: 'report-session', session: { id: 'report-session', header: { delegationDepth: 0 }, snapshotEvents: () => events } }
  const services = await ctx.plugin({ name: 'report-native-fixture-services', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner); applyNative(inner)
    if (!options.noReportServices) inner.provide('attachments', {
      async saveFile(value) {
        saved.push(value)
        return { name: value.name, bytes: value.data.byteLength, attachmentId: `sha256:${createHash('sha256').update(value.data).digest('hex')}` }
      },
      fileHostPath(value) { return `/fixture/${value.name}` },
    })
    if (!options.noReportServices) inner.provide('sessionQuery', { readSession: () => assert.fail('原Run报告不能读取其他会话') })
    inner.tools.register({ name: 'plain_conversation_tool', description: '普通会话工具', parameters: { type: 'object' },
      output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: value.text }] },
      execute: async () => ({ text: '普通对话正常' }) })
    inner.provide('mcpSessionManager', { resolveTool(selected, raw) { return selected === group ? name(raw) : undefined },
      ...(options.nativeGroup ? {
        currentGroup() { return { targetDigest } },
        async listGroupTools() { return { _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: options.wrongDigest ? 'e'.repeat(64) : targetDigest } },
          tools: ['get_composition_run', 'get_composition_artifact'].map(raw => ({ name: raw, inputSchema: { type: 'object' },
            _meta: { 'io.deepseek.dsh/mcp-group-tool': { kind: 'tool', serverId: options.foreignOwner ? 'foreign-server' : 'platform-compositions', sourceName: raw } } })) } },
        async callGroupTool(selected, version, raw, args, meta, execution) {
          groupCalls.push({ selected, version, raw, args, meta, execution })
          return nativeReads.get(raw)(args, execution)
        },
      } : {}),
    })
    inner.tools.register(createMcpToolDefinition(inner, { name: name(start), rawName: start, inputSchema: { type: 'object' },
      async call() { assert.fail('报告读取不得重新启动业务组合') },
    }))
    inner.on('tools/execute', (execution, next) => {
      if (execution.name === 'export_security_report') roots.push(execution)
      else nested.push(execution)
      return next()
    })
    inner.tools.guard(execution => options.denied && execution.name === name('get_composition_run') ? '固定只读权限拒绝' : undefined)
    for (const raw of ['get_composition_run', 'get_composition_artifact']) {
      const read = async (args, execution) => {
          readCalls.push({ raw, args })
          execution.deferContext({ id: `context-${raw}`, role: 'user', source: { kind: 'plugin', plugin: 'report-fixture' },
            content: [{ type: 'text', text: '固定只读产物回执' }] })
          if (options.fail === raw) return { isError: true, content: [{ type: 'text', text: options.failureMessage ?? '固定读取失败' }] }
          const artifact = { id: 'report', filename: 'original-report.html', contentType: 'text/html; charset=utf-8', bytes: bytes + (options.wrongBytes ? 1 : 0) }
          const chat = { ...artifact, id: 'chat', filename: 'original-report-chat.html' }
          const inspectionDetail = { id: 'details', filename: 'inspection-details.json', contentType: 'application/json' }
          const status = raw === 'get_composition_run' && options.states?.shift()
          if (status instanceof Error) throw status
          const value = raw === 'get_composition_run' ? {
            run_id: options.wrongRun ? 'run-unrelated' : runId, composition_id: workflow, workflow, status: status || (options.running ? 'running' : 'completed'),
            artifacts: options.missingArtifact ? [] : options.chat ? [artifact, chat] : options.details ? [artifact, inspectionDetail] : [artifact],
          } : args.artifactId === 'details' ? { ...inspectionDetail, body: JSON.stringify({ kind: 'routine', run_id: runId, status: 'incomplete', checks: {} }) }
            : { ...(args.artifactId === 'chat' ? chat : artifact), bytes, body: html }
          if (options.nativeGroup) value.optionalInternalField = undefined
          if (raw === 'get_composition_artifact') {
            if (options.cancelArtifact) controller.abort()
            if (options.newSource) events.push({ seq: 4, type: 'tool/call', data: { callId: 'new-source', name: name(start), arguments: '{}', turn: 2, step: 1 } })
          }
          return { isError: false, structuredContent: value, content: [{ type: 'text', text: JSON.stringify(value) }] }
        }
      nativeReads.set(raw, read)
      inner.tools.register(createMcpToolDefinition(inner, { name: name(raw), rawName: raw, inputSchema: { type: 'object' },
        call: options.nativeGroup ? async (args, exec) => { if (exec.parent) throw new Error('fetch failed: broken session HTTP proxy'); return JSON.parse(JSON.stringify(await read(args, exec))) } : read,
      }), { when: () => options.admitted !== false })
    }
  } })
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  const report = await ctx.plugin({ name: 'report-native-fixture', inject, apply })
  t.after(async () => { await report.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() })
  return { agent, saved, readCalls, nested, roots, groupCalls, controller, events,
    async step(step, messages = []) {
      const signal = controller.signal
      await ctx.waterfall('agent/pre-step', { agent, turn: 1, step, signal, messages }, async () => ({ kind: 'enter', messages }))
      const chunks = []
      for await (const chunk of ctx.waterfall('llm/stream', { sessionId: agent.id, signal }, async function* () {
        yield { type: 'ordinary-model-stream' }
      })) chunks.push(chunk)
      return chunks
    },
    async execute(args = { kind, run_id: runId }, tool = 'export_security_report', callId = 'export-call') {
      const signal = controller.signal
      const toolSet = await ctx.tools.resolve({ agent, signal, modelSelection: { provider: 'offline-fixture', model: 'fixture' } })
      try {
        return await ctx.tools.execute({ agent, signal, toolSet,
          calls: [{ id: callId, name: tool, arguments: JSON.stringify(args) }] })
      } finally {
        toolSet.dispose()
        assert.equal(toolSet.view(agent).size, 0)
      }
    },
  }
}

test('原用户消息启动一次常规巡检，原生链自动等待和交付，状态传输失败不结束同轮', async t => {
  const f = await fixture(t, 'inspection', { request: '帮我做一次常规巡检', details: true,
    states: [new TypeError('fetch failed'), 'running', 'completed'] })
  const dispatch = await f.step(2)
  const call = dispatch.find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, 'export_security_report')
  const args = JSON.parse(call.arguments)
  assert.deepEqual(args, { kind: 'inspection', run_id: runId })
  const result = (await f.execute(args, call.name, call.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.equal(result.value.presentation.schema, 'inspection-chat/v1')
  assert.equal(result.value.sha256, sha256)
  assert.deepEqual(f.readCalls.map(x => x.raw), ['get_composition_run', 'get_composition_run', 'get_composition_run',
    'get_composition_artifact', 'get_composition_artifact'])
  assert.ok(f.readCalls.every(x => x.args.run_id === runId))
  assert.equal(f.saved.length, 1)
  f.events.push({ seq: 4, type: 'tool/result', data: { turn: 1, step: 2, message: { toolCallId: call.id,
    source: { kind: 'tool', callId: call.id }, role: 'tool', meta: result.value } } })
  const finale = await f.step(3)
  const finalText = finale.find(chunk => chunk.block?.type === 'text')?.block.text
  assert.match(finalText ?? '', /^巡检结果已展示/)
  assert.match(finalText, /\/fixture\/inspection-report-run-report-fixture.html/)
  assert.equal(f.events.filter(e => e.type === 'user/message').length, 1)
  assert.deepEqual(await f.step(4), [{ type: 'ordinary-model-stream' }])
})

test('修改中的用户指令和只咨询的旧回执不触发自动报告', async t => {
  const f = await fixture(t, 'inspection', { request: '只咨询常规巡检如何执行，不要生成报告' })
  assert.deepEqual(await f.step(2), [{ type: 'ordinary-model-stream' }])
  f.events[1].data.content[0].text = '帮我做一次常规巡检'
  assert.deepEqual(await f.step(2, [{ id: 'new-user', source: { kind: 'user' }, content: [{ type: 'text', text: '停止' }] }]),
    [{ type: 'ordinary-model-stream' }])
  assert.deepEqual(f.readCalls, [])
})

test('常规巡检同义请求沿本轮实际启动的原运行自动交付', async t => {
  const f = await fixture(t, 'inspection', { request: '请对所有资产做一次常规巡检。', details: true, states: ['completed'] })
  const call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.ok(call, '本轮应直接接续原运行，无需用户回复继续')
  const args = JSON.parse(call.arguments)
  assert.deepEqual(args, { kind: 'inspection', run_id: runId })
  const result = (await f.execute(args, call.name, call.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(result.value.presentation.schema, 'inspection-chat/v1')
  assert.equal(f.saved.length, 1)
  assert.ok(f.readCalls.every(read => read.args.run_id === runId))
  assert.equal(f.events.filter(e => e.type === 'user/message').length, 1)
})

test('巡检默认报告仅绑定本轮有效启动，询问、取消和指定旧运行不得触发', async t => {
  for (const label of ['只咨询常规巡检怎么做', '不要执行巡检', '请做一次常规巡检，不要生成报告', '旧回执', '启动失败', '其他运行']) {
    await t.test(label, async t => {
      const f = await fixture(t, 'inspection', { request: label.includes('巡检') ? label : '安排一遍常规巡检' })
      if (label === '旧回执') {
        f.events[2].data.turn = 0
        f.events[3].data.turn = 0
      }
      if (label === '启动失败') f.events[3].data.message.isError = true
      if (label !== '其他运行') assert.deepEqual(await f.step(2), [{ type: 'ordinary-model-stream' }])
      const args = { kind: 'inspection', run_id: label === '其他运行' ? 'run-foreign-fixture' : runId }
      assert.equal((await f.execute(args)).results[0].result.isError, true)
      assert.deepEqual(f.readCalls, [])
      assert.deepEqual(f.saved, [])
    })
  }
})

test('原常规巡检失败时结束本轮并保留原运行，不读取报告或起新任务', async t => {
  const f = await fixture(t, 'inspection', { request: '帮我做一次常规巡检', states: ['failed'] })
  const call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call').block
  const result = (await f.execute(JSON.parse(call.arguments), call.name, call.id)).results[0].result
  assert.equal(result.isError, true)
  assert.deepEqual(f.readCalls, [{ raw: 'get_composition_run', args: { run_id: runId } }])
  assert.deepEqual(f.saved, [])
  const output = (await f.step(3)).find(chunk => chunk.block?.type === 'text').block.text
  assert.match(output, /原巡检执行状态为失败/)
  assert.match(output, /run-report-fixture/)
  assert.doesNotMatch(output, /回复.*继续/)
})

test('直接导出原生故障面板成功后结束回复，不追加第二份文字报告', async t => {
  const f = await fixture(t, 'fault', { nativeGroup: true, chat: true })
  const batch = await f.execute()
  assert.equal(batch.results[0].result.isError, false)
  assert.equal(batch.concluded, true)
})

test('故障报告沿受信原生组服务读取，避免嵌套会话HTTP代理，仍核对同Run原字节', async t => {
  const f = await fixture(t, 'fault', { nativeGroup: true, request: '排查172.16.138.226访问172.16.1.160 TCP/8834为什么不通' })
  const result = (await f.execute()).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.equal(result.value.sha256, sha256)
  assert.deepEqual(f.saved[0].data, Buffer.from(html))
  assert.deepEqual(f.groupCalls.map(c => c.raw), ['get_composition_run', 'get_composition_artifact'])
  for (const call of f.groupCalls) {
    assert.equal(call.selected, 'troubleshooting-compositions')
    assert.equal(call.version, 2)
    assert.equal(call.args.run_id, runId)
    assert.equal(call.meta['io.deepseek.dsh/mcp-group-target'].digest, 'd'.repeat(64))
    assert.equal(call.execution.parent, f.roots[0].token)
    assert.equal(call.execution.toolSet, f.roots[0].toolSet)
  }
  assert.equal(f.nested.length, 2)
})

test('原生组服务读取不绕过Guard、步准入、目录来源和分组摘要', async t => {
  for (const options of [{ denied: true }, { admitted: false }, { wrongDigest: true }, { foreignOwner: true }]) await t.test(JSON.stringify(options), async t => {
    const f = await fixture(t, 'fault', { nativeGroup: true, ...options })
    const result = (await f.execute()).results[0].result
    assert.equal(result.isError, true)
    assert.deepEqual(f.groupCalls, [])
    assert.deepEqual(f.readCalls, [])
    assert.deepEqual(f.saved, [])
  })
})

test('报告附件服务缺失时插件仍启动，普通工具正常，报告调用给出服务名称', async t => {
  const f = await fixture(t, 'inspection', { noReportServices: true })
  const plain = await f.execute({}, 'plain_conversation_tool')
  assert.equal(plain.results[0].result.isError, false)
  const report = await f.execute()
  assert.equal(report.results[0].result.isError, true)
  assert.match(JSON.stringify(report.results[0].result), /attachments.saveFile.*未就绪/)
  assert.deepEqual(f.saved, [])
})

test('原生执行管线无法加载时不阻止插件注册和普通会话工具，也不绕过原生执行', async t => {
  const previous = process.env.DSH_MCP_CLIENT_ANCHOR
  process.env.DSH_MCP_CLIENT_ANCHOR = join(tmpdir(), 'missing-dsh-pipeline-fixture', 'package.json')
  t.after(() => {
    if (previous === undefined) delete process.env.DSH_MCP_CLIENT_ANCHOR
    else process.env.DSH_MCP_CLIENT_ANCHOR = previous
  })
  const f = await fixture(t)
  assert.deepEqual(inject, ['tools'])
  const plain = await f.execute({}, 'plain_conversation_tool')
  assert.equal(plain.results[0].result.isError, false)
  const report = await f.execute()
  assert.equal(report.results[0].result.isError, true)
  assert.match(JSON.stringify(report.results[0].result), /无法加载原生 ToolExecutionPipeline/)
  assert.deepEqual(f.readCalls, [])
  assert.deepEqual(f.saved, [])
})

for (const kind of ['inspection', 'fault']) test(`${kind} 原报告通过公开原生管线读取，保留父调用、准入和原HTML字节`, async t => {
  const f = await fixture(t, kind), batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.deepEqual(f.saved[0].data, Buffer.from(html, 'utf8'))
  assert.equal(result.value.sha256, sha256)
  assert.equal(result.value.bytes, bytes)
  assert.equal(result.value.source.run_id, runId)
  assert.equal(result.value.source.original_sha256, sha256)
  assert.deepEqual(f.readCalls.map(call => call.raw), ['get_composition_run', 'get_composition_artifact'])
  assert.equal(f.nested.length, 2)
  for (const execution of f.nested) {
    assert.equal(execution.parent, f.roots[0].token)
    assert.equal(execution.rootCallId, f.roots[0].rootCallId)
    assert.equal(execution.toolSet, f.roots[0].toolSet)
    assert.equal(execution.agent, f.agent)
  }
  assert.deepEqual(batch.additionalContexts.map(context => context.id), ['context-get_composition_run', 'context-get_composition_artifact'])
  assert.ok(f.nested[0].callId.startsWith('export-call:'))
})

test('读取守卫拒绝或当前准入排除时不访问原Run、不保存报告', async t => {
  for (const options of [{ denied: true }, { admitted: false }]) await t.test(JSON.stringify(options), async t => {
    const f = await fixture(t, 'inspection', options), batch = await f.execute()
    assert.equal(batch.results[0].result.isError, true)
    assert.deepEqual(f.readCalls, [])
    assert.deepEqual(f.saved, [])
  })
})

test('真实原生工具isError、原Run冲突或HTML字节不匹配均不能保存', async t => {
  for (const options of [{ fail: 'get_composition_run' }, { fail: 'get_composition_artifact' }, { wrongRun: true }, { wrongBytes: true }]) {
    await t.test(JSON.stringify(options), async t => {
      const f = await fixture(t, 'inspection', options), batch = await f.execute()
      assert.equal(batch.results[0].result.isError, true)
      assert.deepEqual(f.saved, [])
      assert.ok(f.readCalls.length <= 2, '失败后不重放读取或启动巡检')
    })
  }
})

test('取消或读取期间出现新来源时不保存旧报告，也不重跑巡检', async t => {
  for (const options of [{ cancelArtifact: true }, { newSource: true }]) await t.test(JSON.stringify(options), async t => {
    const f = await fixture(t, 'inspection', options), batch = await f.execute({ kind: 'inspection' })
    assert.equal(batch.results[0].result.isError, true)
    assert.deepEqual(f.saved, [])
    assert.deepEqual(f.readCalls.map(call => call.raw), ['get_composition_run', 'get_composition_artifact'])
    if (options.cancelArtifact) assert.equal(f.nested[1].signal.aborted, true)
  })
})

test('故障报告保留失败的原生读取操作和脱敏原因，不重放或保存', async t => {
  for (const fail of ['get_composition_run', 'get_composition_artifact']) await t.test(fail, async t => {
    const f = await fixture(t, 'fault', {
      fail, failureMessage: '原生读取被拒绝：缺少调用上下文；Authorization: Bearer private-fixture-token api_key="private-fixture-key" token=private-fixture-plain-token',
    })
    const batch = await f.execute(), result = batch.results[0].result
    assert.equal(result.isError, true)
    assert.match(result.error.message, new RegExp(fail))
    assert.match(result.error.message, /原生读取被拒绝：缺少调用上下文/)
    assert.doesNotMatch(JSON.stringify(result), /private-fixture-token|private-fixture-key|private-fixture-plain-token/)
    assert.deepEqual(f.saved, [])
    assert.deepEqual(f.readCalls.map(call => call.raw), fail === 'get_composition_run'
      ? ['get_composition_run'] : ['get_composition_run', 'get_composition_artifact'])
  })
})

test('故障报告保留原生守卫拒绝原因，拒绝后不访问MCP或保存', async t => {
  const f = await fixture(t, 'fault', { denied: true })
  const batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, true)
  assert.match(result.error.message, /get_composition_run/)
  assert.match(result.error.message, /固定只读权限拒绝/)
  assert.deepEqual(f.readCalls, [])
  assert.deepEqual(f.saved, [])
})

test('普通故障排查默认交付同次Run的原报告，不要求用户追加HTML口令', async t => {
  const f = await fixture(t, 'fault', { request: '排查源资产访问目标主机 TCP/8834 为什么不通' })
  const batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.deepEqual(f.saved[0].data, Buffer.from(html))
  assert.equal(result.value.source.run_id, runId)
  assert.deepEqual(f.readCalls.map(x => x.raw), ['get_composition_run', 'get_composition_artifact'])
})

test('故障原运行执行中、失败或缺报告时只读状态，拒绝保存', async t => {
  for (const [label, options] of [
    ['执行中', { states: ['running'] }],
    ['失败', { states: ['failed'] }],
    ['报告缺失', { missingArtifact: true }],
  ]) {
    await t.test(label, async t => {
      const f = await fixture(t, 'fault', { ...options, request: '排查这条连接为什么不通' })
      assert.equal((await f.execute()).results[0].result.isError, true)
      assert.deepEqual(f.readCalls, [{ raw: 'get_composition_run', args: { run_id: runId } }])
      assert.deepEqual(f.saved, [])
    })
  }
})

test('默认故障呈现不借旧任务、巡检来源、空来源或明确禁止报告绕过当前请求', async t => {
  for (const kind of ['declined', 'inquiry', 'old', 'empty', 'inspection']) await t.test(kind, async t => {
    const request = kind === 'declined' ? '排查这条连接，不要生成报告'
      : kind === 'inquiry' ? '如何生成故障排查报告？' : '排查这条连接为什么不通'
    const f = await fixture(t, kind === 'inspection' ? 'inspection' : 'fault', { request })
    if (kind === 'old') f.events.push({ seq: 4, time: 4, type: 'user/message', data: { id: 'unrelated-current',
      role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '你好' }] } })
    if (kind === 'empty') f.events.splice(1)
    const batch = await f.execute()
    assert.equal(batch.results[0].result.isError, true)
    assert.deepEqual(f.readCalls, [])
    assert.deepEqual(f.saved, [])
  })
})
