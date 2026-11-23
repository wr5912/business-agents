import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runtimeRequire } from '../dsh/managed/mcp-manager/runtime.mjs'
import { apply, inject } from '../dsh/managed/security-report-runtime.mjs'
import { buildInspectionCard, dispatchEventToInput, eventFor } from '../dsh/managed/inspection-report-card/model.mjs'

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
    { seq: 1, time: 1, type: 'user/message', data: { id: 'request-source', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '导出本次原HTML报告' }] } },
    { seq: 2, time: 2, type: 'tool/call', data: { callId: 'start-source', name: name(start), arguments: '{}', turn: 1, step: 1 } },
    { seq: 3, time: 3, type: 'tool/result', data: { turn: 1, step: 1, message: { role: 'tool', toolCallId: 'start-source',
      source: { kind: 'tool', callId: 'start-source' }, content: [{ type: 'text', text: JSON.stringify({ run_id: runId, composition_id: workflow, workflow, status: 'completed' }) }] } } },
  ]
  const saved = [], readCalls = [], nested = [], roots = [], controller = new AbortController(), ctx = new Context()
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
    inner.provide('mcpSessionManager', { resolveTool(selected, raw) { return selected === group ? name(raw) : undefined } })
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
      inner.tools.register(createMcpToolDefinition(inner, { name: name(raw), rawName: raw, inputSchema: { type: 'object' },
        async call(args, execution) {
          readCalls.push({ raw, args })
          execution.deferContext({ id: `context-${raw}`, role: 'user', source: { kind: 'plugin', plugin: 'report-fixture' },
            content: [{ type: 'text', text: '固定只读产物回执' }] })
          if (options.fail === raw) return { isError: true, content: [{ type: 'text', text: '固定读取失败' }] }
          const artifact = { id: 'report', filename: 'original-report.html', contentType: 'text/html; charset=utf-8', bytes: bytes + (options.wrongBytes ? 1 : 0) }
          const value = raw === 'get_composition_run' ? {
            run_id: options.wrongRun ? 'run-unrelated' : runId, composition_id: workflow, workflow, status: 'completed', artifacts: [artifact],
          } : { ...artifact, bytes, body: html }
          if (raw === 'get_composition_artifact') {
            if (options.cancelArtifact) controller.abort()
            if (options.newSource) events.push({ seq: 4, type: 'tool/call', data: { callId: 'new-source', name: name(start), arguments: '{}', turn: 2, step: 1 } })
          }
          return { isError: false, structuredContent: value, content: [{ type: 'text', text: JSON.stringify(value) }] }
        },
      }), { when: () => options.admitted !== false })
    }
  } })
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  const report = await ctx.plugin({ name: 'report-native-fixture', inject, apply })
  t.after(async () => { await report.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() })
  return { agent, saved, readCalls, nested, roots, controller, events,
    async execute(args = { kind, run_id: runId }, tool = 'export_security_report') {
      const signal = controller.signal
      const toolSet = await ctx.tools.resolve({ agent, signal, modelSelection: { provider: 'offline-fixture', model: 'fixture' } })
      try {
        return await ctx.tools.execute({ agent, signal, toolSet,
          calls: [{ id: 'export-call', name: tool, arguments: JSON.stringify(args) }] })
      } finally {
        toolSet.dispose()
        assert.equal(toolSet.view(agent).size, 0)
      }
    },
  }
}

function clickReportCard(events, selectedRun = runId, action = 'download_report') {
  const model = buildInspectionCard({ run_id: selectedRun, kind: 'routine', status: 'completed', checks: {} })
  let draft
  assert.equal(dispatchEventToInput({
    setDraft(value) { draft = value },
    submit() {
      const seq = events.at(-1).seq + 1
      events.push({ seq, time: seq, type: 'user/message', data: {
        id: 'report-card-click', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: draft }],
      } })
    },
  }, eventFor(model, action)), true)
}

test('报告卡下载绑定本会话点击的 Run，存在更新 Run 时仍读取点击项', async t => {
  const f = await fixture(t)
  const start = f.events[1], result = f.events[2]
  f.events.push(
    { ...start, seq: 4, data: { ...start.data, callId: 'newer-start', turn: 2 } },
    { ...result, seq: 5, data: { ...result.data, turn: 2, message: { ...result.data.message,
      toolCallId: 'newer-start', source: { kind: 'tool', callId: 'newer-start' },
      content: [{ type: 'text', text: JSON.stringify({ run_id: 'run-newer-fixture', composition_id: 'inspection-routine', status: 'completed' }) }],
    } } },
  )
  clickReportCard(f.events)
  const batch = await f.execute({ kind: 'inspection' })
  const report = batch.results[0].result
  assert.equal(report.isError, false, JSON.stringify(report))
  assert.equal(report.value.session_id, f.agent.session.id)
  assert.equal(report.value.source.run_id, runId)
  assert.deepEqual(f.readCalls, [
    { raw: 'get_composition_run', args: { run_id: runId } },
    { raw: 'get_composition_artifact', args: { run_id: runId, artifactId: 'report' } },
  ])
  assert.deepEqual(f.saved[0].data, Buffer.from(html))
})

test('报告卡只复用相同 Run 的已保存附件', async t => {
  const f = await fixture(t)
  const initial = (await f.execute()).results[0].result
  assert.equal(initial.isError, false, JSON.stringify(initial))
  const value = initial.value
  f.events.push(
    { seq: 4, type: 'tool/call', data: { callId: 'initial-export', name: 'export_security_report',
      arguments: JSON.stringify({ kind: 'inspection', run_id: runId }), turn: 1, step: 2 } },
    { seq: 5, type: 'tool/result', data: { turn: 1, step: 2, message: { role: 'tool', toolCallId: 'initial-export',
      source: { kind: 'tool', callId: 'initial-export' }, content: [{ type: 'text', text: JSON.stringify(value) }] } } },
  )
  const args = { kind: 'inspection', attachment_id: value.attachment_id }
  clickReportCard(f.events, 'run-other-fixture')
  assert.equal((await f.execute(args)).results[0].result.isError, true)
  clickReportCard(f.events)
  const reused = (await f.execute(args)).results[0].result
  assert.equal(reused.isError, false, JSON.stringify(reused))
  assert.equal(reused.value.source.run_id, runId)
  assert.equal(reused.value.attachment_id, value.attachment_id)
  assert.equal(f.saved.length, 1)
  assert.equal(f.readCalls.length, 2)
})

test('报告卡不能替换 Run、切换选择策略或使用失去归属的 Run', async t => {
  const cases = [
    { name: '另一个 Run', args: { kind: 'inspection', run_id: 'run-other-fixture' } },
    { name: '最近完成选择', args: { kind: 'inspection', selection: 'latest_completed' } },
    { name: '错误报告类型', args: { kind: 'fault' } },
    { name: '未知 Run', selected: 'run-unknown-fixture' },
    { name: '旧会话继承前缀', arrange: f => f.events.push({ seq: 4, type: 'session/end-seed', data: { inherited: true } }) },
    { name: '回执声明了不同会话', arrange: f => { f.events[2].data.message.source.sessionId = 'other-session' } },
    { name: '点击时运行回执尚未存在', afterClick: f => {
      const receipt = f.events.splice(2, 1)[0]
      f.events.push({ ...receipt, seq: f.events.at(-1).seq + 1 })
    } },
    { name: '普通卡片追问', action: 'follow_up' },
  ]
  for (const { name, args, selected, arrange, afterClick, action } of cases) await t.test(name, async t => {
    const f = await fixture(t)
    arrange?.(f)
    clickReportCard(f.events, selected, action)
    afterClick?.(f)
    const batch = await f.execute(args ?? { kind: 'inspection' })
    assert.equal(batch.results[0].result.isError, true)
    assert.deepEqual(f.readCalls, [])
    assert.deepEqual(f.saved, [])
  })
})

test('普通咨询与无效下载事件不读取或保存报告', async t => {
  const card = eventFor(buildInspectionCard({ run_id: runId, kind: 'routine', status: 'completed', checks: {} }), 'download_report')
  const cases = [
    { name: '普通咨询', message: '请介绍巡检报告' },
    { name: '错误事件版本', message: { ...card, schema: 'inspection-report-event/v2' } },
    { name: '错误事件动作', message: { ...card, action: 'view_devices' } },
    { name: '空 Run', message: { ...card, runId: '' } },
    { name: '无效 Run 路径', message: { ...card, runId: '../outside' } },
    { name: '缺少会话序号', message: card, omitSequence: true },
  ]
  for (const { name, message, omitSequence } of cases) await t.test(name, async t => {
    const f = await fixture(t)
    f.events.push({
      ...(omitSequence ? {} : { seq: f.events.at(-1).seq + 1 }),
      type: 'user/message',
      data: { id: 'report-request', role: 'user', source: { kind: 'user' },
        content: [{ type: 'text', text: typeof message === 'string' ? message : JSON.stringify(message) }] },
    })
    const batch = await f.execute({ kind: 'inspection', run_id: runId })
    assert.equal(batch.results[0].result.isError, true)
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
