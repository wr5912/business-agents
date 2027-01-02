import { markAgentLoopRequest } from '@deepseek-ai/dsh-llm'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { createServer } from 'node:net'
import { networkInterfaces, tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { runtimeRequire } from '../dsh-home/profiles/web/harness-bundle/plugins/runtime-require.mjs'
import { apply, inject } from '../dsh-home/profiles/web/harness-bundle/plugins/security-report-runtime.mjs'
import { buildInspectionCard, dispatchEventToInput, eventFor } from '../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/model.mjs'

const require = runtimeRequire()
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
const { ToolStep } = require('@deepseek-ai/dsh-tools/pipeline')
const { apply: applyNative } = require('@deepseek-ai/dsh-tool-registry-native')
const { createMcpToolDefinition } = require('@deepseek-ai/dsh-mcp-client')
const { createScope } = require('@deepseek-ai/dsh-scope')
const html = '<!doctype html>\r\n<html><body>固定无害报告 · 中文 &amp; 台账</body></html>\r\n'
const bytes = Buffer.byteLength(html), sha256 = createHash('sha256').update(html).digest('hex')
const runId = 'run-report-fixture'

async function fixture(t, kind = 'inspection', options = {}) {
  const group = kind === 'inspection' ? 'inspection-compositions' : 'troubleshooting-compositions'
  const inspectionKind = options.inspectionKind ?? 'routine'
  const faultKind = options.faultKind ?? 'business-access'
  const start = kind === 'inspection' ? `inspection_${inspectionKind}` : `diagnose_${faultKind.replaceAll('-', '_')}`
  const workflow = kind === 'inspection' ? `inspection-${inspectionKind}` : `troubleshooting-${faultKind}`
  const name = raw => `mcp__${group}__${raw}`
  const events = [
    { seq: 0, time: 0, type: 'turn/start', data: { turn: 1 } },
    { seq: 1, time: 1, type: 'user/message', data: { id: 'request-source', role: 'user', source: { kind: options.sourceKind ?? 'user' }, content: [{ type: 'text', text: options.request ?? '导出本次原HTML报告' }] } },
    { seq: 2, time: 2, type: 'tool/call', data: { callId: 'start-source', name: name(start), arguments: JSON.stringify(options.startArgs ?? {}), turn: 1, step: 1 } },
    { seq: 3, time: 3, type: 'tool/result', data: { turn: 1, step: 1, message: { role: 'tool', toolCallId: 'start-source',
      source: { kind: 'tool', callId: 'start-source' }, content: [{ type: 'text', text: JSON.stringify({ run_id: runId, composition_id: workflow, workflow, status: options.states ? 'accepted' : 'completed' }) }] } } },
  ]
  const saved = [], readCalls = [], privateReads = [], nested = [], roots = [], groupCalls = [], nativeReads = new Map(), controller = new AbortController(), ctx = new Context()
  const targetDigest = 'd'.repeat(64)
  const agent = { id: 'report-session', session: { id: 'report-session', header: { delegationDepth: 0 }, snapshotEvents: () => events } }
  const services = await ctx.plugin({ name: 'report-native-fixture-services', apply(inner) {
    new SystemPrompt(inner, SystemPrompt.Config({}))
    new ToolRuntime(inner); applyNative(inner)
    if (!options.noReportServices) inner.provide('attachments', {
      async saveFile(value) {
        saved.push(value)
        const digest = options.wrongPrintDigest && value.name.startsWith('inspection-print-')
          ? '0'.repeat(64) : createHash('sha256').update(value.data).digest('hex')
        return { name: value.name, bytes: value.data.byteLength, attachmentId: `sha256:${digest}` }
      },
      fileHostPath(value) { return `/fixture/${value.name}` },
    })
    if (!options.noReportServices) inner.provide('sessionQuery', { readSession: () => assert.fail('原Run报告不能读取其他会话') })
    inner.tools.register({ name: 'plain_conversation_tool', description: '普通会话工具', parameters: { type: 'object' },
      output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: value.text }] },
      execute: async () => ({ text: '普通对话正常' }) })
    inner.provide('businessCompositionResults', {
      supports: selected => selected === group && options.admitted !== false,
      async read({groupId, runId, kind, artifactId}, execution) {
        if (options.denied || options.wrongDigest || options.foreignOwner) throw Error('固定只读权限拒绝')
        const raw = 'get_composition_' + kind
        const args = {run_id: runId, ...(artifactId && {artifactId})}
        if (options.nativeGroup) groupCalls.push({selected: groupId, raw, args, execution})
        privateReads.push(execution)
        const result = await nativeReads.get(raw)(args, { ...execution, deferContext() {} })
        return JSON.parse(JSON.stringify(result.isError ? result : { structuredContent: { ok: true, result: result.structuredContent } }))
      },
    })
    inner.provide('mcpSessionManager', { resolveTool(selected, raw) { return selected === group ? name(raw) : undefined },
      ...(options.deviceStatus ? {
        currentGroup(id) { return id === 'soc-readonly' ? { targetDigest } : undefined },
        async listGroupTools() { return { _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: targetDigest } },
          tools: [{ name: 'list_soc_asset', _meta: { 'io.deepseek.dsh/mcp-group-tool':
            { kind: 'tool', serverId: 'ai-soc-master', sourceName: 'list_soc_asset' } } }] } },
      } : {}),
      ...(options.nativeGroup ? {
        currentGroup() { return { targetDigest } },
        async listGroupTools(selected) {
          const meta = { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: options.wrongDigest ? 'e'.repeat(64) : targetDigest } }
          if (selected === 'soc-readonly' && options.logReview) return { _meta: meta, tools: [{
            name: 'get_graph_path_evidence', inputSchema: { type: 'object',
              properties: Object.fromEntries(['srcIp', 'dstIp', 'port', 'protocol', 'probeStartMs', 'probeEndMs'].map(key => [key, {}])) },
            _meta: { 'io.deepseek.dsh/mcp-group-tool': { kind: 'tool', serverId: 'ai-soc-graph', sourceName: 'get_graph_path_evidence' } },
          }] }
          return { _meta: meta, tools: ['get_composition_run', 'get_composition_artifact'].map(raw => ({ name: raw, inputSchema: { type: 'object' },
            _meta: { 'io.deepseek.dsh/mcp-group-tool': { kind: 'tool', serverId: options.foreignOwner ? 'foreign-server' : 'platform-compositions', sourceName: raw } } })) }
        },
        async callGroupTool(selected, version, raw, args, meta, execution) {
          groupCalls.push({ selected, version, raw, args, meta, execution })
          if (selected === 'soc-readonly' && raw === 'get_graph_path_evidence' && options.logReview) {
            const { srcIp, dstIp, port, protocol, probeStartMs, probeEndMs } = args
            return { structuredContent: { code: 200, data: {
              sourceIp: srcIp, targetIp: dstIp, port, protocol, probeWindowRequested: true,
              trafficEvidence: { status: 'AVAILABLE', scope: 'OPNSENSE_DECISIONS', windowStartMs: probeStartMs, windowEndMs: probeEndMs,
                unassigned: [], hops: [], truncated: false },
            } } }
          }
          return nativeReads.get(raw)(args, execution)
        },
      } : {}),
    })
    if (!options.missingStart) inner.tools.register(createMcpToolDefinition(inner, { name: name(start), rawName: start, inputSchema: { type: 'object' },
      async call() { assert.fail('报告读取不得重新启动业务组合') },
    }))
    if (options.deviceStatus) inner.tools.register(createMcpToolDefinition(inner, {
      name: 'mcp__soc-readonly__list_soc_asset', rawName: 'list_soc_asset', inputSchema: { type: 'object' },
      async call(args, execution) {
        readCalls.push({ raw: 'list_soc_asset', args })
        const rows = Array.from({ length: args.pageNum === 1 ? 100 : 1 }, (_row, index) =>
          ({ assetId: (args.pageNum - 1) * 100 + index + 1, hostname: 'fixture-status-device', online: 'online' }))
        const value = { rows, total: 101 }
        execution.deferContext({ id: `device-page-${args.pageNum}`, role: 'user', source: { kind: 'plugin', plugin: 'report-fixture' },
          content: [{ type: 'text', text: JSON.stringify(value) }] })
        return { isError: false, structuredContent: value, content: [{ type: 'text', text: JSON.stringify(value) }] }
      },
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
          const detail = options.summaryDetail ?? { kind: inspectionKind, run_id: runId, status: 'incomplete', checks: {} }
          const body = options.fieldReport ? `<!doctype html><html><script id="fault-presentation-data" type="application/json">${JSON.stringify({ report: {
            kind: faultKind, run_id: runId, field_checks: [], input: detail.input, scope: detail.scope,
          }, receipts: [] })}</script></html>` : html
          const bodyBytes = Buffer.byteLength(body)
          const artifact = { id: 'report', filename: 'original-report.html', contentType: 'text/html; charset=utf-8', bytes: bodyBytes + (options.wrongBytes ? 1 : 0) }
          const chat = { ...artifact, id: 'chat', filename: 'original-report-chat.html' }
          const detailBody = JSON.stringify(detail)
          const inspectionDetail = { id: 'details', filename: options.fieldReport ? `${faultKind}-details.json` : 'original-details.json', contentType: 'application/json',
             bytes: Buffer.byteLength(detailBody) + (options.wrongDetailsBytes ? 1 : 0) }
          const status = raw === 'get_composition_run' && options.states?.shift()
          if (status instanceof Error) throw status
          const value = raw === 'get_composition_run' ? {
            run_id: options.wrongRun ? 'run-unrelated' : runId, composition_id: options.returnedWorkflow ?? workflow, workflow: options.returnedWorkflow ?? workflow,
            status: status || (options.running ? 'running' : 'completed'), ...(options.runFields ?? {}),
            artifacts: options.missingArtifact ? [] : [...(options.noCompositionReport ? [] : [artifact]), ...(options.chat ? [chat] : []),
              ...(options.details ?? (options.summaryDetail !== undefined || kind === 'inspection' && ['routine', 'deep'].includes(inspectionKind)) ? [inspectionDetail] : [])],
          } : args.artifactId === 'details' ? { ...inspectionDetail, body: detailBody }
            : { ...(args.artifactId === 'chat' ? chat : artifact), bytes: bodyBytes, body }
          if (options.nativeGroup) value.optionalInternalField = undefined
          if (raw === 'get_composition_artifact') {
            if (options.cancelArtifact) controller.abort()
            if (options.newSource) events.push({ seq: 4, type: 'tool/call', data: { callId: 'new-source', name: name(start), arguments: '{}', turn: 2, step: 1 } })
          }
          return { isError: false, structuredContent: value, content: [{ type: 'text', text: JSON.stringify(value) }] }
        }
      nativeReads.set(raw, read)
    }
  } })
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  const report = await ctx.plugin({ name: 'report-native-fixture', inject, apply })
  t.after(async () => { await report.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() })
  return { agent, saved, readCalls, privateReads, nested, roots, groupCalls, controller, events,
    async prepare(step, signal = controller.signal) {
      await ctx.waterfall('agent/pre-step', { agent, turn: 1, step, signal, messages: [] }, async () => ({ kind: 'enter', messages: [] }))
    },
    async stream(request) {
      const chunks = []
      const original = async function* () { yield { type: 'ordinary-model-stream' } }
      for await (const chunk of ctx.waterfall('llm/stream', { ...request, sessionId: agent.id }, original)) chunks.push(chunk)
      return chunks
    },
    async loop(signal = controller.signal) {
      const chunks = []
      const request = markAgentLoopRequest({ sessionId: agent.id, signal })
      for await (const chunk of ctx.waterfall('llm/stream', request, async function* () { yield { type: 'ordinary-model-stream' } })) chunks.push(chunk)
      return chunks
    },
    async step(step, messages = [], turn = 1) {
      const signal = controller.signal
      await ctx.waterfall('agent/pre-step', { agent, turn, step, signal, messages }, async () => ({ kind: 'enter', messages }))
      const chunks = []
      for await (const chunk of ctx.waterfall('llm/stream', markAgentLoopRequest({ sessionId: agent.id, signal }), async function* () {
        yield { type: 'ordinary-model-stream' }
      })) chunks.push(chunk)
      return chunks
    },
    async execute(args = { kind, run_id: runId }, tool = 'export_security_report', callId = 'export-call') {
      const signal = controller.signal
      const toolStep = ToolStep.capture(ctx.tools, agent)
      return ctx.tools.execute({ agent, signal, toolStep,
        calls: [{ id: callId, name: tool, arguments: JSON.stringify(args) }] })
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
  const start = f.events.find(event => event.type === 'tool/call'), result = f.events.find(event => event.type === 'tool/result')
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
  const originalSaves = f.saved.length, originalReads = f.readCalls.length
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
  assert.equal(f.saved.length, originalSaves)
  assert.equal(f.readCalls.length, originalReads)
})

test('报告卡不能替换 Run、切换选择策略或使用失去归属的 Run', async t => {
  const cases = [
    { name: '另一个 Run', args: { kind: 'inspection', run_id: 'run-other-fixture' } },
    { name: '最近完成选择', args: { kind: 'inspection', selection: 'latest_completed' } },
    { name: '错误报告类型', args: { kind: 'fault' } },
    { name: '未知 Run', selected: 'run-unknown-fixture' },
    { name: '旧会话继承前缀', arrange: f => f.events.push({ seq: 4, type: 'session/end-seed', data: { inherited: true } }) },
    { name: '回执声明了不同会话', arrange: f => { f.events.find(event => event.type === 'tool/result').data.message.source.sessionId = 'other-session' } },
    { name: '点击时运行回执尚未存在', afterClick: f => {
      const receipt = f.events.splice(f.events.findIndex(event => event.type === 'tool/result'), 1)[0]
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
  })
})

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
  assert.equal(result.value.source.renderer, 'business-inspection/v1')
  assert.notEqual(result.value.sha256, sha256)
  assert.deepEqual(f.readCalls.map(x => x.raw), ['get_composition_run', 'get_composition_run', 'get_composition_run',
    'get_composition_artifact'])
  assert.equal(f.readCalls.at(-1).args.artifactId, 'details')
  assert.ok(f.readCalls.every(x => x.args.run_id === runId))
  assert.equal(f.saved.length, 2)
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
  assert.equal(f.saved.length, 2)
  assert.ok(f.readCalls.every(read => read.args.run_id === runId))
  assert.equal(f.events.filter(e => e.type === 'user/message').length, 1)
})

test('深度及全部组合专项由程序交付同次报告，内层回执不进入模型上下文', async t => {
  for (const [inspectionKind, request] of [
    ['deep', '帮我做一次深度巡检'],
    ['status', '请核对指定设备的在线状态'],
    ['baseline', '帮我对全部设备做一次基线巡检'],
    ['reachability', '按全部适用规则做一次业务互联可达性检查'],
    ['vulnerabilities', '只检查指定设备已有的漏洞记录'],
  ]) await t.test(inspectionKind, async t => {
    const f = await fixture(t, 'inspection', { inspectionKind, request, details: true, states: ['completed'] })
    const call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call')?.block
    assert.equal(call?.name, 'export_security_report')
    assert.deepEqual(JSON.parse(call.arguments), { kind: 'inspection', run_id: runId })
    const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
    const result = batch.results[0].result
    assert.equal(result.isError, false, JSON.stringify(result.error))
    if (inspectionKind === 'deep') assert.equal(result.value.source.renderer, 'business-inspection/v1')
    else assert.equal(result.value.sha256, sha256)
    assert.equal(result.value.presentation.run_id, runId)
    assert.deepEqual(batch.additionalContexts ?? [], [])
    assert.ok(f.readCalls.every(read => read.args.run_id === runId))
    assert.equal(f.saved.length, inspectionKind === 'deep' ? 2 : 1)
    if (inspectionKind !== 'deep') assert.equal(result.meta.resources.print, undefined)
  })
})

function scheduleReminder(prompts) {
  return `[SCHEDULE REMINDER BATCH]\nThis is a scheduled message from the user\nreminders_json: ${JSON.stringify(prompts.map((prompt, index) => ({
    schedule_id: `schedule-${index}`, occurrence_at: '2026-11-20T00:00:00Z', reminder_prompt: prompt,
  })))}`
}

test('原生周期巡检独立到期只交付本次 Run，混合提醒或普通文本不得冒用', async t => {
  const prompt = '执行一次常规巡检，覆盖全部已纳管设备，给出本次原报告。'
  const f = await fixture(t, 'inspection', { sourceKind: 'schedule', request: scheduleReminder([prompt]),
    details: true, states: ['completed'] })
  const call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, 'export_security_report')
  const result = (await f.execute(JSON.parse(call.arguments), call.name, call.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(f.saved.length, 2)

  for (const [sourceKind, request] of [
    ['schedule', scheduleReminder([prompt, '提醒我查邮箱'])],
    ['user', scheduleReminder([prompt])],
  ]) {
    const blocked = await fixture(t, 'inspection', { sourceKind, request })
    assert.deepEqual(await blocked.step(2), [{ type: 'ordinary-model-stream' }])
    assert.deepEqual(blocked.readCalls, [])
  }
})

test('截断后精确继续只读取紧邻失败回合的原巡检 Run', async t => {
  const f = await fixture(t, 'inspection', { inspectionKind: 'deep', request: '帮我做一次深度巡检',
    details: true, states: ['completed'] })
  const user = { id: 'resume-source', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '继续' }] }
  f.events.push(
    { seq: 4, type: 'turn/end', data: { turn: 1, reason: { kind: 'max-tokens' } } },
    { seq: 5, type: 'turn/start', data: { turn: 2 } },
    { seq: 6, type: 'user/message', data: user },
  )
  const call = (await f.step(1, [user], 2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, 'export_security_report')
  assert.deepEqual(JSON.parse(call.arguments), { kind: 'inspection', run_id: runId })
  const result = (await f.execute(JSON.parse(call.arguments), call.name, call.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(f.events.filter(e => e.type === 'tool/call' && e.data.name.endsWith('inspection_deep')).length, 1)
  assert.ok(f.readCalls.every(read => read.args.run_id === runId))
})

test('自动交付失败后的继续与再次继续始终绑定同一巡检 Run', async t => {
  const f = await fixture(t, 'inspection', { inspectionKind: 'deep', request: '帮我做一次深度巡检',
    details: true, states: ['failed', 'failed', 'completed'] })
  let call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  let seq = 4
  for (const [turn, step] of [[1, 2], [2, 1]]) {
    const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
    assert.equal(batch.results[0].result.isError, true)
    const user = { id: `resume-${turn}`, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '继续巡检' }] }
    f.events.push(
      { seq: seq++, type: 'tool/call', data: { callId: call.id, name: call.name, arguments: call.arguments, turn, step } },
      { seq: seq++, type: 'tool/result', data: { turn, step, message: { toolCallId: call.id, role: 'tool',
        source: { kind: 'tool', callId: call.id }, isError: true } } },
      { seq: seq++, type: 'turn/end', data: { turn, reason: { kind: 'completed' } } },
      { seq: seq++, type: 'turn/start', data: { turn: turn + 1 } },
      { seq: seq++, type: 'user/message', data: user },
    )
    call = (await f.step(1, [user], turn + 1)).find(chunk => chunk.block?.type === 'tool-call')?.block
    assert.deepEqual(call && JSON.parse(call.arguments), { kind: 'inspection', run_id: runId })
  }
  const result = (await f.execute(JSON.parse(call.arguments), call.name, call.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(f.saved.length, 2)
  assert.ok(f.readCalls.every(read => read.args.run_id === runId))
})

test('常规与深度巡检从同次明细生成业务审计原件和独立打印文件，不读取组合旧HTML', async t => {
  for (const inspectionKind of ['routine', 'deep']) await t.test(inspectionKind, async t => {
    const f = await fixture(t, 'inspection', { inspectionKind, details: true, noCompositionReport: true })
    const result = (await f.execute()).results[0].result
    assert.equal(result.isError, false, JSON.stringify(result.error))
    const { report, print } = result.meta.resources
    assert.ok(print, '巡检卡片必须公开独立的 print 资源')
    assert.equal(f.saved.length, 2)
    const [audit, printing] = f.saved
    const reportBody = audit.data.toString('utf8')
    const reportSha = createHash('sha256').update(audit.data).digest('hex')
    const template = readFileSync(new URL('../dsh-home/skills/security-inspection/assets/security-inspection.html', import.meta.url), 'utf8')
    const script = template.match(/<script>([\s\S]*?)<\/script>/u)[1]
    assert.match(reportBody, /inspection-results-dialog/u)
    assert.doesNotMatch(reportBody, /固定无害报告/u)
    assert.equal(reportBody.match(/<script>([\s\S]*?)<\/script>/u)[1], script)
    assert.ok(reportBody.includes(`sha256-${createHash('sha256').update(script).digest('base64')}`))
    const island = value => JSON.parse(value.match(/<script id="inspection-data" type="application\/json">([\s\S]*?)<\/script>/u)[1])
    assert.deepEqual(island(reportBody), { data: island(result.meta.html).data, mode: 'report' })
    assert.deepEqual(island(printing.data.toString('utf8')), island(result.meta.html))
    assert.equal(island(reportBody).data.run_id, runId)
    assert.equal(result.value.source.artifact_id, 'details')
    assert.equal(result.value.source.template.sha256, createHash('sha256').update(template).digest('hex'))
    assert.deepEqual(report, { session_id: f.agent.id, file_path: `/fixture/${audit.name}`,
      filename: audit.name, bytes: audit.data.byteLength, sha256: reportSha })
    assert.notEqual(report.sha256, print.sha256)
    const printName = `inspection-print-${runId}.html`
    assert.deepEqual(print, { session_id: f.agent.id, file_path: `/fixture/${printName}`, filename: printName,
      bytes: printing.data.byteLength, sha256: createHash('sha256').update(printing.data).digest('hex') })
    assert.equal(printing.name, printName)
    assert.equal(printing.data.toString('utf8'), result.meta.html)
    assert.match(result.meta.html, /含原始证据/u)
    assert.deepEqual(f.readCalls.map(({ raw, args }) => [raw, args.run_id, args.artifactId]), [
      ['get_composition_run', runId, undefined], ['get_composition_artifact', runId, 'details'],
    ])
    const args = { kind: 'inspection', run_id: runId }
    f.events.push(
      { seq: 4, type: 'tool/call', data: { callId: 'export-call', name: 'export_security_report', arguments: JSON.stringify(args), turn: 1, step: 2 } },
      { seq: 5, type: 'tool/result', data: { turn: 1, step: 2, meta: result.meta, message: { role: 'tool', toolCallId: 'export-call',
        source: { kind: 'tool', callId: 'export-call' }, content: result.content } } },
      { seq: 6, type: 'turn/start', data: { turn: 2 } },
      { seq: 7, type: 'user/message', data: { id: 'download', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '下载刚才的巡检报告' }] } },
    )
    for (const reference of [args, { kind: 'inspection', attachment_id: result.value.attachment_id }]) {
      const download = (await f.execute(reference)).results[0].result
      assert.equal(download.isError, false, JSON.stringify(download.error))
      assert.equal(download.value.sha256, reportSha)
      assert.equal(download.value.file_path, report.file_path)
      assert.equal(f.readCalls.length, 2, '下载不得重读 Run 或重新渲染')
      assert.equal(f.saved.length, 2, '下载不得重存附件')
    }
  })
})

test('常规巡检缺少完整明细时不回退组合旧HTML，下载请求也不能补生成', async t => {
  const f = await fixture(t, 'inspection', { details: false })
  const rejected = (await f.execute()).results[0].result
  assert.equal(rejected.isError, true)
  assert.match(rejected.error.message, /缺少唯一、完整的同次明细/u)
  assert.deepEqual(f.readCalls, [{ raw: 'get_composition_run', args: { run_id: runId } }])
  assert.deepEqual(f.saved, [])
  appendOperatorFollowUp(f.events, '下载刚才的巡检报告')
  const download = (await f.execute()).results[0].result
  assert.equal(download.isError, true)
  assert.match(download.error.message, /仅允许下载本会话真实已导出/u)
  assert.equal(f.readCalls.length, 1)
  assert.deepEqual(f.saved, [])
})

test('巡检交付仅在工具元数据保存同次设备状态以便续接排故', async t => {
  const scope = { requested: { assetIds: [11] }, assetIds: [11], count: 1, frozen_at: '2026-11-26T02:00:00Z' }
  const asset = { assetId: 11, ip: '192.0.2.11', hostname: '防火墙虚拟机',
    observed_at: '2026-11-26T02:01:00Z', status: 'abnormal', facts: { online: 'offline', unused: '不进入交接' } }
  const f = await fixture(t, 'inspection', { runFields: { scope }, summaryDetail: {
    kind: 'routine', run_id: runId, scope, checks: { status: { complete: true, items: [asset] } },
  } })
  const result = (await f.execute()).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  const handoff = result.meta.inspection_handoff
  assert.equal(handoff.run_id, runId)
  assert.deepEqual(handoff.scope, scope)
  assert.deepEqual(handoff.items, [{ ...asset, facts: { online: 'offline' } }])
  assert.doesNotMatch(JSON.stringify(result.content), /inspection_handoff/u)
  assert.match(f.saved[0].data.toString('utf8'), /inspection-results-dialog/u)
})

test('巡检打印拒绝异常附件摘要和其他运行的明细', async t => {
  const bad = await fixture(t, 'inspection', { details: true, wrongPrintDigest: true })
  const rejected = (await bad.execute()).results[0].result
  assert.equal(rejected.isError, true)
  assert.match(rejected.error.message, /打印附件.*不一致/u)
  assert.equal(rejected.meta?.resources?.print, undefined)
  assert.match(bad.saved[0].data.toString('utf8'), /inspection-results-dialog/u)

  const other = await fixture(t, 'inspection', { summaryDetail: { kind: 'routine', run_id: 'run-unrelated', checks: {} } })
  const mismatch = (await other.execute()).results[0].result
  assert.equal(mismatch.isError, true)
  assert.match(mismatch.error.message, /展示明细不属于本次运行/u)
  assert.deepEqual(other.saved, [])
})

test('原生设备状态跨页只交付摘要，设备明细和内层上下文不进入模型', async t => {
  const f = await fixture(t, 'inspection', { deviceStatus: true, request: '帮我做一次设备在线状态巡检' })
  const batch = await f.execute({}, 'inspect_device_status', 'status-call')
  const result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(result.value.listed, 101)
  assert.deepEqual(f.readCalls.map(read => read.args.pageNum), [1, 2])
  assert.deepEqual(batch.additionalContexts ?? [], [])
  assert.equal(f.saved.length, 0)
})

test('巡检默认报告仅绑定本轮有效启动，询问、取消和指定旧运行不得触发', async t => {
  for (const label of ['只咨询常规巡检怎么做', '不要执行巡检', '请做一次常规巡检，不要生成报告', '取消', '旧回执', '启动失败', '其他运行']) {
    await t.test(label, async t => {
      const f = await fixture(t, 'inspection', { request: label.includes('巡检') || label === '取消' ? label : '安排一遍常规巡检' })
      if (label === '旧回执') {
        f.events[2].data.turn = 0
        f.events[3].data.turn = 0
      }
      if (label === '启动失败') f.events[3].data.message.isError = true
      if (label === '启动失败') {
        const steps = await f.step(2)
        assert.match(steps.find(entry => entry.type === 'text-delta').text, /未取得可核对回执/u)
        assert.deepEqual(steps.at(-1), {type: 'finish', reason: {kind: 'stop'}})
      } else if (label !== '其他运行') assert.deepEqual(await f.step(2), [{ type: 'ordinary-model-stream' }])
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
  assert.match(output, /原巡检执行失败/)
  assert.match(output, /run-report-fixture/)
  assert.doesNotMatch(output, /回复.*继续/)
})

test('直接导出原生故障面板成功后结束回复，不追加第二份文字报告', async t => {
  const f = await fixture(t, 'fault', { nativeGroup: true, chat: true })
  const batch = await f.execute()
  assert.equal(batch.results[0].result.isError, false)
  assert.equal(batch.concluded, true)
})

async function collectAccessStage(f, expectedSuccess = true) {
  const call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, 'collect_secops_access_evidence')
  assert.deepEqual(JSON.parse(call.arguments), { run_id: runId })
  const result = (await f.execute(JSON.parse(call.arguments), call.name, call.id)).results[0].result
  assert.equal(result.isError, !expectedSuccess, JSON.stringify(result.error))
  assert.equal(f.saved.length, 0, '取证阶段不导出附件')
  f.events.push(
    { seq: 4, type: 'tool/call', data: { turn: 1, step: 2, callId: call.id, name: call.name, arguments: call.arguments } },
    { seq: 5, type: 'tool/result', data: { turn: 1, step: 2, message: { role: 'tool', toolCallId: call.id,
      source: { kind: 'tool', callId: call.id }, isError: result.isError, content: result.content } } },
  )
  return result
}

test('设备离线诊断在同次原生报告中交付单点 ICMP 结果，下载沿用该附件', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'secops-offline-ping-'))
  const ping = join(directory, 'ping')
  writeFileSync(ping, '#!/bin/sh\nprintf "%s\\n" "$*" >> "$0.calls"\nexit 0\n', { mode: 0o700 })
  const path = process.env.PATH
  process.env.PATH = `${directory}:${path}`
  t.after(() => {
    process.env.PATH = path
    rmSync(directory, { recursive: true, force: true })
  })
  const ip = '192.0.2.189'
  const input = { asset: { ip } }
  const detail = { kind: 'device-offline', run_id: runId, input, scope: { asset: { ip, assetId: 3 } },
    unified_conclusion: { runId, rootCause: { statusCode: 'UNKNOWN' } },
    items: [
      { run_id: runId, check: 'resolve', execution_status: 'completed', ready: true, exact_matches: { asset: 1, observer: 0 } },
      { run_id: runId, check: 'soc-state', execution_status: 'completed', assetId: 3, reported_state: 'OFFLINE' },
    ] }
  const f = await fixture(t, 'fault', { faultKind: detail.kind, startArgs: input, fieldReport: true, nativeGroup: true, chat: true,
    summaryDetail: detail, request: `帮我排查 ${ip} 为什么不在线` })
  const evidence = await collectAccessStage(f)
  assert.equal(evidence.value.field_checks.length, 1)
  const [check] = evidence.value.field_checks
  assert.equal(check.check, 'device-reachability')
  assert.equal(check.tool, 'instance-icmp')
  assert.equal(check.observation.target, ip)
  assert.equal(check.observation.outcome, 'reply')
  assert.ok(Number.isFinite(Date.parse(check.observation.observedAt)))

  const call = (await f.step(3)).find(chunk => chunk.block?.type === 'tool-call').block
  const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
  const result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(batch.concluded, true)
  for (const body of [f.saved[0].data.toString(), result.value.presentation.html]) {
    const model = JSON.parse(body.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)[1])
    assert.deepEqual(model.report.field_checks, [check])
    assert.equal(model.report.endpoint_outcome, undefined)
  }
  f.events.push(
    { seq: 6, type: 'tool/call', data: { turn: 1, step: 3, callId: call.id, name: call.name, arguments: call.arguments } },
    { seq: 7, type: 'tool/result', data: { turn: 1, step: 3, meta: result.value, message: { role: 'tool',
      toolCallId: call.id, source: { kind: 'tool', callId: call.id }, isError: false, content: result.content } } },
    { seq: 8, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    { seq: 9, type: 'turn/start', data: { turn: 2 } },
    { seq: 10, type: 'user/message', data: { id: 'continue-request', role: 'user', source: { kind: 'user' },
      content: [{ type: 'text', text: '继续排故' }] } },
  )
  const continuation = (await f.step(1, [f.events.at(-1).data], 2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(continuation?.name, 'export_security_report')
  assert.equal(JSON.parse(continuation.arguments).view, 'supplement')
  const continued = (await f.execute(JSON.parse(continuation.arguments), continuation.name, continuation.id)).results[0].result
  assert.equal(continued.isError, false, JSON.stringify(continued.error))
  assert.match(continued.value.summary_text, /同次已取得的现场证据.*收到地址响应/su)
  assert.equal(readFileSync(`${ping}.calls`, 'utf8'), `-4 -n -c 1 -W 2 ${ip}\n`)

  f.events.push(
    { seq: 11, type: 'turn/end', data: { turn: 2, reason: { kind: 'completed' } } },
    { seq: 12, type: 'turn/start', data: { turn: 3 } },
    { seq: 13, type: 'user/message', data: { id: 'download-request', role: 'user', source: { kind: 'user' },
      content: [{ type: 'text', text: '下载刚才的排故报告' }] } },
  )
  const reads = f.readCalls.length
  const reused = (await f.execute({ kind: 'fault', attachment_id: result.value.attachment_id })).results[0].result
  assert.equal(reused.isError, false, JSON.stringify(reused.error))
  assert.equal(reused.value.attachment_id, result.value.attachment_id)
  assert.equal(f.readCalls.length, reads)
  assert.equal(f.saved.length, 1)
  assert.equal(readFileSync(`${ping}.calls`, 'utf8'), `-4 -n -c 1 -W 2 ${ip}\n`)

  const readOnly = await fixture(t, 'fault', { faultKind: detail.kind, startArgs: input, fieldReport: true, nativeGroup: true, chat: true,
    summaryDetail: detail, request: `排查 ${ip} 为什么离线，只查已有记录` })
  const records = await collectAccessStage(readOnly)
  assert.deepEqual(records.value.field_checks, [])
  assert.equal(readFileSync(`${ping}.calls`, 'utf8'), `-4 -n -c 1 -W 2 ${ip}\n`)
})

test('受管排故保存含本机实测的统一报告，同轮不重复探测', async t => {
  const ip = Object.values(networkInterfaces()).flat().find(entry => entry?.family === 'IPv4' && !entry.internal)?.address
  assert.ok(ip, '需要一个真实本机 IPv4 执行监听验收')
  const server = createServer()
  await new Promise(resolve => server.listen(0, ip, resolve))
  t.after(() => server.close())
  const port = server.address().port
  const detail = { kind: 'business-access', run_id: runId,
    input: { source: { ip }, target: { ip }, protocol: 'tcp', port }, items: [
      ...['source', 'target'].map(side => ({ run_id: runId, check: `${side}-soc-state`, execution_status: 'completed', online: 'online' })),
      { run_id: runId, check: 'portEvidence', execution_status: 'completed', status_detail: 'NO_RECORD' },
      { run_id: runId, check: 'endpointVerification', endpoint_verification: { source: { status: 'NO_REGISTERED_PROVIDER' } } },
    ] }
  const f = await fixture(t, 'fault', { fieldReport: true, nativeGroup: true, logReview: true, chat: true, summaryDetail: detail,
    request: `排查 ${ip} 访问 ${ip} 的 TCP/${port} 为什么不通` })
  const evidence = await collectAccessStage(f)
  const call = (await f.step(3)).find(chunk => chunk.block?.type === 'tool-call').block
  assert.equal(call.name, 'export_security_report')
  const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
  const result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.equal(batch.concluded, true)
  assert.deepEqual(result.value.access_checks.map(row => [row.check, row.observation.outcome ?? row.observation.state]),
    [['source-reachability', 'reply'], ['target-reachability', 'reply'], ['instance-tcp', 'connected'], ['target-listener', 'listening']])
  assert.deepEqual(result.value.access_checks, evidence.value.field_checks)
  assert.equal(f.readCalls.filter(read => read.args.artifactId === 'details').length, 1)
  assert.equal(result.value.sha256, result.value.source.delivered_sha256)
  assert.notEqual(result.value.sha256, result.value.source.original_sha256)
  const report = body => JSON.parse(body.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)[1]).report
  const logCalls = f.groupCalls.filter(call => call.selected === 'soc-readonly')
  assert.equal(logCalls.length, 1)
  const tcp = evidence.value.field_checks.find(row => row.check === 'instance-tcp').observation
  assert.equal(logCalls[0].args.probeStartMs, Date.parse(tcp.startedAt))
  assert.equal(logCalls[0].args.probeEndMs, Date.parse(tcp.observedAt) + 1)
  assert.equal(evidence.value.live_review.state, 'no_match')
  assert.equal(evidence.value.live_review.origin, 'comparison')
  assert.deepEqual(report(f.saved[0].data.toString()), report(result.value.presentation.html))
  assert.deepEqual(report(result.value.presentation.html).live_review, evidence.value.live_review)
})

test('旧产物缺少明细时沿旧版明确授权的实例侧补证能力继续', async t => {
  const request = '排查 192.0.2.3 访问 192.0.2.44 的 TCP/8080 为什么不通；如 SOC 无记录，允许从实例侧做单端口 TCP 探测。'
  const f = await fixture(t, 'fault', { nativeGroup: true, chat: true, request })
  await collectAccessStage(f, false)
  const call = (await f.step(3)).find(chunk => chunk.block?.type === 'tool-call').block
  const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
  assert.equal(batch.results[0].result.isError, false)
  assert.notEqual(batch.concluded, true)
  const result = batch.results[0].result
  f.events.push({ seq: 6, type: 'tool/result', data: { turn: 1, step: 3, meta: result.value, message: {
    role: 'tool', toolCallId: call.id, source: { kind: 'tool', callId: call.id }, isError: false, content: result.content,
  } } })
  const verification = (await f.step(4)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(verification?.name, 'export_security_report')
  assert.deepEqual(JSON.parse(verification.arguments), { kind: 'fault', run_id: runId, view: 'verification' })
})

test('明确只查已有记录的要求随同次原生报告交付，聊天与原件均无主动探测', async t => {
  const detail = { kind: 'business-access', run_id: runId, input: {
    source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port: 8080,
  } }
  const f = await fixture(t, 'fault', { fieldReport: true, nativeGroup: true, chat: true, summaryDetail: detail,
    request: '排查 192.0.2.3 访问 192.0.2.44 的 TCP/8080 为什么不通，只查已有记录' })
  await collectAccessStage(f)
  const call = (await f.step(3)).find(chunk => chunk.block?.type === 'tool-call').block
  const result = (await f.execute(JSON.parse(call.arguments), call.name, call.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  for (const html of [f.saved[0].data.toString(), result.value.presentation.html]) {
    const report = JSON.parse(html.match(/<script id="fault-presentation-data" type="application\/json">([\s\S]*?)<\/script>/u)[1]).report
    assert.equal(report.access_read_only, true)
    assert.deepEqual(report.field_checks, [])
  }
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
    assert.equal(call.args.run_id, runId)
    assert.equal(call.execution.agent, f.agent)
    assert.ok(call.execution.signal)
  }
  assert.equal(f.nested.length, 0)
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

test('缺少受信通道时普通工具仍可用且不得转用管理查询', async t => {
  const previous = process.env.DSH_MCP_CLIENT_ANCHOR
  const anchor = join(tmpdir(), 'missing-dsh-pipeline-fixture', 'package.json')
  process.env.DSH_MCP_CLIENT_ANCHOR = anchor
  // 部署容器的全局依赖仍能从空目录解析，按该测试的 require 锚点模拟唯一的缺失模块。
  const hook = registerHooks({ resolve(specifier, context, next) {
    if (specifier === '@deepseek-ai/dsh-tools/pipeline' && context.parentURL === pathToFileURL(anchor).href) {
      throw Object.assign(new Error('原生管线测试模块不可用'), { code: 'MODULE_NOT_FOUND' })
    }
    return next(specifier, context)
  } })
  t.after(() => {
    hook.deregister()
    if (previous === undefined) delete process.env.DSH_MCP_CLIENT_ANCHOR
    else process.env.DSH_MCP_CLIENT_ANCHOR = previous
  })
  const f = await fixture(t, 'fault', { admitted: false })
  assert.deepEqual(inject, ['tools'])
  const plain = await f.execute({}, 'plain_conversation_tool')
  assert.equal(plain.results[0].result.isError, false)
  const report = await f.execute()
  assert.equal(report.results[0].result.isError, true)
  assert.match(JSON.stringify(report.results[0].result), /受信的原组合结果/)
  assert.deepEqual(f.readCalls, [])
  assert.deepEqual(f.saved, [])
})

for (const kind of ['inspection', 'fault']) test(`${kind} 历史原报告仅通过受信通道读取，保留会话、准入和原HTML字节`, async t => {
  const f = await fixture(t, kind, { details: false })
  if (kind === 'inspection') appendOperatorFollowUp(f.events, '导出本次原HTML报告')
  const batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.deepEqual(f.saved[0].data, Buffer.from(html, 'utf8'))
  assert.equal(result.value.sha256, sha256)
  assert.equal(result.value.bytes, bytes)
  assert.equal(result.value.source.run_id, runId)
  assert.equal(result.value.source.original_sha256, sha256)
  assert.deepEqual(f.readCalls.map(call => call.raw), ['get_composition_run', 'get_composition_artifact'])
  assert.equal(f.nested.length, 0)
  assert.equal(f.privateReads.length, 2)
  for (const execution of f.privateReads) {
    assert.equal(execution.agent, f.agent)
    assert.ok(execution.callId.startsWith('export-call:'))
    assert.equal(execution.signal.aborted, false)
  }
  assert.deepEqual(batch.additionalContexts ?? [], [])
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
  for (const options of [{ fail: 'get_composition_run' }, { fail: 'get_composition_artifact' }, { wrongRun: true }, { wrongDetailsBytes: true }]) {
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
    if (options.cancelArtifact) assert.equal(f.privateReads[1].signal.aborted, true)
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

test('排故启动后由程序等同一Run并交付，模型不轮询或转抄产物', async t => {
  const f = await fixture(t, 'fault', { request: '排查源资产访问目标主机 TCP/8834 为什么不通',
    states: ['running', 'completed'] })
  await collectAccessStage(f, false)
  const dispatch = await f.step(3)
  const call = dispatch.find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, 'export_security_report')
  const args = JSON.parse(call.arguments)
  assert.deepEqual(args, { kind: 'fault', run_id: runId })
  const batch = await f.execute(args, call.name, call.id)
  assert.equal(batch.results[0].result.isError, false, JSON.stringify(batch.results[0].result.content))
  assert.deepEqual(f.readCalls, [
    {raw: 'get_composition_run', args: {run_id: runId}},
    {raw: 'get_composition_run', args: {run_id: runId}},
    {raw: 'get_composition_run', args: {run_id: runId}},
    {raw: 'get_composition_artifact', args: {run_id: runId, artifactId: 'report'}},
  ])
  assert.deepEqual(batch.additionalContexts, [])
  assert.equal(f.saved.length, 1)
})

test('排故状态读取停止后，继续排故只接续同一Run', async t => {
  const f = await fixture(t, 'fault', { request: '排查源资产访问目标主机 TCP/8834 为什么不通',
    states: [new Error('read permission denied'), 'completed'] })
  const dispatch = await f.step(2)
  const call = dispatch.find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call.name, 'collect_secops_access_evidence')
  const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
  assert.equal(batch.results[0].result.isError, true)
  assert.equal(f.saved.length, 0)
  f.events.push(
    {seq:4,type:'tool/call',data:{turn:1,step:2,callId:call.id,name:call.name,arguments:call.arguments}},
    {seq:5,type:'tool/result',data:{turn:1,step:2,message:{role:'tool',isError:true,toolCallId:call.id,source:{kind:'tool',callId:call.id},content:batch.results[0].result.content}}},
    {seq:6,type:'turn/end',data:{turn:1,reason:{kind:'completed'}}},
    {seq:7,type:'turn/start',data:{turn:2}},
    {seq:8,type:'user/message',data:{id:'continue-fault',source:{kind:'user'},content:[{type:'text',text:'继续排故'}]}},
  )
  const resumed = (await f.step(1, [], 2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.deepEqual(JSON.parse(resumed.arguments), {kind:'fault',run_id:runId})
  const result = await f.execute(JSON.parse(resumed.arguments), resumed.name, resumed.id)
  assert.equal(result.results[0].result.isError, false, JSON.stringify(result.results[0].result.content))
  assert.deepEqual(f.readCalls.map(call => call.args.run_id), [runId, runId, runId])
  assert.equal(f.events.filter(event => event.type === 'tool/call' && event.data.name.endsWith('diagnose_business_access')).length, 1)
})

test('现场取证等待超时后自动接续一次原 Run，再交付含本次证据的报告', async t => {
  const request = '只读排查 192.0.2.3 访问 192.0.2.44 的 TCP/8080 为什么不通，只查已有记录'
  const detail = { kind: 'business-access', run_id: runId,
    input: { source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port: 8080 } }
  const f = await fixture(t, 'fault', { nativeGroup: true, chat: true, fieldReport: true, summaryDetail: detail, request })
  const nextCall = async step => (await f.step(step)).find(chunk => chunk.block?.type === 'tool-call')?.block
  const record = (call, step, content, isError) => {
    const seq = f.events.at(-1).seq
    f.events.push(
      { seq: seq + 1, type: 'tool/call', data: { turn: 1, step, callId: call.id, name: call.name, arguments: call.arguments } },
      { seq: seq + 2, type: 'tool/result', data: { turn: 1, step, message: { role: 'tool', toolCallId: call.id,
        source: { kind: 'tool', callId: call.id }, isError, content } } },
    )
  }
  const initial = await nextCall(2)
  assert.equal(initial.name, 'collect_secops_access_evidence')
  record(initial, 2, [{ type: 'text', text: 'Error: 排故仍在执行，可回复“继续排故”查询原运行。' }], true)
  const resumed = await nextCall(3)
  assert.equal(resumed.name, initial.name)
  assert.notEqual(resumed.id, initial.id)
  assert.deepEqual(JSON.parse(resumed.arguments), { run_id: runId })
  const collected = (await f.execute(JSON.parse(resumed.arguments), resumed.name, resumed.id)).results[0].result
  assert.equal(collected.isError, false, JSON.stringify(collected.error))
  assert.deepEqual(collected.value.field_checks, [], '只查记录的约束在续查时继续生效')
  record(resumed, 3, collected.content, false)
  const exported = await nextCall(4)
  assert.equal(exported.name, 'export_security_report')
  const result = (await f.execute(JSON.parse(exported.arguments), exported.name, exported.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result.error))
  assert.equal(result.value.source.run_id, runId)
  assert.equal(result.value.access_checks_integrated, true)
  assert.equal(result.value.source.details_sha256, collected.value.details_sha256)
  assert.ok(f.readCalls.every(call => call.args.run_id === runId))
  assert.equal(f.events.filter(event => event.type === 'tool/call' && event.data.name.endsWith('diagnose_business_access')).length, 1)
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

test('故障报告区分无效运行状态和已知执行失败，并保留原运行', async t => {
  for (const [state, message] of [
    ['undefined', /排故运行状态返回异常.*undefined（缺少有效状态）/u],
    ['failed', /failed（执行失败）/u],
  ]) await t.test(state, async t => {
    const f = await fixture(t, 'fault', { request: '排查这条连接为什么不通', states: [state] })
    const result = (await f.execute()).results[0].result
    assert.equal(result.isError, true)
    assert.match(result.error.message, message)
    assert.deepEqual(f.readCalls, [{ raw: 'get_composition_run', args: { run_id: runId } }])
    assert.deepEqual(f.saved, [])
  })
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

function appendOperatorFollowUp(events, text) {
  const user = { id: 'follow-up', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text }] }
  events.push(
    { seq: 4, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    { seq: 5, type: 'turn/start', data: { turn: 2 } },
    { seq: 6, type: 'user/message', data: user },
  )
  return user
}

test('巡检现状无同会话可信运行时直接说明，不让模型猜测Run', async t => {
  const f = await fixture(t, 'inspection', { request: '现在有哪些巡检问题？' })
  f.events.splice(2)
  const reply = await f.step(1, [f.events[1].data])
  assert.match(reply.find(chunk => chunk.type === 'text-delta')?.text ?? '', /没有可核对的巡检结果/u)
  assert.deepEqual(f.readCalls, [])
})

test('巡检和排故追问绑定原运行的只读摘要，不由模型重新判断', async t => {
  for (const [kind, question] of [['inspection', '这次巡检有哪些没查清？'],
    ['inspection', '哪些问题需要先处理？'], ['fault', '现在查到什么了？'], ['fault', '我先从哪里查？']]) {
    const f = await fixture(t, kind)
    const user = appendOperatorFollowUp(f.events, question)
    const call = (await f.step(1, [user], 2)).find(chunk => chunk.block?.type === 'tool-call')?.block
    assert.equal(call?.name, 'export_security_report')
    assert.deepEqual(JSON.parse(call.arguments), { kind, run_id: runId, view: 'summary' })
  }
})

async function readOperatorAnswer(f, question) {
  const user = appendOperatorFollowUp(f.events, question)
  const dispatch = await f.step(1, [user], 2)
  const call = dispatch.find(chunk => chunk.block?.type === 'tool-call').block
  const batch = await f.execute(JSON.parse(call.arguments), call.name, call.id)
  const result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.deepEqual(batch.additionalContexts ?? [], [])
  f.events.push({ seq: 7, type: 'tool/result', data: { turn: 2, step: 1, meta: result.value, message: {
    role: 'tool', toolCallId: call.id, source: { kind: 'tool', callId: call.id }, isError: false, content: result.content,
  } } })
  const output = (await f.step(2, [], 2)).find(chunk => chunk.block?.type === 'text').block.text
  assert.equal(output, result.value.summary_text)
  assert.deepEqual(f.saved, [])
  assert.ok(f.readCalls.every(call => call.args.run_id === runId))
  return output
}

test('巡检失败追问区分计划范围和实际缺口，原运行与失败事实保留', async t => {
  const f = await fixture(t, 'inspection', { states: ['failed'], runFields: { scope: { count: 3 },
    detail_nodes: { status: [], baseline: [], reachability: [] } } })
  const output = await readOperatorAnswer(f, '这次巡检有哪些没查清？')
  assert.match(output, /执行失败.*选定范围 3 台.*未取得可核对的检查明细.*设备状态、设备基线、业务互联/u)
  assert.deepEqual(f.readCalls.map(call => call.raw), ['get_composition_run'])
})

test('业务访问放行日志只作原证据，追问保留策略与目标监听待核实', async t => {
  const detail = { kind: 'business-access', run_id: runId,
    items: [{ check: 'policyEvidence', run_id: runId, execution_status: 'completed',
      flow_summary: { count: 100, passed_count: 100, failed_count: 0 } }],
    causes: [{ id: 'policy-block', status: 'unknown' }, { id: 'service-not-listening', status: 'unknown' }],
    unified_conclusion: { runId, incidentSummary: '本次连接待核实', rootCause: { statusCode: 'UNKNOWN', title: '根因尚未确认' },
      primaryRecommendation: { title: '核实目标的监听进程' } } }
  const f = await fixture(t, 'fault', { summaryDetail: detail, nativeGroup: true })
  const output = await readOperatorAnswer(f, '现在查到什么了？')
  assert.match(output, /SOC 返回的 100 条记录均为放行，已查记录中未发现策略阻断。原客户端这次访问的实际路径尚未核实，策略影响仍待核查。.*监听进程和服务状态仍待核实/u)
  assert.doesNotMatch(output, /可排除被防火墙拦|未监听是根因/u)
  assert.deepEqual(f.readCalls.map(call => call.raw), ['get_composition_run', 'get_composition_artifact'])
})

test('实例侧对照先读取同会话原 Run 并拒绝有歧义的目标', async t => {
  const detail = { kind: 'business-access', run_id: runId, identity_blocker: { sides: ['target'] },
    input: { source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port: 443 } }
  const f = await fixture(t, 'fault', { summaryDetail: detail, nativeGroup: true })
  const output = await readOperatorAnswer(f, '按刚才的连接做实例侧 TCP 探测')
  assert.match(output, /没有唯一核实的目标.*实例侧探测未执行/u)
  assert.deepEqual(f.readCalls.map(call => call.raw), ['get_composition_run', 'get_composition_artifact'])
})

test('设备离线与原报告使用同一条首要建议，异 Run 制品不能替代', async t => {
  for (const wrongDetail of [false, true]) {
    const f = await fixture(t, 'fault', { faultKind: 'device-offline', summaryDetail: {
      kind: 'device-offline', run_id: wrongDetail ? 'run-other' : runId,
      unified_conclusion: { runId, incidentSummary: '设备状态待核实', rootCause: { statusCode: 'UNKNOWN' },
        primaryRecommendation: { title: '核对宿主侧的电源状态' },
        followupRecommendations: [{ title: '核对 SOC 心跳' }] },
    } })
    const output = await readOperatorAnswer(f, '我先从哪里查？')
    if (wrongDetail) assert.match(output, /没有取得可核对的完整明细/u)
    else assert.match(output, /先核查：核对宿主侧的电源状态.*尚未执行/u)
    assert.doesNotMatch(output, /核对 SOC 心跳/u)
  }
})


test('深度巡检入口不可用后，泛问优先事项沿原请求说明未启动', async t => {
  const f = await fixture(t, 'inspection', { inspectionKind: 'deep', request: '帮我做一次深度巡检' })
  f.events.splice(2)
  const user = appendOperatorFollowUp(f.events, '哪些问题需要先处理？')
  const reply = await f.step(1, [user], 2)
  assert.match(reply.find(chunk => chunk.type === 'text-delta')?.text ?? '', /巡检没有取得可核对的运行/u)
  assert.deepEqual(f.readCalls, [])
})

test('排故歧义保留原业务门禁的候选提示', async t => {
  const f = await fixture(t, 'fault', { faultKind: 'device-offline', request: '刚才发现防火墙虚拟机离线，帮我查一下原因' })
  const choice = '找到两条离线记录，请选择一条。\n- 防火墙虚拟机 · 资产编号 11\n- 防火墙虚拟机 · 资产编号 12'
  f.events[3].data.message.isError = true
  f.events[3].data.meta = { inspection_offline_choice: choice }
  const reply = await f.step(2)
  assert.equal(reply.find(chunk => chunk.type === 'text-delta')?.text, choice)
  assert.deepEqual(f.readCalls, [])
})

test('排故入口不可用后，追问进度如实沿原明确的排故请求', async t => {
  const f = await fixture(t, 'fault', { request: '帮我排查 192.0.2.189 为什么不在线' })
  f.events.splice(2)
  const user = appendOperatorFollowUp(f.events, '现在查到什么了？')
  const reply = await f.step(1, [user], 2)
  assert.match(reply.find(chunk => chunk.type === 'text-delta')?.text ?? '', /没有可核对的同次排故运行/u)
  assert.deepEqual(f.readCalls, [])
})

test('未启动的新排故在连续追问后仍不会回看旧报告', async t => {
  const f = await fixture(t, 'fault')
  appendOperatorFollowUp(f.events, '帮我排查 192.0.2.189 为什么不在线')
  const turn = (number, text) => {
    const user = { id: 'fault-followup-' + number, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text }] }
    const seq = f.events.at(-1).seq
    f.events.push({ type: 'turn/end', seq: seq + 1, data: { turn: number - 1, reason: { kind: 'completed' } } },
      { type: 'turn/start', seq: seq + 2, data: { turn: number } },
      { type: 'user/message', seq: seq + 3, data: user })
    return user
  }
  for (const [number, question] of [[3, '现在查到什么了？'], [4, '把刚才的排故报告发给我']]) {
    const output = await f.step(1, [turn(number, question)], number)
    assert.match(output.find(chunk => chunk.type === 'text-delta')?.text ?? '', /没有可核对的同次排故运行/u)
  }
  assert.deepEqual(f.readCalls, [])
})

test('实例仅有回查工具时，首轮明确交代各入口未装载', async t => {
  const cases = [
    ['inspection', '帮我做一次常规巡检', '常规巡检'],
    ['inspection', '帮我做一次深度巡检', '深度巡检'],
    ['fault', '排查 192.0.2.189 为什么不在线', '设备离线诊断'],
    ['fault', '排查 192.0.2.8 访问 192.0.2.189 的 TCP/443 为什么不通', '业务访问诊断'],
  ]
  for (const [kind, request, label] of cases) {
    const f = await fixture(t, kind, { request, missingStart: true })
    f.events.splice(2)
    const reply = await f.step(1, [f.events[1].data])
    assert.match(reply.find(chunk => chunk.type === 'text-delta')?.text ?? '', new RegExp('未装载' + label + '入口', 'u'))
    assert.deepEqual(f.readCalls, [])
  }
})

test('明确指定一个 IP 排查离线时直接进入只读诊断，不补猜观察点', async t => {
  for (const request of ['帮我排查 192.0.2.189 为什么不在线', '帮我查一下为什么 192.0.2.189 离线']) {
    const f = await fixture(t, 'fault', { faultKind: 'device-offline', request })
    f.events.splice(2)
    const reply = await f.step(1, [f.events[1].data])
    const call = reply.find(chunk => chunk.block?.type === 'tool-call')?.block
    assert.equal(call?.name, 'mcp__troubleshooting-compositions__diagnose_device_offline')
    assert.deepEqual(JSON.parse(call.arguments), { asset: { ip: '192.0.2.189' } })
    assert.deepEqual(f.readCalls, [])
  }
})

test('原生访问 Run 已核实后，即使输入不是固定排故句式也进入同次现场补证', async t => {
  const f = await fixture(t, 'fault', { request: '从刚选定的终端访问那个地址连不上，看看原因' })
  const call = (await f.step(2)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, 'collect_secops_access_evidence')
  assert.deepEqual(JSON.parse(call.arguments), { run_id: runId })
})

test('原 Run 状态网络瞬断时继续读取同一 Run，保留只查记录边界', async t => {
  const request = '只读排查 192.0.2.3 访问 192.0.2.44 的 TCP/8080 为什么不通，只查已有记录'
  const detail = { kind: 'business-access', run_id: runId,
    input: { source: { ip: '192.0.2.3' }, target: { ip: '192.0.2.44' }, protocol: 'tcp', port: 8080 } }
  const f = await fixture(t, 'fault', { nativeGroup: true, fieldReport: true, summaryDetail: detail, request,
    states: [new Error('fetch failed'), 'completed'] })
  const result = await collectAccessStage(f)
  assert.deepEqual(result.value.field_checks, [])
  assert.deepEqual(f.readCalls.filter(call => call.raw === 'get_composition_run').map(call => call.args.run_id), [runId, runId])
})

test('同会话标题、压缩、无主轮身份、取消和过期请求均不消费报告，主轮只交付一次', async t => {
  const f = await fixture(t, 'inspection', { request: '帮我做一次常规巡检', details: true })
  const retry = new AbortController()
  await f.prepare(2, retry.signal)
  retry.abort()
  await f.prepare(2)
  const ordinary = [{ type: 'ordinary-model-stream' }]
  for (const purpose of ['title', 'compaction', undefined]) {
    assert.deepEqual(await f.stream({ purpose, signal: f.controller.signal }), ordinary)
  }
  assert.deepEqual(await f.loop(retry.signal), ordinary)
  assert.deepEqual(await f.loop(new AbortController().signal), ordinary)
  assert.deepEqual(f.privateReads, [])
  const result = await f.loop()
  assert.equal(result.filter(chunk => chunk.block?.name === 'export_security_report' && chunk.type === 'block-end').length, 1)
  assert.deepEqual(await f.loop(), ordinary)
})
