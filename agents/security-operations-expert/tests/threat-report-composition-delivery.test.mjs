import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { apply, createSessionReportHandler, inject } from '../dsh/managed/threat-report-download.mjs'

// 装载与原生工具、会话事件和附件执行使用本地锁定版本。MCP 数据和连接为固定夹具。
const anchor = process.env.DSH_MCP_CLIENT_ANCHOR ?? join(process.env.DSH_INSTALL_DIR ?? '/opt/dsh/packages/mcp/mcp-client', 'package.json')
const require = createRequire(anchor)
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
const { apply: applyNative } = require('@deepseek-ai/dsh-tool-executor-native')
const { createMcpToolDefinition } = require('@deepseek-ai/dsh-mcp-client')
const { createScope } = require('@deepseek-ai/dsh-scope')
const { SessionStore } = require('@deepseek-ai/dsh-session')
const { LocalAttachmentStore } = require('@deepseek-ai/dsh-attachment-local')

const group = 'threat-compositions'
const start = 'analyze_threat_incident', batch = 'analyze_pending_threat_incidents', history = 'get_threat_judgement_report'
const submit = 'submit_threat_judgement'
const state = 'get_composition_run', details = 'get_composition_details', artifact = 'get_composition_artifact'
const rawNames = [start, submit, history, state, details, artifact]
// 模型可见名故意不等于约定前缀，只有固定组的 resolver 可以将它和操作绑定。
const named = raw => raw === batch ? raw : `mcp__verified_report_binding__${raw}`
const platformRun = 'run-3d0d49a6-89ea-4b00-bf9b-40715c4f6236'
const caseRun = 'run-50404856-b22d-431f-a12e-c1116081e1a9'
const caseRun2 = 'run-9b64178c-4bdc-44ed-a9c9-192deb40b75e'
const incident = 'INC-20261130-000001', incident2 = 'INC-20261130-000002'
const type = 'text/html; charset=utf-8'
const html = '\ufeff<!doctype html>\r\n<html><body>固定原件 · 不透出正文🚩</body></html>\r\n'
const bodyBytes = Buffer.from(html)
const sha256 = createHash('sha256').update(bodyBytes).digest('hex')
const descriptor = { id: `report-${caseRun}`, filename: `${incident}-${caseRun}.html`, contentType: type, bytes: bodyBytes.length, sha256 }
const fixedMarkdown = '### 威胁事件研判摘要\n\n**结论：** 真实告警\n\n**结论置信度：** 0.85'
const row = { incident_id: incident, run_id: caseRun, judgement_id: 'judgement-fixed', status: 'completed', claim_status: 'claimed',
  validation: { status: 'passed_with_warnings' },
  delivery: { summary: { unified_event_id: incident, run_id: caseRun, verdict: '真实告警', confidence_score: 0.85,
    is_fast: false, recommended_actions: [{ action: '核对资产既有记录', reason: '同次研判有资产记录',
      priority: 'P2', target: { host_name: '固定资产', asset_id: 'asset-fixture', ip: '192.0.2.10', port: 443 } }] },
    storage: { summary: { status: 'unknown' }, report: { status: 'saved' } },
    markdown: `${fixedMarkdown}\n\n**报告下载：** [废止的按钮](<https://fixture.invalid/should-not-use>)` }, report: descriptor }
const analysis = { run_id: platformRun, status: 'completed', complete: true, results: [row] }
const engine = { run_id: platformRun, engine: 'workflow', composition_id: 'threat-analysis', workflow: 'threat-analysis' }
const summary = { ...engine, status: 'completed', result: { status: 'completed', complete: true }, detail_nodes: { root: ['root'] },
  detail: { tool: details, run_id: platformRun, node_id: 'root', offset: 0, limit: 50 },
  artifacts: [{ id: descriptor.id, filename: descriptor.filename, contentType: type, bytes: descriptor.bytes }] }
const detailPage = { run_id: platformRun, node_id: 'root', offset: 0, limit: 1, total: 1, items: [analysis] }
const historical = { run_id: platformRun, incident_id: incident, judgement_id: 'history-record-01', status: 'completed', complete: true,
  summary: { artifact_id: 'report', filename: 'threat-judgement-report.html', content_type: type, bytes: bodyBytes.length, sha256 } }
const scheduled = { schema_version: '1.1', run_id: platformRun, status: 'completed', requested: 1, found: 2, attempted: 1,
  completed: 1, skipped_claim_rejected: 1, failed: 0, stopped_reason: 'drained', results: [
    { incident_id: incident2, run_id: caseRun2, status: 'skipped_claim_rejected', claim_status: 'rejected' }, row,
  ] }

async function fixture(t, options = {}) {
  const tempRoot = await realpath(tmpdir())
  const home = await mkdtemp(join(tempRoot, 'threat-native-report-'))
  const prior = process.env.DSH_HOME
  const priorAnchor = process.env.DSH_MCP_CLIENT_ANCHOR
  process.env.DSH_HOME = home
  process.env.DSH_MCP_CLIENT_ANCHOR = anchor
  const ctx = new Context(), controller = new AbortController()
  const calls = [], nativeResults = [], routes = []
  let session
  const publishUser = (id, kind) => session.append('user/message', {
    role: 'user', id, source: { kind }, content: [{ type: 'text', text: '固定测试请求' }],
  }, { surfaceOp: 'append' })
  let targetDigest = 'a'.repeat(64)
  const groupResolver = { resolveTool(id, raw) {
    assert.equal(id, group, '仅解析固定组，不触达底层 SOC')
    return rawNames.includes(raw) && options.missing !== raw ? named(raw) : undefined
  }, currentGroup(id, version) {
    assert.equal(id, group); assert.equal(version, 2)
    return { targetDigest }
  } }
  const services = await ctx.plugin({ name: 'threat-delivery-fixture-services', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner)
    new SessionStore(inner)
    session = inner.sessions.create('current-report-session', { meta: { agentPreset: 'security-operations-expert', delegationDepth: options.depth ?? 0 } })
    new LocalAttachmentStore(inner, { dshHome: home })
    applyNative(inner)
    inner.provide('mcpSessionManager', groupResolver)
    inner.provide('sessionQuery', { readSession() { assert.fail('不读其他会话') } })
    inner.provide('webServer', { register: route => { routes.push(route); return () => {} } })
    inner.provide('connection', { requestRejection() { return 403 } })
    inner.on('tools/result', (exec, value) => nativeResults.push({ exec, value }))
    inner.tools.guard(exec => exec.name === named(options.denied) ? '测试模拟的原生准入拒绝' : undefined)
    inner.on('tools/execute', (exec, next) => exec.name === named(submit) && options.submitBlocked ? {
      isError: true, error: { message: options.submitBlocked, info: { code: 'THREAT_SUBMISSION_BLOCKED' } },
      content: [{ type: 'text', text: options.submitBlocked }],
    } : next())
    const response = (raw, args, exec) => {
      calls.push({ raw, args, exec })
      if (raw === start) return options.accepted ?? { ...engine, status: 'accepted', input: args, nodes: {}, artifacts: [] }
      if (raw === submit) return { ...analysis, prepare_run_id: caseRun }
      if (raw === state) return options.status?.(exec, calls) ?? summary
      if (raw === details) return options.details ?? detailPage
      if (raw === history) return options.history ?? historical
      if (raw === artifact) {
        if (options.abortArtifact) controller.abort()
        if (options.changeTarget) targetDigest = 'b'.repeat(64)
        if (options.newRequest) publishUser('another-request', 'user')
        return options.body ?? { filename: args.artifactId === 'report' ? historical.summary.filename : descriptor.filename, contentType: type, body: html }
      }
      assert.fail('意外派发只读范围外的工具')
    }
    for (const raw of rawNames) inner.tools.register(createMcpToolDefinition(inner, {
      name: named(raw), rawName: raw, description: raw,
      inputSchema: raw === submit ? { type: 'object', required: ['run_id', 'outcome'],
        properties: { run_id: { type: 'string' }, outcome: { type: 'object' } } } : { type: 'object' },
      async call(args, exec) {
        const error = options.mcpError?.(raw)
        if (error) {
          calls.push({ raw, args, exec })
          return { isError: true, content: [{ type: 'text', text: error }] }
        }
        const receipt = { ok: true, result: response(raw, args, exec) }
        const content = [{ type: 'text', text: JSON.stringify(receipt) }]
        return options.textOnly === raw ? { content } : { structuredContent: receipt, content }
      },
    }))
    inner.tools.register({ name: batch, [Symbol.for('security-operations.threat-schedule-tool')]: options.markedBatch !== false,
      description: '固定定时回执', parameters: { type: 'object' },
      output: { schema: { type: 'object' }, render: () => [{ type: 'text', text: '原定时摘要' }],
        presentationMeta: (_args, value) => ({ threat_analysis_batch: value }) },
      async execute(args, exec) { calls.push({ raw: batch, args, exec }); return options.batchResult ?? scheduled },
    }, { when: () => options.batchAdmitted !== false })
    inner.tools.register(createMcpToolDefinition(inner, { name: `mcp__${group}__${start}`, rawName: start,
      description: '同名非绑定夹具', inputSchema: { type: 'object' }, async call(args) {
        const result = { ok: true, result: { ...engine, status: 'accepted', input: args } }
        return { structuredContent: result, content: [{ type: 'text', text: JSON.stringify(result) }] }
      } }))
  } })
  const agent = { id: session.id, session }
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  const plugin = await ctx.plugin({ name: 'threat-report-test', inject,
    apply(inner) { return apply(inner, {}, { maxPolls: options.maxPolls ?? 3, async sleep(_ms, _value, { signal }) { signal.throwIfAborted() } }) } })
  t.after(async () => {
    try { await plugin.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() }
    finally {
      if (prior === undefined) delete process.env.DSH_HOME; else process.env.DSH_HOME = prior
      if (priorAnchor === undefined) delete process.env.DSH_MCP_CLIENT_ANCHOR; else process.env.DSH_MCP_CLIENT_ANCHOR = priorAnchor
      assert.equal(dirname(home), tempRoot)
      assert.match(basename(home), /^threat-native-report-[A-Za-z0-9]{6}$/)
      assert.equal(await realpath(home), home)
      await rm(home, { recursive: true })
    }
  })
  return { agent, calls, nativeResults, attachments: ctx.get('attachments'), get presented() {
    return session.snapshotEvents().filter(event => event.type === 'deliverables/presented').map(event => event.data)
  }, home, routes, async execute(raw, args, extra = {}) {
    const name = extra.name ?? named(raw)
    const scopeSignal = controller.signal
    const turn = 1, step = 1, callId = 'tool-fixture-1'
    if (!extra.noSource) {
      session.append('turn/start', { turn })
      session.append('step/start', { turn, step })
      publishUser('fixture-request', extra.source ?? (raw === batch ? 'schedule' : 'user'))
    }
    const toolSet = await ctx.tools.resolve({ agent, signal: scopeSignal, modelSelection: { provider: 'offline', model: 'fixture' } })
    try {
      const response = await ctx.tools.execute({ agent, signal: scopeSignal, toolSet,
        calls: [{ id: callId, name, arguments: JSON.stringify(args) }], ...extra.noSource ? {} : { log: { turn, step } } })
      const settled = response.results[0]?.result
      assert.ok(settled, '捕获原生一次工具结果')
      return settled
    } finally { toolSet.dispose() }
  } }
}

function assertNoHtml(result) {
  assert.doesNotMatch(JSON.stringify(result.content), /<!doctype|不透出正文|\/attachments\/|https?:/iu)
  assert.doesNotMatch(JSON.stringify(result.meta ?? {}), /<!doctype|不透出正文/iu)
}

async function assertPresented(f, filename = descriptor.filename, original = bodyBytes) {
  assert.equal(f.presented.length, 1)
  const saved = f.presented[0]
  assert.deepEqual([saved.turn, saved.callId, saved.files.length], [1, 'tool-fixture-1', 1])
  assert.equal(basename(saved.files[0].path), filename)
  assert.ok(saved.files[0].path.startsWith(join(f.home, 'attachments', 'v1') + '/'))
  assert.deepEqual(await readFile(saved.files[0].path), original)
  const events = f.agent.session.snapshotEvents()
  const result = events.find(event => event.type === 'tool/result' && event.data.message.toolCallId === saved.callId)
  assert.ok(result && !result.data.message.isError, '同一会话有真实成功的原生工具结果')
  assertNoHtml(result.data.message)
  assert.equal(events.filter(event => event.type === 'tool/call').length, 1, '内部只读回查不成为模型/会话工具调用')
}

const args = { incident_id: incident }

for (const [message, expected] of [
  ['组合输入无效：/outcome must be object', /尚未启动提交编排.*停止本轮提交/u],
  ['未收到 SOC 回执', /未取得可核对的提交回执.*停止本轮提交/u],
]) test(`原生提交区分参数拒绝和回执未知（${message}）`, async t => {
  const f = await fixture(t, { mcpError: raw => raw === submit ? message : undefined })
  const result = await f.execute(submit, { run_id: caseRun, outcome: '{"kind":"fast"}' })
  assert.equal(result.isError, true)
  assert.match(result.content[0].text, expected)
  assert.deepEqual(f.calls.map(call => call.raw), [submit])
  assert.deepEqual(f.presented, [])
})

test('原生交付保留提交守卫的明确停点，未派发编排', async t => {
  const submitBlocked = '本轮没有明确的同案校验失败回执，请停止提交并查询原运行。'
  const f = await fixture(t, { submitBlocked })
  const result = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } })
  assert.equal(result.isError, true)
  assert.equal(result.content[0].text, submitBlocked)
  assert.deepEqual(f.calls, [])
})

test('原生提交从同一次运行交付完整报告', async t => {
  const f = await fixture(t)
  const result = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } })
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /原件已核验/)
  assert.deepEqual(f.calls.map(call => call.raw), [submit, artifact])
  await assertPresented(f)
})

test('会话文件下载仅发送本会话记录的原始附件', async t => {
  const f = await fixture(t)
  const result = await f.execute(history, { incident_id: incident, judgement_id: historical.judgement_id })
  assert.equal(result.isError, false)
  const target = structuredClone(f.agent.session.snapshotEvents().find(event => event.type === 'deliverables/presented'))
  assert.ok(target)
  const path = `/var/lib/dsh/attachments/v1/files/${sha256.slice(0, 2)}/${sha256}/threat-judgement-report.html`
  target.data.files[0].path = path
  const readEvent = ({ sessionId, seq }) => {
    assert.equal(sessionId, f.agent.id)
    assert.equal(seq, target.seq)
    return { target, inheritedEventCount: 0 }
  }
  const readSession = sessionId => sessionId === f.agent.id
    ? { events: [target], inheritedEventCount: 0 }
    : { events: [target], inheritedEventCount: 1 }
  const handle = createSessionReportHandler({ readEvent, readSession }, {
    fileHostPath: () => path,
    readFileStream: ref => f.attachments.readFileStream(ref),
  })
  async function request(query, sessionId = f.agent.id) {
    const response = {
      writeHead(code, headers) { Object.assign(this, { code, headers }); return this },
      end(bytes) { this.bytes = bytes },
    }
    await handle({ method: 'GET', url: `/?${new URLSearchParams(query)}` }, response, { scope: { sessionId } })
    return response
  }
  const saved = await request({ seq: target.seq, index: 0 })
  assert.equal(saved.code, 200)
  assert.match(saved.headers['content-disposition'], /^attachment; /)
  assert.deepEqual(saved.bytes, bodyBytes)
  const preview = await request({ path, view: 'preview' })
  assert.equal(preview.code, 200)
  assert.match(preview.headers['content-disposition'], /^inline; /)
  assert.match(preview.headers['content-security-policy'], /^sandbox; /)
  assert.deepEqual(preview.bytes, bodyBytes)
  assert.equal((await request({ path, view: 'preview' }, 'session-other')).code, 404)
  assert.equal((await request({ path: '/var/lib/dsh/credentials.json' })).code, 404)
  const missing = await request({ seq: target.seq, index: 1 })
  assert.equal(missing.code, 404)
  assert.equal(missing.bytes, undefined)
})

test('原生工具管线：accepted 回查原平台 Run，补根节点明细，原生附件留在当前会话且字节不变', async t => {
  const f = await fixture(t, { status: (_exec, calls) => calls.filter(call => call.raw === state).length === 1
    ? { ...summary, status: 'running', artifacts: [] } : summary, textOnly: details })
  const result = await f.execute(start, args)
  assert.equal(result.isError, false)
  assert.ok(result.content[0].text.includes(fixedMarkdown))
  assert.match(result.content[0].text, /业务校验：已通过，有提示；研判结果回写：是否保存未知；原件已核验/)
  assert.match(result.content[0].text, /处置建议（未执行，不构成授权）[\s\S]*资产 ID asset-fixture，IP 192\.0\.2\.10，端口 443。依据：同次研判有资产记录/)
  assertNoHtml(result)
  assert.deepEqual(f.calls.map(call => call.raw), [start, state, state, details, artifact])
  assert.deepEqual(f.calls.slice(1).map(call => call.args), [
    { run_id: platformRun }, { run_id: platformRun }, { run_id: platformRun, node_id: 'root', offset: 0, limit: 1 },
    { run_id: platformRun, artifactId: descriptor.id },
  ])
  assert(f.calls.slice(1).every(call => call.exec.parent === f.calls[0].exec.token && call.exec.agent === f.agent
    && call.exec.rootCallId === f.calls[0].exec.rootCallId))
  const readResult = f.nativeResults.find(result => result.exec.name === named(artifact)).value
  assert.deepEqual(readResult.content, [{ type: 'text', text: '已处理原研判报告制品读取回执。' }])
  await assertPresented(f)
})

test('原生工具管线：固定定时桥同一父 Run 直接读报告，不按案内标识回查或重跑', async t => {
  const f = await fixture(t)
  const result = await f.execute(batch, { batch_size: 1 })
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /自动威胁研判批次/)
  assert.match(result.content[0].text, /认领被拒，已跳过/)
  assertNoHtml(result)
  assert.deepEqual(f.calls.map(call => [call.raw, call.args]), [[batch, { batch_size: 1 }], [artifact, { run_id: platformRun, artifactId: descriptor.id }]])
  await assertPresented(f)
})

test('原生工具管线：历史完整回执只取原 HTML，保留文件名、BOM 和 CRLF', async t => {
  const f = await fixture(t)
  const result = await f.execute(history, { ...args, judgement_id: historical.judgement_id })
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /历史威胁报告/)
  assertNoHtml(result)
  assert.deepEqual(f.calls.map(call => [call.raw, call.args]), [[history, { ...args, judgement_id: historical.judgement_id }],
    [artifact, { run_id: platformRun, artifactId: 'report' }]])
  await assertPresented(f, historical.summary.filename)
})

for (const [name, options, last] of [
  ['缺少实际根明细工具', { missing: details }, state],
  ['读回权限拒绝', { denied: state }, start],
  ['错平台运行', { status: () => ({ ...summary, run_id: caseRun2 }) }, state],
  ['跨节点或缺页', { details: { ...detailPage, total: 2 } }, details],
  ['案内 run 冒充父平台 Run', { details: { ...detailPage, items: [{ ...analysis, results: [{ ...row, run_id: platformRun }] }] } }, details],
  ['请求范围错位', { details: { ...detailPage, items: [{ ...analysis, results: [{ ...row, incident_id: incident2 }] }] } }, details],
  ['描述大小与清单冲突', { status: () => ({ ...summary, artifacts: [{ ...summary.artifacts[0], bytes: 1 }] }) }, details],
  ['返回正文被改写', { body: { filename: descriptor.filename, contentType: type, body: html.replace('🚩', '🚨') } }, artifact],
  ['返回正文截断', { body: { filename: descriptor.filename, contentType: type, body: html.slice(0, -4) } }, artifact],
  ['组来源中途变化', { changeTarget: true }, artifact],
  ['会话在读回中收到新请求', { newRequest: true }, artifact],
]) test(`原生权限与固定夹具：${name}时不交付、不重研判`, async t => {
  const f = await fixture(t, options)
  const result = await f.execute(start, args)
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /报告状态未知|回读或会话附件未核验|归档未核验/)
  assertNoHtml(result)
  assert.equal(f.calls.at(-1).raw, last)
  assert.equal(f.calls.filter(call => call.raw === start).length, 1)
  assert.deepEqual(f.presented, [])
})

test('原生工具管线：未尝试项不要求案内 ID，其他成功项继续交付', async t => {
  const disposition = { ...analysis, status: 'partial', complete: false, results: [row,
    { incident_id: incident2, status: 'failed', claim_status: 'not_attempted' }] }
  const f = await fixture(t, { details: { ...detailPage, items: [disposition] } })
  const result = await f.execute(start, { incident_ids: [incident, incident2] })
  assert.match(result.content[0].text, new RegExp(`${incident2}：未尝试研判；未交付新报告`))
  assertNoHtml(result)
  await assertPresented(f)
})

test('原生工具管线：历史报告超过 64 KiB 时仍原样交付', async t => {
  const body = '<!doctype html><html><body>' + '合成历史报告'.repeat(5000) + '</body></html>'
  const bytes = Buffer.from(body)
  assert(bytes.length > 64 * 1024 && bytes.length < 1024 * 1024)
  const f = await fixture(t, { history: { ...historical, summary: { ...historical.summary, bytes: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex') } }, body: { filename: historical.summary.filename, contentType: type, body } })
  const result = await f.execute(history, { ...args, judgement_id: historical.judgement_id })
  assert.match(result.content[0].text, /原件已核验/)
  assertNoHtml(result)
  await assertPresented(f, historical.summary.filename, bytes)
})

for (const [error, expected] of [
  ['当前运行环境未装载固定研判模型及操作目录；未认领事件', /固定研判模型或操作目录未装载，本次未认领事件/],
  ['同一研判模型未在当前服务登记；未认领事件', /未核实原研判模型及推理档位，本次未认领事件/],
  ['本轮已发起过研判。请核对原运行，不能再次认领或改领。', /请核对原运行，不能再次认领或改领/],
  ['连接在接收回执时超时；未认领事件', /是否认领未知/],
]) test(`原生 isError：仅按可信预检停点标记未认领（${error}）`, async t => {
  const f = await fixture(t, { mcpError: raw => raw === start ? error : undefined })
  const result = await f.execute(start, args)
  assert.equal(result.isError, true)
  assert.match(result.content[0].text, expected)
  assertNoHtml(result)
  assert.deepEqual(f.calls.map(call => call.raw), [start])
  assert.deepEqual(f.presented, [])
})

test('原生工具管线：查询次数有限；失败与未知不触发第二次研判', async t => {
  const f = await fixture(t, { status: () => ({ ...summary, status: 'running', artifacts: [] }), maxPolls: 2 })
  const result = await f.execute(start, args)
  assert.match(result.content[0].text, /报告状态未知/)
  assert.deepEqual(f.calls.map(call => call.raw), [start, state, state])
  assert.deepEqual(f.presented, [])
})

test('原生工具管线：取消、错会话来源，不保留交付记录', async t => {
  const f = await fixture(t, { abortArtifact: true })
  const result = await f.execute(start, args)
  assert.equal(result.isError, true)
  assertNoHtml(result)
  assert.deepEqual(f.presented, [])
})

test('原生权限：直接调用制品受拒，不阻断其他来源的同名工具', async t => {
  const f = await fixture(t)
  const result = await f.execute(artifact, { run_id: platformRun, artifactId: descriptor.id })
  assert.equal(result.isError, true)
  assert.match(result.content[0].text, /不能直接读取正文/)
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.presented, [])
})

test('只按真实注册来源：拼写相符的未绑定别名不触发回查', async t => {
  const f = await fixture(t)
  await f.execute(start, args, { name: `mcp__${group}__${start}` })
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.presented, [])
})

test('根会话限制：没有本轮真实调用锚点，不读取制品', async t => {
  const f = await fixture(t)
  const result = await f.execute(start, args, { noSource: true })
  assert.match(result.content[0].text, /报告状态未知/)
  assert.deepEqual(f.calls.map(call => call.raw), [start])
  assert.deepEqual(f.presented, [])
})

test('原生定时桥未生成平台 Run 时保留该桥的实际停点，不进行回查', async t => {
  const f = await fixture(t, { batchResult: { schema_version: '1.1', status: 'blocked', stopped_reason: 'trusted_transport_unavailable', results: [] } })
  const result = await f.execute(batch, { batch_size: 1 })
  assert.equal(result.content[0].text, '原定时摘要')
  assert.deepEqual(f.calls.map(call => call.raw), [batch])
  assert.deepEqual(f.presented, [])
})

test('历史研判号失配不读制品；不改查其他案或报告', async t => {
  const f = await fixture(t, { history: { ...historical, judgement_id: 'different-visible-record' } })
  const result = await f.execute(history, { ...args, judgement_id: historical.judgement_id })
  assert.match(result.content[0].text, /报告状态未知/)
  assert.deepEqual(f.calls.map(call => call.raw), [history])
  assert.deepEqual(f.presented, [])
})

test('历史回执的 SOC 长度与制品长度矛盾时，不再读制品或发布文件卡片', async t => {
  const f = await fixture(t, { history: { ...historical, summary: { ...historical.summary, soc_report_bytes: bodyBytes.length + 1 } } })
  const result = await f.execute(history, { ...args, judgement_id: historical.judgement_id })
  assert.match(result.content[0].text, /报告状态未知/)
  assert.deepEqual(f.calls.map(call => call.raw), [history])
  assert.deepEqual(f.presented, [])
})

for (const [fields, status, wording] of [
  [{ code: 'not_visible_in_list' }, 'not_found', /可见研判记录未匹配/],
  [{ code: 'no_saved_report' }, 'not_found', /报告字节数为零/],
  [{ code: 'report_size_mismatch' }, 'blocked', /字节数不符/],
  [{ code: 'dependency_failure', dispatch_status: 401 }, 'failed', /未通过身份校验/],
  [{ code: 'dependency_failure', dispatch_status: 403 }, 'failed', /当前权限不允许/],
]) test(`历史报告明确停点 ${fields.code} ${fields.dispatch_status ?? ''}，不泄露原响应或改查`, async t => {
  const outcome = { ...historical, status, complete: false, summary: {
    connection: 'ai-soc-correlate', operation: 'get_correlate_incident_judgements', reason: '不应显示的模拟内部消息', ...fields,
  } }
  const f = await fixture(t, { history: outcome })
  const result = await f.execute(history, { ...args, judgement_id: historical.judgement_id })
  assert.match(result.content[0].text, wording)
  assert.match(result.content[0].text, /未提供附件，也未发起研判/)
  assert.doesNotMatch(result.content[0].text, /不应显示的模拟内部消息/)
  assert.deepEqual(f.calls.map(call => call.raw), [history])
  assert.deepEqual(f.presented, [])
})

test('原生定时注册条件未被覆盖；未接纳的批次不能执行', async t => {
  const f = await fixture(t, { batchAdmitted: false })
  const result = await f.execute(batch, { batch_size: 1 })
  assert.equal(result.isError, true)
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.presented, [])
})
