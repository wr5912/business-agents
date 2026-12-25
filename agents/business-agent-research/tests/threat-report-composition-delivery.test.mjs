import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { apply, inject } from '../dsh-home/profiles/web/harness-bundle/plugins/threat-report-download.mjs'
import { createSessionReportHandler } from '../dsh-home/profiles/web/harness-bundle/plugins/threat-report-delivery.mjs'
import { registerSpecialists } from '../dsh-home/profiles/web/harness-bundle/plugins/research-specialists.mjs'
import { apply as applyGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

// 装载与原生工具、会话事件和附件执行使用本地锁定版本。MCP 数据和连接为固定夹具。
const anchor = process.env.DSH_MCP_CLIENT_ANCHOR ?? import.meta.filename
const require = createRequire(anchor)
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
const { ToolStep } = require('@deepseek-ai/dsh-tools/pipeline')
const { apply: applyNative } = require('@deepseek-ai/dsh-tool-registry-native')
const { createMcpToolDefinition } = require('@deepseek-ai/dsh-mcp-client')
const { createScope } = require('@deepseek-ai/dsh-scope')
const { SessionStore } = require('@deepseek-ai/dsh-session-store')
const { MemorySessionDataService, createLiveSession } = require('@deepseek-ai/dsh-agent-loop-testkit')
const { LocalAttachmentStore } = require('@deepseek-ai/dsh-attachment-local')

const group = 'threat-compositions'
const prepare = 'prepare_threat_evidence'
const history = 'get_threat_judgement_report'
const submit = 'submit_threat_judgement'
const artifact = 'get_composition_artifact'
const rawNames = [submit, history, artifact]
const reviewTool = 'specialist_threat_analysis'
// 模型可见名故意不等于约定前缀，只有固定组的 resolver 可以将它和操作绑定。
const named = raw => `mcp__verified_report_binding__${raw}`
const platformRun = 'run-3d0d49a6-89ea-4b00-bf9b-40715c4f6236'
const caseRun = 'run-50404856-b22d-431f-a12e-c1116081e1a9'
const escapedCaseRun = caseRun.replaceAll('-', '\\-')
const incident = 'INC-20261130-000001'
const type = 'text/html; charset=utf-8'
const html = '\ufeff<!doctype html>\r\n<html><body>固定原件 · 不透出正文🚩</body></html>\r\n'
const bodyBytes = Buffer.from(html)
const sha256 = createHash('sha256').update(bodyBytes).digest('hex')
const descriptor = { id: `report-${caseRun}`, filename: `${incident}-${caseRun}.html`, contentType: type, bytes: bodyBytes.length, sha256 }
const fixedMarkdown = '### 威胁事件研判摘要\n\n**结论：** 真实告警\n\n**结论置信度：** 0.85'
const row = { incident_id: incident, run_id: caseRun, judgement_id: 'judgement-fixed', status: 'completed', claim_status: 'claimed',
  validation: { status: 'passed_with_warnings' },
  delivery: { summary: { unified_event_id: incident, run_id: caseRun, verdict: '真实告警', confidence_score: 0.85,
    is_fast: false, reasoning_summary: '固定短摘要。', secondary_findings: { type: '另一项发现', description: '有独立记录' }, recommended_actions: [{ action: '核对资产既有记录', reason: '同次研判有资产记录',
      priority: 'P2', target: { host_name: '固定资产', asset_id: 'asset-fixture', ip: '192.0.2.10', port: 443 } }] },
    storage: { summary: { status: 'unknown' }, report: { status: 'saved' } },
    markdown: `${fixedMarkdown}\n\n**运行 ID：** ${escapedCaseRun}\n\n**报告下载：** [废止的按钮](<https://fixture.invalid/should-not-use>)` }, report: descriptor }
const expectedFields = ['事件 ID', '研判结论', '推理摘要', '结论置信度', '其他攻击发现', '报告下载地址']
const fieldsOf = text => [...text.matchAll(/^\*\*(.+?)：\*\*/gmu)].map(match => match[1])
const analysis = { run_id: platformRun, status: 'completed', complete: true, results: [row] }
const historical = { run_id: platformRun, incident_id: incident, judgement_id: 'history-record-01', status: 'completed', complete: true,
  summary: { artifact_id: 'report', filename: 'threat-judgement-report.html', content_type: type, bytes: bodyBytes.length, sha256 } }
const submittedFilename = `${incident}-${row.judgement_id}.html`
const historicalFilename = `${incident}-${historical.judgement_id}.html`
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
  const publishUser = (id, kind, text = '固定测试请求') => session.append('user/message', {
    role: 'user', id, source: { kind }, content: [{ type: 'text', text }],
  }, { surfaceOp: 'append' })
  let targetDigest = 'a'.repeat(64)
  const groupResolver = { resolveTool(id, raw) {
    return id === group && (rawNames.includes(raw) || options.submissionGuard && raw === prepare)
      && options.missing !== raw ? named(raw) : undefined
  }, currentGroup(id, version) {
    assert.equal(id, group); assert.equal(version, 2)
    return { targetDigest }
  } }
  await ctx.plugin(MemorySessionDataService)
  await ctx.plugin(SessionStore)
  const services = await ctx.plugin({ name: 'threat-delivery-fixture-services', inject: ['sessions', 'sessionData'], async apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner)
    session = await createLiveSession(inner, { id: 'current-report-session', meta: { agentPreset: 'business-agent-research', delegationDepth: options.depth ?? 0 } })
    new LocalAttachmentStore(inner, { dshHome: home })
    applyNative(inner)
    inner.provide('mcpSessionManager', groupResolver)
    inner.provide('sessionQuery', { readSession() { assert.fail('不读其他会话') } })
    inner.provide('webServer', { register: route => { routes.push(route); return () => {} } })
    if (options.admitSchedule) inner.provide('businessRuntime', {
      registerSessionApiRoute() { return () => {} },
      authorizeCurrentRequest(sessionId, message) {
        assert.equal(sessionId, session.id)
        assert.equal(message.source.kind, 'schedule')
        return { kind: 'deferred', text: '研判指定事件' }
      },
    })
    inner.on('tools/result', (exec, value) => nativeResults.push({ exec, value }))
    inner.tools.guard(exec => exec.name === named(options.denied) ? '测试模拟的原生准入拒绝' : undefined)
    inner.on('tools/execute', (exec, next) => exec.name === named(submit) && options.submitBlocked ? {
      isError: true, error: { message: options.submitBlocked, info: { code: options.submitBlockedCode ?? 'THREAT_SUBMISSION_BLOCKED' } },
      content: [{ type: 'text', text: options.submitBlocked }],
    } : next())
    const response = (raw, args, exec) => {
      calls.push({ raw, args, exec })
      if (raw === submit) return typeof options.submission === 'function' ? options.submission(args)
        : options.submission ?? { ...analysis, prepare_run_id: caseRun }
      if (raw === history) return options.history ?? historical
      if (raw === artifact) {
        if (options.abortArtifact) controller.abort()
        if (options.changeTarget) targetDigest = 'b'.repeat(64)
        if (options.newRequest) publishUser('another-request', 'user')
        return typeof options.body === 'function' ? options.body(args)
          : options.body ?? { filename: args.artifactId === 'report' ? historical.summary.filename : descriptor.filename, contentType: type, body: html }
      }
      assert.fail('意外派发只读范围外的工具')
    }
    inner.provide('businessCompositionResults', {
      supports: group => group === 'threat-compositions' && rawNames.includes(artifact),
      async read({ runId, artifactId, kind }, exec) {
        assert.equal(kind, 'artifact')
        if (options.denied === artifact) throw Error('拒绝')
        const args = { run_id: runId, artifactId }
        const error = options.mcpError?.(artifact, args)
        if (error) { calls.push({ raw: artifact, args, exec }); throw Error(error) }
        const receipt = { ok: true, result: response(artifact, args, exec) }
        return { structuredContent: receipt, content: [{ type: 'text', text: JSON.stringify(receipt) }] }
      },
    })
    for (const raw of rawNames) inner.tools.register(createMcpToolDefinition(inner, {
      name: named(raw), rawName: raw, description: raw,
      inputSchema: raw === submit ? { type: 'object', required: ['run_id', 'outcome'],
        properties: { run_id: { type: 'string' }, outcome: { type: 'object' } } } : { type: 'object' },
      async call(args, exec) {
        const error = options.mcpError?.(raw, args)
        if (error) {
          calls.push({ raw, args, exec })
          return { isError: true, content: [{ type: 'text', text: error }] }
        }
        const receipt = { ok: true, result: response(raw, args, exec) }
        const content = [{ type: 'text', text: JSON.stringify(receipt) }]
        return options.textOnly === raw ? { content } : { structuredContent: receipt, content }
      },
    }))
    if (options.submissionGuard) {
      const preparationRuns = new Map([[incident, caseRun], ...(options.preparationRuns ?? [])])
      inner.tools.register(createMcpToolDefinition(inner, {
        name: named(prepare), rawName: prepare, description: '固定取证回执夹具', inputSchema: { type: 'object' },
        async call({ incident_id }) {
          assert.ok(preparationRuns.has(incident_id))
          const receipt = { ok: true, result: { incident_id, run_id: preparationRuns.get(incident_id), status: 'full', claim_status: 'claimed' } }
          return { structuredContent: receipt, content: [{ type: 'text', text: JSON.stringify(receipt) }] }
        },
      }))
      for (const name of ['skill', 'read']) inner.tools.register({ name, description: '固定技能和合同夹具',
        parameters: { type: 'object' }, output: { schema: { type: 'object' }, render: () => [{ type: 'text', text: '固定威胁研判合同' }] },
        execute: () => ({}),
      })
      const subagents = {
        resolveMaxDepth: depth => depth,
        async startActivation({ agentPreset }) {
          assert.equal(agentPreset, 'research-threat-analysis')
          return { childId: 'offline-review', dispose() {}, result: { stopReason: 'completed', output: [{ type: 'text', text: '已核对固定取证' }] } }
        },
      }
      registerSpecialists({ tools: inner.tools, subagents }, presetId => [{ id: 'harness-model-binding',
        name: 'file:///opt/harness-model-runtime/model-binding-runtime.mjs', config: { presetId, selection: { provider: 'fixture', model: 'offline' } } }])
    }
    inner.tools.register(createMcpToolDefinition(inner, { name: `mcp__${group}__${submit}`, rawName: submit,
      description: '同名非绑定夹具', inputSchema: { type: 'object' }, async call(args) {
        const result = { ok: true, result: { ...analysis, prepare_run_id: args.run_id } }
        return { structuredContent: result, content: [{ type: 'text', text: JSON.stringify(result) }] }
      } }))
  } })
  const agent = { id: session.id, session }
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  const guard = options.submissionGuard && await ctx.plugin({ name: 'threat-submission-guard-test',
    inject: ['tools', 'mcpSessionManager'], apply: applyGuard })
  const plugin = await ctx.plugin({ name: 'threat-report-test', inject,
    apply(inner) { return apply(inner) } })
  t.after(async () => {
    try { await plugin.dispose(); await guard?.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() }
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
  }, home, routes, async stream(chunks, { turn = 1, purpose, userText, includeTools } = {}) {
    if (userText) {
      session.append('turn/start', { turn })
      publishUser('fixture-chat-request', 'user', userText)
    }
    const signal = controller.signal
    await ctx.waterfall('agent/pre-step', { agent, turn, step: 2, signal }, async () => ({ kind: 'enter', messages: [] }))
    const streamed = []
    const tools = includeTools ? ToolStep.capture(ctx.tools, agent).declarations : undefined
    for await (const chunk of ctx.waterfall('llm/stream', { sessionId: agent.id, purpose, signal, tools }, async function* () {
      yield* chunks
    })) streamed.push(chunk)
    return streamed
  }, async execute(raw, args, extra = {}) {
    const name = extra.name ?? named(raw)
    const scopeSignal = controller.signal
    const turn = 1, step = 1, callId = extra.callId ?? 'tool-fixture-1'
    if (!extra.noSource && !extra.sameTurn) {
      session.append('turn/start', { turn })
      session.append('step/start', { turn, step })
      publishUser('fixture-request', extra.source ?? 'user')
    }
    const toolStep = ToolStep.capture(ctx.tools, agent)
    const response = await ctx.tools.execute({ agent, signal: scopeSignal, toolStep,
      calls: [{ id: callId, name, arguments: JSON.stringify(args) }], ...extra.noSource ? {} : { log: { turn, step } } })
    const settled = response.results[0]?.result
    assert.ok(settled, '捕获原生一次工具结果')
    return settled
  }, async prepareCase(incidentId = incident, sameTurn = false) {
    const result = await this.execute(prepare, { incident_id: incidentId }, { sameTurn, callId: `prepare-${incidentId}` })
    assert.equal(result.isError, false)
    await this.completeReview(!sameTurn)
  }, async completeReview(includeContract) {
    for (const expected of includeContract ? ['skill', 'read', reviewTool] : [reviewTool]) {
      const chunks = await this.stream([], { includeTools: true })
      const block = chunks.find(chunk => chunk.type === 'block-end')?.block
      assert.equal(block?.name, expected)
      const result = await this.execute(expected, JSON.parse(block.arguments), { name: expected, sameTurn: true, callId: block.id })
      assert.equal(result.isError, false)
    }
    assert.deepEqual(await this.stream([], { includeTools: true }), [], '专岗回执后允许模型生成提交内容')
  } }
}

function assertNoHtml(result) {
  assert.doesNotMatch(JSON.stringify(result.content), /<!doctype|不透出正文|\/attachments\/|https?:/iu)
  assert.doesNotMatch(JSON.stringify(result.meta ?? {}), /<!doctype|不透出正文/iu)
}

async function assertPresented(f, filename = submittedFilename, original = bodyBytes) {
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
  assert.doesNotMatch(JSON.stringify(result.data.message.content), /平台运行|run-[0-9a-f-]{36}/iu)
  assert.ok(!events.some(event => event.type === 'tool/call' && event.data.name === named(artifact)), '内部只读回查不成为模型/会话工具调用')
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

test('原生交付保留未派发的格式纠正回执', async t => {
  const submitBlocked = 'outcome 必须是 JSON 对象，尚未启动提交编排。请纠正参数后再提交一次。'
  const f = await fixture(t, { submitBlocked, submitBlockedCode: 'THREAT_OUTCOME_FORMAT' })
  const result = await f.execute(submit, { run_id: caseRun, outcome: '{"kind":"result_v2"' })
  assert.equal(result.isError, true)
  assert.equal(result.content[0].text, submitBlocked)
  assert.deepEqual(f.calls, [])
  const receipt = f.agent.session.snapshotEvents().find(event => event.type === 'tool/result')?.data
  assert.equal(receipt?.error?.code, 'THREAT_OUTCOME_FORMAT')
  assert.equal(receipt?.message.isError, true)
})

const completeOutcome = { kind: 'result_v2', decision: {
  verdict: '误报', primary_result: '反驳', confidence_score: 0.76, summary: '该记录与已登记的日常维护时间相符。',
} }
const encodedOutcome = JSON.stringify(completeOutcome)

test('完整研判对象误编码成字符串并多出一个右括号时，仅按原流程提交一次', async t => {
  const malformed = `${encodedOutcome}} \n`
  const f = await fixture(t, { submissionGuard: true })
  await f.prepareCase()
  const submitted = await f.execute(submit, { run_id: caseRun, outcome: malformed }, { sameTurn: true })
  assert.equal(submitted.isError, false)
  assert.deepEqual(f.calls[0].args, { run_id: caseRun, outcome: completeOutcome })
  await assertPresented(f)
  const calls = f.agent.session.snapshotEvents().filter(event => event.type === 'tool/call')
  assert.deepEqual(calls.map(event => event.data.name), [named(prepare), 'skill', 'read', reviewTool, named(submit)])
  const call = calls.at(-1)
  assert.equal(JSON.parse(call.data.arguments).outcome, malformed, '原始模型调用留档不改写')
  const duplicate = await f.execute(submit, { run_id: caseRun, outcome: malformed }, { sameTurn: true, callId: 'duplicate' })
  assert.equal(duplicate.isError, true)
  assert.deepEqual(f.calls.map(call => call.raw), [submit, artifact])
})

test('只纠正外层括号，保留编排校验和未知回执的原有边界', async t => {
  const rejected = { ...completeOutcome, decision: { ...completeOutcome.decision, confidence_score: 2 } }
  const invalid = await fixture(t, { submissionGuard: true, mcpError: (raw, args) =>
    raw === submit && args.outcome.decision.confidence_score === 2 ? '组合输入无效：/outcome/decision/confidence_score must be <= 1' : undefined })
  await invalid.prepareCase()
  const refusal = await invalid.execute(submit, { run_id: caseRun, outcome: `${JSON.stringify(rejected)}}` }, { sameTurn: true })
  assert.equal(refusal.error?.info?.code, 'THREAT_SUBMIT_INPUT_INVALID')
  assert.deepEqual(invalid.calls[0].args.outcome, rejected)
  assert.deepEqual(invalid.presented, [])

  const uncertain = await fixture(t, { submissionGuard: true, mcpError: () => '未收到 SOC 回执' })
  const input = { run_id: caseRun, outcome: `${encodedOutcome}}` }
  await uncertain.prepareCase()
  assert.equal((await uncertain.execute(submit, input, { sameTurn: true })).isError, true)
  assert.equal((await uncertain.execute(submit, input, { sameTurn: true, callId: 'retry' })).isError, true)
  assert.deepEqual(uncertain.calls.map(call => call.raw), [submit])
  assert.deepEqual(uncertain.presented, [])
})

const outcomeWithSuggestions = { ...completeOutcome, suggestions: { items: [{
  rule_level: '检测规则', suggestion: '区分已登记的日常维护时段', impact_scope: '仅影响已登记资产', evidence_refs: ['R001'],
}] } }
const encodedWithSuggestions = JSON.stringify(outcomeWithSuggestions)

test('参数兼容不猜测缺失字段值，也不丢弃其他尾部内容', async t => {
  for (const outcome of [encodedOutcome.slice(0, -1), encodedWithSuggestions.slice(0, -2),
    encodedWithSuggestions.slice(0, encodedWithSuggestions.lastIndexOf('R001') + 2),
    `${encodedOutcome}}}`, `${encodedOutcome}{} `, `${encodedOutcome}其他文本}`, '{"kind":"fast"}}',
    '{"kind":"result_v2","decision":[]}}', '{"kind":"result_v2","decision":{},"other":{"items":[]}']) {
    const f = await fixture(t, { submissionGuard: true })
    const refused = await f.execute(submit, { run_id: caseRun, outcome })
    assert.equal(refused.error?.info?.code, 'THREAT_OUTCOME_FORMAT')
    assert.deepEqual(f.calls, [])
  }
})

test('编排输入拒绝后沿用原取证纠正一次，回执未知时停在原调用', async t => {
  const input = { run_id: caseRun, outcome: { kind: 'result_v2', decision: {} } }
  const invalid = { ...input, outcome: { kind: 'result_v2', decision: { secondary: null } } }
  const f = await fixture(t, { submissionGuard: true, mcpError: (raw, args) => {
    if (raw === submit && args.outcome.decision.secondary === null) {
      return '组合输入无效：/outcome/decision/secondary must be object；/outcome/kind must be equal to constant'
    }
  } })
  await f.prepareCase()
  const refused = await f.execute(submit, invalid, { sameTurn: true })
  assert.equal(refused.isError, true)
  assert.match(refused.content[0].text, /\/outcome\/decision\/secondary.*尚未启动提交编排.*纠正/u)
  assert.doesNotMatch(refused.content[0].text, /\/outcome\/kind/u)
  const receipt = f.agent.session.snapshotEvents().find(event => event.type === 'tool/result' && event.data.message.toolCallId === 'tool-fixture-1')?.data
  assert.equal(receipt?.error?.code, 'THREAT_SUBMIT_INPUT_INVALID')
  await f.completeReview(false)
  const corrected = await f.execute(submit, input, { sameTurn: true, callId: 'corrected' })
  assert.equal(corrected.isError, false)
  assert.equal((await f.execute(submit, input, { sameTurn: true, callId: 'duplicate' })).isError, true)
  assert.deepEqual(f.calls.map(call => call.raw), [submit, submit, artifact])
  assert.equal(f.presented.length, 1)
  const uncertain = await fixture(t, { submissionGuard: true, mcpError: () => '未收到 SOC 回执' })
  await uncertain.prepareCase()
  assert.equal((await uncertain.execute(submit, input, { sameTurn: true })).isError, true)
  assert.equal((await uncertain.execute(submit, input, { sameTurn: true, callId: 'uncertain-retry' })).isError, true)
  assert.deepEqual(uncertain.calls.map(call => call.raw), [submit])
})

test('只给无规则建议原因时，原生管线补齐空数组并保留原结论', async t => {
  const rootClaims = [{ claim: '证据仅支持扫描行为', refs: ['R001'], weight: 0.6 }]
  const decision = { verdict: '误报', claims: structuredClone(rootClaims) }
  const no_suggestion_reason = { kind: 'no_rule_issue', detail: '本次未发现规则问题。' }
  const f = await fixture(t, { submissionGuard: true })
  await f.prepareCase()
  const result = await f.execute(submit, { run_id: caseRun,
    outcome: { kind: 'result_v2', claims: rootClaims, decision, suggestions: { no_suggestion_reason } } }, { sameTurn: true })
  assert.equal(result.isError, false)
  assert.deepEqual(f.calls[0].args, { run_id: caseRun,
    outcome: { kind: 'result_v2', decision, suggestions: { no_suggestion_reason, items: [] } } })
})

test('顶层主张与结论不一致时保留输入并交由 Schema 拒绝', async t => {
  const f = await fixture(t, { submissionGuard: true,
    mcpError: () => '组合输入无效：/outcome must NOT have additional properties' })
  const outcome = { kind: 'result_v2', decision: { claims: [] },
    claims: [{ claim: '与原结论不一致', refs: ['R001'], weight: 0.6 }] }
  await f.prepareCase()
  const result = await f.execute(submit, { run_id: caseRun, outcome }, { sameTurn: true })
  assert.deepEqual(f.calls[0].args.outcome, outcome)
  assert.equal(result.error?.info?.code, 'THREAT_SUBMIT_INPUT_INVALID')
})

test('原生提交从同一次运行交付完整报告', async t => {
  const f = await fixture(t)
  const result = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } })
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /原件已核验/)
  const text = result.content[0].text
  assert.deepEqual(fieldsOf(text), expectedFields)
  assert.match(text, /研判结论：\*\* 真实告警.*回写：是否保存未知/u)
  assert.match(text, /推理摘要：\*\* 固定短摘要。/u)
  assert.match(text, /结论置信度：\*\* 0\.85/u)
  assert.match(text, /其他攻击发现：\*\* 另一项发现：有独立记录/u)
  assert.doesNotMatch(text, /研判摘要|废止的按钮|处置建议|固定资产|核对资产既有记录/u)
  assert.doesNotMatch(result.content[0].text, /运行 ID|run\\?-/u)
  assert.deepEqual(f.calls.map(call => call.raw), [submit, artifact])
  await assertPresented(f)
})

test('双事件逐案提交：首件缺一个外层括号，只各提交一次并交付各自的原报告', async t => {
  const secondIncident = 'INC-20261130-000002'
  const secondRun = 'run-0df2a6d3-7f76-4aec-9c41-e8df45c6bb00'
  const secondSubmit = 'run-30303030-3030-4030-8030-303030303030'
  const secondHtml = '<!doctype html><html><body>第二件维护记录的固定原件</body></html>'
  const secondReport = { ...descriptor, id: `report-${secondRun}`, filename: `${secondIncident}-${secondRun}.html`,
    bytes: Buffer.byteLength(secondHtml), sha256: createHash('sha256').update(secondHtml).digest('hex') }
  const secondRow = { ...row, incident_id: secondIncident, run_id: secondRun, judgement_id: 'judgement-second', report: secondReport,
    delivery: { ...row.delivery, summary: { ...row.delivery.summary, unified_event_id: secondIncident, run_id: secondRun } } }
  const f = await fixture(t, { submissionGuard: true, preparationRuns: [[secondIncident, secondRun]],
    submission: args => args.run_id === caseRun ? { ...analysis, prepare_run_id: caseRun }
      : { ...analysis, run_id: secondSubmit, prepare_run_id: secondRun, results: [secondRow] },
    body: args => args.artifactId === descriptor.id ? { filename: descriptor.filename, contentType: type, body: html }
      : { filename: secondReport.filename, contentType: type, body: secondHtml },
  })
  const malformed = `${encodedWithSuggestions.slice(0, -1)} \n`
  await f.prepareCase()
  const first = await f.execute(submit, { run_id: caseRun, outcome: malformed }, { sameTurn: true })
  await f.prepareCase(secondIncident, true)
  const second = await f.execute(submit, { run_id: secondRun, outcome: completeOutcome }, { sameTurn: true, callId: 'second' })
  for (const [result, id] of [[first, incident], [second, secondIncident]]) {
    assert.equal(result.isError, false)
    assert.deepEqual(fieldsOf(result.content[0].text), expectedFields)
    assert.ok(result.content[0].text.includes(`**事件 ID：** ${id}`))
  }
  assert.deepEqual(f.calls.map(({ raw, args }) => [raw, args]), [
    [submit, { run_id: caseRun, outcome: outcomeWithSuggestions }],
    [artifact, { run_id: platformRun, artifactId: descriptor.id }],
    [submit, { run_id: secondRun, outcome: completeOutcome }],
    [artifact, { run_id: secondSubmit, artifactId: secondReport.id }],
  ])
  assert.deepEqual(f.presented.map(v => [v.callId, v.files[0].threatReport.name]), [
    ['tool-fixture-1', submittedFilename], ['second', `${secondIncident}-${secondRow.judgement_id}.html`],
  ])
  assert.deepEqual(await readFile(f.presented[0].files[0].path), bodyBytes)
  assert.deepEqual(await readFile(f.presented[1].files[0].path), Buffer.from(secondHtml))
  const firstCall = f.agent.session.snapshotEvents().find(event => event.type === 'tool/call' && event.data.name === named(submit))
  assert.equal(JSON.parse(firstCall.data.arguments).outcome, malformed)
})

test('同轮不同事件分别保留结果，校验失败不展示草稿且无报告时不发附件', async t => {
  const other = 'INC-20261130-000002'
  const otherRun = 'run-0df2a6d3-7f76-4aec-9c41-e8df45c6bb00'
  const { report: _originalReport, ...withoutReport } = row
  const uncertain = { ...withoutReport, incident_id: other, run_id: otherRun, validation: { status: 'failed' },
    delivery: { ...row.delivery, summary: { ...row.delivery.summary, unified_event_id: other, run_id: otherRun } } }
  const f = await fixture(t, { submission: args => args.run_id === caseRun ? { ...analysis, prepare_run_id: caseRun }
    : { ...analysis, status: 'partial', prepare_run_id: otherRun, results: [uncertain] } })
  const first = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'result_v2' } })
  const second = await f.execute(submit, { run_id: otherRun, outcome: { kind: 'result_v2' } }, { sameTurn: true, callId: 'second' })
  assert.match(first.content[0].text, new RegExp(incident))
  const text = second.content[0].text
  assert.match(text, new RegExp(other))
  assert.deepEqual(fieldsOf(text), expectedFields)
  assert.match(text, /未通过校验，需人工复核/u)
  assert.match(text, /报告下载地址：\*\* .+未提供附件/u)
  assert.doesNotMatch(text, /真实告警|固定短摘要|0\.85|另一项发现/u)
  assert.equal(f.presented.length, 1)
  assert.equal(f.presented[0].callId, 'tool-fixture-1')
})

test('已评估的零置信度和无其他发现不当作缺项；摘要不输出详细表格', async t => {
  const bounded = '摘要字'.repeat(120)
  const complete = { ...row, delivery: { ...row.delivery, summary: { ...row.delivery.summary,
    confidence_score: 0, secondary_findings: null, reasoning_summary: bounded } } }
  const f = await fixture(t, { submission: { ...analysis, prepare_run_id: caseRun, results: [complete] } })
  const { content: [{ text }] } = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'result_v2' } })
  assert.match(text, /结论置信度：\*\* 0\n/u)
  assert.match(text, /其他攻击发现：\*\* 无/u)
  assert.match(text, /推理摘要：\*\* .{239}…\n/u)
  assert.ok(!text.includes(bounded))
})

test('研判助手消息屏蔽跨分片的内部运行编号，保留后续工具参数和业务编号', async t => {
  const f = await fixture(t)
  await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } })
  const text = `本次 ${incident}，取证 run_id 待复用，提交运行 ${platformRun}，运行 ID：${escapedCaseRun}。`
  const tool = { type: 'tool-call-delta', index: 1, argumentsDelta: JSON.stringify({ run_id: caseRun }) }
  const chunks = [
    { type: 'block-start', index: 0, blockType: 'text' },
    ...[...text].map(part => ({ type: 'text-delta', index: 0, text: part })),
    { type: 'block-end', index: 0, block: { type: 'text', text } },
    tool,
    { type: 'finish', reason: { kind: 'tool-calls' } },
  ]
  const result = await f.stream(chunks)
  const visible = result.filter(c => c.type === 'text-delta').map(c => c.text).join('')
  const expected = `本次 ${incident}，取证 回执 待复用，提交回执 （内部编号已省略），回执：（内部编号已省略）。`
  assert.equal(visible, expected)
  assert.equal(result.find(c => c.type === 'block-end').block.text, visible)
  assert.equal(result.find(c => c.type === 'tool-call-delta'), tool)
  assert.deepEqual(await f.stream(chunks, { turn: 2 }), chunks)
  assert.deepEqual(await f.stream(chunks, { purpose: 'auxiliary' }), chunks)
  const beforeTool = await f.stream(chunks, { turn: 2, userText: `请续办威胁事件 ${incident}` })
  assert.equal(beforeTool.filter(c => c.type === 'text-delta').map(c => c.text).join(''), expected)
  assert.deepEqual(await f.stream(chunks, { turn: 3, userText: '请下载上次巡检报告' }), chunks)
})

test('定时研判仅从守卫已核验的本轮提交交付原报告', async t => {
  const input = { run_id: caseRun, outcome: { kind: 'fast' } }
  const scheduled = { source: 'schedule' }
  const fast = { ...row, validation: { status: 'not_applicable_fast_classification' },
    delivery: { ...row.delivery, summary: { ...row.delivery.summary, is_fast: true, matches: [{ source: 'alert_whitelist' }] } } }
  const f = await fixture(t, { submissionGuard: true, admitSchedule: true,
    submission: { ...analysis, prepare_run_id: caseRun, results: [fast] } })
  const result = await f.execute(submit, input, scheduled)
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /原件已核验/u)
  assert.deepEqual(fieldsOf(result.content[0].text), expectedFields)
  assert.match(result.content[0].text, /名单快判[\s\S]*告警白名单[\s\S]*未进行完整行为研判/u)
  assert.match(result.content[0].text, /结论置信度：\*\* 不适用[\s\S]*其他攻击发现：\*\* 未评估/u)
  assert.deepEqual(f.calls.map(call => call.raw), [submit, artifact])
  await assertPresented(f)

  const unverified = await fixture(t, { admitSchedule: true })
  const rejected = await unverified.execute(submit, input, scheduled)
  assert.match(rejected.content[0].text, /报告状态未知/u)
  assert.deepEqual(unverified.calls.map(call => call.raw), [submit])
  assert.deepEqual(unverified.presented, [])
})

test('会话文件下载仅发送本会话记录的原始附件', async t => {
  const f = await fixture(t)
  const result = await f.execute(history, { incident_id: incident, judgement_id: historical.judgement_id })
  assert.equal(result.isError, false)
  const target = structuredClone(f.agent.session.snapshotEvents().find(event => event.type === 'deliverables/presented'))
  assert.ok(target)
  const path = `/var/lib/dsh/attachments/v1/files/${sha256.slice(0, 2)}/${sha256}/${historicalFilename}`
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
  assert.ok(saved.headers['content-disposition'].includes(historicalFilename))
  assert.deepEqual(saved.bytes, bodyBytes)
  const preview = await request({ path, view: 'preview' })
  assert.equal(preview.code, 200)
  assert.match(preview.headers['content-disposition'], /^inline; /)
  assert.ok(preview.headers['content-disposition'].includes(historicalFilename))
  assert.match(preview.headers['content-security-policy'], /^sandbox; /)
  assert.deepEqual(preview.bytes, bodyBytes)
  assert.equal((await request({ path, view: 'preview' }, 'session-other')).code, 404)
  assert.equal((await request({ path: '/var/lib/dsh/credentials.json' })).code, 404)
  const missing = await request({ seq: target.seq, index: 1 })
  assert.equal(missing.code, 404)
  assert.equal(missing.bytes, undefined)
})

test('原生工具管线：历史报告按研判记录命名，保留原 HTML、BOM 和 CRLF', async t => {
  const f = await fixture(t)
  const result = await f.execute(history, { ...args, judgement_id: historical.judgement_id })
  assert.equal(result.isError, false)
  assert.match(result.content[0].text, /历史威胁报告/)
  assertNoHtml(result)
  assert.deepEqual(f.calls.map(call => [call.raw, call.args]), [[history, { ...args, judgement_id: historical.judgement_id }],
    [artifact, { run_id: platformRun, artifactId: 'report' }]])
  await assertPresented(f, historicalFilename)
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
  await assertPresented(f, historicalFilename, bytes)
})

test('原生工具管线：取消、错会话来源，不保留交付记录', async t => {
  const f = await fixture(t, { abortArtifact: true })
  const result = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } })
  assert.equal(result.isError, true)
  assertNoHtml(result)
  assert.deepEqual(f.presented, [])
})

test('原生权限：直接调用制品受拒，不阻断其他来源的同名工具', async t => {
  const f = await fixture(t)
  const result = await f.execute(artifact, { run_id: platformRun, artifactId: descriptor.id })
  assert.equal(result.isError, true)
  assert.match(result.content[0].text, /请按事件和研判记录查看报告/)
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.presented, [])
})

test('只按真实注册来源：拼写相符的未绑定别名不触发回查', async t => {
  const f = await fixture(t)
  await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } }, { name: `mcp__${group}__${submit}` })
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.presented, [])
})

test('根会话限制：没有本轮真实调用锚点，不读取制品', async t => {
  const f = await fixture(t)
  const result = await f.execute(submit, { run_id: caseRun, outcome: { kind: 'fast' } }, { noSource: true })
  assert.match(result.content[0].text, /报告状态未知/)
  assert.deepEqual(f.calls.map(call => call.raw), [submit])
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
