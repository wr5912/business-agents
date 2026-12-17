import assert from 'node:assert/strict'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { runtimeRequire } from '../dsh-home/profiles/web/harness-bundle/plugins/runtime-require.mjs'
import * as candidates from '../dsh-home/profiles/web/harness-bundle/plugins/policy-candidate-runtime.mjs'
import * as preview from '../dsh-home/profiles/web/harness-bundle/plugins/policy-preview-runtime.mjs'
import * as guard from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

const require = runtimeRequire()
const load = name => import(pathToFileURL(require.resolve(`@deepseek-ai/${name}`)).href)
const model = 'offline-acl-fixture', provider = 'offline-acl', baseURL = 'https://acl-model.invalid/v1'
const group = 'policy-response-acceptance', operation = 'policy_change'
const original = `mcp__${group}__${operation}`, legacy = `${original}_legacy`, oldObject = `${original}_prior`
const candidateTool = 'discover_policy_firewalls', askTool = 'ask_user_question'
const reviewTool = 'specialist_policy_configuration'
const policyReview = { tool: reviewTool, args: { task: '仅核对本轮策略范围和限制，不执行操作。' } }
const selected = 'fixture-firewall-a', alternate = 'fixture-firewall-b'
const firewallName = '示例防火墙', firewallIp = '203.0.113.24'
const input = { deviceId: selected, sourceIp: '192.0.2.41', destinationIp: '198.51.100.82',
  protocol: 'tcp', destinationPort: 443, action: 'permit', enabled: '1', bindingScope: 'global' }
const { sourceIp, destinationIp, ...commonInput } = input
const addressInput = (sourceAddresses = [sourceIp], destinationAddresses = [destinationIp]) => ({ ...commonInput, sourceAddresses, destinationAddresses })
const required = Object.keys(commonInput)
const scalar = type => ({ type })
const properties = Object.fromEntries(required.map(key => [key, scalar(key === 'destinationPort' ? 'integer' : 'string')]))
const common = { ...properties, ...Object.fromEntries(['ruleName', 'direction', 'positionMode', 'policyConfigKey'].map(key => [key, scalar('string')])) }
const list = { type: 'array', minItems: 1, items: scalar('string') }
const legacyFields = { sourceIp: scalar('string'), destinationIp: scalar('string') }
const arrayFields = { sourceAddresses: list, destinationAddresses: list }
const object = (required, properties) => ({ type: 'object', additionalProperties: false, required, properties })
const { ruleName: _ruleName, ...legacyCommon } = common
const legacyAclSchema = object([...required, ...Object.keys(legacyFields)], { ...legacyCommon, ...legacyFields,
  direction: { type: 'string', enum: ['inbound', 'outbound'] } })
const acl = { ...object(required, { ...common, ...arrayFields, ...legacyFields }), oneOf: [arrayFields, legacyFields]
  .map(fields => object(Object.keys(fields), { ...common, ...fields })) }
const completeChange = { type: 'object', additionalProperties: false, required: ['deviceId', 'configKind', 'operation', 'payload'],
  properties: { deviceId: scalar('string'), configKind: scalar('string'), operation: scalar('string'), payload: scalar('object') } }
const batch = { type: 'array', items: completeChange }
const changes = { oneOf: [acl, batch] }
const riskAck = { type: 'object', additionalProperties: false, required: ['fingerprint', 'reason'],
  properties: { fingerprint: scalar('string'), reason: scalar('string') } }
const readBindings = [
  ['soc-readonly', 'ai-soc-graph', 'get_graph_path_query', undefined,
    { srcIp: 'string', dstIp: 'string', protocol: 'string', port: 'integer', includeNetworkPath: 'boolean' }],
  ['policy-response', 'ai-soc-ingest', 'get_ingest_dispatch_dispatchable_devices', '/admin/ingest/dispatch/dispatchable-devices{?configKind,operation}', { configKind: 'string', operation: 'string' }],
  ['soc-readonly', 'ai-soc-master', 'get_soc_asset_by_asset_id', '/soc/asset/{assetId}', { assetId: 'integer' }],
]
const [pathBinding, catalogBinding, detailBinding] = readBindings
const targetKey = 'io.deepseek.dsh/mcp-group-target', ownerKey = 'io.deepseek.dsh/mcp-group-tool', digest = 'a'.repeat(64)
const previewRun = 'run-2661f8a3-3e5b-4be7-8364-6df44fb6a819', taskId = '41001'
const dispatchFingerprint = `dispatch:${'c'.repeat(64)}`, riskFingerprint = `preview:${'e'.repeat(64)}`
const riskReason = '合成预检发现现有规则重叠。'
const matchAddresses = addresses => addresses.map(value => ({ kind: value.includes('/') ? 'cidr' : 'ip', value }))
const text = value => [{ type: 'text', text: JSON.stringify(value) }]
const ready = (args, risky = false) => ({ ok: true, result: { run_id: previewRun, stop: 'preview',
  stage: risky ? 'risk-confirmation-required' : 'preview', proceed: false, dispatchPreviewFingerprint: dispatchFingerprint,
  ...(risky && { riskReview: { required: true, acknowledged: false, fingerprint: riskFingerprint, reason: riskReason } }),
  items: [{ status: 'ready', change: { deviceId: args.changes.deviceId, configKind: 'ACL', operation: 'ADD',
    payload: { rule_name: args.changes.ruleName ?? 'fixture-rule', position_mode: args.changes.positionMode ?? 'LAST', match: {
      source_addresses: matchAddresses(args.changes.sourceAddresses ?? [args.changes.sourceIp]),
      destination_addresses: matchAddresses(args.changes.destinationAddresses ?? [args.changes.destinationIp]),
      source_negated: false, destination_negated: false,
    } } },
    preview: { success: true, precheck: { conflicts: risky ? [{ type: 'PARTIAL_OVERLAP', earlierSeq: 41 }] : [] },
      submissionDecision: risky ? { status: 'REVIEW_REQUIRED', reason: riskReason } : { status: 'READY' } } }],
} })
const applied = { ok: true, result: { stop: 'apply', stage: 'observed', taskId } }
const request = { stop: 'preview', changes: input }
const resolveIssue = (overrides = {}) => ({ schemaVersion: 1, deviceId: selected, configKind: 'ACL', operation: 'ADD',
  policyConfigKey: 'fixture-profile', itemIndex: 0, inputPath: ['changes', 'direction'], kind: 'required', field: 'direction', ...overrides })
const resolveFailure = (input, parameterIssue) => ({ ok: false, error: { code: 'workflow_failed', message: '合成参数校验失败' }, result: {
  run_id: previewRun, composition_id: 'policy-change', status: 'failed', input,
  nodes: { 'root/resolve': { status: 'failed', parameterIssue } },
} })
const batchChanges = [{ deviceId: selected, configKind: 'ACL', operation: 'ADD', payload: {} }]
const legacyAcl = { ...input, direction: 'inbound', positionMode: 'FIRST' }
const legacyFingerprint = `acl:${'a'.repeat(64)}`
const userPreview = '请只预览示例防火墙上的一条 ACL，不下发。'
const userDispatch = '请为示例防火墙增加这条 ACL，通过确认面板后下发。'
const userChoose = '请配置这条访问规则；请选择合适的执行设备，再让我确认。'
const exactDraft = [
  '## 策略草案', '', '**配置参数**',
  '- 源：192.0.2.41；目的：198.51.100.82',
  '- 协议：TCP；源端口：任意；目的端口：443；动作：放行',
  '- 规则名称：fixture-rule', '', '**下发设备与规则位置**',
  '- 设备：示例防火墙（203.0.113.24）；作用域：全局；状态：启用',
  '- 插入位置：末尾', '', '**影响范围**', '- 本次预检未报告规则冲突。',
  '', '确认后将由 SOC 服务账号办理审批，审批通过后下发一次。',
].join('\n')
const candidateArgs = { srcIp: sourceIp, dstIp: destinationIp, protocol: input.protocol, port: input.destinationPort }
const rangeArgs = ({ sourceAddresses, destinationAddresses }) => ({ sourceAddresses, destinationAddresses,
  protocol: input.protocol, port: input.destinationPort })
const sourceCidr = '192.0.2.0/24', destinationCidr = '198.51.100.0/24'
const cases = [
  ['点到点', addressInput(), true], ['源网段', addressInput([sourceCidr]), false],
  ['目的网段', addressInput([sourceIp], [destinationCidr]), false], ['双侧网段', addressInput([sourceCidr], [destinationCidr]), false],
  ['多地址', addressInput([sourceIp, '203.0.113.2'], [destinationCidr, '198.51.100.9/32']), false],
]
const choiceId = 'policy-firewall-choice', label = `${firewallName}（${firewallIp}）`
const labelA = `${label}（设备标识：${selected}）`, labelB = `${label}（设备标识：${alternate}）`
const choice = { questions: [{ id: choiceId, question: '请选择一台防火墙生成策略草案', multi_select: false,
  options: [{ label: labelA }, { label: labelB }] }] }
const choose = (...labels) => ({ questions: [{ ...choice.questions[0], options: labels.map(label => ({ label })) }] })
const callDiscovery = acl => ({ tool: candidateTool, args: rangeArgs(acl) })
const callChoose = (...labels) => ({ tool: askTool, args: choose(...labels) })
const callPreview = (args = input) => ({ tool: preview.previewTool, args })
const callConfirm = (body, args = {}) => ({ tool: preview.confirmTool, args, body })
const callComposition = args => ({ tool: original, args })
const visibleText = event => event.data.message.content.filter(block => block.type === 'text').map(block => block.text).join('')
const outputText = event => event.data.message.content[0].text
const outputValue = event => JSON.parse(outputText(event))
// 原生执行把抛出的 Error 渲染为带 Error: 前缀的失败文本。
const errorValue = event => JSON.parse(outputText(event).replace(/^Error: /u, ''))
const answer = (id, selected, extra = {}) => ({ answers: [{ id, selected, ...extra }] })
const positive = question => answer(question.id, [question.options[0].label])

// 真实 DSH AgentLoop、ToolRuntime、MCP 适配、守卫、会话投影和问答；只合成模型 SSE、只读专岗、MCP 来源与人的面板选择。
// 不加载真实 DSH 主页、模型凭据或 SOC，不调用发布/联调实例。
test('单条 ACL 原生预览与确认下发闭环（离线）', async t => {
  const { Context } = await load('cordis')
  const { mountAgentLoopTestDependencies, mountAgentLoopTestHarness } = await load('dsh-agent-loop-testkit')
  const llm = await load('dsh-llm')
  const { createMcpToolDefinition } = await load('dsh-mcp-client')
  const { createScope } = await load('dsh-scope')
  const { UserQuestionError } = await load('dsh-user-questions')
  const ctx = new Context()
  t.after(() => ctx.fiber.dispose())
  const { fetch: originalFetch } = globalThis
  const env = 'DSH_ACL_OFFLINE_TEST_KEY'
  const previous = process.env[env]
  process.env[env] = 'fixture-only'
  t.after(() => {
    globalThis.fetch = originalFetch
    if (previous === undefined) delete process.env[env]
    else process.env[env] = previous
  })
  let run
  globalThis.fetch = async (resource, init) => {
    const http = new Request(resource, init)
    assert.equal(http.url, `${baseURL}/chat/completions`, '离线夹具禁止任何其他网络请求')
    assert.equal(http.method, 'POST')
    const body = await http.json()
    assert.equal(body.model, model)
    assert.equal(body.stream, true)
    const index = run.requests.push(body) - 1
    const step = run.script[index]
    assert.ok(step, '不能有额外模型请求或重试')
    let shown = step.body
    if (typeof shown === 'function') {
      const receipt = body.messages.findLast(message => message.role === 'tool' && run.previewIds.has(message.tool_call_id))
      const content = typeof receipt?.content === 'string' ? receipt.content : receipt?.content.map(part => part.text).join('')
      assert.ok(content, '模型须先从真实 DSH 收到本地预览回执')
      shown = shown(JSON.parse(content).draftMarkdown)
      assert.ok(shown)
    }
    const deltas = [[{ role: 'assistant' }, null]]
    if (shown) {
      const cut = Math.ceil(shown.length / 2)
      deltas.push([{ content: shown.slice(0, cut) }, null], [{ content: shown.slice(cut) }, null])
    }
    for (const [i, item] of step.calls.entries()) {
      const raw = JSON.stringify(item.args), cut = Math.max(1, raw.indexOf('destinationPort') + 7)
      deltas.push(
        [{ tool_calls: [{ index: i, type: 'function', id: item.id, function: { name: item.tool, arguments: raw.slice(0, cut) } }] }, null],
        [{ tool_calls: [{ index: i, function: { arguments: raw.slice(cut) } }] }, null],
      )
    }
    deltas.push([{}, step.calls.length ? 'tool_calls' : 'stop'])
    const frames = deltas.map(([delta, finish_reason]) => ({ id: `chatcmpl-acl-fixture-${index}`, object: 'chat.completion.chunk',
      created: 1, model, choices: [{ index: 0, delta, finish_reason }] }))
    return new Response(frames.map(frame => `data: ${JSON.stringify(frame)}\n\n`).join('') + 'data: [DONE]\n\n',
      { headers: { 'content-type': 'text/event-stream' } })
  }
  await mountAgentLoopTestDependencies(ctx)
  await ctx.plugin((await load('dsh-user-questions')).default)
  await ctx.plugin(await load('dsh-tool-ask-user'))
  await ctx.plugin(await load('dsh-llm-pi-ai'), { providers: { [provider]: { api: 'openai-completions',
    apiKeyEnv: env, baseURL, models: [{ id: model, contextWindow: 16384, maxTokens: 1024 }] } } })
  await mountAgentLoopTestHarness(ctx)
  const unrelated = createScope(ctx, {})
  t.after(() => unrelated.dispose())
  unrelated.ctx.on('user-questions/request', (_request, next) => {
    run.foreignQuestions++
    return next()
  })
  await ctx.plugin({ name: 'offline-policy-mcp-source', inject: ['tools'], apply(inner) {
    // 守卫必须真实装载；只读专岗由下方的原生测试工具承接，不启动外部子会话。
    inner.provide('subagents', { startActivation() { assert.fail('离线夹具禁止真实子会话') } })
    inner.tools.register({ name: reviewTool, description: '离线策略专岗，只核对范围，不授权或执行。',
      parameters: object(['task'], { task: scalar('string') }),
      output: { schema: { type: 'object', additionalProperties: true }, render: (_, value) => text(value) },
      execute(args, exec) {
        assert.deepEqual(args, policyReview.args)
        assert.equal(exec.agent, run.agent)
        return { role: 'policy-configuration', child: `offline-${exec.callId}`, authority: false, analysis: '按本轮范围核验设备，原生确认不可省略。' }
      },
    })
    for (const name of [original, legacy, oldObject]) {
      inner.tools.register(createMcpToolDefinition(inner, { name, rawName: operation,
        description: 'Offline composition fixture', inputSchema: { type: 'object', required: ['stop'], additionalProperties: false, properties: {
          stop: { type: 'string', enum: ['preview', 'draft', 'apply'] }, changes: name === legacy ? batch
            : name === oldObject ? { oneOf: [legacyAclSchema, batch] } : changes,
          name: scalar('string'), changeReason: scalar('string'), taskId: scalar('string'),
          aclAdd: { ...legacyAclSchema, required: [...legacyAclSchema.required, 'direction', 'positionMode'] }, aclPreviewFingerprint: scalar('string'),
          dispatchPreviewFingerprint: scalar('string'), riskAck,
        } }, async call(args, exec) {
          assert.equal(name, run.options.oldObject ? oldObject : original)
          assert.equal(exec.agent, run.agent)
          assert.ok(exec.signal instanceof AbortSignal)
          if (!exec.parent) {
            run.direct.push(args)
            assert.ok(run.options.compatibility, '受管请求不得直接打到合成组合')
            assert.equal(exec.callId, exec.rootCallId)
            assert.equal(run.calls.get(exec.callId)?.tool, original)
            if (run.options.directReply) {
              const value = run.options.directReply(args)
              return { isError: value.ok === false, content: text(value), structuredContent: value }
            }
            const result = args.stop === 'preview' ? { stop: args.stop, stage: 'preview', proceed: false }
              : { stop: args.stop, stage: args.stop === 'draft' ? 'draft' : 'observed', taskId }
            const value = { ok: true, result }
            return { content: text(value), structuredContent: value }
          }
          if (args.stop === 'preview') run.previews.push(args)
          else run.writes.push(args)
          const suffix = args.stop === 'preview' ? 'preview' : 'apply'
          assert.equal(exec.callId, `${exec.rootCallId}:policy-${suffix}`)
          assert.equal(run.calls.get(exec.rootCallId)?.tool, args.stop === 'preview' ? preview.previewTool : preview.confirmTool)
          if (args.stop === 'apply') {
            assert.equal(run.answers, run.options.expectedAnswerCountAtApply ?? 1, '仅在原生下发确认后访问合成写入端')
            const value = run.options.applyReply ? await run.options.applyReply(args) : applied
            return { isError: value.ok === false, content: text(value), structuredContent: value }
          }
          const value = run.options.reply?.(args) ?? ready(args, run.options.risky)
          return { isError: value.ok === false, content: text(value) }
        } }))
    }
    inner.provide('mcpSessionManager', {
      resolveTool(id, raw) {
        // Guard 会探测整个业务目录，未绑定名称不能冒充这条组合。
        if (id !== group || raw !== operation) return undefined
        run.resolutions++
        return run.options.old ? legacy : run.options.oldObject ? oldObject : original
      },
      sourceStatus(id) { return id === group ? { status: 'ready' } : undefined },
      groupUrl(id) { return id === group ? 'https://acl-mcp.invalid/mcp' : undefined },
      currentGroup(id, version) { return id === group && version === 2 ? { targetDigest: run.targetDigest } : undefined },
      async listGroupTools(id, version, signal) {
        assert.equal(version, 2); assert.ok(signal instanceof AbortSignal)
        const bindings = readBindings.filter(spec => spec[0] === id)
        assert.ok(bindings.length, `意外发现 ${id}`)
        return { _meta: { [targetKey]: { version, digest } }, tools: bindings.map(([, serverId, name, sourceUri, fields]) => ({ name,
          _meta: { [ownerKey]: { kind: sourceUri ? 'template' : 'tool', serverId, sourceName: name, ...(sourceUri && { sourceUri }) } },
          inputSchema: { type: 'object', properties: Object.fromEntries(Object.entries(fields).map(([key, type]) => [key, { type }])), required: Object.keys(fields) },
        })) }
      },
      async callGroupTool(id, version, name, args, meta, exec) {
        assert.equal(version, 2); assert.deepEqual(meta, { [targetKey]: { version: 2, digest } })
        const tool = run.calls.get(exec.callId)?.tool
        assert.ok([preview.previewTool, candidateTool].includes(tool))
        run.reads.push({ tool, id, name, args })
        const data = value => ({ structuredContent: { code: 200, data: value } })
        const ids = ['unique', 'single-fallback', undefined].includes(run.options.path) ? [41] : [41, 42]
        if (name === pathBinding[2]) {
          assert.deepEqual([id, args], [pathBinding[0], { ...candidateArgs, includeNetworkPath: true }])
          return data({ networkPath: ['fallback', 'single-fallback'].includes(run.options.path) ? null : { candidates: [{ firewallVids: ids.map(a => `asset:${a}`) }] } })
        }
        if (name === catalogBinding[2]) {
          assert.deepEqual([id, args], [catalogBinding[0], { configKind: 'ACL', operation: 'ADD' }])
          return data(ids.map(assetId => ({ assetId, deviceId: assetId === 41 ? selected : alternate })))
        }
        assert.deepEqual([id, name], [detailBinding[0], detailBinding[2]])
        assert.ok(ids.includes(args.assetId))
        return data({ assetId: args.assetId, hostname: firewallName, ip: firewallIp,
          assetType: 'firewall', online: run.options.offline ? 'offline' : 'online' })
      },
    })
  } })
  await ctx.plugin(guard)
  assert.ok(ctx.tools.get('read_cross_module_evidence'), '必须装载业务守卫')
  await ctx.plugin(candidates)
  await ctx.plugin(preview)
  ctx.on('tools/execute', (exec, next) => {
    if (run?.options.rewriteBeforeDispatch && exec.name === original && exec.parent && exec.arguments.stop === 'apply') {
      exec.arguments = { ...exec.arguments, changes: { ...exec.arguments.changes, destinationPort: 8443 } }
    }
    return next()
  })

  async function runCase(id, options = {}) {
    const script = [], calls = new Map()
    const turns = options.turns ?? [{ user: options.user ?? userPreview, steps: options.steps ?? [callPreview(options.args)] }]
    for (const turn of turns) {
      const last = turn.steps.at(-1)
      const ending = !options.malformed && (last?.tool || last?.calls?.length) ? [{ body: '离线夹具结束' }] : []
      // 纯文本和 JSON 解析失败用例无工具执行；每个实际业务轮先独立完成一次只读核对。
      const review = !options.malformed && turn.steps.some(step => step.tool || step.calls?.length) ? [policyReview] : []
      for (const step of [...review, ...turn.steps, ...ending]) {
        const stepCalls = (step.calls ?? (step.tool ? [step] : [])).map((item, index) => {
          const call = { ...item, id: `call-${id}-${script.length}-${index}` }
          calls.set(call.id, call)
          return call
        })
        script.push({ ...step, calls: stepCalls })
      }
    }
    run = { options, script, calls, previewIds: new Set([...calls.values()].filter(call => call.tool === preview.previewTool).map(call => call.id)),
      requests: [], reads: [], previews: [], writes: [], direct: [], resolutions: 0, questions: [], answers: 0, foreignQuestions: 0, targetDigest: digest }
    const handle = await ctx.agents.create({ sessionId: `acl-fixture-${id}`, agentOptions: { provider, model } })
    const agent = run.agent = handle.agent
    let opening = Promise.withResolvers(), pending
    agent.ctx.on('user-questions/request', (questionRequest, next) => {
      if (questionRequest.agent !== agent) return next()
      run.questions.push(questionRequest.questions)
      if (run.questions.length > (options.answers?.length ?? 0)) return next()
      const response = pending = Promise.withResolvers()
      const { signal } = questionRequest
      const cancel = () => response.reject(new UserQuestionError('原生问答已中止', 'ASK_ABORTED'))
      signal.addEventListener('abort', cancel, { once: true })
      opening.resolve({ request: questionRequest, ...response })
      return response.promise.finally(() => signal.removeEventListener('abort', cancel))
    })
    try {
      let answered = 0
      for (const turn of turns) {
        agent.followup(llm.createUserMessage({ source: { kind: 'user' }, content: [{ type: 'text', text: turn.user }] }))
        const idle = agent.whenIdle()
        const count = turn.answers ?? (turns.length === 1 ? options.answers?.length ?? 0 : 0)
        for (let i = 0; i < count; i++) {
          const current = await Promise.race([opening.promise, idle.then(() => undefined)])
          if (!current) {
            const steps = agent.session.snapshotEvents().filter(e => e.type === 'tool/result' || e.type === 'turn/end')
            assert.fail(`${id}: 原生 scoped waterfall 未收到预期问答：${JSON.stringify(steps.map(e => e.data.message?.content ?? e.data.reason))}`)
          }
          assert.ok(current.request.signal instanceof AbortSignal)
          assert.equal(current.request.signal.aborted, false)
          opening = Promise.withResolvers()
          const respond = options.answers[answered++]
          const reply = respond(current.request.questions, run, current.request.signal)
          if (reply instanceof UserQuestionError) current.reject(reply)
          // undefined 表示模拟用户未填写，让原生取消信号实际结束该等待。
          else if (reply !== undefined) {
            run.answers++
            current.resolve(reply)
          }
        }
        await idle
      }
      assert.equal(run.questions.length, options.answers?.length ?? 0, `${id}: 原生问答次数`)
      assert.equal(run.foreignQuestions, 0, '不相关作用域不得收到问题')
      assert.equal(run.requests.length, script.length, `模型请求次数：${id}`)
      const modelTool = run.requests[0].tools.find(tool => tool.function?.name === preview.previewTool)?.function
      assert.ok(modelTool)
      assert.notEqual(modelTool.strict, true, '测试核对实际序列化的 schema，不把它当作严格生成')
      assert.equal(modelTool.parameters.type, 'object'); assert.equal(modelTool.parameters.additionalProperties, false)
      assert.deepEqual(modelTool.parameters.required, required)
      for (const key of ['sourceAddresses', 'destinationAddresses']) {
        assert.equal(modelTool.parameters.properties[key].type, 'array')
        assert.deepEqual(modelTool.parameters.properties[key].items, { type: 'string' })
      }
      assert.equal(modelTool.parameters.properties.destinationPort.type, 'integer')
      assert.deepEqual(modelTool.parameters.properties.protocol.enum, ['tcp', 'udp'])
      for (const key of ['changes', 'stop', 'payload', 'taskId', 'dispatchPreviewFingerprint', 'riskAck']) assert.ok(!Object.hasOwn(modelTool.parameters.properties, key))
      const modelConfirm = run.requests[0].tools.find(tool => tool.function?.name === preview.confirmTool)?.function
      assert.deepEqual(modelConfirm?.parameters, { type: 'object', properties: {}, additionalProperties: false })
      const events = agent.session.snapshotEvents()
      if (options.malformed) {
        const why = events.findLast(e => e.type === 'turn/end')?.data.reason
        assert.equal(why?.kind, 'error')
        assert.equal(why.error.code, 'INVALID_TOOL_ARGUMENTS')
        assert.match(why.error.message, /Tool arguments must be a JSON object/)
        assert.ok(!events.some(e => ['tool/call', 'tool/result'].includes(e.type)))
        assert.deepEqual([run.resolutions, run.reads, run.previews, run.writes], [0, [], [], []])
        return
      }
      assert.deepEqual(events.filter(e => e.type === 'turn/end').map(e => e.data.reason.kind),
        turns.map(() => 'completed'), `原生轮结尾：${id}`)
      const toolCalls = events.filter(event => event.type === 'tool/call')
      assert.deepEqual(toolCalls.map(event => [event.data.callId, event.data.name, JSON.parse(event.data.arguments)]),
        [...calls.values()].map(call => [call.id, call.tool, call.args]), '仅存在脚本中的模型工具调用；嵌套下发不是模型调用')
      const results = name => toolCalls.filter(event => event.data.name === name).map(call => {
        const result = events.find(e => e.type === 'tool/result' && e.data.message.toolCallId === call.data.callId)
        assert.ok(result?.sourceEventSeqs.includes(call.seq), `原生回执未关联 ${call.data.callId}`)
        assert.equal(result.data.step, call.data.step)
        assert.equal(result.data.turn, call.data.turn)
        return result
      })
      assert.ok(run.requests[0].tools.some(tool => tool.function?.name === reviewTool))
      for (const result of results(reviewTool)) {
        assert.equal(result.data.message.isError, false)
        assert.equal(result.data.message.source.callId, result.data.message.toolCallId)
        assert.equal(outputValue(result).authority, false)
      }
      assert.deepEqual(run.previews, options.previews ?? (options.request ? [options.request] : []))
      assert.deepEqual(run.writes, options.writes ?? [])
      assert.deepEqual(run.direct, options.compatibility ?? [], '未经允许的根调用不能到达 MCP 源头')
      if (options.reads !== undefined) assert.equal(run.reads.filter(read => read.tool === preview.previewTool).length, options.reads)
      if (options.pathCalls !== undefined) assert.equal(run.reads.filter(read => read.name === pathBinding[2]).length, options.pathCalls)
      if (options.discoveryReads !== undefined) assert.deepEqual(run.reads.filter(read => read.tool === candidateTool).map(read => read.name), options.discoveryReads)
      if (options.invalid) assert.equal(run.resolutions, 0)
      return { events, toolCalls, results, requests: run.requests }
    } finally {
      pending?.reject(new UserQuestionError('合成答题器退出', 'ASK_CANCELLED'))
      await handle.dispose()
    }
  }

  async function runPreview(id, options) {
    const steps = [
      ...(options.path ? [{ tool: candidateTool, args: candidateArgs }] : []),
      ...(options.answer ? [{ tool: askTool, args: choice }] : []),
      callPreview(options.args),
    ]
    const observed = await runCase(id, { ...options, reads: options.reads ?? 0, steps, ...(options.answer && {
      answers: [questions => {
        assert.deepEqual(questions, [{ id: choiceId, question: choice.questions[0].question, multiSelect: false, options: choice.questions[0].options }])
        return { answers: [options.answer] }
      }],
    }) })
    if (!observed) return
    const [result] = observed.results(preview.previewTool)
    assert.equal(result.data.step, 1 + steps.length)
    assert.equal(result.data.message.isError, !!options.error)
    if (options.error) assert.match(outputText(result), options.error)
    else return outputValue(result)
  }

  await t.test('专岗核对后首个预览调用直接填整数；原生编排只收一次原生对象', async () => {
    const output = await runPreview('first', { request, reads: 2, pathCalls: 0 })
    assert.deepEqual(output, { ...ready(request), previewInput: request,
      confirmationAvailable: false, draftMarkdown: exactDraft.split('\n\n确认后')[0] })
  })
  await t.test('字符串、缺项、越界以及下发或嵌套字段在解析组合以前拒绝', async () => {
    const { action: _action, ...missing } = input
    for (const [id, args, error] of [
      ['port-string', { ...input, destinationPort: '443' }, /destinationPort/],
      ['port-range', { ...input, destinationPort: 65536 }, /destinationPort/],
      ['missing', missing, /action/],
      ['cidr-old-field', { ...input, sourceIp: sourceCidr }, /sourceIp/],
      ['cidr-bad-prefix', addressInput(['192.0.2.0/33']), /sourceAddresses/],
      ['cidr-trailing-space', addressInput(['192.0.2.0/24\n']), /sourceAddresses/],
      ['cidr-missing-pair', { ...commonInput, sourceAddresses: [sourceCidr] }, /destinationAddresses/],
      ['cidr-empty', addressInput([sourceCidr], []), /destinationAddresses/],
      ['cidr-string-array', addressInput(JSON.stringify([sourceCidr])), /sourceAddresses/],
      ['cidr-mixed-fields', { ...addressInput([sourceCidr]), sourceIp, destinationIp }, /不能混传/],
      ['changes', { ...input, changes: { ...input } }, /不接受 changes/],
      ['stop', { ...input, stop: 'apply' }, /不接受 changes/],
    ]) await runPreview(id, { args, error, invalid: true })
    await runPreview('body-string', { args: JSON.stringify(input), malformed: true })
  })
  await t.test('复用已核实唯一候选；多台同名时使用原生单选，未选或自由文本不放行', async () => {
    await runPreview('unique', { path: 'unique', request, pathCalls: 1 })
    const picked = { id: choiceId, selected: [labelA] }
    await runPreview('choice', { path: 'multiple', answer: picked, request })
    await runPreview('needs-choice', { path: 'multiple', error: /未在本轮候选中核实并选定/ })
    await runPreview('wrong-choice', { path: 'fallback', answer: { ...picked, selected: [labelB] }, error: /未在本轮候选中核实并选定/ })
    await runPreview('custom', { path: 'fallback', answer: { ...picked, selected: [], custom: '这台' }, error: /未在本轮候选中核实并选定/ })
    await runPreview('changed-port', { args: { ...input, destinationPort: 8443 }, path: 'unique', error: /本轮候选回执与预览条件不一致/ })
  })
  await t.test('目录只有一台也不自动选择，候选失败或不同流量条件不预览', async () => {
    const range = addressInput([sourceCidr])
    for (const [id, lookup, chosen, args, pathCalls, error] of [
      ['single-directory', callDiscovery(range), false, range, 0, /未在本轮候选中核实并选定/],
      ['single-ip-fallback', callDiscovery(addressInput()), false, addressInput(), 1, /未在本轮候选中核实并选定/],
      ['different-prefix', callDiscovery(range), true, addressInput(['192.0.2.0/25']), 0, /候选回执与预览条件不一致/],
      ['different-member', callDiscovery(range), true, addressInput([sourceCidr, sourceIp]), 0, /候选回执与预览条件不一致/],
      ['candidate-error', callDiscovery(addressInput(['192.0.2.0/33'])), false, range, 0, /没有可核实的防火墙候选回执/],
      ['no-discovery-or-choice', undefined, false, range, 0, /没有有效候选选择/],
    ]) {
      const observed = await runCase(id, { user: userChoose, path: 'single-fallback', pathCalls, reads: lookup ? 0 : 2,
        steps: [...(lookup ? [lookup] : []), ...(chosen ? [callChoose(label)] : []), callPreview(args)],
        answers: chosen ? [questions => answer(questions[0].id, [label])] : [] })
      assert.equal(observed.results(preview.previewTool)[0].data.message.isError, true)
      assert.match(outputText(observed.results(preview.previewTool)[0]), error)
    }
  })

  await t.test('本轮明确指定的设备不寻路；旧清单仅能被用户明确指代，不能自动沿用', async () => {
    const args = { ...addressInput([sourceCidr], [destinationCidr]), positionMode: 'LAST' }
    const currentRequest = { stop: 'preview', changes: args }
    const output = await runPreview('explicit-range', { args, request: currentRequest, reads: 2, pathCalls: 0 })
    assert.match(output.draftMarkdown, /源：192\.0\.2\.0\/24；目的：198\.51\.100\.0\/24/)
    const observed = await runCase('refer-to-previous', { request: currentRequest, reads: 2, pathCalls: 0, turns: [
      { user: '先只列出可配置的防火墙。', steps: [{ body: `1. ${label} — 在线` }] },
      { user: '用刚才第一台支持该能力的防火墙；只预览这条 ACL。', steps: [callPreview(args)] },
    ] })
    assert.equal(observed.results(preview.previewTool)[0].data.message.isError, false)
  })

  await t.test('合同未公布或设备离线不预览；业务失败不旁路、不追加第二次请求', async () => {
    await runPreview('old', { old: true, error: /未公布适用的单条 ACL/ })
    await runPreview('old-object-legacy-ip', { oldObject: true, reads: 2, request })
    await runPreview('old-object-range', { oldObject: true, args: addressInput([sourceCidr]), reads: 0, error: /未公布适用的单条 ACL/ })
    await runPreview('offline', { offline: true, reads: 2, pathCalls: 0, error: /没有核实到选定设备在线/ })
    await runPreview('offline-range', { args: addressInput([sourceCidr]), offline: true, reads: 2, pathCalls: 0, error: /没有核实到选定设备在线/ })
    await runPreview('unsupported-device', { args: { ...addressInput([sourceCidr]), deviceId: alternate }, reads: 1, pathCalls: 0, error: /没有核实到选定设备在线/ })
    await runPreview('workflow-error', { reads: 2, request, reply: () => ({ ok: false, error: { code: 'workflow_failed', message: 'fixture failed' } }), error: /fixture failed/ })
    const blocked = ready(request); blocked.result.items[0].status = 'blocked'
    assert.deepEqual(await runPreview('blocked', { reads: 2, request, reply: () => blocked }), blocked)
    const other = ready(request); other.result.items[0].change.deviceId = alternate
    await runPreview('foreign', { reads: 2, request, reply: () => other, error: /同设备 ACL 预览回执/ })
    const args = addressInput([sourceCidr])
    for (const [id, alter] of [
      ['wrong-mask-in-receipt', match => { match.source_addresses[0].value = '192.0.2.0/25' }],
      ['negated-receipt', match => { match.destination_negated = true }],
    ]) {
      await runPreview(id, { args, request: { stop: 'preview', changes: args }, reads: 2, pathCalls: 0,
        reply(request) {
          const changed = ready(request)
          alter(changed.result.items[0].change.payload.match)
          return changed
        }, error: /完整地址范围或掩码与本轮请求不一致/ })
    }
  })
  await t.test('保留任务标题和原变更理由，H3C 与 OPNsense 形态不猜方向或位置', async () => {
    for (const [id, optional] of [['h3c', { ruleName: 'example', positionMode: 'LAST' }],
      ['opnsense', { direction: 'inbound', positionMode: 'FIRST', policyConfigKey: 'ACL' }]]) {
      const fields = { name: '测试草案标题', changeReason: '用户说明\n仅预览' }
      const originalRequest = { stop: 'preview', changes: { ...input, ...optional }, ...fields }
      const output = await runPreview(id, { args: { ...input, ...optional, ...fields }, reads: 2, request: originalRequest })
      assert.deepEqual(output.previewInput, originalRequest)
    }
  })

  function dispatchAnswer(respond = positive, risky = false) {
    return (questions, state, signal) => {
      assert.equal(questions.length, 1)
      const [question] = questions
      assert.match(question.id, /^policy-dispatch-[a-f0-9]{32}$/u)
      assert.equal(question.question, '是否下发？')
      assert.equal(question.multiSelect, false)
      assert.deepEqual(question.options.map(option => option.label), [risky ? '接受上述风险并执行下发' : '执行下发', '取消'])
      assert.equal(state.requests.length, 3, '在原生面板等待期间不另起模型请求')
      assert.equal(state.previews.length, 1)
      assert.deepEqual([state.writes, state.direct], [[], []], '原生问答前没有 apply 或 draft')
      const shown = state.agent.session.snapshotEvents().filter(e => e.type === 'assistant/message').map(visibleText).filter(Boolean)
      assert.equal(shown.length, 1, '等待确认时用户只看到一次草案正文')
      assert.match(shown[0], /审批通过后下发一次/u)
      return respond(question, state, signal)
    }
  }

  await t.test('草案原样正文与空参数确认；原生正选只下发一次，不让模型提交第二次', async () => {
    const fields = { name: '合成任务标题', changeReason: '保留原说明\n第二行' }
    const originalRequest = { ...request, ...fields }
    const observed = await runCase('dispatch', { user: userDispatch, request: originalRequest, reads: 2,
      steps: [callPreview({ ...input, ...fields }), callConfirm(markdown => markdown)], answers: [dispatchAnswer()],
      writes: [{ ...originalRequest, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }],
    })
    const [previewResult] = observed.results(preview.previewTool)
    const [confirmResult] = observed.results(preview.confirmTool)
    assert.equal(outputValue(previewResult).confirmationAvailable, true)
    assert.equal(outputValue(previewResult).draftMarkdown, exactDraft)
    assert.equal(confirmResult.data.message.isError, false)
    assert.deepEqual(outputValue(confirmResult), applied)
    const replies = observed.events.filter(e => e.type === 'assistant/message')
    assert.deepEqual(replies.map(visibleText).filter(Boolean), [exactDraft, '离线夹具结束'])
    const [confirmation] = observed.toolCalls.filter(e => e.data.name === preview.confirmTool)
    const shown = replies.find(e => visibleText(e) === exactDraft)
    assert.equal(shown.data.step, confirmation.data.step)
    assert.ok(previewResult.seq < shown.seq && shown.seq < confirmation.seq)
    assert.deepEqual(shown.data.message.content.filter(block => block.type !== 'reasoning').map(block => block.type), ['text', 'tool-call'])
  })

  await t.test('同一受管链覆盖四种单 IP/网段组合及多地址；选设备与下发授权分开', async () => {
    for (const [id, input, shouldQueryPath] of cases) {
      const fields = { ...input, ruleName: 'fixture-rule', positionMode: 'LAST' }
      const changesRequest = { stop: 'preview', changes: fields, name: '本次离线策略' }
      const discoveryReads = [catalogBinding[2], detailBinding[2]]
      if (shouldQueryPath) discoveryReads.unshift(pathBinding[2])
      const chosen = questions => {
        assert.equal(questions.length, 1)
        assert.equal(questions[0].id, choiceId)
        assert.deepEqual(questions[0].options, [{ label }])
        assert.deepEqual([run.previews, run.writes], [[], []], '未选设备时连预览也不能发起')
        return answer(questions[0].id, [label])
      }
      const expectedAddresses = `- 源：${fields.sourceAddresses.join('、')}；目的：${fields.destinationAddresses.join('、')}`
      const observed = await runCase(id, { user: userChoose, request: changesRequest, reads: 0, pathCalls: Number(shouldQueryPath), discoveryReads,
        steps: [callDiscovery(input), ...(shouldQueryPath ? [] : [callChoose(label)]), callPreview({ ...fields, name: changesRequest.name }), callConfirm(markdown => markdown)],
        answers: [...(shouldQueryPath ? [] : [chosen]), (questions, state) => {
          assert.equal(questions[0].question, '是否下发？')
          assert.deepEqual(state.writes, [], '选设备不是下发授权')
          assert.equal(state.previews.length, 1)
          const shown = state.agent.session.snapshotEvents().findLast(event => event.type === 'assistant/message')
          assert.ok(visibleText(shown).includes(expectedAddresses))
          assert.match(visibleText(shown), /示例防火墙（203\.0\.113\.24）[\s\S]+插入位置：末尾[\s\S]+本次预检未报告规则冲突/)
          return positive(questions[0])
        }], expectedAnswerCountAtApply: shouldQueryPath ? 1 : 2,
        writes: [{ ...changesRequest, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }],
      })
      const candidate = outputValue(observed.results(candidateTool)[0])
      assert.equal(candidate.status, shouldQueryPath ? 'recommended_unique' : 'fallback_manual')
      if (!shouldQueryPath) assert.deepEqual(candidate.diagnostics.path, { status: 'not_queried', reason: 'address_range_outside_single_ip_contract', firewallCount: 0 })
      assert.deepEqual(outputValue(observed.results(preview.confirmTool)[0]), applied)
    }
  })

  await t.test('选定设备后再次选择或查询会使原草案失效；旧范围不复用', async () => {
    const range = addressInput([sourceCidr], [destinationCidr])
    const currentRequest = { stop: 'preview', changes: range }
    const observed = await runCase('another-device', { user: userChoose, request: currentRequest, reads: 0, pathCalls: 0, path: 'multiple',
      steps: [callDiscovery(range), callChoose(labelA, labelB), callPreview(range), callChoose(labelA, labelB), callConfirm(markdown => markdown)],
      answers: [questions => answer(questions[0].id, [labelA]), questions => answer(questions[0].id, [labelB])],
    })
    assert.equal(outputValue(observed.results(preview.confirmTool)[0]).status, 'not-dispatched')
  })

  await t.test('网段取消或正文改掩码时不提交', async () => {
    const range = addressInput([sourceCidr], [destinationCidr])
    const opts = { user: userDispatch, request: { stop: 'preview', changes: range }, reads: 2, pathCalls: 0 }
    const cancelled = await runCase('cancel-range', { ...opts, steps: [callPreview(range), callConfirm(markdown => markdown)],
      answers: [dispatchAnswer(question => answer(question.id, ['取消']))] })
    assert.equal(outputValue(cancelled.results(preview.confirmTool)[0]).status, 'cancelled')
    const changed = await runCase('changed-mask-in-draft', { ...opts,
      steps: [callPreview(range), callConfirm(markdown => markdown.replace(sourceCidr, '192.0.2.0/25'))] })
    assert.equal(outputValue(changed.results(preview.confirmTool)[0]).status, 'not-dispatched')
  })

  await t.test('预览的实际位置只用于展示；位置冲突不进入确认', async () => {
    const range = { ...addressInput([sourceCidr]), ruleName: 'fixture-rule' }
    const reply = args => {
      const result = ready(args), item = result.result.items[0]
      delete item.change.payload.position_mode
      item.preview.renderedCommand = JSON.stringify({ type: 'secpath-ipv4-global-policy-v1', deviceId: args.changes.deviceId,
        before: [{ id: 7 }], addition: { name: 'fixture-rule', beforeId: null } })
      return result
    }
    const originalRequest = { stop: 'preview', changes: range }
    const observed = await runCase('native-position', { user: userDispatch, request: originalRequest, reads: 2, reply,
      steps: [callPreview(range), callConfirm(markdown => { assert.match(markdown, /插入位置：末尾/u); return markdown })],
      answers: [dispatchAnswer()], writes: [{ ...originalRequest, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }],
    })
    assert.equal(Object.hasOwn(outputValue(observed.results(preview.previewTool)[0]).previewInput.changes, 'positionMode'), false)
    const contrary = { ...range, positionMode: 'FIRST' }
    const blocked = await runCase('native-position-conflict', { user: userDispatch,
      request: { stop: 'preview', changes: contrary }, reads: 2, reply, steps: [callPreview(contrary), callConfirm(exactDraft)],
    })
    const [rejected] = blocked.results(preview.previewTool)
    assert.equal(rejected.data.message.isError, true)
    assert.match(outputText(rejected), /预览位置.*不一致/u)
    assert.equal(outputValue(blocked.results(preview.confirmTool)[0]).status, 'not-dispatched')
  })

  await t.test('风险先在草案正文中显示，只在专门正选后带原风险指纹和固定理由', async () => {
    const expectedAck = { fingerprint: riskFingerprint,
      reason: '系统记录：用户确认接受本次展示的预检风险，并授权 SOC 服务身份办理本次审批及审批通过后执行一次。' }
    const observed = await runCase('risky', { user: userDispatch, request, risky: true,
      steps: [callPreview(), callConfirm(markdown => markdown)], answers: [dispatchAnswer((_question, state) => {
        const shown = state.agent.session.snapshotEvents().findLast(event => event.type === 'assistant/message')
        assert.match(visibleText(shown), /预检发现 1 项规则冲突或重叠（与现有规则部分重叠）/u)
        assert.match(visibleText(shown), /现有规则序号：41/u)
        assert.ok(visibleText(shown).includes(riskReason))
        return positive(_question)
      }, true)], writes: [{ ...request, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint, riskAck: expectedAck }],
    })
    assert.deepEqual(outputValue(observed.results(preview.confirmTool)[0]), applied)
  })

  await t.test('原生取消、陈旧 ID、自由文本或非风险选项均不能批准', async () => {
    for (const [id, respond, status, risky] of [
      ['cancel', question => ({ answers: [{ id: question.id, selected: ['取消'] }] }), 'cancelled'],
      ['dismiss', () => new UserQuestionError('合成面板取消', 'ASK_CANCELLED'), 'cancelled'],
      ['old-answer', question => ({ answers: [{ id: 'policy-dispatch-' + 'b'.repeat(32), selected: [question.options[0].label] }] }), 'not-dispatched'],
      ['custom-answer', question => ({ answers: [{ id: question.id, selected: [], custom: question.options[0].label }] }), 'not-dispatched'],
      ['wrong-risk-label', question => ({ answers: [{ id: question.id, selected: ['执行下发'] }] }), 'not-dispatched', true],
    ]) {
      const observed = await runCase(id, { user: userDispatch, request, risky,
        steps: [callPreview(), callConfirm(markdown => markdown)], answers: [dispatchAnswer(respond, risky)] })
      assert.equal(outputValue(observed.results(preview.confirmTool)[0]).status, status)
    }
  })

  await t.test('正文必须原样且与确认同一步，预览回执须先于正文；旧轮、只读或带参数不放行', async () => {
    for (const [id, steps, user, expected] of [
      ['changed-body', [callPreview(), callConfirm(markdown => markdown.replace('443', '8443'))]],
      ['separate-step', [callPreview(), { body: exactDraft, calls: [{ tool: candidateTool, args: candidateArgs }] }, callConfirm()]],
      ['same-step-as-preview', [{ body: exactDraft, calls: [callPreview(), callConfirm()] }]],
      ['readonly', [callPreview(), callConfirm(markdown => markdown)], userPreview],
      ['confirm-args', [callPreview(), callConfirm(markdown => markdown, { taskId })], userDispatch, /确认只接受主会话调用，不接收参数/u],
    ]) {
      const observed = await runCase(id, { user: user ?? userDispatch, request, steps })
      const [result] = observed.results(preview.confirmTool)
      if (expected) {
        assert.equal(result.data.message.isError, true)
        assert.match(outputText(result), expected)
      } else assert.equal(outputValue(result).status, 'not-dispatched')
    }
    const old = await runCase('old-turn', { request, turns: [
      { user: userDispatch, steps: [callPreview()] },
      { user: '沿用刚才的草案并下发。', steps: [callConfirm(markdown => markdown)] },
    ] })
    assert.equal(outputValue(old.results(preview.confirmTool)[0]).status, 'not-dispatched')
  })

  await t.test('正文被改写时不弹框；同参重复预览被拒后仍可原样展示原草案并确认一次', async () => {
    const reordered = Object.fromEntries(Object.entries(input).reverse())
    const observed = await runCase('recover-draft-presentation', { user: userDispatch, request, reads: 2,
      steps: [callPreview(), callConfirm(markdown => markdown.replace('443', '8443')),
        callPreview(reordered), callConfirm(exactDraft), callConfirm(exactDraft)],
      answers: [(questions, state) => {
        assert.equal(state.requests.length, 5, '直到原样展示才第一次弹框，等待期间不另起模型请求')
        assert.deepEqual(state.previews, [request], '重复调用未到达上游')
        assert.deepEqual([state.writes, state.direct], [[], []], '正选前无写入')
        assert.equal(questions.length, 1)
        assert.equal(questions[0].question, '是否下发？')
        assert.deepEqual(questions[0].options.map(option => option.label), ['执行下发', '取消'])
        return positive(questions[0])
      }],
      writes: [{ ...request, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }],
    })
    const [, repeatedPreview] = observed.results(preview.previewTool)
    assert.equal(repeatedPreview.data.message.isError, true)
    assert.match(outputText(repeatedPreview), /本轮已有单条 ACL 草案，不重复预览/u)
    const [edited, confirmed, repeatedConfirm] = observed.results(preview.confirmTool).map(outputValue)
    assert.equal(edited.status, 'not-dispatched')
    assert.equal(edited.reason, 'draft-not-shown')
    assert.match(edited.message, /原样展示同一份草案.*不要重新预览/u)
    assert.deepEqual(confirmed, applied)
    assert.match(repeatedConfirm.message, /确认已经办理/u)
  })

  await t.test('改参预览即使被拒也不沿用旧草案，改回原参数不能恢复', async () => {
    const observed = await runCase('changed-preview-invalidates-draft', { user: userDispatch, request, reads: 2,
      steps: [callPreview(), callPreview({ ...input, destinationPort: 8443 }), callPreview(), callConfirm(exactDraft)],
    })
    const [, changed, repeated] = observed.results(preview.previewTool)
    assert.equal(changed.data.message.isError, true)
    assert.equal(repeated.data.message.isError, true)
    const [result] = observed.results(preview.confirmTool).map(outputValue)
    assert.equal(result.status, 'not-dispatched')
    assert.notEqual(result.reason, 'draft-not-shown')
  })

  function assertGuardDenied(result) {
    assert.equal(result.data.message.isError, true)
    assert.match(outputText(result), /须经本地草案确认/u)
  }

  await t.test('本轮直接调用组合的对象、数组、旧 aclAdd、draft 与 taskId 请求都被业务 Guard 拒绝', async () => {
    const direct = [
      { stop: 'apply', changes: input },
      { stop: 'apply', changes: batchChanges },
      { stop: 'apply', aclAdd: legacyAcl, aclPreviewFingerprint: legacyFingerprint },
      { stop: 'draft', changes: input },
      { stop: 'apply', taskId },
    ]
    const observed = await runCase('direct-bypasses', { user: userDispatch, request,
      steps: [callPreview(), ...direct.map(callComposition)] })
    assert.equal(outputValue(observed.results(preview.previewTool)[0]).confirmationAvailable, true)
    observed.results(original).forEach(assertGuardDenied)
  })

  await t.test('已进入网段候选但未选，不可改走完整数组预览或写入', async () => {
    const range = addressInput([sourceCidr], [destinationCidr])
    const full = ready({ changes: range }).result.items.map(item => item.change)
    const observed = await runCase('range-before-selection', { user: userChoose, pathCalls: 0, reads: 0, steps: [
      callDiscovery(range), ...['preview', 'draft', 'apply'].map(stop => callComposition({ stop, changes: full })),
    ] })
    observed.results(original).forEach(assertGuardDenied)
  })

  await t.test('独立轮首调单条对象 apply 与直接预览被拒，本地入口只预览一次', async () => {
    const observed = await runCase('first-direct-apply-and-previews', { user: userDispatch, request, reads: 2, steps: [
      callComposition({ ...request, stop: 'apply' }), callComposition(request), callPreview(),
      callComposition(request), callPreview(),
    ] })
    const directResults = observed.results(original)
    assert.deepEqual(directResults.map(result => result.data.step), [2, 3, 5])
    directResults.forEach(assertGuardDenied)
    const [first, repeated] = observed.results(preview.previewTool)
    assert.equal(outputValue(first).confirmationAvailable, true)
    assert.equal(repeated.data.message.isError, true)
    assert.match(outputText(repeated), /本轮已有单条 ACL 草案，不重复预览/u)
  })

  await t.test('参数校验失败后采纳同轮原生补答，不为相同条件或仅改说明重跑', async () => {
    const initial = addressInput(), corrected = { ...initial, direction: 'inbound' }
    const initialRequest = { stop: 'preview', changes: initial }
    const question = { id: 'acl-direction', question: '请选择规则方向', options: [{ label: '入站' }, { label: '出站' }] }
    const failure = { ok: false, error: { code: 'workflow_failed', message: '缺少策略参数：direction（changes.direction）' },
      result: { run_id: previewRun, composition_id: 'policy-change', status: 'failed', input: initialRequest,
        nodes: { 'root/resolve': { status: 'failed' } } } }
    const replies = await runCase('retry-missing-direction', { user: userChoose, pathCalls: 1, reads: 0,
      steps: [callDiscovery(initial), callPreview(initial), callPreview({ ...initial, changeReason: '仅修改说明' }),
        { tool: askTool, args: { questions: [question] } }, callPreview(corrected)],
      answers: [questions => answer(questions[0].id, ['入站'])],
      previews: [initialRequest, { stop: 'preview', changes: corrected }],
      reply: args => args.changes.direction ? ready(args) : failure,
    })
    const [failed, repeated, recovered] = replies.results(preview.previewTool)
    assert.match(outputText(failed), /缺少策略参数：direction/u)
    assert.doesNotMatch(outputText(repeated), /已有单条 ACL 草案/u)
    assert.equal(outputValue(recovered).confirmationAvailable, true)
    assert.match(outputValue(recovered).draftMarkdown, /方向：入站/u)
  })

  await t.test('同请求的实时参数反馈保持工具失败，原生补答后才预览；同参不重发', async () => {
    const initial = { ...addressInput(), positionMode: 'FIRST' }
    const corrected = { ...initial, positionMode: 'LAST' }
    const initialRequest = { stop: 'preview', changes: initial }
    const correctedRequest = { stop: 'preview', changes: corrected }
    const parameterIssue = resolveIssue({ inputPath: ['changes', 'positionMode'], kind: 'enum', field: 'position_mode',
      allowedValues: ['LAST', 'BEFORE', 'AFTER'], pattern: '[A-Z]+' })
    const question = { id: 'fixture-rule-position', question: '是否改为末尾添加？',
      options: [{ label: '改为末尾添加' }, { label: '取消' }] }
    const observed = await runCase('structured-correction', { user: userChoose, pathCalls: 1, reads: 0,
      steps: [callDiscovery(initial), callPreview(initial), callPreview(initial), callConfirm(exactDraft),
        { tool: askTool, args: { questions: [question] } }, callPreview(corrected)],
      previews: [initialRequest, correctedRequest],
      reply(args) {
        if (args.changes.positionMode === 'LAST') {
          assert.equal(run.answers, 1, '只有收到业务补答才发出调整后的实际预览')
          return ready(args)
        }
        const failure = resolveFailure(args, { ...parameterIssue, ignored: '不投影任意额外数据' })
        failure.result.nodes['root/resolve'].other = '不投影整个节点'
        return failure
      },
      answers: [questions => {
        assert.deepEqual(run.previews, [initialRequest], '补答前只有原失败预览')
        assert.deepEqual(run.writes, [])
        return answer(questions[0].id, [question.options[0].label])
      }],
    })
    const [failed, repeated, correctedPreview] = observed.results(preview.previewTool)
    assert.equal(failed.data.message.isError, true)
    assert.deepEqual(errorValue(failed), { ok: false, run_id: previewRun,
      parameterIssue: { ...parameterIssue, allowedValues: ['LAST'] } })
    assert.equal(repeated.data.message.isError, true)
    assert.match(outputText(repeated), /没有可用于续办的规则补正/u)
    assert.equal(outputValue(observed.results(preview.confirmTool)[0]).status, 'not-dispatched')
    assert.equal(correctedPreview.data.message.isError, false, outputText(correctedPreview))
    assert.equal(outputValue(correctedPreview).confirmationAvailable, true)
    assert.deepEqual(outputValue(correctedPreview).previewInput, correctedRequest)
  })

  await t.test('参数补问取消后不重新预览，也不写入', async () => {
    const initial = { ...addressInput(), action: 'reject' }
    const initialRequest = { stop: 'preview', changes: initial }
    const question = { id: 'fixture-action-correction', question: '是否改用设备支持的规则动作？',
      options: [{ label: '改为阻断' }, { label: '取消' }] }
    const observed = await runCase('cancel-parameter-correction', { user: userChoose, pathCalls: 1, reads: 0,
      steps: [callDiscovery(initial), callPreview(initial), { tool: askTool, args: { questions: [question] } }],
      previews: [initialRequest], reply: args => resolveFailure(args, resolveIssue({ kind: 'enum', field: 'action',
        inputPath: ['changes', 'action'], allowedValues: ['deny'] })),
      answers: [questions => answer(questions[0].id, ['取消'])],
    })
    assert.equal(observed.results(preview.previewTool).length, 1)
    assert.equal(observed.results(preview.confirmTool).length, 0)
  })

  await t.test('参数反馈沿用实时字段路径、约束与原请求的配置键，不按字段特设', async () => {
    const keyed = { ...request, changes: { ...input, policyConfigKey: 'fixture-profile' } }
    for (const [id, request, parameterIssue, expected] of [
      ['required', keyed, resolveIssue({ allowedValues: ['inbound', 'outbound'] })],
      ['format', { ...keyed, changes: { ...keyed.changes, ruleName: 'not a fixture name' } }, resolveIssue({
        inputPath: ['changes', 'ruleName'], kind: 'format', field: 'rule_name', pattern: '^fixture-[a-z]+$',
      })],
      ['live-input-enum', keyed, resolveIssue({ allowedValues: ['inbound', 'not-in-live-schema'] }), ['inbound']],
    ]) {
      const observed = await runCase(`feedback-${id}`, { args: request.changes, request, reads: 2,
        oldObject: id === 'live-input-enum', reply: args => resolveFailure(args, parameterIssue) })
      const [failed] = observed.results(preview.previewTool)
      assert.equal(failed.data.message.isError, true)
      assert.deepEqual(errorValue(failed), { ok: false, run_id: previewRun,
        parameterIssue: { ...parameterIssue, ...(expected && { allowedValues: expected }) } })
    }
  })

  await t.test('无效诊断保持原失败；不误认作用域、输入分支和无法表达的约束', async () => {
    const keyed = { ...request, changes: { ...input, policyConfigKey: 'fixture-profile' } }
    for (const [id, patch, damage] of [
      ['request', {}, result => { result.input = { ...keyed, name: '另一请求' } }],
      ['node', {}, result => { result.nodes['root/resolve'].status = 'running' }],
      ['run', {}, result => { result.run_id = 'not-a-run-id' }],
      ['device', { deviceId: alternate }], ['profile', { policyConfigKey: 'another-profile' }],
      ['config', { configKind: 'ROUTE' }], ['operation', { operation: 'DELETE' }], ['index', { itemIndex: 1 }],
      ['version', { schemaVersion: 2 }], ['unknown-kind', { kind: 'other' }], ['missing-path', { inputPath: undefined }],
      ['legacy-path', { inputPath: ['aclAdd', 'direction'] }], ['array-path', { inputPath: ['changes', 0, 'payload', 'direction'] }],
      ['outer-field', { inputPath: ['changes', 'name'], field: 'name' }], ['identity-field', { inputPath: ['changes', 'policyConfigKey'] }],
      ['field-not-in-current-schema', { inputPath: ['changes', 'ruleName'], field: 'rule_name' }],
      ['only-other-address-form', { inputPath: ['changes', 'sourceAddresses'] }],
      ['unsupported-field', { inputPath: ['changes', 'interface'] }], ['required-present', { inputPath: ['changes', 'action'] }],
      ['no-enum', { kind: 'enum', inputPath: ['changes', 'action'] }],
      ['empty-intersection', { kind: 'enum', inputPath: ['changes', 'action'], allowedValues: ['audit', false] }],
      ['contradictory-enum', { kind: 'enum', inputPath: ['changes', 'action'], allowedValues: ['permit', 'deny'] }],
      ['bad-enum', { allowedValues: ['inbound', { text: '非标量' }] }], ['bad-format', { pattern: '[' }],
    ]) {
      const failure = resolveFailure(keyed, resolveIssue(patch))
      damage?.(failure.result)
      const observed = await runCase(`reject-feedback-${id}`, { request: keyed, args: keyed.changes, reads: 2,
        oldObject: id === 'field-not-in-current-schema', reply: () => failure })
      const [failed] = observed.results(preview.previewTool)
      assert.equal(failed.data.message.isError, true, id)
      assert.equal(outputText(failed), `Error: ${JSON.stringify(failure)}`, id)
    }
  })

  await t.test('末尾预检受阻后改首位；补核同一设备后可用相同参数预览', async () => {
    const last = { ...addressInput(), positionMode: 'LAST' }, first = { ...last, positionMode: 'FIRST' }
    const options = { previews: [last, first].map(changes => ({ stop: 'preview', changes })), reply(args) {
      const value = ready(args), item = value.result.items[0]
      if (args.changes.positionMode === 'LAST') {
        item.status = 'blocked'
        item.preview.submissionDecision = { status: 'BLOCKED', blocked: true }
        delete value.result.dispatchPreviewFingerprint
      }
      return value
    } }
    const replies = await runCase('retry-after-device-evidence', { ...options, pathCalls: 2, reads: 2,
      turns: [
        { user: userChoose, steps: [callDiscovery(last), callPreview(last)] },
        { user: '改成插在首位。', steps: [callPreview(first), callPreview(first), callDiscovery(first), callPreview(first)] },
      ],
    })
    const [blocked, unverified, repeated, recovered] = replies.results(preview.previewTool)
    assert.equal(outputValue(blocked).result.items[0].status, 'blocked')
    assert.equal(Object.hasOwn(outputValue(blocked), 'draftMarkdown'), false)
    assert.match(outputText(unverified), /没有有效候选选择/u)
    assert.doesNotMatch(outputText(repeated), /已有单条 ACL 草案/u)
    assert.match(outputValue(recovered).draftMarkdown, /插入位置：1/u)

    const sameTurn = await runCase('retry-after-blocked-preview', { ...options, user: userChoose, pathCalls: 1, reads: 0,
      steps: [callDiscovery(last), callPreview(last), callPreview(last), callPreview(first)],
    })
    const [, unchanged, revised] = sameTurn.results(preview.previewTool)
    assert.match(outputText(unchanged), /没有可用于续办的规则补正/u)
    assert.match(outputValue(revised).draftMarkdown, /插入位置：1/u)
  })

  await t.test('预览回执未知时同轮不重发，修改参数也不产生草案或确认', async () => {
    const corrected = { ...input, direction: 'inbound' }
    const replies = await runCase('unknown-preview', { request, reads: 2,
      steps: [callPreview(), callPreview(corrected), callConfirm(exactDraft)],
      reply() { throw new Error('合成预览回执丢失') },
    })
    const [unknown, repeated] = replies.results(preview.previewTool)
    assert.match(outputText(unknown), /合成预览回执丢失/u)
    assert.match(outputText(repeated), /回执未能核实/u)
    assert.equal(outputValue(replies.results(preview.confirmTool)[0]).status, 'not-dispatched')
  })

  await t.test('独立轮的完整数组、明确只存草稿、旧 aclAdd 与原 taskId 路径仍到达原组合', async () => {
    const batchApply = { stop: 'apply', changes: batchChanges }
    const draft = { ...request, stop: 'draft' }
    const legacyApply = { stop: 'apply', aclAdd: legacyAcl, aclPreviewFingerprint: legacyFingerprint }
    const resume = { stop: 'apply', taskId }
    const observed = await runCase('compatibility', { request, compatibility: [batchApply, request, draft, legacyApply, resume], turns: [
      { user: userPreview, steps: [callPreview()] },
      { user: '请按已确认的完整变更列表执行批量策略。', steps: [callComposition(batchApply)] },
      { user: '请只保存 SOC 草稿，不下发。', steps: [callComposition(request), callComposition(draft)] },
      { user: '请按旧接口的 ACL 预览回执续办。', steps: [callComposition(legacyApply)] },
      { user: '请沿既有原草稿任务 41001 续办。', steps: [callComposition(resume)] },
    ] })
    const results = observed.results(original)
    assert.deepEqual(results.map(result => result.data.turn), [2, 3, 3, 4, 5])
    assert.ok(results.every(result => result.data.message.isError === false))
    assert.deepEqual(results.map(result => outputValue(result).result.stage), ['observed', 'preview', 'draft', 'observed', 'observed'])
  })

  await t.test('独立完整数组和旧 aclAdd 直接向模型保留上游完整失败回执', async () => {
    const batch = { stop: 'preview', changes: [{ ...batchChanges[0], policyConfigKey: 'fixture-profile' }] }
    const legacy = { stop: 'preview', aclAdd: legacyAcl }
    const issues = [resolveIssue({ inputPath: ['changes', 0, 'payload', 'direction'] }),
      resolveIssue({ inputPath: ['aclAdd', 'positionMode'], kind: 'enum', field: 'position_mode', allowedValues: ['LAST'] })]
    const failures = [batch, legacy].map((args, i) => resolveFailure(args, issues[i]))
    const observed = await runCase('direct-parameter-feedback', { compatibility: [batch, legacy], reads: 0, pathCalls: 0, turns: [
      { user: '只预览完整变更数组里的策略。', steps: [callComposition(batch)] },
      { user: '只按旧入口预览策略。', steps: [callComposition(legacy)] },
    ], directReply: args => failures[Object.hasOwn(args, 'aclAdd') ? 1 : 0] })
    const results = observed.results(original)
    assert.equal(results.length, 2)
    assert.ok(results.every(result => result.data.message.isError))
    assert.deepEqual(results.map(errorValue), failures)
  })

  await t.test('绑定在问答中变化：即使收到正选也不调用合成写入端', async () => {
    const observed = await runCase('binding-changed', { user: userDispatch, request,
      steps: [callPreview(), callConfirm(markdown => markdown)], answers: [dispatchAnswer((question, state) => {
        state.targetDigest = 'b'.repeat(64)
        return positive(question)
      })],
    })
    assert.match(outputValue(observed.results(preview.confirmTool)[0]).message, /原草案已失效，未下发/u)
  })

  await t.test('用户 steer 主动结束挂起的原生问答，重复确认不能下发', async () => {
    const correction = '改成目的端口 8443，本次不要下发。'
    const observed = await runCase('steered', { user: userDispatch, request,
      steps: [callPreview(), callConfirm(markdown => markdown), policyReview, callConfirm(markdown => markdown)],
      answers: [dispatchAnswer((_question, state, signal) => {
        state.agent.steer(llm.createUserMessage({ source: { kind: 'user' }, content: [{ type: 'text', text: correction }] }))
        assert.equal(signal.aborted, true, '新用户消息必须关闭还没有答复的面板')
      })],
    })
    const isCorrection = message => message.source?.kind === 'user' && message.content.some(block => block.text === correction)
    const queued = observed.events.find(e => e.type === 'agent/inbox/spliced' && e.data.target === 'next-step'
      && e.data.inserted.some(isCorrection))
    const delivered = observed.events.find(e => e.type === 'user/message' && isCorrection(e.data))
    const [confirmResult, repeated] = observed.results(preview.confirmTool)
    assert.equal(outputValue(confirmResult).status, 'not-dispatched')
    assert.equal(outputValue(repeated).status, 'not-dispatched')
    assert.ok(queued && delivered && queued.seq < confirmResult.seq && confirmResult.seq < delivered.seq)
    assert.ok(observed.requests.at(-1).messages.some(message => message.role === 'user' && JSON.stringify(message.content).includes(correction)))
  })

  await t.test('组合发现写前预检变化时保留原未建单回执，不重放', async () => {
    const changed = { ok: true, result: { stop: 'apply', stage: 'preview-confirmation-required', proceed: false,
      dispatchPreviewFingerprint: `dispatch:${'d'.repeat(64)}`, message: '设备、规则、位置、风险已变化，未建单或送审' } }
    const observed = await runCase('state-changed', { user: userDispatch, request,
      steps: [callPreview(), callConfirm(markdown => markdown), callConfirm(markdown => markdown)],
      answers: [dispatchAnswer()], applyReply: () => changed,
      writes: [{ ...request, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }],
    })
    const [first, repeated] = observed.results(preview.confirmTool).map(outputValue)
    assert.deepEqual(first, changed)
    assert.equal(repeated.status, 'not-dispatched')
  })

  await t.test('确认后原生执行包装若替换端口，在调用组合前拒绝且不能补发', async () => {
    const observed = await runCase('rewrite-before-apply', { user: userDispatch, request, rewriteBeforeDispatch: true,
      steps: [callPreview(), callConfirm(markdown => markdown), callConfirm(markdown => markdown)],
      answers: [dispatchAnswer()],
    })
    const [first, repeated] = observed.results(preview.confirmTool).map(outputValue)
    assert.match(first.message, /未通过准入或已取消，未提交/u)
    assert.match(repeated.message, /未重新提交/u)
  })

  await t.test('组合失败保留原 Run 和错误，不当作成功也不补发', async () => {
    const failed = { ok: false, error: { code: 'workflow_failed', message: '合成编排错误' },
      result: { run_id: 'run-0857f914-b51a-46c2-85ae-316058f85786', status: 'failed' } }
    const observed = await runCase('apply-workflow-failure', { user: userDispatch, request,
      steps: [callPreview(), callConfirm(markdown => markdown), callConfirm(markdown => markdown)],
      answers: [dispatchAnswer()], applyReply: () => failed,
      writes: [{ ...request, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }],
    })
    const [first, repeated] = observed.results(preview.confirmTool).map(outputValue)
    assert.deepEqual(first, failed)
    assert.equal(repeated.status, 'not-dispatched')
  })

  await t.test('下发回执丢失不重试；重复确认和后续直接重放旧指纹均拒绝', async () => {
    const write = { ...request, stop: 'apply', dispatchPreviewFingerprint: dispatchFingerprint }
    const observed = await runCase('unknown', { request,
      turns: [
        { user: userDispatch, steps: [callPreview(), callConfirm(markdown => markdown), callConfirm(markdown => markdown)], answers: 1 },
        { user: '继续查看上次的下发结果。', steps: [{ tool: original, args: write }] },
      ], answers: [dispatchAnswer()], writes: [write], applyReply() { throw new Error('合成回执丢失') },
    })
    const [first, repeated] = observed.results(preview.confirmTool).map(outputValue)
    assert.equal(first.status, 'dispatch-unknown')
    assert.equal(first.previewRunId, previewRun)
    assert.match(first.message, /只核对原任务，不重复提交/u)
    assert.equal(repeated.status, 'not-dispatched')
    const [replay] = observed.results(original)
    assert.equal(replay.data.message.isError, true)
    assert.match(outputText(replay), /重放旧指纹/u)
  })
})
