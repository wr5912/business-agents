import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {setTimeout as delay} from 'node:timers/promises'
import test from 'node:test'
import {Context} from '@deepseek-ai/cordis'
import {SystemPrompt} from '@deepseek-ai/dsh-system-prompt'
import {ToolRuntime} from '@deepseek-ai/dsh-tools'
import {apply as applyNative} from '@deepseek-ai/dsh-tool-executor-native'
import {createScope} from '@deepseek-ai/dsh-scope'
import {isolateAssetState} from './asset-test-state.mjs'

await isolateAssetState()
const {apply, inject, GROUP_ID, latestShowUi, htmlMatchesPreview, priorPreview, normalizeTaskId} =
  await import(process.env.ASSET_RUNTIME_PATH || '../dsh/managed/asset-onboarding-runtime.mjs')

async function fixture(t, {denied = false, showError = false, discovery, taskContract = {type: 'string'}, query, start, replay, composition} = {}) {
  const sid = replay?.header.id ?? 'session-asset-native-' + randomUUID(), evidence = 'b'.repeat(64)
  const taskId = '2121777727133233154', findingId = '123'
  const counts = {total: 1, doneCount: 1, pendingCount: 1, unreachableCount: 0, adoptedCount: 0}
  const source = {schema_version: 'asset-onboarding/v1', group_id: GROUP_ID, session_id: sid,
    kind: 'discovery-result', evidence_id: evidence, taskId, state: 'completed',
    completion_contract_verified: true, evidence_complete: true, candidate_complete: true,
    authorized_ranges: '192.0.2.1', counts, candidate_summary: [{ip: '192.0.2.1', findingId}],
    facts: {task: {id: taskId, status: 'done', ...counts},
      findings: [{ip: '192.0.2.1', findingId, alive: 1, identifyStatus: 'done'}]}}
  const events = replay?.events ?? [{seq: 0, type: 'turn/start', data: {turn: 1}}, {seq: 1, type: 'user/message', data: {id: 'request', source: {kind: 'user'},
    content: [{type: 'text', text: '展示本次发现的待纳管清单'}]}},
    {type: 'tool/call', data: {name: 'asset_onboarding', callId: 'source'}},
    {type: 'tool/result', data: {message: {source: {kind: 'tool', callId: 'source'},
      content: [{type: 'text', text: JSON.stringify(discovery ? {...source, ...discovery} : source)}]}}}]
  const ctx = new Context(), controller = new AbortController()
  const calls = [], roots = [], nested = [], reads = []
  const agent = {id: sid, session: {id: sid,
    header: replay?.header ?? {id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0},
    snapshotEvents: () => events}}
  const services = await ctx.plugin({name: 'asset-native-fixture', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner); applyNative(inner)
    inner.provide('mcpSessionManager', {
      async listGroupTools() { return {tools: [...(query ? [false, true].map(scope => ({
        name: scope ? 'get_soc_discovery_tasks_scope' : 'get_soc_discovery_tasks_by_task_id',
        inputSchema: {type: 'object', required: ['taskId'], properties: {taskId: taskContract}},
        _meta: {'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master',
          sourceName: scope ? 'get_soc_discovery_tasks_scope' : 'get_soc_discovery_tasks_by_task_id',
          sourceUri: `/soc/discovery/tasks/{taskId}${scope ? '/scope' : ''}`, kind: 'template'}},
      })) : []), ...(start ? [{name: 'start_soc_discovery_tasks',
        inputSchema: {type: 'object', properties: {taskId: taskContract}},
        _meta: {'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master', sourceName: 'start_soc_discovery_tasks', kind: 'tool'}},
      }] : []), {name: 'list_soc_asset', _meta: {
        'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master', sourceName: 'list_soc_asset', kind: 'tool'},
      }}, ...Object.keys(composition ?? {}).map(name => ({name, _meta: {
        'io.deepseek.dsh/mcp-group-tool': {serverId: 'platform-compositions', sourceName: name, kind: 'tool'},
      }}))], _meta: {'io.deepseek.dsh/mcp-group-target': {version: 2, digest: 'a'.repeat(64)}}} },
      async callGroupTool(_group, _version, name, args, _meta, exec) {
        if (query && name.startsWith('get_soc_discovery_tasks')) {
          const scope = name.endsWith('_scope'), path = `/soc/discovery/tasks/{taskId}${scope ? '/scope' : ''}`
          const uri = `mcp-group:/${GROUP_ID}/ai-soc-master/t/${Buffer.from(path).toString('base64url')}?taskId=${args.taskId}`
          reads.push({scope, id: args.taskId})
          const data = await query(args.taskId, scope, exec.signal)
          return {structuredContent: {contents: [{uri, text: JSON.stringify({code: 200, data})}]}}
        }
        if (start && name === 'start_soc_discovery_tasks') return {structuredContent: {code: 200, data: await start(args)}}
        reads.push(name)
        if (composition && Object.hasOwn(composition, name)) {
          return {structuredContent: {ok: true, result: composition[name](args)}}
        }
        assert.equal(name, 'list_soc_asset', 'Preview must never write to SOC')
        return {structuredContent: {contents: [{text: JSON.stringify({code: 200, data: {rows: [], total: 0}})}]}}
      },
    })
    inner.on('tools/execute', (exec, next) => {
      if (exec.name === 'asset_onboarding') roots.push(exec)
      if (exec.name === 'show_ui') nested.push(exec)
      return next()
    })
    inner.tools.guard(exec => denied && exec.name === 'show_ui' ? '固定界面权限拒绝' : undefined)
    inner.tools.register({name: 'show_ui', description: 'Offline presentation fixture',
      parameters: {type: 'object', required: ['html'], properties: {html: {type: 'string'}, title: {type: 'string'}}},
      output: {schema: {type: 'object'}, render: (_args, value) => [{type: 'text', text: JSON.stringify(value)}]},
      async execute(args, exec) {
        calls.push({args, exec})
        exec.deferContext({id: 'asset-ui-context', role: 'user', source: {kind: 'plugin', plugin: 'fixture'},
          content: [{type: 'text', text: '固定展示上下文'}]})
        if (showError) throw new Error('固定展示失败')
        return {status: 'presented', ui_id: exec.callId}
      },
    })
  }})
  const scope = createScope(ctx, agent); agent.ctx = scope.ctx
  const plugin = await ctx.plugin({name: 'asset-native-subject', inject, apply})
  t.after(async () => {await plugin.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose()})
  const definition = ctx.tools.get('asset_onboarding', agent)
  let modelCalls = 0
  return {calls, roots, nested, reads, events, sid, definition, evidence, get modelCalls() { return modelCalls },
    appendUser(content, turn = 2) {
      const message = {id: `request-${turn}`, source: {kind: 'user'}, content: [{type: 'text', text: content}]}
      events.push({type: 'turn/end', data: {turn: turn - 1}}, {type: 'turn/start', data: {turn}},
        {type: 'user/message', data: message})
      return message
    },
    recordResult(value, {turn = 2, step = 1, id = 'asset-query'} = {}) {
      events.push({type: 'tool/call', data: {name: 'asset_onboarding', callId: id, turn, step}},
        {type: 'tool/result', data: {turn, step, message: {source: {kind: 'tool', callId: id},
          content: definition.output.render({}, value)}}})
    },
    recordPreview(value) {
      events.push({seq: 4, type: 'tool/call', data: {name: 'asset_onboarding', callId: 'asset-native-preview', turn: 1, step: 2}},
        {seq: 5, type: 'tool/result', data: {turn: 1, step: 2, meta: definition.output.presentationMeta({}, value),
          message: {role: 'tool', toolCallId: 'asset-native-preview', source: {kind: 'tool', callId: 'asset-native-preview'},
            content: definition.output.render({}, value)}}})
    },
    async enterStep({turn = 1, step = 3, messages = []} = {}) {
      const signal = controller.signal
      await ctx.waterfall('agent/pre-step', {agent, signal, turn, step, messages}, async () => ({kind: 'enter', messages}))
    },
    async stream() {
      const chunks = []
      for await (const chunk of ctx.waterfall('llm/stream', {sessionId: sid, signal: controller.signal}, async function* () {
        modelCalls++
        yield {type: 'text-delta', text: '| 序号 | IP | 部署形态 |\n| 1 | 192.0.2.1 | |\n可以直接确认。'}
      })) chunks.push(chunk)
      return chunks
    },
    async execute(args = {action: 'preview', source: {kind: 'discovery', evidence_id: evidence},
      assets: [{ip: '192.0.2.1', hostname: '真实字段', findingId}]}, id = 'asset-native-preview') {
    const toolSet = await ctx.tools.resolve({agent, signal: controller.signal,
      modelSelection: {provider: 'offline', model: 'fixture'}})
    try {
      return await ctx.tools.execute({agent, signal: controller.signal, toolSet, calls: [{
        id, name: 'asset_onboarding', arguments: JSON.stringify(args),
      }]})
    } finally {toolSet.dispose()}
  }}
}

test('asset preview renders its fixed template through the real SDK 2.2 nested pipeline', async t => {
  const f = await fixture(t), batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.equal(f.calls.length, 1)
  assert.equal(result.value.presentation.status, 'presented')
  assert.deepEqual(result.value.display_markdown.split('\n').filter(line => line.startsWith('## ')),
    ['## 1 资产扫描概况', '## 2 待纳管清单'])
  assert.equal(result.value.presentation.ui_id, 'asset-native-preview')
  const data = JSON.parse(f.calls[0].args.html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
  assert.equal(data.preview_digest, result.value.preview_digest)
  assert.deepEqual(data.table, result.value.table)
  assert.equal(data.table.columns.length, 7)
  const meta = f.definition.output.presentationMeta({}, result.value)
  assert.equal(meta.status, 'presented'); assert.equal(meta.title, '资产纳管')
  f.events.push({type: 'tool/call', data: {name: 'asset_onboarding', callId: 'asset-native-preview'}},
    {type: 'tool/result', data: {meta, message: {source: {kind: 'tool', callId: 'asset-native-preview'},
      content: f.definition.output.render({}, result.value)}}})
  assert.equal(latestShowUi({events: f.events}).callId, 'asset-native-preview')
  assert.equal(htmlMatchesPreview(data, result.value), true)
  assert.equal(htmlMatchesPreview({...data, preview_digest: 'f'.repeat(64)}, result.value), false)
  const altered = structuredClone(data); altered.table.rows[0][1] = '192.0.2.2'
  assert.equal(htmlMatchesPreview(altered, result.value), false)
  f.events.push({type: 'turn/end'}, {type: 'turn/start'}, {type: 'user/message', data: {
    id: 'typed-confirmation', source: {kind: 'user'}, content: [{type: 'text', text: '确认纳管'}]}})
  assert.doesNotThrow(() => priorPreview({sessionId: f.sid, messageId: 'typed-confirmation',
    request: '确认纳管', events: f.events}, result.value.preview_digest))
  assert.equal(f.definition.output.presentationMeta({}, {kind: 'status', local_entry_loaded: true}), null)
  const visible = JSON.parse(f.definition.output.render({}, result.value)[0].text)
  assert.equal(visible.presentation.native_card, true); assert.equal(visible.presentation.html, undefined)
  assert.equal(f.nested[0].parent, f.roots[0].token)
  assert.equal(f.nested[0].rootCallId, f.roots[0].rootCallId)
  assert.equal(f.nested[0].toolSet, f.roots[0].toolSet)
  assert.equal(f.nested[0].agent, f.roots[0].agent)
  assert.equal(f.nested[0].signal.aborted, false)
  assert.deepEqual(batch.additionalContexts.map(context => context.id), ['asset-ui-context'])
  assert.deepEqual(f.reads, ['list_soc_asset'])
})

test('asset preview respects the native show_ui guard without creating an interactive card', async t => {
  const f = await fixture(t, {denied: true}), batch = await f.execute()
  assert.equal(batch.results[0].result.isError, true)
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.reads, ['list_soc_asset'])
})

test('asset preview cannot claim presentation when the native HTML tool fails', async t => {
  const f = await fixture(t, {showError: true}), batch = await f.execute()
  assert.equal(batch.results[0].result.isError, true)
  assert.equal(f.calls.length, 1)
  assert.deepEqual(f.reads, ['list_soc_asset'])
})

test('原生资产预览成功后原样结束正文，模型没有机会重复清单', async t => {
  const f = await fixture(t), batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, false)
  f.recordPreview(result.value)

  await f.enterStep()
  const chunks = await f.stream()
  assert.deepEqual(chunks, [
    {type: 'block-start', index: 0, blockType: 'text'},
    {type: 'text-delta', index: 0, text: result.value.display_markdown},
    {type: 'block-end', index: 0, block: {type: 'text', text: result.value.display_markdown}},
    {type: 'finish', reason: {kind: 'stop'}},
  ])
  assert.equal(f.modelCalls, 0)
  assert.equal(f.calls.length, 1, '正式回复沿用已展示的原生卡片')
  assert.match(chunks[1].text, /## 2 待纳管清单$/u)
  assert.doesNotMatch(chunks[1].text, /^\s*\||可以直接确认/mu)
  await f.stream()
  assert.equal(f.modelCalls, 1, '交付只消费一次')
})

test('原生资产预览收尾核对本轮、当前用户、同次工具回执和卡片状态', async t => {
  for (const scenario of ['新用户消息', '旧轮次', '其他会话', '回执错误', '其他批次', '卡片不可用', '并行调用']) await t.test(scenario, async t => {
    const f = await fixture(t), batch = await f.execute(), result = batch.results[0].result
    assert.equal(result.isError, false)
    const value = structuredClone(result.value)
    if (scenario === '其他会话') value.session_id = 'session-other'
    if (scenario === '其他批次') value.preview_digest = 'f'.repeat(64)
    if (scenario === '卡片不可用') value.presentation.status = 'unavailable'
    f.recordPreview(value)
    if (scenario === '回执错误') f.events.at(-1).data.message.isError = true
    if (scenario === '并行调用') f.events.splice(-1, 0, {
      type: 'tool/call', data: {name: 'read', callId: 'other-call', turn: 1, step: 2},
    })
    const messages = scenario === '新用户消息' ? [{id: 'new-user', source: {kind: 'user'}}] : []
    await f.enterStep({turn: scenario === '旧轮次' ? 2 : 1, messages})
    await f.stream()
    assert.equal(f.modelCalls, 1)
  })
})

const queryRange = '192.0.2.1-192.0.2.8'
const queryTask = '2121777727133233154'
const taskSnapshot = (id, scope, {status = 'done', ready = false, range = queryRange} = {}) => scope
  ? {taskId: id, autoAdopt: false, includedRanges: range, scanTargetCount: 7, managedSkipped: 1}
  : {task: {id, status, total: 7, doneCount: status === 'done' ? 7 : 4, unreachableCount: 2, pendingCount: 0, adoptedCount: 0},
      findings: ready ? [{taskId: id, ip: '192.0.2.1', findingId: '23', alive: 1, identifyStatus: 'done'}] : []}
const accepted = (id, facts = {}) => ({kind: 'discovery', state: 'accepted', taskId: id,
  ranges: queryRange, excluded_ranges: '', next_action: 'query', facts})
const queryArgs = task_id => ({action: 'query', task_id})
const valueOf = async (f, args) => (await f.execute(args)).results[0].result

test('原发现运行经原生 SDK 续查，有候选进入预览，零候选正常结束', async t => {
  for (const eligible of [true, false]) await t.test(eligible ? '有候选' : '零候选', async t => {
    const runId = 'run-' + randomUUID(), previewTaskId = '2121777727133233153'
    const message = {id: 'request', source: {kind: 'user'},
      content: [{type: 'text', text: `对${queryRange}执行资产发现和纳管`}]}
    const sid = 'session-asset-native-' + randomUUID()
    const receipt = {schema_version: 'asset-onboarding/v1', session_id: sid, group_id: GROUP_ID,
      kind: 'discovery', state: 'accepted', autoAdopt: false, saved: false, ranges: queryRange, excluded_ranges: '',
      native_run_id: runId, native_group_digest: 'a'.repeat(64), native_phase: 'start', native_user_message_id: message.id,
      user_message: '原运行已受理，请等待结果。'}
    const events = [{type: 'turn/start', data: {turn: 1}}, {type: 'user/message', data: message},
      {type: 'tool/call', data: {name: 'asset_onboarding', callId: 'discover'}},
      {type: 'tool/result', data: {message: {source: {kind: 'tool', callId: 'discover'},
        content: [{type: 'text', text: JSON.stringify(receipt)}]}}},
      {type: 'tool/call', data: {name: 'asset_onboarding', callId: 'failed-query'}},
      {type: 'tool/result', data: {message: {source: {kind: 'tool', callId: 'failed-query'}, isError: true,
        content: [{type: 'text', text: 'value is not lossless JSON'}]}}}]
    const facts = taskSnapshot(queryTask, false, {ready: true})
    Object.assign(facts.task, {pendingCount: Number(eligible), unreachableCount: Number(!eligible),
      coverageJson: {includedRanges: queryRange, excludedRanges: '', previewTaskId, autoAdopt: false}})
    facts.findings[0].alive = Number(eligible)
    const filename = 'discovery.json', contentType = 'application/json'
    const body = JSON.stringify({schema_version: 'asset-discovery/v1', run_id: runId,
      ranges: queryRange, excluded_ranges: '', autoAdopt: false, taskId: queryTask, previewTaskId,
      facts, completion: {status: 'completed', complete: true}})
    const f = await fixture(t, {
      replay: {header: {id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0}, events},
      composition: {
        get_composition_run(args) {
          assert.deepEqual(args, {run_id: runId})
          return {run_id: runId, composition_id: 'asset-discovery', status: 'completed',
            artifacts: [{id: 'discovery', filename, contentType, bytes: Buffer.byteLength(body)}]}
        },
        get_composition_artifact(args) {
          assert.deepEqual(args, {run_id: runId, artifactId: 'discovery'})
          return {filename, contentType, body}
        },
      },
    })
    await f.enterStep({turn: 2, step: 1, messages: [f.appendUser('继续')]})
    const {block: query} = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')
    assert.deepEqual(JSON.parse(query.arguments), {action: 'query'})
    const {result} = (await f.execute(JSON.parse(query.arguments), query.id)).results[0]
    assert.equal(result.isError, false, JSON.stringify(result))
    const {value} = result
    assert.equal(value.native_run_id, runId)
    assert.equal(value.state, 'completed')
    assert.equal(value.ready_for_preview, eligible)
    assert.equal(value.saved, false)
    f.recordResult(value, {id: query.id})
    await f.enterStep({turn: 2, step: 2})
    const reply = await f.stream()
    const reads = ['get_composition_run', 'get_composition_artifact']
    if (eligible) {
      assert.equal(Object.hasOwn(value, 'user_message'), false)
      assert.equal(value.next_action, 'preview')
      const {block: preview} = reply.find(chunk => chunk.block?.type === 'tool-call')
      const args = JSON.parse(preview.arguments)
      assert.deepEqual(args, {action: 'preview', source: {kind: 'discovery', evidence_id: value.evidence_id}})
      const {result} = (await f.execute(args, preview.id)).results[0]
      assert.equal(result.isError, false, JSON.stringify(result))
      assert.equal(result.value.presentation.status, 'presented')
      assert.equal(result.value.summary.pending, 1)
      assert.equal(result.value.summary.baseline_unknown, 0)
      assert.equal(result.value.assets[0].findingId, facts.findings[0].findingId)
      assert.equal(result.value.saved, false)
      assert.equal(f.calls.length, 1)
      reads.push('list_soc_asset')
    } else {
      assert.equal(value.next_action, 'none')
      assert.match(value.user_message, /没有可纳管的候选/)
      assert.ok(reply.every(chunk => chunk.block?.type !== 'tool-call'))
      assert.equal(f.calls.length, 0)
    }
    assert.deepEqual(f.reads, reads)
    assert.equal(f.modelCalls, 0)
  })
})

test('资产任务接受无固定长度的规范十进制文本及历史安全整数', async t => {
  const prefix = '7123781331989164033'
  for (const [receipt, contract] of [[prefix, {type: 'string'}], [prefix + '1', {type: 'string'}],
    [prefix + '2'.repeat(13), {type: 'string'}], [prefix + '3'.repeat(241), {type: 'string'}],
    [23123, {type: 'integer'}], [23124, {type: 'string'}]]) await t.test(`${String(receipt).length} 字符 · ${contract.type}`, async t => {
    const f = await fixture(t, {discovery: accepted(receipt), taskContract: contract, query: taskSnapshot})
    const result = await valueOf(f, queryArgs(String(receipt)))
    assert.equal(result.isError, false)
    assert.equal(result.value.taskId, String(receipt))
    assert.equal(result.value.state, 'completed')
    assert.equal(result.value.ready_for_preview, false)
    const id = contract.type === 'integer' ? receipt : String(receipt)
    assert.deepEqual(f.reads, [{scope: false, id}, {scope: true, id}])
  })
  for (const invalid of [9007199254740992, '001', '1e3', '12\n', ' 12', '"12"', '0', '９']) assert.equal(normalizeTaskId(invalid), null)
})

test('重建运行时后沿用长任务号的启动日志，且不重复发送启动', async t => {
  const taskId = '3'.repeat(260), previewHash = 'original-preview'
  const prepared = {taskId, stage: 'preview', autoAdopt: false, includedRanges: queryRange, previewHash}
  const discovery = {...accepted(taskId, {prepared}), state: 'not_submitted'}
  const starts = []
  const query = (id, scope) => scope
    ? {...taskSnapshot(id, scope), stage: 'preview', requiresConfirmation: true, canStart: true, previewHash}
    : taskSnapshot(id, scope, {status: 'prepared'})
  const start = args => { starts.push(args); return {taskId} }
  const first = await fixture(t, {discovery, query, start})
  first.appendUser(`继续扫描 ${queryRange}`)
  const resume = {action: 'resume', ranges: queryRange}
  const started = await valueOf(first, resume)
  assert.equal(started.isError, false, JSON.stringify(started))
  assert.equal(started.value.state, 'accepted')

  const header = {id: first.sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0}
  const restored = await fixture(t, {query, start, replay: {header, events: [...first.events]}})
  const result = await valueOf(restored, resume)
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.equal(result.value.taskId, taskId)
  assert.equal(result.value.replayed, true)
  assert.deepEqual(starts, [{taskId, body: {previewHash}}])
})

test('紧接发现的继续按真实证据调用原生只读工具并确定性结束', async t => {
  const f = await fixture(t, {discovery: accepted(queryTask), query: taskSnapshot})
  const message = f.appendUser('继续')
  await f.enterStep({turn: 2, step: 1, messages: [message]})
  const streamed = await f.stream()
  const call = streamed.find(chunk => chunk.block?.type === 'tool-call').block
  assert.deepEqual(JSON.parse(call.arguments), {action: 'query', source: {kind: 'discovery', evidence_id: f.evidence}})
  assert.equal(call.name, 'asset_onboarding')
  const result = (await f.execute(JSON.parse(call.arguments), call.id)).results[0].result
  assert.equal(result.isError, false)
  assert.equal(result.value.taskId, queryTask)
  f.recordResult(result.value, {id: call.id})
  await f.enterStep({turn: 2, step: 2})
  const reply = await f.stream()
  assert.equal(reply[1].text, result.value.display_markdown)
  assert.match(reply[1].text, /目标地址 7 · 已扫描 7 · 已纳管跳过 1 · 已响应 未知 · 未响应 2 · 可进入预览 0/)
  assert.equal(f.modelCalls, 0)
  assert.deepEqual(f.reads.map(call => call.id), [queryTask, queryTask])
  assert.equal(f.calls.length, 0)
})

test('继续查询在候选就绪时也只返回状态', async t => {
  const f = await fixture(t, {discovery: accepted(queryTask), query: (id, scope) => taskSnapshot(id, scope, {ready: true})})
  await f.enterStep({turn: 2, step: 1, messages: [f.appendUser('继续查询')]})
  const {block} = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')
  const result = (await f.execute(JSON.parse(block.arguments), block.id)).results[0].result
  assert.equal(result.value.ready_for_preview, true)
  f.recordResult(result.value, {id: block.id})
  await f.enterStep({turn: 2, step: 2})
  assert.match((await f.stream())[1].text, /可回复“查看待纳管清单”进入预览/)
  assert.equal(f.modelCalls, 0)
  assert.equal(f.calls.length, 0)
  assert.equal(f.reads.length, 2)
})

test('候选明细超过预算时继续查询仍以确定性状态结束', async t => {
  const f = await fixture(t, {discovery: accepted(queryTask), query(id, scope) {
    const snapshot = taskSnapshot(id, scope, {ready: true})
    if (!scope) snapshot.findings = Array.from({length: 800}, (_, index) =>
      ({...snapshot.findings[0], findingId: String(index + 1), suggestName: 'a'.repeat(250)}))
    return snapshot
  }})
  await f.enterStep({turn: 2, step: 1, messages: [f.appendUser('继续查询')]})
  const {block} = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')
  const result = (await f.execute(JSON.parse(block.arguments), block.id)).results[0].result
  assert.equal(result.isError, false, JSON.stringify(result))
  assert.equal(result.value.output_limited, true)
  assert.equal(result.value.ready_for_preview, false)
  assert.equal(result.value.taskId, queryTask)
  assert.equal(result.value.ready_count, 800)
  assert.ok(result.value.raw_evidence.evidence_id)
  f.recordResult(result.value, {id: block.id})
  await f.enterStep({turn: 2, step: 2})
  assert.match((await f.stream())[1].text, /可进入预览 800[\s\S]*候选明细超过本轮输出预算/)
  assert.equal(f.modelCalls, 0)
  assert.equal(f.calls.length, 0)
  assert.equal(f.reads.length, 2)
})

if (process.env.ASSET_SESSION_REPLAY) test('离线 v4 原始会话的继续查询只读取 execution 和原 preview scope', async t => {
  const [header, ...events] = (await readFile(process.env.ASSET_SESSION_REPLAY, 'utf8')).trim().split('\n').map(JSON.parse)
  const continuation = events.findIndex(event => event.type === 'user/message' && event.data.source.kind === 'user'
    && event.data.content.some(part => part.type === 'text' && part.text === '继续'))
  assert.ok(continuation > 0)
  const preceding = events.slice(0, continuation + 1)
  const receipt = preceding.filter(event => event.type === 'tool/result').flatMap(event => {
    try { return [JSON.parse(event.data.message.content[0].text)] } catch { return [] }
  }).find(value => value.kind === 'discovery' && value.state === 'accepted')
  assert.ok(receipt?.facts?.started?.task)
  const f = await fixture(t, {replay: {header, events: preceding}, query(_id, scope) {
    return scope ? receipt.facts.scope : {task: {...receipt.facts.started.task, status: 'done',
      doneCount: receipt.facts.started.task.total, pendingCount: 0}, findings: []}
  }})
  const turn = preceding.findLast(event => event.type === 'turn/start').data.turn
  await f.enterStep({turn, step: 1, messages: [preceding.at(-1).data]})
  const {block} = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')
  const args = JSON.parse(block.arguments)
  assert.deepEqual(args, {action: 'query', source: {kind: 'discovery', evidence_id: receipt.evidence_id}})
  const {value, isError} = (await f.execute(args, block.id)).results[0].result
  assert.equal(isError, false)
  assert.equal(value.taskId, receipt.taskId)
  assert.equal(value.state, 'completed')
  assert.deepEqual(f.reads, [{scope: false, id: receipt.taskId}, {scope: true, id: receipt.previewTaskId}])
  f.recordResult(value, {turn, id: block.id})
  await f.enterStep({turn, step: 2})
  assert.ok((await f.stream())[1].text.includes(receipt.taskId))
  assert.equal(f.modelCalls, 0)
  assert.equal(f.calls.length, 0)
})

test('受理后的下一步自动绑证据，任务冲突和范围错配停止接续', async t => {
  const f = await fixture(t, {discovery: accepted(queryTask), query: taskSnapshot})
  for (const event of f.events.slice(-2)) Object.assign(event.data, {turn: 1, step: 1})
  await f.enterStep({turn: 1, step: 2})
  assert.equal(JSON.parse((await f.stream())[2].block.arguments).source.evidence_id, f.evidence)
  f.recordResult({...accepted(queryTask + '1'), schema_version: 'asset-onboarding/v1', session_id: f.sid, group_id: GROUP_ID,
    evidence_id: 'a'.repeat(64)}, {turn: 1, step: 3})
  const message = f.appendUser('继续查询')
  await f.enterStep({turn: 2, step: 1, messages: [message]})
  const reply = (await f.stream())[1].text
  assert.match(reply, /请指定要查询的完整任务号/)
  assert.ok(reply.includes(queryTask) && reply.includes(queryTask + '1'))
  assert.equal(f.reads.length, 0)
  const badScope = await fixture(t, {discovery: accepted(queryTask), query: (id, scope) =>
    taskSnapshot(id, scope, {ready: true, range: '192.0.2.20-192.0.2.30'})})
  const result = await valueOf(badScope, queryArgs(queryTask))
  assert.equal(result.value.state, 'unknown')
  assert.equal(result.value.ready_for_preview, false)
  assert.equal(result.value.attempts, 1)
  assert.equal(badScope.reads.length, 2)
})

test('按完整长任务号消解歧义，后续仍只读同一原任务', async t => {
  const prefix = '2'.repeat(259)
  const [first, second, unknown] = ['1', '2', '3'].map(suffix => prefix + suffix)
  const evidence = 'a'.repeat(64)
  const f = await fixture(t, {discovery: accepted(first), query: (id, scope) => taskSnapshot(id, scope, {ready: true})})
  f.recordResult({...accepted(second), schema_version: 'asset-onboarding/v1', session_id: f.sid, group_id: GROUP_ID,
    evidence_id: evidence}, {turn: 1, step: 2})

  const enterBeforeMessageRecorded = async (input, turn) => {
    const message = f.appendUser(input, turn)
    const event = f.events.pop()
    await f.enterStep({turn, step: 1, messages: [message]})
    f.events.push(event)
  }

  await enterBeforeMessageRecorded('继续查询', 2)
  const choices = (await f.stream())[1].text
  assert.ok(choices.includes(first) && choices.includes(second))

  await enterBeforeMessageRecorded(unknown, 3)
  assert.match((await f.stream())[1].text, /没有这个完整任务号/)
  assert.deepEqual(f.reads, [])

  let selectedEvidence = evidence
  for (const [turn, input] of [[4, `查询原任务号：${second}`], [5, '继续']]) {
    await enterBeforeMessageRecorded(input, turn)
    const {block} = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')
    const args = JSON.parse(block.arguments)
    assert.deepEqual(args, {action: 'query', source: {kind: 'discovery', evidence_id: selectedEvidence}})
    const result = (await f.execute(args, block.id)).results[0].result
    assert.equal(result.isError, false)
    assert.equal(result.value.taskId, second)
    assert.equal(result.value.ready_for_preview, true)
    selectedEvidence = result.value.evidence_id
    f.recordResult(result.value, {turn, id: block.id})
    await f.enterStep({turn, step: 2})
    assert.match((await f.stream())[1].text, /可回复“查看待纳管清单”进入预览/)
  }
  assert.equal(f.modelCalls, 0)
  assert.deepEqual(f.reads, [
    {scope: false, id: second}, {scope: true, id: second}, {scope: false, id: second}, {scope: true, id: second},
  ])
  assert.equal(f.calls.length, 0)
})

test('历史 prepared 只读恢复，上游契约拒绝保留长任务号', async t => {
  const longId = queryTask + '1'.repeat(241)
  const historical = {...accepted(null, {prepared: {taskId: longId, autoAdopt: false,
    includedRanges: queryRange, previewHash: 'original', stage: 'preview'}}), state: 'unknown'}
  const query = (id, scope) => taskSnapshot(id, scope, {ready: true})
  const f = await fixture(t, {discovery: historical, query})
  const fetched = await valueOf(f, queryArgs(longId))
  assert.equal(fetched.value.taskId, longId)
  assert.equal(fetched.value.state, 'completed')
  assert.equal(fetched.value.recovered_prepared_query_only, true)
  assert.equal(fetched.value.ready_for_preview, false)
  assert.equal(fetched.value.write_authorized, false)
  assert.equal(f.reads.length, 2)
  const legacy = await fixture(t, {discovery: historical, taskContract: {type: 'number'}, query})
  const incompatible = await valueOf(legacy, queryArgs(longId))
  assert.equal(incompatible.value.taskId, longId)
  assert.equal(incompatible.value.state, 'unknown')
  assert.equal(incompatible.value.diagnostic.code, 'ASSET_TASK_ID_CONTRACT_MISMATCH')
  assert.deepEqual(legacy.reads, [])
})

test('资产任务读取仅重试瞬时故障并严格核验完成条件', async t => {
  let reads = 0
  const f = await fixture(t, {discovery: accepted(queryTask), query(id, scope) {
    if (!scope && ++reads === 1) throw Object.assign(new Error('temporary unavailable'), {status: 503})
    return taskSnapshot(id, scope, {status: reads === 2 ? 'running' : 'done', ready: true})
  }})
  const result = await valueOf(f, queryArgs(queryTask))
  assert.equal(result.value.attempts, 3)
  assert.equal(result.value.ready_for_preview, true)
  assert.equal(result.value.ready_count, 1)
  assert.equal(f.reads.length, 5)
  assert.equal(f.calls.length, 0)
  const incomplete = await fixture(t, {discovery: accepted(queryTask), query(id, scope) {
    const data = taskSnapshot(id, scope, {ready: true})
    if (!scope) delete data.task.doneCount
    return data
  }})
  const readback = await valueOf(incomplete, queryArgs(queryTask))
  assert.equal(readback.value.state, 'completed')
  assert.equal(readback.value.ready_count, null)
  assert.equal(readback.value.ready_for_preview, false)
})

test('任务和范围读取共享单次预算，超时取消底层读取后有界重试', async t => {
  let attempts = 0, cancelled = false
  const f = await fixture(t, {discovery: accepted(queryTask), async query(id, scope, signal) {
    if (scope && ++attempts === 1) {
      await assert.rejects(delay(10_000, undefined, {signal}), {name: 'AbortError'})
      cancelled = true
    }
    return taskSnapshot(id, scope)
  }})
  const start = performance.now()
  const result = await valueOf(f, queryArgs(queryTask))
  assert.ok(performance.now() - start < 20_000)
  assert.equal(cancelled, true)
  assert.equal(result.value.attempts, 2)
  assert.equal(result.value.state, 'completed')
  assert.deepEqual(f.reads.map(call => call.scope), [false, true, false, true])
})
