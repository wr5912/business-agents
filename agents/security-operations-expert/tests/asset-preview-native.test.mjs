import assert from 'node:assert/strict'
import test from 'node:test'
import {Context} from '@deepseek-ai/cordis'
import {SystemPrompt} from '@deepseek-ai/dsh-system-prompt'
import {ToolRuntime} from '@deepseek-ai/dsh-tools'
import {apply as applyNative} from '@deepseek-ai/dsh-tool-executor-native'
import {createScope} from '@deepseek-ai/dsh-scope'
const {apply, inject, GROUP_ID, latestShowUi, htmlMatchesPreview, priorPreview} =
  await import(process.env.ASSET_RUNTIME_PATH || '../dsh/managed/asset-onboarding-runtime.ts')

async function fixture(t, {denied = false, showError = false} = {}) {
  const sid = 'session-asset-native-' + t.name, evidence = 'b'.repeat(64)
  const taskId = '2121777727133233154', findingId = '123'
  const counts = {total: 1, doneCount: 1, pendingCount: 1, unreachableCount: 0, adoptedCount: 0}
  const source = {schema_version: 'asset-onboarding/v1', group_id: GROUP_ID, session_id: sid,
    kind: 'discovery-result', evidence_id: evidence, taskId, state: 'completed',
    completion_contract_verified: true, evidence_complete: true, candidate_complete: true,
    authorized_ranges: '192.0.2.1', counts, candidate_summary: [{ip: '192.0.2.1', findingId}],
    facts: {task: {id: taskId, status: 'done', ...counts},
      findings: [{ip: '192.0.2.1', findingId, alive: 1, identifyStatus: 'done'}]}}
  const events = [{type: 'turn/start'}, {type: 'user/message', data: {id: 'request', source: {kind: 'user'},
    content: [{type: 'text', text: '展示本次发现的待纳管清单'}]}},
    {type: 'tool/call', data: {name: 'asset_onboarding', callId: 'source'}},
    {type: 'tool/result', data: {message: {source: {kind: 'tool', callId: 'source'},
      content: [{type: 'text', text: JSON.stringify(source)}]}}}]
  const ctx = new Context(), controller = new AbortController()
  const calls = [], roots = [], nested = [], reads = []
  const agent = {id: sid, session: {id: sid,
    header: {id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0},
    snapshotEvents: () => events}}
  const services = await ctx.plugin({name: 'asset-native-fixture', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner); applyNative(inner)
    inner.provide('mcpSessionManager', {
      async listGroupTools() { return {tools: [{name: 'list_soc_asset', _meta: {
        'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master', sourceName: 'list_soc_asset', kind: 'tool'},
      }}], _meta: {'io.deepseek.dsh/mcp-group-target': {version: 2, digest: 'a'.repeat(64)}}} },
      async callGroupTool(_group, _version, name) {
        reads.push(name); assert.equal(name, 'list_soc_asset', 'Preview must never write to SOC')
        return {structuredContent: {code: 200, data: {rows: [], total: 0}}}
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
  return {calls, roots, nested, reads, events, sid, definition: ctx.tools.get('asset_onboarding', agent), async execute() {
    const toolSet = await ctx.tools.resolve({agent, signal: controller.signal,
      modelSelection: {provider: 'offline', model: 'fixture'}})
    try {
      return await ctx.tools.execute({agent, signal: controller.signal, toolSet, calls: [{
        id: 'asset-native-preview', name: 'asset_onboarding', arguments: JSON.stringify({action: 'preview',
          source: {kind: 'discovery', evidence_id: evidence}, assets: [{ip: '192.0.2.1', hostname: '真实字段', findingId}]}),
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
