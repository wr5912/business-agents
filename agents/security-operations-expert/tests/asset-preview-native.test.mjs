import { markAgentLoopRequest } from '@deepseek-ai/dsh-llm'
import assert from 'node:assert/strict'
import {createHash, randomUUID} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {setTimeout as delay} from 'node:timers/promises'
import test from 'node:test'
import {Context} from '@deepseek-ai/cordis'
import {SystemPrompt} from '@deepseek-ai/dsh-system-prompt'
import {ToolRuntime} from '@deepseek-ai/dsh-tools'
import {ToolStep} from '@deepseek-ai/dsh-tools/pipeline'
import {apply as applyNative} from '@deepseek-ai/dsh-tool-registry-native'
import {createScope} from '@deepseek-ai/dsh-scope'
import {createMcpToolDefinition} from '@deepseek-ai/dsh-mcp-client'
import {isolateAssetState} from './asset-test-state.mjs'
import {assetWorkbookBytes} from './asset-xlsx-fixture.mjs'
import {apply as applyGuard, inject as injectGuard} from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

await isolateAssetState()
const {apply, inject, GROUP_ID, latestShowUi, htmlMatchesPreview, priorPreview, normalizeTaskId} =
  await import(process.env.ASSET_RUNTIME_PATH || '../dsh-home/profiles/web/harness-bundle/plugins/asset-onboarding-runtime.mjs')

async function fixture(t, {denied = false, showError = false, withoutUi = false, showStatus = 'presented', wrongUiId = false, discovery, omitInitialDiscovery = false, inventorySnapshot, taskContract = {type: 'string'}, query, start, replay, compositionReplies = {}, inventory = {}, direct, attachmentStream} = {}) {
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
    ...(!omitInitialDiscovery ? [{type: 'tool/call', data: {name: 'asset_onboarding', callId: 'source'}},
    {type: 'tool/result', data: {message: {source: {kind: 'tool', callId: 'source'},
      content: [{type: 'text', text: JSON.stringify(discovery ? {...source, ...discovery} : source)}]}}}] : [])]
  const ctx = new Context(), controller = new AbortController()
  const calls = [], roots = [], nested = [], reads = []
  const agent = {id: sid, session: {id: sid,
    header: replay?.header ?? {id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0},
    snapshotEvents: () => events}}
  const services = await ctx.plugin({name: 'asset-native-fixture', apply(inner) {
    new SystemPrompt(inner, SystemPrompt.Config({}))
    new ToolRuntime(inner); applyNative(inner)
    if (attachmentStream) inner.provide('attachments', {readFileStream: attachmentStream})
    inner.provide('businessCompositionResults', {supports: group => group === GROUP_ID, async read({groupId, runId, kind, artifactId}) {
      assert.equal(groupId, GROUP_ID)
      const name = 'get_composition_' + kind
      reads.push(name)
      const reply = compositionReplies[name]
      const result = typeof reply === 'function' ? reply({run_id: runId, ...(artifactId && {artifactId})}) : reply
      return {structuredContent: {ok: true, result}}
    }})
    inner.provide('mcpSessionManager', {
      ...(direct && {
        resolveTool(group, name) { return !direct.nativeOnly && group === GROUP_ID && name === 'discover_assets' ? direct.name : undefined },
        ...(direct.nativeOnly && {currentGroup(group, version) { return group === GROUP_ID && version === 2 ? {targetDigest: 'a'.repeat(64)} : undefined }}),
      }),
      async listGroupTools() { return {tools: [...Object.keys(compositionReplies).filter(name => name === 'discover_assets').map(name => ({
        name, _meta: {'io.deepseek.dsh/mcp-group-tool': {serverId: 'platform-compositions', sourceName: name, kind: 'tool'}},
      })), ...(query ? [false, true].map(scope => ({
        name: scope ? 'get_soc_discovery_tasks_scope' : 'get_soc_discovery_tasks_by_task_id',
        inputSchema: {type: 'object', required: ['taskId'], properties: {taskId: taskContract}},
        _meta: {'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master',
          sourceName: scope ? 'get_soc_discovery_tasks_scope' : 'get_soc_discovery_tasks_by_task_id',
          sourceUri: `/soc/discovery/tasks/{taskId}${scope ? '/scope' : ''}`, kind: 'template'}},
      })) : []), ...(start ? [{name: 'start_soc_discovery_tasks',
        inputSchema: {type: 'object', properties: {taskId: taskContract}},
        _meta: {'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master', sourceName: 'start_soc_discovery_tasks', kind: 'tool'}},
      }] : []), {name: 'list_soc_asset', inputSchema: {type: 'object', properties: {deptId: {type: 'integer'}}}, _meta: {
        'io.deepseek.dsh/mcp-group-tool': {serverId: 'ai-soc-master', sourceName: 'list_soc_asset', kind: 'tool', httpOperation: {method: 'GET', path: '/soc/asset/list'}},
      }}], _meta: {'io.deepseek.dsh/mcp-group-target': {version: 2, digest: 'a'.repeat(64)}}} },
      async callGroupTool(_group, _version, name, args, _meta, exec) {
        assert.ok(!name.startsWith('get_composition_'), '管理查询不能通过公开组调用')
        if (query && name.startsWith('get_soc_discovery_tasks')) {
          const scope = name.endsWith('_scope'), path = `/soc/discovery/tasks/{taskId}${scope ? '/scope' : ''}`
          const uri = `mcp-group:/${GROUP_ID}/ai-soc-master/t/${Buffer.from(path).toString('base64url')}?taskId=${args.taskId}`
          reads.push({scope, id: args.taskId})
          const data = await query(args.taskId, scope, exec.signal)
          return {structuredContent: {contents: [{uri, text: JSON.stringify({code: 200, data})}]}}
        }
        if (start && name === 'start_soc_discovery_tasks') return {structuredContent: {code: 200, data: await start(args)}}
        assert.equal(name, 'list_soc_asset', 'The inventory fixture must never write')
        if (inventorySnapshot && !args.ip) {
          reads.push({name, args})
          return {structuredContent: {contents: [{text: JSON.stringify({code: 200, data: inventorySnapshot(args.assetType)})}]}}
        }
        reads.push(name)
        const snapshot = inventory[args.ip] ?? []
        const data = Array.isArray(snapshot) ? {rows: snapshot, total: snapshot.length} : snapshot
        return {structuredContent: {contents: [{text: JSON.stringify({code: 200, data})}]}}
      },
    })
    if (direct) {
      inner.tools.register(createMcpToolDefinition(inner, {name: direct.name, rawName: 'discover_assets', inputSchema: {type: 'object'},
        async call(args) {
          reads.push({name: 'discover_assets', args})
          return {structuredContent: {ok: true, result: {run_id: direct.runId, status: 'accepted', composition_id: 'asset-discovery'}}}
        }}))
    }
    inner.on('tools/execute', (exec, next) => {
      if (exec.name === 'asset_onboarding') roots.push(exec)
      if (exec.name === 'show_ui') nested.push(exec)
      return next()
    })
    inner.tools.guard(exec => denied && exec.name === 'show_ui' ? '固定界面权限拒绝' : undefined)
    if (!withoutUi) inner.tools.register({name: 'show_ui', description: 'Offline presentation fixture',
      parameters: {type: 'object', required: ['html'], properties: {html: {type: 'string'}, title: {type: 'string'}}},
      output: {schema: {type: 'object'}, render: (_args, value) => [{type: 'text', text: JSON.stringify(value)}]},
      async execute(args, exec) {
        calls.push({args, exec})
        exec.deferContext({id: 'asset-ui-context', role: 'user', source: {kind: 'plugin', plugin: 'fixture'},
          content: [{type: 'text', text: '固定展示上下文'}]})
        if (showError) throw new Error('固定展示失败')
        return {status: showStatus, ui_id: wrongUiId ? 'wrong-ui' : exec.callId}
      },
    })
  }})
  const scope = createScope(ctx, agent); agent.ctx = scope.ctx
  const plugin = await ctx.plugin({name: 'asset-native-subject', inject, apply})
  const guard = direct ? await ctx.plugin({name: 'asset-native-business-guard', inject: injectGuard, apply: applyGuard}) : undefined
  t.after(async () => {await guard?.dispose(); await plugin.dispose(); await scope.dispose(); await services.dispose(); await ctx.fiber.dispose()})
  const definition = ctx.tools.get('asset_onboarding', agent)
  let modelCalls = 0
  return {calls, roots, nested, reads, events, sid, definition, evidence, findingId, get modelCalls() { return modelCalls },
    appendUser(content, turn = 2) {
      const message = {id: `request-${turn}`, source: {kind: 'user'}, content: [{type: 'text', text: content}]}
      events.push({type: 'turn/end', data: {turn: turn - 1}}, {type: 'turn/start', data: {turn}},
        {type: 'user/message', data: message})
      return message
    },
    recordResult(value, {turn = 2, step = 1, id = 'asset-query', tool = 'asset_onboarding', isError = false} = {}) {
      events.push({type: 'tool/call', data: {name: tool, callId: id, turn, step}},
        {type: 'tool/result', data: {turn, step, message: {source: {kind: 'tool', callId: id}, isError,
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
      for await (const chunk of ctx.waterfall('llm/stream', markAgentLoopRequest({sessionId: sid, signal: controller.signal}), async function* () {
        modelCalls++
        yield {type: 'text-delta', text: '| 序号 | IP | 部署形态 |\n| 1 | 192.0.2.1 | |\n可以直接确认。'}
      })) chunks.push(chunk)
      return chunks
    },
    async execute(args = {action: 'preview', source: {kind: 'discovery', evidence_id: evidence},
      assets: [{ip: '192.0.2.1', hostname: '真实字段', findingId}]}, id = 'asset-native-preview', tool = 'asset_onboarding') {
    const toolStep = ToolStep.capture(ctx.tools, agent)
    return ctx.tools.execute({agent, signal: controller.signal, toolStep, calls: [{
      id, name: tool, arguments: JSON.stringify(args),
    }]})
  }}
}

test('native tools accept bound workbook bytes, preserve sheet and row identities, and preview without writing', async t => {
  let bytes = assetWorkbookBytes(), streamReads = 0
  const f = await fixture(t, {async *attachmentStream() {
    streamReads++
    yield bytes.subarray(0, 64)
    yield bytes.subarray(64)
  }})
  const attach = (turn) => {
    const attachmentId = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
    const message = f.appendUser('核对本次附件，不扫描、不登记', turn)
    message.content.push({type: 'file', attachment: {attachmentId, name: `合成资产表-${turn}.xlsx`, bytes: bytes.length}})
    return attachmentId
  }
  const run = async (args, id) => {
    const {result} = (await f.execute(args, id)).results[0]
    assert.equal(result.isError, false, JSON.stringify(result.content))
    return result.value
  }
  const id = attach(2)
  const listed = await run({action: 'attachments'}, 'xlsx-list')
  assert.deepEqual(listed.attachments.map(item => item.attachment_id), [id])
  const denied = await run({action: 'read_excel', attachment_id: 'sha256:' + '0'.repeat(64)}, 'xlsx-foreign')
  assert.equal(denied.code, 'ATTACHMENT_NOT_IN_SESSION')
  assert.equal(streamReads, 0)
  const result = await run({action: 'read_excel', attachment_id: id}, 'xlsx-read')
  assert.equal(result.kind, 'workbook')
  assert.equal(result.complete, true)
  assert.equal(result.import_authorized, false)
  assert.deepEqual(result.sheets.map(sheet => [sheet.name, sheet.rows.map(row => row.row)]), [['交换设备', [1, 2]], ['主机', [1, 2]]])
  assert.deepEqual(f.reads, [])
  f.recordResult(result, {id: 'xlsx-read'})
  const assets = result.sheets.map(sheet => {
    const [ip, hostname, assetType] = sheet.rows[1].cells.map(cell => cell.value)
    return {ip, hostname, assetType}
  })
  const foreignIP = '192.0.2.99'
  f.recordResult({...result, attachment: {...result.attachment, name: foreignIP}}, {id: 'xlsx-read-metadata'})
  const rejected = (await f.execute({action: 'preview', source: {kind: 'excel', attachment_id: id}, assets: [{ip: foreignIP}]}, 'xlsx-fake-candidate')).results[0].result
  assert.equal(rejected.isError, true)
  assert.match(JSON.stringify(rejected.content), /没有所选来源的实际设备记录/u)
  assert.deepEqual(f.reads, [])
  const preview = await run({action: 'preview', source: {kind: 'excel', attachment_id: id}, assets}, 'xlsx-preview')
  assert.equal(preview.route, 'manual')
  assert.equal(preview.saved, false)
  assert.deepEqual(preview.assets.map(x => [x.ip, x.hostname, x.assetType]), assets.map(x => [x.ip, x.hostname, x.assetType]))
  assert.deepEqual(f.reads, ['list_soc_asset', 'list_soc_asset'])
  bytes = assetWorkbookBytes({formula: true})
  const bad = await run({action: 'read_excel', attachment_id: attach(3)}, 'xlsx-formula')
  assert.equal(bad.code, 'ACTIVE_CONTENT')
  assert.equal(bad.sheets, undefined)
  assert.equal(streamReads, 2)
  assert.deepEqual(f.reads, ['list_soc_asset', 'list_soc_asset'])
})

test('xlsx preview binds each device to a unique address cell, not a gateway or ambiguous row', async t => {
  const good = [['设备名称','ＩＰ 地址','网关','备注'], ['甲','192.0.2.1','192.0.2.99','192.0.2.98']]
  for (const [label, layout, ip, failure, parseCode] of [
    ['address column is not the first column', [good], '192.0.2.1', null],
    ['gateway cell is not a candidate', [good], '192.0.2.99', /没有所选来源的实际设备记录/u],
    ['note cell is not a candidate', [good], '192.0.2.98', /没有所选来源的实际设备记录/u],
    ['ambiguous address columns', [[['IP','管理 IP'], ['192.0.2.1','192.0.2.2']]], '192.0.2.1', /多个可能的设备地址列|第 1 列「IP」、第 2 列「管理 IP」/u, 'AMBIGUOUS_IP_HEADER'],
    ['same address in two worksheets', [good,[['设备地址'],['192.0.2.1']]], '192.0.2.1', /「交换设备」第2行、「主机」第2行|主机第2行的 IP 与交换设备第2行重复/u, 'DUPLICATE_ASSET_IP'],
  ]) await t.test(label, async t => {
    const bytes = assetWorkbookBytes({layout}), id = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
    const f = await fixture(t, {async *attachmentStream() { yield bytes }})
    const message = f.appendUser('请预览上传的资产设备，不扫描、不登记')
    message.content.push({type: 'file', attachment: {attachmentId: id, name: '设备来源.xlsx', bytes: bytes.length}})
    const {result: parsed} = (await f.execute({action: 'read_excel', attachment_id: id}, 'read-column-workbook')).results[0]
    assert.equal(parsed.isError, false, JSON.stringify(parsed.content))
    if (parseCode && parsed.value.kind === 'error') {
      assert.equal(parsed.value.code, parseCode)
      assert.match(parsed.value.error, failure)
      assert.equal(parsed.value.import_candidates, undefined)
    } else {
      assert.equal(parsed.value.kind, 'workbook', JSON.stringify(parsed.value))
    }
    f.recordResult(parsed.value, {id: 'read-column-workbook'})
    const {result} = (await f.execute({action: 'preview', source: {kind: 'excel', attachment_id: id},
      assets: [{ip, hostname: '甲', assetType: 'host'}]})).results[0]
    if (failure) {
      assert.equal(result.isError, true)
      assert.match(JSON.stringify(result.content), parsed.value.kind === 'error' ? /不能使用失败、未知或不完整来源/u : failure)
      assert.deepEqual(f.reads, [])
      assert.deepEqual(f.calls, [])
    } else {
      assert.equal(result.isError, false, JSON.stringify(result.content))
      assert.deepEqual(result.value.workbook_rows, [{ip, sheet: '交换设备', row: 2, column_index: 1}])
      assert.deepEqual(f.reads, ['list_soc_asset'])
      assert.equal(result.value.saved, false)
    }
  })
})

test('workbook scope quantifies unselected and unresolved rows without inspecting them in SOC', async t => {
  const asset = {ip: '192.0.2.1', hostname: '合成设备甲', assetType: 'switch'}
  const layout = [[['设备地址','设备名称'], ['192.0.2.1','合成设备甲'], ['', '缺地址的设备'], ['不是地址', '坏地址的设备']], [['说明'], ['未标出地址列']]]
  const bytes = assetWorkbookBytes({layout}), id = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
  const f = await fixture(t, {inventory: {[asset.ip]: [{...asset, assetId: '100'}]}, async *attachmentStream() { yield bytes }})
  const upload = f.appendUser('只核对选中设备，不扫描或登记')
  upload.content.push({type: 'file', attachment: {attachmentId: id, name: '合成设备表.xlsx', bytes: bytes.length}})
  const {result: parsed} = (await f.execute({action: 'read_excel', attachment_id: id}, 'scope-workbook')).results[0]
  assert.equal(parsed.value.kind, 'workbook', JSON.stringify(parsed.value))
  f.recordResult(parsed.value, {id: 'scope-workbook'})
  const {result} = (await f.execute({action: 'preview', source: {kind: 'excel', attachment_id: id}, assets: [asset]}, 'scope-preview')).results[0]
  assert.equal(result.isError, false, JSON.stringify(result.content))
  assert.deepEqual(result.value.summary.workbook_scope, {selected_rows: 1, identified_address_rows: 1, unselected_address_rows: 0, unresolved_rows: 4, scope_complete: false})
  const limitation = /结论仅限本次选中项，不能判断整份附件是否有遗漏/u
  assert.match(result.value.markdown, limitation)
  assert.match(result.value.display_markdown, limitation)
  const card = JSON.parse(f.calls[0].args.html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
  assert.match(card.overview.find(([label]) => label === '发现结果')[1], limitation)
  assert.deepEqual(f.reads, ['list_soc_asset'])
  assert.equal(result.value.saved, false)
})

test('historical two-turn wording uses only scoped registry counts and never scans or repeats the counts', async t => {
  for (const [label, missing, expected] of [['complete categories', null, 29], ['partial categories', 'firewall', 28]]) await t.test(label, async t => {
    const f = await fixture(t, {omitInitialDiscovery: true, inventorySnapshot(type) {
      if (type === missing) throw Error('固定分类读取失败')
      return {total: {switch: 27, firewall: 1, router: 1}[type] ?? 108, rows: [{assetType: type ?? 'host'}]}
    }})
    const first = f.appendUser('现在网络中有多少网络设备', 2)
    await f.enterStep({turn: 2, step: 1, messages: [first]})
    const step = await f.stream()
    const call = step.find(part => part.block?.type === 'tool-call').block
    assert.deepEqual(JSON.parse(call.arguments), {action: 'inventory', inventory_view: 'network_devices'})
    const {result} = (await f.execute(JSON.parse(call.arguments), call.id)).results[0]
    assert.equal(result.isError, false, JSON.stringify(result.content))
    assert.equal(result.value.registered_total, 108)
    assert.equal(result.value.verified_subtotal, expected)
    assert.equal(result.value.status, missing ? 'partial' : 'complete')
    f.recordResult(result.value, {turn: 2, id: call.id})
    await f.enterStep({turn: 2, step: 2})
    const firstReply = (await f.stream()).filter(part => part.type === 'text-delta').map(part => part.text).join('')
    assert.equal(firstReply, result.value.display_markdown)
    assert.match(firstReply, /全网实际设备数未核实/u)
    const reads = f.reads.slice()
    assert.deepEqual(reads.map(({name, args}) => [name, args.pageNum, args.pageSize, args.assetType]),
      [['list_soc_asset',1,1,undefined], ['list_soc_asset',1,1,'switch'], ['list_soc_asset',1,1,'firewall'], ['list_soc_asset',1,1,'router']])
    const next = f.appendUser('有哪些资产还没有纳管，进行扫描和纳管', 3)
    await f.enterStep({turn: 3, step: 1, messages: [next]})
    const chunks = await f.stream()
    assert.equal(chunks.some(part => part.block?.type === 'tool-call'), false)
    const secondReply = chunks.filter(part => part.type === 'text-delta').map(part => part.text).join('')
    assert.match(secondReply, /前次 SOC 台账核实登记 108 项/u)
    assert.match(secondReply, new RegExp(`分类小计 ${expected} 台`, 'u'))
    assert.match(secondReply, /无法确定哪些资产漏纳管.*本轮没有扫描或新增资产/u)
    assert.match(secondReply, /请提供获准核查的 IP 或网段/u)
    assert.deepEqual(f.reads, reads)
    assert.equal(f.modelCalls, 0)
  })
})

test('ordinary filtered or multi-part questions are not captured by the inventory shortcut', async t => {
  for (const [query, addBlock] of [['网络中有多少在线网络设备', false], ['现在网络中有多少网络设备', true], ['现在网络中有多少网络设备？顺便查明细', false]]) {
    const f = await fixture(t, {omitInitialDiscovery: true})
    const user = f.appendUser(query)
    if (addBlock) user.content.push({type: 'text', text: '仅列在线子集'})
    await f.enterStep({turn: 2, step: 1, messages: [user]})
    assert.equal((await f.stream()).some(part => part.block?.type === 'tool-call'), false)
    assert.equal(f.modelCalls, 1)
    assert.deepEqual(f.reads, [])
  }
})

test('same omission request keeps all-matched, confirmed gaps and incomplete comparison distinct in the native card', async t => {
  const request = '有哪些资产还没有纳管，进行扫描和纳管'
  const assets = [
    {ip: '192.0.2.1', hostname: '合成设备甲', assetType: 'switch'},
    {ip: '192.0.2.2', hostname: '合成设备乙', assetType: 'host'},
  ]
  const matched = Object.fromEntries(assets.map((asset, i) => [asset.ip, [{...asset, assetId: String(i + 100)}]]))
  const bytes = assetWorkbookBytes(), id = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
  for (const [label, inventory, expected, reason, selected = assets] of [
    ['partial selection, matched', matched, [1, 0, 0], /不代表全网没有遗漏/u, assets.slice(0, 1)],
    ['all matched', matched, [2, 0, 0], /本次已核对的候选均已登记[^。]+不代表全网没有遗漏/u],
    ['confirmed gap', {...matched, '192.0.2.2': []}, [1, 1, 0], /确认待纳管 1 台/u],
    ['incomplete comparison', {'192.0.2.1': {total: 1, rows: []}, '192.0.2.2': {total: 1, rows: []}}, [0, 0, 2], /待核实 2 台[^。]*。本批暂不可提交[^。]*。[^。]*不能判定没有遗漏/u],
  ]) await t.test(label, async t => {
    const f = await fixture(t, {inventory, async *attachmentStream() { yield bytes }})
    const upload = f.appendUser('这是本次核对范围内的独立设备清单，请先读取，不扫描也不登记')
    upload.content.push({type: 'file', attachment: {attachmentId: id, name: '合成设备清单.xlsx', bytes: bytes.length}})
    const {result: parsed} = (await f.execute({action: 'read_excel', attachment_id: id}, 'evidence-workbook')).results[0]
    assert.equal(parsed.isError, false, JSON.stringify(parsed.content))
    assert.equal(parsed.value.complete, true)
    assert.deepEqual(parsed.value.sheets.map(sheet => sheet.rows[1].cells.map(cell => cell.value)), assets.map(a => [a.ip, a.hostname, a.assetType]))
    f.recordResult(parsed.value, {id: 'evidence-workbook'})
    const current = f.appendUser(request, 3)
    await f.enterStep({turn: 3, step: 1, messages: [current]})
    const chunks = await f.stream()
    assert.equal(chunks.some(chunk => chunk.block?.type === 'tool-call'), false, 'unscoped request does not auto-start discovery')
    // 固定映射相当于模型已选对只读路径；本项不验证真实模型选路或网络覆盖。
    const {result} = (await f.execute({action: 'preview', source: {kind: 'excel', attachment_id: id}, assets: selected}, 'reconcile-original')).results[0]
    assert.equal(result.isError, false, JSON.stringify(result.content))
    const value = result.value
    assert.deepEqual([value.summary.already_managed, value.summary.pending, value.summary.baseline_unknown], expected)
    assert.equal(value.blocked, expected[2] > 0)
    assert.equal(value.saved, false)
    assert.deepEqual(value.assets.map(asset => asset.ip), expected[1] ? ['192.0.2.2'] : [])
    assert.equal(f.calls.length, 1)
    const card = JSON.parse(f.calls[0].args.html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
    assert.match(card.overview.find(([label]) => label === '纳管概要')[1], reason)
    assert.match(card.overview.find(([label]) => label === '地址概况')[1], /未执行网络扫描/u)
    assert.equal(card.review.length, expected[2])
    const omitted = assets.length - selected.length
    assert.deepEqual(value.summary.workbook_scope, {selected_rows: selected.length, identified_address_rows: assets.length,
      unselected_address_rows: omitted, unresolved_rows: 0, scope_complete: omitted === 0})
    assert.match(card.overview.find(([label]) => label === '发现结果')[1], new RegExp(`未选 ${omitted} 行`, 'u'))
    if (omitted) assert.match(value.display_markdown, /不能判断整份附件是否有遗漏/u)
    assert.deepEqual(f.reads, selected.map(() => 'list_soc_asset'))
  })
})

test('in-scope addresses without a bound finding cannot trigger even a baseline read', async t => {
  const f = await fixture(t, {discovery: {authorized_ranges: '192.0.2.1-192.0.2.2', message: '192.0.2.2'}})
  const {result} = (await f.execute({action: 'preview', source: {kind: 'discovery', evidence_id: f.evidence},
    assets: [{ip: '192.0.2.2', findingId: f.findingId}]})).results[0]
  assert.equal(result.isError, true)
  assert.match(JSON.stringify(result.content), /未唯一绑定/u)
  assert.deepEqual(f.reads, [])
  assert.deepEqual(f.calls, [])
})

test('native SDK accepts onboarding status and inventory without optional business progress', async t => {
  const f = await fixture(t, { inventory: { undefined: [{ assetId: '21', assetType: 'switch' }] },
    compositionReplies: { discover_assets: {}, get_composition_run: {}, get_composition_artifact: {} } })
  const status = (await f.execute({ action: 'status' })).results[0].result
  assert.equal(status.value?.kind, 'status', JSON.stringify(status.content))
  assert.equal(status.value.backend.discovery_composition.ready, true)
  assert.equal(Object.hasOwn(status.value, 'business_progress'), false)

  f.appendUser('现在网络中有多少网络设备？')
  const inventory = (await f.execute({ action: 'inventory' })).results[0].result
  assert.equal(inventory.value?.kind, 'inventory', JSON.stringify(inventory.content))
  assert.equal(inventory.value.complete, true)
  assert.equal(inventory.value.network_total, 1)
  assert.equal(Object.hasOwn(inventory.value, 'business_progress'), false)

  f.appendUser('部门编号 7 的网络设备有多少台？', 3)
  const scoped = (await f.execute({ action: 'inventory' })).results[0].result
  assert.equal(scoped.value?.complete, true, JSON.stringify(scoped.content))
  assert.deepEqual(scoped.value.scope, { filters: { deptId: 7 } })
})

test('native SDK retains the original Markdown row error for explicit skip and preview', async t => {
  const f = await fixture(t)
  f.appendUser('预览资产纳管，先不登记。\n\n| IP | 名称 |\n| --- | --- |\n| 地址错误 | 坏行 |\n| 192.0.2.21 | 有效设备 |')
  const rejected = (await f.execute({ action: 'read_markdown' })).results[0].result
  assert.equal(rejected.value?.kind, 'error', JSON.stringify(rejected.content))
  assert.equal(rejected.value.row_errors[0].row, 5)
  assert.equal(rejected.value.import_authorized, false)
  f.recordResult(rejected.value, { id: 'bad-import' })

  f.appendUser('跳过错误行，继续预览清单。', 3)
  const retried = (await f.execute({ action: 'read_markdown' })).results[0].result
  assert.equal(retried.value?.kind, 'workbook', JSON.stringify(retried.content))
  assert.deepEqual(retried.value.import_candidates.map(row => row.ip), ['192.0.2.21'])
  assert.equal(retried.value.import_authorized, false)
})

test('continuing a completed native discovery delivers its candidates through the DSH output validator', async t => {
  const runId = 'run-' + randomUUID()
  const ranges = '192.0.2.1-192.0.2.2', taskId = '2121777727133233154', previewTaskId = '2121777727133233153'
  const counts = {total: 2, doneCount: 2, pendingCount: 1, unreachableCount: 1, adoptedCount: 0}
  const facts = {task: {id: taskId, status: 'done', ...counts,
    coverageJson: {includedRanges: ranges, previewTaskId, autoAdopt: false}},
    findings: [{ip: '192.0.2.1', findingId: '123', taskId, alive: 1, identifyStatus: 'done'}]}
  const body = JSON.stringify({schema_version: 'asset-discovery/v1', run_id: runId, ranges, excluded_ranges: '', autoAdopt: false,
    taskId, previewTaskId, facts, completion: {status: 'completed', complete: true}})
  const artifact = {id: 'discovery', filename: 'discovery.json', contentType: 'application/json', bytes: Buffer.byteLength(body)}
  const f = await fixture(t, {discovery: {kind: 'discovery', state: 'pending', next_action: 'query', taskId: null, facts: {},
    ranges, excluded_ranges: '', authorized_ranges: ranges, native_run_id: runId, native_group_digest: 'a'.repeat(64),
    evidence_complete: false, user_message: '原发现运行尚在执行'}, compositionReplies: {
    discover_assets: null,
    get_composition_run: {run_id: runId, status: 'completed', composition_id: 'asset-discovery', artifacts: [artifact]},
    get_composition_artifact: {...artifact, body},
  }})
  f.appendUser('继续')
  const {result} = (await f.execute({action: 'query'}, 'asset-resume')).results[0]
  assert.equal(result.isError, false, JSON.stringify(result.content))
  assert.equal(result.value.state, 'completed')
  assert.equal(result.value.taskId, taskId)
  assert.equal(result.value.ready_for_preview, true)
  assert.equal(Object.hasOwn(result.value, 'user_message'), false)
  f.recordResult(result.value, {id: 'asset-resume'})
  const preview = (await f.execute({action: 'preview', source: {kind: 'discovery', evidence_id: result.value.evidence_id}})).results[0].result
  assert.equal(preview.isError, false, JSON.stringify(preview.content))
  assert.equal(preview.value.kind, 'preview')
  assert.equal(preview.value.rows[0].ip, '192.0.2.1')
  assert.deepEqual(f.reads, ['get_composition_run', 'get_composition_artifact', 'list_soc_asset'])
})

test('程序通过注册的高层MCP直接启动一次，其他调用不能借用权限', async t => {
  const direct = {name: 'mcp__asset-management__discover_assets', runId: 'run-' + randomUUID()}
  const f = await fixture(t, {direct, compositionReplies: {discover_assets: null, get_composition_run: null, get_composition_artifact: null}})
  const request = f.appendUser('对192.0.2.10-192.0.2.12执行资产纳管')
  await f.enterStep({turn: 2, step: 1, messages: [request]})
  const chunks = await f.stream()
  const call = chunks.find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, direct.name)
  const args = JSON.parse(call.arguments)
  assert.deepEqual(args, {ranges: '192.0.2.10-192.0.2.12'})
  assert.equal((await f.execute(args, 'model-populated', direct.name)).results[0].result.isError, true)
  assert.equal((await f.execute({ranges: '192.0.2.10-192.0.2.13'}, call.id, call.name)).results[0].result.isError, true)
  const {result} = (await f.execute(args, call.id, call.name)).results[0]
  assert.equal(result.isError, false, JSON.stringify(result.content))
  const receipt = JSON.parse(result.content[0].text)
  assert.equal(receipt.native_run_id, direct.runId)
  assert.equal((await f.execute(args, call.id, call.name)).results[0].result.isError, true)
  assert.deepEqual(f.reads, [{name: 'discover_assets', args}])
  f.recordResult(receipt, {id: call.id, tool: call.name})
  await f.enterStep({turn: 2, step: 2})
  const followup = await f.stream()
  assert.ok(followup.every(chunk => chunk.type !== 'text-delta'))
  const continuation = followup.find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.deepEqual(JSON.parse(continuation.arguments), {action: 'query'})
  const repeated = f.appendUser('对192.0.2.10-192.0.2.12执行资产纳管', 3)
  await f.enterStep({turn: 3, step: 1, messages: [repeated]})
  const repeatedCall = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')?.block
  const replay = (await f.execute(args, repeatedCall.id, repeatedCall.name)).results[0].result
  const original = JSON.parse(replay.content[0].text)
  assert.equal(original.replayed, true)
  assert.equal(original.native_run_id, direct.runId)
  assert.equal(f.reads.length, 1)
  f.recordResult(original, {turn: 3, id: repeatedCall.id, tool: repeatedCall.name, isError: replay.isError})
  const resume = f.appendUser('继续', 4)
  await f.enterStep({turn: 4, step: 1, messages: [resume]})
  const resumedCall = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.deepEqual(JSON.parse(resumedCall.arguments), {action: 'query'})
  assert.equal(f.modelCalls, 0)
})

test('无直连服务别名时沿已绑定原生分组直调资产发现', async t => {
  const direct = {name: 'mcp__asset-management__discover_assets', runId: 'run-' + randomUUID(), nativeOnly: true}
  const f = await fixture(t, {direct, compositionReplies: {discover_assets: null, get_composition_run: null, get_composition_artifact: null}})
  const request = f.appendUser('对192.0.2.13执行资产纳管')
  await f.enterStep({turn: 2, step: 1, messages: [request]})
  const call = (await f.stream()).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(call?.name, direct.name)
  const {result} = (await f.execute(JSON.parse(call.arguments), call.id, call.name)).results[0]
  assert.equal(result.isError, false, JSON.stringify(result.content))
  assert.deepEqual(f.reads, [{name: 'discover_assets', args: {ranges: '192.0.2.13'}}])
})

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
  assert.deepEqual(data.managed, [])
  assert.equal(data.overview[0][0], '扫描范围')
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
  assert.equal(f.nested[0].parent.token, f.roots[0].token)
  assert.equal(f.nested[0].rootCallId, f.roots[0].rootCallId)
  assert.equal(f.nested[0].toolStep, f.roots[0].toolStep)
  assert.equal(f.nested[0].agent, f.roots[0].agent)
  assert.equal(f.nested[0].signal.aborted, false)
  assert.deepEqual(batch.additionalContexts.map(context => context.id), ['asset-ui-context'])
  assert.deepEqual(f.reads, ['list_soc_asset'])
})

test('asset preview separates scan skips, verified managed assets, and draft rows', async t => {
  const f = await fixture(t, {
    discovery: {scan_overview: {managed_skipped: 4}},
    inventory: {'192.0.2.1': [{ip: '192.0.2.1', hostname: '真实字段', assetType: 'host', assetId: '2121777727133233000'}]},
  })
  const {result} = (await f.execute({action: 'preview', source: {kind: 'discovery', evidence_id: f.evidence},
    assets: [{ip: '192.0.2.1', hostname: '真实字段', assetType: 'host', findingId: f.findingId}]})).results[0]
  assert.equal(result.isError, false, JSON.stringify(result.content))
  assert.equal(result.value.summary.already_managed, 1)
  assert.equal(result.value.summary.pending, 0)
  assert.equal(result.value.skipped[0].lookup_verified, true)
  assert.deepEqual(f.reads, ['list_soc_asset'])
  const html = f.calls[0].args.html
  assert.match(html, /<h2[^>]*>[^]*?<span>概览<\/span><\/h2>[^]*?<summary[^>]*>[^]*?<span id="managed-title">已纳管清单<\/span>\s*<span id="managed-brief"[^>]*><\/span>\s*<\/summary>[^]*?<h2[^>]*>[^]*?<span>待纳管清单<\/span><\/h2>/u)
  const data = JSON.parse(html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
  assert.match(data.overview.find(([label]) => label === '地址概况')[1], /已跳过 4 个已纳管地址/u)
  assert.match(data.overview.find(([label]) => label === '纳管概要')[1], /候选中已纳管 1 台/u)
  assert.deepEqual(data.managed, [{ip: '192.0.2.1', name: '真实字段', assetId: '2121777727133233000'}])
  assert.deepEqual(data.table.rows, [])
})

test('同IP同名称的主机和host等价，真实类型差异和多资产ID仍阻断', async t => {
  for (const [kind, rows, expected] of [
    ['equivalent', [{ assetType: 'host', assetId: '21' }], false],
    ['different', [{ assetType: 'router', assetId: '21' }], true],
    ['multiple', [{ assetType: 'host', assetId: '21' }, { assetType: 'host', assetId: '22' }], true],
  ]) await t.test(kind, async t => {
    const f = await fixture(t, { inventory: { '192.0.2.1': rows.map(row => ({
      ip: '192.0.2.1', hostname: '真实字段', ...row,
    })) } })
    const args = { action: 'preview', source: { kind: 'discovery', evidence_id: f.evidence },
      assets: [{ ip: '192.0.2.1', hostname: '真实字段', findingId: '123', assetType: '主机' }] }
    const { result } = (await f.execute(args)).results[0]
    assert.equal(result.isError, false)
    assert.equal(result.value.blocked, expected)
    assert.equal(result.value.summary.already_managed, expected ? 0 : 1)
    assert.equal(result.value.summary.pending, 0)
  })
})

test('a completed native run can show verified managed findings with no pending draft', async t => {
  const runId = 'run-' + randomUUID(), ranges = '192.0.2.1-192.0.2.2'
  const taskId = '2121777727133233154', previewTaskId = '2121777727133233153'
  const facts = {task: {id: taskId, status: 'done', total: 2, doneCount: 2, pendingCount: 0, unreachableCount: 2, adoptedCount: 1,
    coverageJson: {includedRanges: ranges, previewTaskId, autoAdopt: false}},
    findings: [{ip: '192.0.2.1', findingId: '123', taskId, alive: 0, identifyStatus: 'done', adoptedAssetId: '4321'}]}
  const body = JSON.stringify({schema_version: 'asset-discovery/v1', run_id: runId, ranges, excluded_ranges: '', autoAdopt: false,
    taskId, previewTaskId, facts, completion: {status: 'completed', complete: true}})
  const artifact = {id: 'discovery', filename: 'discovery.json', contentType: 'application/json', bytes: Buffer.byteLength(body)}
  const f = await fixture(t, {discovery: {kind: 'discovery', state: 'pending', next_action: 'query', taskId: null,
    ranges, excluded_ranges: '', native_run_id: runId, native_group_digest: 'a'.repeat(64), evidence_complete: false},
    compositionReplies: {discover_assets: null,
      get_composition_run: {run_id: runId, status: 'completed', composition_id: 'asset-discovery', artifacts: [artifact]},
      get_composition_artifact: {...artifact, body}}})
  f.appendUser('继续')
  const {result} = (await f.execute({action: 'query'}, 'managed-resume')).results[0]
  assert.equal(result.isError, false, JSON.stringify(result.content))
  assert.equal(result.value.ready_for_preview, true)
  f.recordResult(result.value, {id: 'managed-resume'})
  const preview = (await f.execute({action: 'preview', source: {kind: 'discovery', evidence_id: result.value.evidence_id}})).results[0].result
  assert.equal(preview.isError, false, JSON.stringify(preview.content))
  assert.equal(preview.value.summary.already_managed, 1)
  assert.deepEqual(preview.value.assets, [])
  assert.notEqual(preview.value.skipped[0].lookup_verified, true)
  const data = JSON.parse(f.calls[0].args.html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
  assert.deepEqual(data.managed, [{ip: '192.0.2.1', name: '', assetId: '4321'}])
  assert.deepEqual(data.table.rows, [])
  assert.deepEqual(f.reads, ['get_composition_run', 'get_composition_artifact'])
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

test('missing or unsupported interactive UI delivers the full frozen Markdown on the native continuation', async t => {
  for (const [options, reason, uiCalls] of [[{withoutUi: true}, 'tool_missing', 0], [{showStatus: 'unsupported'}, 'interaction_unsupported', 1]]) await t.test(reason, async t => {
    const ip = '192.0.2.1'
    const bytes = assetWorkbookBytes(), id = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
    const f = await fixture(t, {...options, async *attachmentStream() { yield bytes }})
    const upload = f.appendUser('只核对附件中的一台设备，不扫描、不登记', 1)
    upload.content.push({type: 'file', attachment: {attachmentId: id, name: '合成设备表.xlsx', bytes: bytes.length}})
    const {result: parsed} = (await f.execute({action: 'read_excel', attachment_id: id}, 'fallback-workbook')).results[0]
    assert.equal(parsed.value.kind, 'workbook', JSON.stringify(parsed.value))
    f.recordResult(parsed.value, {turn: 1, step: 1, id: 'fallback-workbook'})
    const {result} = (await f.execute({action: 'preview', source: {kind: 'excel', attachment_id: id}, assets: [{ip, hostname: '合成设备甲', assetType: 'switch'}]})).results[0]
    assert.equal(result.isError, false, JSON.stringify(result.content))
    const value = result.value
    assert.equal(value.presentation.status, 'markdown_fallback')
    assert.equal(value.presentation.reason, reason)
    assert.equal(value.presentation.html, undefined)
    assert.equal(f.definition.output.presentationMeta({}, value), null)
    assert.equal(value.saved, false)
    f.recordPreview(value)
    await f.enterStep()
    const chunks = await f.stream()
    const output = chunks.filter(part => part.type === 'text-delta').map(part => part.text).join('')
    assert.equal(output, '当前表格交互通道不可用，以下为完整清单。\n\n' + value.markdown)
    assert.match(output, /未选 1 行/u)
    assert.equal(chunks.some(part => part.block?.type === 'tool-call'), false)
    assert.equal(f.modelCalls, 0)
    assert.equal(f.calls.length, uiCalls)
    assert.deepEqual(f.reads, ['list_soc_asset'])
    const identity = {sessionId: f.sid, messageId: 'request-2', request: '确认纳管', events: f.events}
    f.appendUser('确认纳管', 2)
    assert.throws(() => priorPreview(identity, value.preview_digest), /尚未在确认前完整呈现/u)
    f.events.splice(-3, 0, {type: 'assistant/message', data: {content: [{type: 'text', text: output}]}})
    assert.equal(priorPreview(identity, value.preview_digest).preview_digest, value.preview_digest)
    assert.deepEqual(f.reads, ['list_soc_asset'])
  })
})

test('cancelled or mismatched native UI receipts are not converted into a fresh preview', async t => {
  for (const options of [{showStatus: 'cancelled'}, {wrongUiId: true}]) {
    const f = await fixture(t, options)
    const {result} = (await f.execute()).results[0]
    assert.equal(result.isError, true)
    assert.equal(result.value, undefined)
    assert.deepEqual(f.reads, ['list_soc_asset'])
  }
})

test('原生预览以卡片结束本轮，跳过重复的文字总结', async t => {
  const f = await fixture(t), batch = await f.execute(), result = batch.results[0].result
  assert.equal(result.isError, false)
  f.recordPreview(result.value)

  await f.enterStep()
  const chunks = await f.stream()
  assert.deepEqual(chunks, [{type: 'finish', reason: {kind: 'stop'}}])
  assert.equal(f.modelCalls, 0)
  assert.equal(f.calls.length, 1, '正式回复沿用已展示的原生卡片')
  await f.stream()
  assert.equal(f.modelCalls, 1, '交付只消费一次')
})

test('追问这份清单只读取原批次，无待纳管时交代无需新增', async t => {
  const row = { ip: '192.0.2.1', assetId: '21', hostname: '真实字段', assetType: 'host' }
  const f = await fixture(t, { inventory: { [row.ip]: [row] } })
  const result = (await f.execute({ action: 'preview', source: { kind: 'discovery', evidence_id: f.evidence },
    assets: [{ ip: row.ip, hostname: row.hostname, assetType: row.assetType, findingId: f.findingId }] })).results[0].result
  assert.equal(result.isError, false)
  assert.equal(result.value.summary.already_managed, 1)
  f.recordPreview(result.value)
  const user = f.appendUser('这份清单里还有哪些没纳管？')
  await f.enterStep({ turn: 2, step: 1, messages: [user] })
  const answer = (await f.stream()).find(chunk => chunk.type === 'text-delta')?.text
  assert.match(answer ?? '', /已纳管 1 台.*待纳管 0 台.*无需新增/u)
  assert.deepEqual(f.reads, ['list_soc_asset'])
  assert.equal(f.modelCalls, 0)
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

test('原发现运行经原生 SDK 续查，交付待纳管候选和范围内已登记地址', async t => {
  for (const { eligible, skipped, lookupFailed = false, title } of [
    { eligible: true, skipped: 0, title: '有候选' },
    { eligible: false, skipped: 0, title: '零候选且无已纳管跳过' },
    { eligible: false, skipped: 1, title: '零候选但范围内有已纳管跳过' },
    { eligible: true, skipped: 1, title: '已纳管跳过与待纳管候选并存' },
    { eligible: false, skipped: 1, lookupFailed: true, title: '台账读失败仍交付原发现结果' },
  ]) await t.test(title, async t => {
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
      coverageJson: {includedRanges: queryRange, excludedRanges: '', previewTaskId, autoAdopt: false, managedSkipped: skipped}})
    facts.findings[0].alive = Number(eligible)
    if (!eligible && skipped) {
      facts.findings = []
      Object.assign(facts.task, {total: 0, doneCount: 0, unreachableCount: 0})
    }
    const registered = { ip: '192.0.2.2', hostname: '范围内设备', assetId: '3456' }
    const outside = { ip: '192.0.2.50', hostname: '范围外设备', assetId: '3457' }
    const filename = 'discovery.json', contentType = 'application/json'
    const body = JSON.stringify({schema_version: 'asset-discovery/v1', run_id: runId,
      ranges: queryRange, excluded_ranges: '', autoAdopt: false, taskId: queryTask, previewTaskId,
      facts, completion: {status: 'completed', complete: true}})
    const f = await fixture(t, {
      replay: {header: {id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0}, events},
      inventorySnapshot: () => {
        if (lookupFailed) throw Error('台账当前不可用')
        return { total: 2, rows: [registered, outside] }
      },
      compositionReplies: {
        discover_assets: null,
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
    assert.equal(value.ready_for_preview, eligible || skipped > 0)
    assert.equal(value.saved, false)
    f.recordResult(value, {id: query.id})
    await f.enterStep({turn: 2, step: 2})
    const reply = await f.stream()
    const reads = ['get_composition_run', 'get_composition_artifact']
    if (skipped) reads.push({ name: 'list_soc_asset', args: { pageNum: 1, pageSize: 200 } })
    if (eligible || skipped) {
      assert.equal(Object.hasOwn(value, 'user_message'), false)
      assert.equal(value.next_action, 'preview')
      const {block: preview} = reply.find(chunk => chunk.block?.type === 'tool-call')
      const args = JSON.parse(preview.arguments)
      assert.deepEqual(args, {action: 'preview', source: {kind: 'discovery', evidence_id: value.evidence_id}})
      const {result} = (await f.execute(args, preview.id)).results[0]
      assert.equal(result.isError, false, JSON.stringify(result))
      assert.equal(result.value.presentation.status, 'presented')
      assert.equal(result.value.summary.pending, Number(eligible))
      assert.equal(result.value.summary.baseline_unknown, 0)
      if (eligible) assert.equal(result.value.assets[0].findingId, facts.findings[0].findingId)
      assert.equal(result.value.summary.already_managed, lookupFailed ? 0 : skipped)
      assert.deepEqual(result.value.skipped.map(row => row.lookup_verified), skipped && !lookupFailed ? [true] : [])
      const markup = f.calls[0].args.html
      assert.doesNotMatch(markup, /范围外设备/u)
      if (skipped && !lookupFailed) assert.match(markup, /范围内设备/u)
      if (lookupFailed) assert.match(markup, /跳过地址明细未能核实/u)
      assert.equal(result.value.saved, false)
      assert.equal(f.calls.length, 1)
      if (eligible) reads.push('list_soc_asset')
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
  assert.match(reply[1].text, /目标地址 7 · 已处理 7 · 实际扫描 未知 · 已纳管跳过 1 · 已响应 未知 · 未响应 2 · 可进入预览 0/)
  assert.match(reply[1].text, /无可纳管候选，不代表没有遗漏/u)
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
  const range = '192.0.2.1-192.0.5.32'
  const f = await fixture(t, {discovery: {...accepted(queryTask), ranges: range}, query(id, scope) {
    const snapshot = taskSnapshot(id, scope, {ready: true, range})
    if (scope) return {...snapshot, scanTargetCount: 800, managedSkipped: 0}
    Object.assign(snapshot.task, {total: 800, doneCount: 800, unreachableCount: 0})
    snapshot.findings = Array.from({length: 800}, (_, index) => ({
      ...snapshot.findings[0], ip: `192.0.${2 + ((index + 1) >> 8)}.${(index + 1) & 255}`,
      findingId: String(index + 1), suggestName: 'a'.repeat(250),
    }))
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
