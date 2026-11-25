import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import { createHash, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import test from 'node:test'
import { renderAssetPreview } from '../dsh/managed/asset-onboarding-presentation.mjs'
import { isolateAssetState } from './asset-test-state.mjs'

const receiptKey = Symbol.for('dsh.ui-html.receipts')
const state = await isolateAssetState()
const runtime = await import(process.env.ASSET_RUNTIME_PATH || '../dsh/managed/asset-onboarding-runtime.mjs')
const publishedBindings = ['discover_assets', 'get_composition_run', 'get_composition_artifact']
  .map(tool => [tool, 'platform-compositions'])

async function compositionFixture({ single = false, request = single ? '帮我发现并纳管192.0.2.1的设备。' : '对192.0.2.1-192.0.2.3进行资产扫描和纳管，排除192.0.2.3',
  scope = single ? { ranges: '192.0.2.1' } : { ranges: '192.0.2.1-192.0.2.3', excluded_ranges: '192.0.2.3' },
  bindings = publishedBindings, alterArtifact, startReplyLost = false, firstReadFails = false, registration = false, taskId = '2123781331989164033' } = {}) {
  const sid = `session-${randomUUID()}`, runId = `run-${randomUUID()}`
  const previewTaskId = '2123781279279345665', findingId = '2123781331989164061'
  const message = text => ({ id: randomUUID(), role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text }] })
  const user = message(request)
  const events = [{ type: 'turn/start', data: { turn: 1 } }]
  const agent = { id: sid, session: { id: sid, header: { id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0 }, snapshotEvents: () => events } }
  const signal = new AbortController().signal
  const hooks = new Map(), calls = []
  const member = (name, serverId) => ({ name, _meta: { 'io.deepseek.dsh/mcp-group-tool': { serverId, sourceName: name, kind: 'tool' } } })
  const terminal = { schema_version: 'asset-discovery/v1', run_id: runId, ...scope, autoAdopt: false, completion: { status: 'completed', complete: true },
    ...(single ? { excluded_ranges: '', facts: { ip: scope.ranges, connectivity: { reachable: true }, identification: { hostname: 'fixture-host' } } }
      : { taskId, previewTaskId, facts: { task: { id: taskId, status: 'done', total: 2, doneCount: 2, pendingCount: 1, adoptedCount: 0, unreachableCount: 1,
      coverageJson: { includedRanges: scope.ranges, excludedRanges: scope.excluded_ranges, previewTaskId, autoAdopt: false } },
      findings: [{ findingId, taskId, ip: '192.0.2.1', suggestName: 'fixture-host', suggestAssetType: 'host', deployForm: 'physical', alive: 1, identifyStatus: 'done' }] } }) }
  const body = JSON.stringify(alterArtifact?.(terminal) ?? terminal)
  const artifact = { id: 'discovery', filename: 'asset-discovery.json', contentType: 'application/json', bytes: Buffer.byteLength(body) }
  const response = status => ({ ok: true, result: { run_id: runId, composition_id: 'asset-discovery', status,
    ...(status === 'completed' && { artifacts: [artifact] }) } })
  const reply = data => ({ structuredContent: { contents: [{ text: JSON.stringify({ code: 200, data }) }] } })
  const socTools = ['list_soc_asset', ...(registration ? [single ? 'create_soc_asset' : 'create_soc_discovery_tasks_adopt', 'get_soc_asset_by_asset_id'] : [])]
  const assetId = '321'
  let registeredAsset
  let tool, modelCalls = 0, turn = 1, runReads = 0
  runtime.apply({ on: (name, fn) => hooks.set(name, fn), tools: { guard() {}, register: def => { tool = def } },
    mcpSessionManager: {
      async listGroupTools(group, version) {
        assert.equal(group, 'asset-management'); assert.equal(version, 2)
        return { tools: [...bindings.map(([name, serverId]) => member(name, serverId)), ...socTools.map(name => member(name, 'ai-soc-master'))],
          _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: 'b'.repeat(64) } } }
      },
      async callGroupTool(group, version, name, args) {
        assert.equal(group, 'asset-management'); assert.equal(version, 2); calls.push({ name, args })
        if (name === 'discover_assets') {
          if (startReplyLost) throw Error('fixture start reply lost')
          return { structuredContent: response('accepted') }
        }
        if (name === 'get_composition_run') {
          if (++runReads === 1 && firstReadFails) throw Error('fixture run read failed')
          return { structuredContent: response('completed') }
        }
        if (name === 'get_composition_artifact') return { structuredContent: { ok: true, result: { ...artifact, body } } }
        if (name === 'list_soc_asset') return reply({ rows: [], total: 0 })
        if (registration && single && name === 'create_soc_asset') {
          assert.equal(args.body.ip, scope.ranges)
          assert.equal(args.body.hostname, 'fixture-host')
          assert.equal(args.body.assetType, 'host')
          assert.deepEqual(Object.keys(args.body).sort(), ['assetType', 'hostname', 'ip'])
          registeredAsset = { ...args.body, assetId }
          return { structuredContent: { code: 200, data: { assetId, created: true } } }
        }
        if (registration && name === 'create_soc_discovery_tasks_adopt') {
          assert.equal(args.taskId, taskId)
          assert.equal(args.body.length, 1)
          assert.equal(args.body[0].findingId, findingId)
          assert.deepEqual(Object.keys(args.body[0]).sort(), ['assetType', 'deployForm', 'findingId', 'hostname', 'ip', 'modelId'])
          assert.equal(args.body[0].modelId, -1)
          registeredAsset = { ...args.body[0], assetId }
          return { structuredContent: { code: 200, data: { adopted: 1, failed: 0, results: [{ findingId, assetId }] } } }
        }
        if (registration && name === 'get_soc_asset_by_asset_id') {
          assert.equal(String(args.assetId), assetId)
          assert.ok(registeredAsset)
          return reply(registeredAsset)
        }
        assert.fail(`Unexpected SOC call ${name}`)
      },
    },
  })
  async function step(number, messages = []) {
    await hooks.get('agent/pre-step')({ agent, signal, turn, step: number, messages }, async () => ({ kind: 'enter', messages }))
    for (const message of messages) events.push({ type: 'user/message', data: message })
    const stream = hooks.get('llm/stream')({ sessionId: sid, signal }, async function* () { modelCalls++; yield { type: 'finish' } })
    const blocks = []
    for await (const chunk of stream) if (chunk.type === 'block-end') blocks.push(chunk.block)
    const action = blocks.find(block => block.type === 'tool-call')
    if (!action) return { blocks }
    const args = JSON.parse(action.arguments)
    const value = await tool.execute(args, { agent, signal, callId: action.id })
    events.push({ type: 'tool/call', data: { turn, step: number, name: action.name, callId: action.id, arguments: action.arguments } },
      { type: 'tool/result', data: { turn, step: number, message: { role: 'tool', toolCallId: action.id,
        source: { kind: 'tool', callId: action.id }, content: [{ type: 'text', text: JSON.stringify(value) }] } } })
    return { value, args }
  }
  return { sid, user, scope, calls, runId, taskId, findingId, step, get modelCalls() { return modelCalls },
    previewFrom: evidence_id => tool.execute({action: 'preview', source: {kind: 'discovery', evidence_id}, assets: [{ip: scope.ranges, hostname: 'fixture-host', assetType: 'host'}]}, {agent, signal, callId: 'direct-preview-fixture'}),
    showPreview(markdown) {
      events.push({ type: 'assistant/message', data: { content: [{ type: 'text', text: markdown }] } })
    },
    nextTurn(text) {
      events.push({ type: 'turn/end', data: { turn } }, { type: 'turn/start', data: { turn: ++turn } })
      return step(1, [message(text)])
    } }
}

test('published asset-management preserves a 260-digit task ID from discovery through preview with zero model calls', async () => {
  const f = await compositionFixture({ taskId: '2123781331989164033' + '7'.repeat(241) })
  const start = await f.step(1, [f.user])
  assert.equal(start.value.native_run_id, f.runId)
  const completed = await f.step(2)
  assert.equal(completed.value.taskId, f.taskId)
  assert.equal(completed.args.task_id, undefined)
  const preview = await f.step(3)
  assert.equal(preview.value.kind, 'preview')
  assert.equal(preview.value.assets[0].findingId, f.findingId)
  assert.equal(preview.value.saved, false)
  assert.deepEqual(f.calls, [{ name: 'discover_assets', args: f.scope }, { name: 'get_composition_run', args: { run_id: f.runId } },
    { name: 'get_composition_artifact', args: { run_id: f.runId, artifactId: 'discovery' } },
    { name: 'list_soc_asset', args: { ip: '192.0.2.1', pageNum: 1, pageSize: 200 } }])
  assert.equal(f.modelCalls, 0)
})

test('a complete discovery directory supports confirmed adoption and readback with an isolated SOC', async () => {
  const f = await compositionFixture({ registration: true })
  await f.step(1, [f.user])
  await f.step(2)
  const { value: preview } = await f.step(3)
  assert.equal(preview.route, 'adopt')
  assert.equal(preview.saved, false)
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact', 'list_soc_asset'])
  f.showPreview(preview.markdown)
  const { value: receipt } = await f.nextTurn('确认纳管')
  assert.equal(receipt.state, 'completed', JSON.stringify(receipt.results))
  assert.equal(receipt.readback_verified, true)
  assert.equal(receipt.results[0].registration_effect, 'newly_observed')
  assert.match(receipt.display_markdown, /未能确认由本次创建/u)
  assert.deepEqual(f.calls.slice(4).map(call => call.name), ['list_soc_asset', 'create_soc_discovery_tasks_adopt', 'get_soc_asset_by_asset_id'])
  assert.equal(f.modelCalls, 0)
})

test('queued scan distinguishes zero processed from the planned target count', () => {
  const queued = runtime.scanOverviewMarkdown({ state: 'pending', authorized_ranges: '192.0.2.1-192.0.2.135',
    facts: { started: { task: { status: 'running', phase: 'queued', total: 135, doneCount: 0 } } } })
  assert.match(queued, /扫描状态：已排队，已完成 0 个地址/)
  assert.match(queued, /计划扫描 135 个地址/)
  assert.match(queued, /本次实际扫描 0 个地址/)
  const running = runtime.scanOverviewMarkdown({ state: 'pending', counts: { total: 135, doneCount: 9 },
    facts: { task: { status: 'running', scannedCount: 8 } } })
  assert.match(running, /扫描中，已完成 9 个地址/)
  assert.match(running, /本次实际扫描 8 个地址/)
  const unknown = runtime.scanOverviewMarkdown({ state: 'accepted', counts: { total: 135 } })
  assert.match(unknown, /已受理，等待进度/)
  assert.match(unknown, /实际扫描数量未知/)
})

test('missing published composition fails closed without fallback or model retry', async () => {
  const f = await compositionFixture({ bindings: [] })
  const { value } = await f.step(1, [f.user])
  assert.equal(value.state, 'not_submitted')
  assert.equal(value.submission, 'not_sent')
  assert.deepEqual(value.diagnostic.missing_operations, publishedBindings.map(([tool]) => tool))
  await f.step(2)
  assert.deepEqual(f.calls, [])
  assert.equal(f.modelCalls, 0)
})

test('read-only asset status requires the same published bindings as discovery preflight', async () => {
  const socTools = ['create_soc_asset_probe', 'create_soc_discovery_identify', 'create_soc_discovery_tasks',
    'start_soc_discovery_tasks', 'create_soc_discovery_tasks_adopt', 'create_soc_asset', 'list_soc_asset', 'get_soc_asset_by_asset_id']
  const member = (name, serverId, owner = {}) => ({ name,
    _meta: { 'io.deepseek.dsh/mcp-group-tool': { serverId, sourceName: name, kind: 'tool', ...owner } } })
  const taskTemplate = (name, suffix) => ({
    ...member(name, 'ai-soc-master', { kind: 'template', sourceUri: `/soc/discovery/tasks/{taskId}${suffix}` }),
    inputSchema: { type: 'object', properties: { taskId: { type: 'string' } }, required: ['taskId'] },
  })
  const socDirectory = [...socTools.map(name => member(name, 'ai-soc-master')),
    taskTemplate('get_soc_discovery_tasks_by_task_id', ''), taskTemplate('get_soc_discovery_tasks_scope', '/scope')]
  const operation = 'get_composition_run'
  const foreign = [operation, 'other-server']
  const missing = bindings => ({ code: 'ASSET_GROUP_BINDING_MISSING', operation: bindings[0][0], missing_operations: bindings.map(([name]) => name) })
  const cases = [
    { bindings: [], diagnostic: missing(publishedBindings) },
    { bindings: publishedBindings.slice(0, 1), diagnostic: missing(publishedBindings.slice(1)) },
    { bindings: [...publishedBindings, foreign], diagnostic: { code: 'ASSET_GROUP_BINDING_NOT_UNIQUE', operation } },
    { bindings: [publishedBindings[0], foreign, publishedBindings[2]], diagnostic: { code: 'ASSET_GROUP_BINDING_SOURCE_MISMATCH', operation } },
    { bindings: publishedBindings, diagnostic: null },
  ]
  const id = `session-${randomUUID()}`, targetDigest = 'b'.repeat(64)
  const events = [{ type: 'turn/start' }, { type: 'user/message', data: { id: randomUUID(), source: { kind: 'user' }, content: '检查资产纳管状态' } }]
  const agent = { id, session: { id, header: { id, version: 4, createdAt: 0, isSeeded: false }, snapshotEvents: () => events } }
  for (const { bindings, diagnostic } of cases) {
    let tool, directoryReads = 0
    runtime.apply({ on() {}, tools: { guard() {}, register: def => { tool = def } }, mcpSessionManager: {
      async listGroupTools(group, version) {
        assert.equal(group, 'asset-management')
        assert.equal(version, 2)
        directoryReads++
        return { tools: [...socDirectory, ...bindings.map(([name, serverId]) => member(name, serverId))],
          _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: targetDigest } } }
      },
      async callGroupTool() { assert.fail('Status must only inspect the directory') },
    } })
    const result = await tool.execute({ action: 'status' }, { agent, signal: new AbortController().signal, callId: randomUUID() })
    const { backend } = result
    const { code = null, ...details } = diagnostic ?? {}
    assert.equal(backend.interfaces_loaded, true)
    assert.equal(backend.tooling_ready, diagnostic === null)
    assert.equal(backend.binding_error, code)
    assert.deepEqual(backend.discovery_composition, diagnostic
      ? { ready: false, tool: 'discover_assets', code, details }
      : { ready: true, tool: 'discover_assets', target_digest: targetDigest })
    assert.deepEqual(backend.binding_details, diagnostic ? details : null)
    assert.equal(result.business_verification, 'not_performed')
    assert.equal(directoryReads, 1)
  }
})

test('a start-only directory reports all missing read bindings without submitting a discovery', async () => {
  const f = await compositionFixture({ bindings: publishedBindings.slice(0, 1) })
  const { value } = await f.step(1, [f.user])
  assert.equal(value.phase, 'group_preflight')
  assert.equal(value.submission, 'not_sent')
  assert.deepEqual(value.diagnostic, { code: 'ASSET_GROUP_BINDING_MISSING', operation: 'get_composition_run',
    missing_operations: ['get_composition_run', 'get_composition_artifact'] })
  const finish = await f.step(2)
  assert.ok(finish.blocks.some(block => block.type === 'text' && block.text.includes('资产纳管分组缺少资产发现所需工具')))
  assert.deepEqual(f.calls, [])
  assert.equal(f.modelCalls, 0)
})

test('duplicate and foreign discovery bindings fail with distinct diagnostics', async () => {
  const foreign = ['get_composition_run', 'other-server']
  for (const [bindings, code] of [
    [[...publishedBindings, foreign], 'ASSET_GROUP_BINDING_NOT_UNIQUE'],
    [[publishedBindings[0], foreign, publishedBindings[2]], 'ASSET_GROUP_BINDING_SOURCE_MISMATCH'],
  ]) {
    const f = await compositionFixture({ bindings })
    const { value } = await f.step(1, [f.user])
    assert.equal(value.phase, 'group_preflight')
    assert.equal(value.submission, 'not_sent')
    assert.deepEqual(value.diagnostic, { code, operation: 'get_composition_run' })
    assert.deepEqual(f.calls, [])
    assert.equal(f.modelCalls, 0)
  }
})

test('a mismatched native discovery artifact cannot render an adoption preview', async () => {
  const f = await compositionFixture({ alterArtifact: artifact => ({ ...artifact, excluded_ranges: '' }) })
  await f.step(1, [f.user])
  const { value } = await f.step(2)
  assert.equal(value.evidence_complete, false)
  const end = await f.step(3)
  assert.equal(end.args, undefined)
  assert.deepEqual(f.calls.map(x => x.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact'])
  assert.equal(f.modelCalls, 0)
})

test('an artifact with incomplete business evidence cannot create a preview even when the Run has completed', async () => {
  const f = await compositionFixture({ alterArtifact: artifact => ({ ...artifact, completion: { status: 'unknown', complete: false } }) })
  await f.step(1, [f.user])
  assert.equal((await f.step(2)).value.evidence_complete, false)
  assert.equal((await f.step(3)).args, undefined)
  assert.deepEqual(f.calls.map(x => x.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact'])
  assert.equal(f.modelCalls, 0)
})

test('an explicit scoped asset onboarding command starts discovery without asking again', async () => {
  const ranges = '192.0.2.1-192.0.2.4'
  const f = await compositionFixture({ request: `对${ranges}执行资产纳管`, scope: { ranges, excluded_ranges: '' } })
  const start = await f.step(1, [f.user])
  assert.deepEqual(start.args, { action: 'discover', ranges })
  assert.equal(start.value.autoAdopt, false)
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets'])
  assert.equal(f.modelCalls, 0)
})

test('consultation, preview-only and negative requests do not start discovery', async () => {
  for (const request of [
    '能否对192.0.2.1-192.0.2.3进行资产扫描和纳管？',
    '能否对192.0.2.1-192.0.2.3执行资产纳管？',
    '对192.0.2.1-192.0.2.3执行资产纳管，只预览',
    '不要对192.0.2.1-192.0.2.3执行资产纳管',
  ]) {
    const f = await compositionFixture({ request })
    await f.step(1, [f.user])
    assert.deepEqual(f.calls, [])
    assert.equal(f.modelCalls, 1)
    assert.throws(() => runtime.validateDiscoveryIntent(request), /没有本轮明确探测授权/u)
  }
})

test('continue after an unavailable run read uses the original run without another discovery call', async () => {
  const f = await compositionFixture({ firstReadFails: true })
  await f.step(1, [f.user])
  assert.equal((await f.step(2)).value.state, 'unknown')
  await f.step(3)
  const retried = await f.nextTurn('继续')
  assert.deepEqual(retried.args, { action: 'query' })
  assert.equal(retried.value.taskId, f.taskId)
  assert.equal((await f.step(2)).value.kind, 'preview')
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
  assert.deepEqual(f.calls.filter(call => call.name === 'get_composition_run').map(call => call.args.run_id), [f.runId, f.runId])
  assert.equal(f.modelCalls, 0)
})

test('a lost start reply keeps the request unknown without re-submitting its scope', async () => {
  const f = await compositionFixture({ startReplyLost: true })
  assert.equal((await f.step(1, [f.user])).value.submission, 'acceptance_unknown')
  await f.step(2)
  const newRequest = await f.nextTurn(f.user.content[0].text)
  assert.equal(newRequest.value.replayed, true)
  assert.equal(newRequest.value.submission, 'acceptance_unknown')
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets'])
})

test('explicit single IP discovery uses the published composition and preserves missing fields in the preview', async () => {
  const f = await compositionFixture({ single: true })
  await f.step(1, [f.user])
  assert.deepEqual(f.calls[0], { name: 'discover_assets', args: { ranges: '192.0.2.1' } })
  assert.equal((await f.step(2)).value.taskId, null)
  const { value } = await f.step(3)
  assert.equal(value.route, 'manual')
  assert.equal(value.assets[0].hostname, 'fixture-host')
  assert.equal(value.assets[0].assetType, undefined)
  assert.equal(f.modelCalls, 0)
})

test('single device registration is verified independently of discovery adoption', async () => {
  const f = await compositionFixture({ single: true, registration: true, alterArtifact(artifact) {
    artifact.facts.identification.assetType = 'host'
    return artifact
  } })
  await f.step(1, [f.user])
  await f.step(2)
  const { value: preview } = await f.step(3)
  assert.equal(preview.route, 'manual')
  assert.equal(preview.saved, false)
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact', 'list_soc_asset'])
  f.showPreview(preview.markdown)
  const { value: receipt } = await f.nextTurn('确认纳管')
  assert.equal(receipt.readback_verified, true)
  assert.equal(receipt.results[0].registration_effect, 'newly_created')
  assert.deepEqual(f.calls.slice(4).map(call => call.name), ['list_soc_asset', 'create_soc_asset', 'get_soc_asset_by_asset_id'])
  assert.equal(f.modelCalls, 0)
})

test('single discovery terminal result does not treat absent or contradictory connectivity as a candidate', async t => {
  for (const [label, connectivity, identification, state, reason] of [
    ['no response', {reachable: false}, {}, 'no_response', /未取得该地址的响应/u],
    ['missing connectivity judgement', {observed: 'fixture'}, {}, 'unknown', /未能核实/u],
    ['contradictory connectivity', {reachable: true, alive: 0}, {}, 'unknown', /未能核实/u],
    ['identification of another IP', {reachable: true}, {ip: '192.0.2.2'}, 'unknown', /未能核实/u],
  ]) await t.test(label, async () => {
    const f = await compositionFixture({ single: true, alterArtifact(artifact) {
      artifact.facts.connectivity = connectivity
      Object.assign(artifact.facts.identification, identification)
      return artifact
    } })
    await f.step(1, [f.user])
    const { value } = await f.step(2)
    assert.equal(value.ready_for_preview, false)
    assert.equal(value.next_action, 'none')
    assert.equal(value.single_connectivity, state)
    assert.match(value.display_markdown, /## 2 纳管结果/u)
    assert.match(value.display_markdown, reason)
    assert.doesNotMatch(value.display_markdown, /核对清单并确认/u)
    await assert.rejects(f.previewFrom(value.evidence_id), /没有所选来源的实际设备记录/u)
    const end = await f.step(3)
    assert.ok(end.blocks.every(block => block.type !== 'tool-call'))
    assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact'])
    assert.equal(f.modelCalls, 0)
  })
})

async function fixture(t, { baseline, previewBaseline, excel = false, adopt = false, nativeCard = false, assetCount = 1, inventorySnapshot, readback, submit, noDeployForm = false, legacyWorkbook = false, showMarkdown = value => value, alterCard, showUiOnly = false, cardStatus = 'presented' } = {}) {
  const sid = `session-${randomUUID()}`
  const batch = Array.from({ length: assetCount }, (_, index) => ({ ip: `192.0.2.${index + 1}`,
    hostname: `fixture-${index + 1}`, assetType: 'host', ...(!noDeployForm && { deployForm: 'physical' }), ...(adopt && { findingId: String(10 + index) }) }))
  const taskId = '4321'
  const events = [{ type: 'turn/start' }]
  function user(text, source = {}, extra = []) {
    events.push({ type: 'user/message', data: { id: randomUUID(), source: { kind: 'user', ...source }, content: [{ type: 'text', text }, ...extra] } })
  }
  function result(value, callId, meta) {
    events.push({ type: 'tool/call', data: { name: 'asset_onboarding', callId } },
      { type: 'tool/result', data: { meta, message: { source: { kind: 'tool', callId }, content: [{ type: 'text', text: JSON.stringify(value) }] } } })
  }
  const evidence_id = 'a'.repeat(64)
  const source = excel ? { kind: 'excel', attachment_id: 'fixture.xlsx' } : { kind: 'discovery', evidence_id }
  user(excel ? '预览本次的附件' : '预览已完成的发现结果')
  result({ schema_version: 'asset-onboarding/v1', group_id: runtime.GROUP_ID, session_id: sid,
    kind: excel ? 'workbook' : adopt ? 'discovery-result' : 'discovery', evidence_id, evidence_complete: true, state: 'completed',
    ...(excel && { attachment_id: source.attachment_id, complete: true, attachment: { digest_verified: true },
      sheets: [{ name: '合成清单', rows: [{ row: 1, cells: [{ index: 0, value: '设备IP' }] }, ...batch.map((asset, index) => ({ row: index + 2, cells: [{ index: 0, value: asset.ip }] }))] }] }),
    ...(adopt && { taskId, candidate_complete: true, completion_contract_verified: true }),
    facts: adopt ? { findings: batch.map(asset => ({ ...asset, alive: 1, identifyStatus: 'done' })) }
      : { ip: batch[0].ip, connectivity: { reachable: true }, identification: { hostname: batch[0].hostname } } }, 'discovery')
  const exec = { callId: 'fixture', signal: new AbortController().signal, agent: { id: sid,
    session: { id: sid, header: { id: sid, version: 4, createdAt: 0, isSeeded: false }, snapshotEvents: () => events } } }
  const names = ['list_soc_asset', 'create_soc_asset', 'create_soc_discovery_tasks_adopt', 'get_soc_asset_by_asset_id']
  const writes = [], reads = [], hooks = new Map()
  let confirming = false, tool
  const readReply = data => ({ structuredContent: { contents: [{ text: JSON.stringify({ code: 200, data }) }] } })
  runtime.apply({
    on: (name, fn) => hooks.set(name, fn),
    tools: { guard() {}, register: value => { tool = value } },
    mcpSessionManager: {
      async listGroupTools() {
        return { tools: names.map(name => ({ name, _meta: {
          'io.deepseek.dsh/mcp-group-tool': { serverId: 'ai-soc-master', sourceName: name, kind: 'tool' },
        } })), _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: 'b'.repeat(64) } } }
      },
      async callGroupTool(_group, _version, name, args) {
        if (name === 'list_soc_asset') {
          if (inventorySnapshot && !args.ip) { reads.push(args); return readReply(inventorySnapshot(args.assetType)) }
          reads.push(args.ip)
          return readReply(confirming && baseline ? await baseline(args.ip, user) :
            !confirming && previewBaseline ? await previewBaseline(args.ip) : { rows: [], total: 0 })
        }
        if (name === 'get_soc_asset_by_asset_id') return readReply(readback ? await readback(batch[0], args) : { ...batch[0], assetId: '321' })
        assert.ok(['create_soc_asset', 'create_soc_discovery_tasks_adopt'].includes(name))
        writes.push(name)
        if (submit) return submit(name, args)
        return { structuredContent: { code: 200, data: adopt
          ? { adopted: 1, failed: 0, results: [{ findingId: batch[0].findingId, assetId: '321' }] }
          : { assetId: '321', created: true } } }
      },
    },
  })
  let preview = await tool.execute({ action: 'preview', source, assets: batch }, exec)
  if (legacyWorkbook) {
    assert.equal(preview.source.kind, 'excel')
    const {workbook_scope: _scope, ...summary} = preview.summary
    const {workbook_rows: _rows, ...legacy} = preview
    const inputs = [runtime.GROUP_ID, sid, legacy.preview_user_message_id, legacy.assets, legacy.source, legacy.route, legacy.taskId ?? null,
      legacy.skipped, legacy.conflicts, legacy.unverified]
    preview = {...legacy, summary, preview_digest: createHash('sha256').update(JSON.stringify(inputs)).digest('hex')}
    preview.markdown = preview.markdown.replace(/本次选中[^\n]*\n/u, '')
  }
  const digest = preview.preview_digest
  const uiId = 'asset-preview'
  const html = nativeCard || showUiOnly ? renderAssetPreview(preview, runtime.scanOverviewRows(preview)) : null
  const shown = html && alterCard ? html.replace(/(<script[^>]*id="asset-preview-data"[^>]*>)([\s\S]*?)(<\/script>)/u,
    (_whole, start, json, end) => `${start}${JSON.stringify(alterCard(JSON.parse(json)))}${end}`) : html
  const meta = nativeCard ? tool.output.presentationMeta({}, { ...preview,
    presentation: { schema: 'asset-preview/v1', status: cardStatus, ui_id: uiId, html: shown } }) : undefined
  result(preview, uiId, meta)
  if (showUiOnly) events.push({ type: 'tool/call', data: { name: 'show_ui', callId: 'unbound-ui' } },
    { type: 'tool/result', data: { meta: {status: 'presented', ui_id: 'unbound-ui', html: shown}, message: { source: { kind: 'tool', callId: 'unbound-ui' } } } })
  if (!nativeCard && !showUiOnly) events.push({ type: 'assistant/message', data: { content: [{ type: 'text', text: showMarkdown(preview.markdown) }] } })
  events.push({ type: 'turn/end' }, { type: 'turn/start' })
  confirming = true

  return {
    preview, writes, reads, confirmText: user,
    async rePreview(update = assets => assets) {
      const next = await tool.execute({ action: 'preview', source, assets: update(structuredClone(batch)) }, exec)
      result(next, randomUUID())
      events.push({ type: 'assistant/message', data: { content: [{ type: 'text', text: next.markdown }] } }, { type: 'turn/end' }, { type: 'turn/start' })
      return { preview: next, commit: () => tool.execute({ action: 'commit', preview_digest: next.preview_digest }, exec),
        receipt: () => tool.execute({ action: 'receipt', preview_digest: next.preview_digest }, exec) }
    },
    inventory: (inventory_view) => tool.execute({ action: 'inventory', inventory_view }, exec),
    receipt: () => tool.execute({ action: 'receipt', preview_digest: digest }, exec),
    async executeCurrentAction(expected) {
      const { agent, signal } = exec
      const messages = [events.at(-1).data]
      await hooks.get('agent/pre-step')({ agent, signal, turn: 2, step: 1, messages }, async () => ({ kind: 'enter', messages }))
      for await (const part of hooks.get('llm/stream')({ sessionId: sid, signal }, () => assert.fail('an explicit action must not call the model'))) {
        if (part.type === 'block-end' && part.block.type === 'tool-call') {
          assert.equal(part.block.name, 'asset_onboarding')
          const args = JSON.parse(part.block.arguments)
          assert.deepEqual(args, { action: expected, preview_digest: digest })
          const value = await tool.execute(args, exec)
          result(value, part.block.id)
          return value
        }
      }
      assert.fail('the runtime did not dispatch the requested action')
    },
    async seedLegacyReceipt() {
      assert.equal(legacyWorkbook, true)
      const dir = join(state, createHash('sha256').update(JSON.stringify([runtime.GROUP_ID, sid])).digest('hex'))
      await fs.mkdir(dir, {recursive: true})
      await fs.writeFile(join(dir, `${digest}.json`), JSON.stringify({preview_digest: digest, state: 'partial_or_unknown', saved: false, results: [{ip: batch[0].ip, status: 'unknown'}]}), {flag: 'wx'})
    },
    async hasJournal() {
      const session = createHash('sha256').update(JSON.stringify([runtime.GROUP_ID, sid])).digest('hex')
      try { await fs.access(join(state, session, `${digest}.json`)); return true }
      catch (error) { if (error.code !== 'ENOENT') throw error; return false }
    },
    confirmUi(cardId, { withDraft = false, cancel = false, foreignSession = false } = {}) {
      const token = randomUUID()
      const registry = (globalThis[receiptKey] ??= new Map())
      const record = { sessionId: foreignSession ? 'session-other' : sid, digest, eventName: cancel ? 'asset-table:cancel' : 'asset-table:confirm', uiId: cardId, consumed: false,
        ...(withDraft && { payload: { session: sid, preview_digest: digest,
          draft_rows: batch.map(asset => [asset.ip, asset.hostname, asset.assetType, '', asset.deployForm]) } }) }
      registry.set(token, record)
      t.after(() => registry.delete(token))
      user(cancel ? '取消纳管' : '确认纳管', { dshUiReceipt: token })
      return record
    },
    stageUi: () => tool.execute({ action: 'ui_event', preview_digest: digest, event: { type: 'confirm', session: sid } }, exec),
    cancelUi: () => tool.execute({ action: 'ui_event', preview_digest: digest, event: { type: 'cancel', session: sid } }, exec),
    commit: () => tool.execute({ action: 'commit', preview_digest: digest }, exec),
  }
}

test('historical workbook preview is readable but cannot start a new registration', async t => {
  const f = await fixture(t, {excel: true, legacyWorkbook: true})
  f.confirmText('确认纳管')
  await assert.rejects(f.commit(), /旧版 Excel 清单未冻结/u)
  assert.equal(await f.hasJournal(), false)
  assert.deepEqual(f.reads, ['192.0.2.1'])
  assert.deepEqual(f.writes, [])
  await f.seedLegacyReceipt()
  assert.equal((await f.receipt()).results[0].status, 'unknown')
  assert.equal((await f.commit()).replayed, true)
  assert.deepEqual(f.reads, ['192.0.2.1'])
  assert.deepEqual(f.writes, [])
})

test('a 12-row workbook preview bounds readonly concurrency, preserves order and records failed baselines as unknown', async t => {
  let pending = 0, peak = 0
  const { preview, reads, writes } = await fixture(t, { assetCount: 12, excel: true, async previewBaseline(ip) {
    pending++
    peak = Math.max(peak, pending)
    await new Promise(resolve => setTimeout(resolve, 5 - Number(ip.split('.').at(-1)) % 4))
    pending--
    if (ip.endsWith('.5')) throw new Error('Fixture SOC unavailable')
    return { rows: [], total: 0 }
  } })
  assert.equal(peak, 4)
  assert.deepEqual(reads, Array.from({ length: 12 }, (_, index) => `192.0.2.${index + 1}`))
  assert.deepEqual(preview.assets.map(asset => asset.ip), reads.filter(ip => !ip.endsWith('.5')))
  assert.deepEqual(preview.unverified.map(asset => asset.ip), ['192.0.2.5'])
  assert.equal(preview.summary.pending, 11)
  assert.equal(preview.summary.baseline_unknown, 1)
  assert.equal(preview.blocked, true)
  assert.match(preview.display_markdown, /附件导入未执行网络扫描/)
  assert.deepEqual(writes, [])
})

test('mixed inventory reconciliation splits four outcomes and blocks the whole batch before writing', async t => {
  const f = await fixture(t, { assetCount: 5, excel: true, previewBaseline(ip) {
    const suffix = ip.split('.').at(-1)
    if (suffix === '1') return { rows: [], total: 0 }
    const row = { ip, assetId: '123', hostname: `测试设备${suffix}`, assetType: 'host' }
    if (suffix === '2') return { total: 2, rows: [row, { ...row, assetId: '124' }] }
    if (suffix === '3') return { total: 1, rows: [] }
    if (suffix === '5') return { total: 1, rows: [{ ...row, hostname: 'fixture-5' }] }
    return { total: 1, rows: [{ ip, assetId: '125' }] }
  } })
  assert.deepEqual([f.preview.summary.already_managed, f.preview.summary.pending, f.preview.summary.conflicts, f.preview.summary.baseline_unknown], [1, 1, 1, 2])
  assert.equal(f.preview.table.rows.length, 1)
  f.confirmText('确认纳管')
  await assert.rejects(f.commit(), /登记状态待核实/)
  assert.deepEqual(f.writes, [])
  assert.equal(await f.hasJournal(), false)
})

test('the entire text-confirmed batch stops when a later asset baseline cannot be read', async t => {
  const f = await fixture(t, { assetCount: 2, excel: true, baseline(ip) {
    if (ip.endsWith('.2')) throw new Error('Fixture SOC unavailable')
    return { rows: [], total: 0 }
  } })
  f.confirmText('确认纳管')
  await assert.rejects(f.commit(), /SOC基线读取失败.*192\.0\.2\.2/)
  assert.deepEqual(f.reads.slice(2), ['192.0.2.1', '192.0.2.2'])
  assert.deepEqual(f.writes, [])
  assert.equal(await f.hasJournal(), false)
})

for (const [name, data, error] of [
  ['missing rows', { total: 0 }, /SOC基线状态未知/],
  ['incomplete pagination', { rows: [], total: 1 }, /SOC基线状态未知/],
  ['asset appeared after preview', { rows: [{ ip: '192.0.2.1' }], total: 1 }, /已纳管或存在身份冲突/],
]) {
  test(`discovery adoption stops on ${name}`, async t => {
    const f = await fixture(t, { adopt: true, baseline: () => data })
    f.confirmText('确认导入')
    await assert.rejects(f.commit(), error)
    assert.deepEqual(f.writes, [])
  })
}

test('a receipt from outside the native preview cannot authorize a text or button commit', async t => {
  const f = await fixture(t, { nativeCard: true })
  f.confirmUi('other-ui')
  await assert.rejects(f.stageUi(), /真实UI确认回执/)
  await assert.rejects(f.commit(), /确认/)
  assert.deepEqual(f.writes, [])
})

test('a native card draft is not consumed while baseline validation is unavailable', async t => {
  const f = await fixture(t, { nativeCard: true, baseline: () => ({ rows: [], total: 1 }) })
  const receipt = f.confirmUi('asset-preview', { withDraft: true })
  assert.equal((await f.stageUi()).accepted, true)
  await assert.rejects(f.commit(), /SOC基线状态未知/)
  assert.equal(receipt.consumed, false)
  assert.deepEqual(f.writes, [])
})

test('a new user message during baseline validation invalidates the original confirmation', async t => {
  const f = await fixture(t, { adopt: true, baseline(_ip, user) {
    user('取消纳管')
    return { rows: [], total: 0 }
  } })
  f.confirmText('确认纳管')
  await assert.rejects(f.commit(), /确认已失效/)
  assert.deepEqual(f.writes, [])
  assert.equal(await f.hasJournal(), false)
})

test('an explicit text confirmation with an empty SOC baseline commits once and replays the old receipt', async t => {
  const f = await fixture(t)
  f.confirmText('确认纳管')
  assert.equal((await f.executeCurrentAction('commit')).results[0].status, 'registered')
  assert.equal((await f.commit()).replayed, true)
  assert.deepEqual(f.writes, ['create_soc_asset'])
  assert.equal(f.reads.length, 2)
})

test('explicit standalone confirmation phrases in the golden cases bind the current preview', async t => {
  for (const request of ['确认，按更新后的清单纳管。', '确认导入刚才的清单。']) {
    const f = await fixture(t, { excel: true })
    f.confirmText(request)
    const value = await f.executeCurrentAction('commit')
    assert.equal(value.results[0].status, 'registered')
    assert.equal(value.readback_verified, true)
    assert.deepEqual(f.writes, ['create_soc_asset'])
  }
})

test('Markdown confirmation requires the full frozen scope and table before any write', async t => {
  for (const [name, showMarkdown] of [
    ['omits scope', text => text.replace(/本次选中[^\n]*\n/u, '')],
    ['changes scope', text => text.replace('未选 0 行', '未选 1 行')],
    ['adds misleading row', text => text + '\n|2|192.0.2.99|别的设备|host|未识别||可提交|'],
    ['wraps the preview in a code block', text => '\x60\x60\x60markdown\n' + text + '\n\x60\x60\x60'],
  ]) await t.test(name, async t => {
    const f = await fixture(t, {excel: true, showMarkdown})
    f.confirmText('确认纳管')
    await assert.rejects(f.commit(), /尚未在确认前完整呈现/u)
    assert.deepEqual(f.reads, ['192.0.2.1'])
    assert.deepEqual(f.writes, [])
    assert.equal(await f.hasJournal(), false)
  })
  const f = await fixture(t, {excel: true, showMarkdown: text => '当前表格交互通道不可用，以下为完整清单。\n\n' + text})
  f.confirmText('确认纳管')
  assert.equal((await f.commit()).readback_verified, true)
  assert.deepEqual(f.writes, ['create_soc_asset'])
})

test('confirmation rejects incomplete or unbound card delivery even with otherwise correct rows', async t => {
  for (const [name, options] of [
    ['scope absent', {alterCard: data => ({...data, overview: data.overview.filter(([label]) => label !== '发现结果')})}],
    ['scope changed', {alterCard: data => ({...data, overview: data.overview.map(([label, detail]) => [label, detail.replace('未选 0 行','未选 1 行')])})}],
    ['wrong session', {alterCard: data => ({...data, session_id: 'session-other'})}],
    ['not presented', {cardStatus: 'unavailable'}],
    ['unbound show_ui', {nativeCard: false, showUiOnly: true}],
  ]) await t.test(name, async t => {
    const f = await fixture(t, {excel: true, nativeCard: true, ...options})
    f.confirmText('确认纳管')
    await assert.rejects(f.commit(), /尚未在确认前完整呈现/u)
    if (options.alterCard) {
      f.confirmUi('asset-preview', {withDraft: true})
      await assert.rejects(f.stageUi(), /必须完整展示/u)
      await assert.rejects(f.commit(), /确认/u)
    }
    assert.deepEqual(f.reads, ['192.0.2.1'])
    assert.deepEqual(f.writes, [])
    assert.equal(await f.hasJournal(), false)
  })
})

test('editing a workbook preview binds confirmation and receipt to only the updated name and digest', async t => {
  let persisted
  const f = await fixture(t, { excel: true, submit(name, args) {
    assert.equal(name, 'create_soc_asset')
    assert.equal(args.body.ip, '192.0.2.1')
    assert.equal(args.body.hostname, '测试设备甲')
    assert.equal(args.body.assetType, 'host')
    assert.deepEqual(Object.keys(args.body).sort(), ['assetType', 'deployForm', 'hostname', 'ip'])
    assert.equal(persisted, undefined, 'the receiver must see only one submission')
    persisted = { ...args.body, assetId: '876' }
    return { structuredContent: { code: 200, data: { assetId: persisted.assetId, created: true } } }
  }, readback: () => persisted })
  f.confirmText('把刚才第一台的设备名称改成“测试设备甲”，更新预览，仍然不要导入。')
  const updated = await f.rePreview(([asset]) => [{ ...asset, hostname: '测试设备甲' }])
  assert.notEqual(updated.preview.preview_digest, f.preview.preview_digest)
  assert.equal(updated.preview.assets[0].ip, f.preview.assets[0].ip)
  assert.deepEqual(updated.preview.workbook_rows, f.preview.workbook_rows)
  assert.deepEqual(f.writes, [])
  f.confirmText('确认，按更新后的清单纳管。')
  await assert.rejects(f.commit(), /没有匹配的本会话最新待导入清单/u)
  assert.deepEqual(f.writes, [])
  const confirmed = await updated.commit()
  assert.equal(confirmed.readback_verified, true)
  assert.equal(confirmed.results[0].assetId, '876')
  assert.equal(confirmed.results[0].readback.facts.hostname, '测试设备甲')
  f.confirmText('刚才的确认再发一次：确认纳管。查看原来的导入结果，不要重新登记。')
  await assert.rejects(updated.commit(), /请单独回复/u)
  const readCount = f.reads.length
  const original = await updated.receipt()
  assert.equal(original.preview_digest, confirmed.preview_digest)
  assert.deepEqual(original.results, confirmed.results)
  assert.equal(f.reads.length, readCount)
  assert.deepEqual(f.writes, ['create_soc_asset'])
})

test('quoted, conditional, mixed or attachment-bearing messages cannot authorize a write', async t => {
  for (const [request, extra] of [
    ['刚才的确认再发一次：确认纳管。查看原来的导入结果，不要重新登记。'],
    ['确认处理剩余可明确办理的项，不要重复登记已经成功或结果还没查清的设备。'],
    ['如果没重复的话，确认导入刚才的清单。'], ['“确认纳管”'], ['确认纳管，请把设备名改为乙。'],
    ['确认纳管', [{ type: 'file', attachment: { name: '另一清单.xlsx' } }]],
    ['确认', [{ type: 'text', text: '纳管' }]],
  ]) {
    const f = await fixture(t)
    f.confirmText(request, {}, extra)
    await assert.rejects(f.commit(), /请单独回复/u)
    assert.deepEqual(f.writes, [])
    assert.equal(await f.hasJournal(), false)
  }
})

test('a request for the prior receipt reads the original result without a SOC call', async t => {
  const f = await fixture(t)
  f.confirmText('确认纳管')
  const first = await f.commit()
  const before = [...f.reads]
  f.confirmText('刚才的确认再发一次：确认纳管。查看原来的导入结果，不要重新登记。')
  await assert.rejects(f.commit(), /请单独回复/u)
  const old = await f.receipt()
  assert.equal(old.replayed, true)
  assert.equal(old.preview_digest, first.preview_digest)
  assert.deepEqual(old.results, first.results)
  assert.deepEqual(f.reads, before)
  assert.deepEqual(f.writes, ['create_soc_asset'])
})

test('a native button confirmation with its own draft can commit directly', async t => {
  const f = await fixture(t, { nativeCard: true, adopt: true })
  const receipt = f.confirmUi('asset-preview', { withDraft: true })
  assert.equal((await f.executeCurrentAction('commit')).results[0].status, 'registered')
  assert.equal(receipt.consumed, true)
  assert.deepEqual(f.writes, ['create_soc_discovery_tasks_adopt'])
})

test('explicit cancellation disables the original draft and confirmation makes no SOC write', async t => {
  const f = await fixture(t, { nativeCard: true })
  f.confirmText('先取消这次纳管，不要登记。')
  const result = await f.executeCurrentAction('cancel')
  assert.equal(result.kind, 'cancelled')
  f.confirmText('确认纳管')
  await assert.rejects(f.executeCurrentAction('commit'), /已取消/)
  assert.deepEqual(f.writes, [])
})

test('cancel binds the latest preview and rejects stale cards and foreign sessions in both entry points', async t => {
  const f = await fixture(t, { nativeCard: true })
  f.confirmUi('old-card', { cancel: true })
  await assert.rejects(f.executeCurrentAction('cancel'), /取消回执与当前清单不匹配/)
  f.confirmUi('asset-preview', { cancel: true, foreignSession: true })
  await assert.rejects(f.cancelUi(), /取消回执与当前清单不匹配/)
  const receipt = f.confirmUi('asset-preview', { cancel: true })
  assert.equal((await f.executeCurrentAction('cancel')).kind, 'cancelled')
  assert.equal(receipt.consumed, true)
  await assert.rejects(f.cancelUi(), /取消回执与当前清单不匹配/)
  f.confirmText('确认纳管')
  await assert.rejects(f.commit(), /已取消/)
  assert.deepEqual(f.writes, [])
})


test('inventory uses only fixed exact counts, returns compact totals, and refuses false completeness', async t => {
  for (const [label, override, expected, status] of [
    ['historical counts', {}, 29, 'complete'],
    ['misapplied type filter', { firewall: { total: 1, rows: [{ assetType: 'host' }] } }, 28, 'partial'],
    ['inconsistent snapshot', { switch: { total: 110, rows: [{ assetType: 'switch' }] } }, null, 'partial'],
  ]) await t.test(label, async t => {
    const byType = { switch: 27, firewall: 1, router: 1 }
    const f = await fixture(t, { inventorySnapshot(type) {
      return override[type] ?? { total: type ? byType[type] : 108, rows: [{ assetType: type ?? 'host', ip: '192.0.2.1' }] }
    } })
    f.confirmText('现在网络中有多少网络设备')
    const start = f.reads.length
    const value = await f.inventory('network_devices')
    assert.equal(value.status, status)
    assert.equal(value.registered_total, 108)
    assert.equal(value.verified_subtotal, expected)
    assert.equal(value.registration_performed, false)
    assert.equal(value.scan_performed, false)
    assert.doesNotMatch(JSON.stringify(value), /192\.0\.2\.1/u)
    assert.deepEqual(f.reads.slice(start).map(x => [x.pageNum, x.pageSize, x.assetType]), [[1, 1, undefined], [1, 1, 'switch'], [1, 1, 'firewall'], [1, 1, 'router']])
    assert.deepEqual(f.writes, [])
  })
  const f = await fixture(t, { inventorySnapshot: () => ({ total: 9, rows: [{ assetType: 'host' }] }) })
  f.confirmText('SOC 台账有多少资产？')
  const start = f.reads.length
  const value = await f.inventory('registry')
  assert.equal(value.registered_total, 9)
  assert.deepEqual(f.reads.slice(start), [{ pageNum: 1, pageSize: 1 }])
})

test('deployment form is optional for manual registration, but required for adopting a discovery', async t => {
  for (const adopt of [false, true]) {
    const f = await fixture(t, { nativeCard: true, adopt, noDeployForm: true })
    const html = renderAssetPreview(f.preview)
    const card = JSON.parse(html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
    assert.equal(card.requires_deploy_form, adopt)
    assert.equal(f.preview.rows[0].status, adopt ? '待补全' : '可提交')
    assert.deepEqual(f.writes, [])
  }
})

test('a successful registration with mismatched readback is not a verified closed loop', async t => {
  const f = await fixture(t, { readback: asset => ({ ...asset, assetId: '321', hostname: 'other-fixture' }) })
  f.confirmText('确认纳管')
  const value = await f.commit()
  assert.equal(value.results[0].status, 'registered')
  assert.equal(value.results[0].readback.verified, false)
  assert.equal(value.results[0].registration_effect, 'unknown')
  assert.equal(value.readback_verified, false)
  assert.match(value.display_markdown, /1 台尚未通过读回核验/u)
  assert.equal((await f.commit()).replayed, true)
  assert.deepEqual(f.writes, ['create_soc_asset'])
})


test('simultaneous confirmations in two sessions distinguish creation from receiver-side reuse', async t => {
  const received = []
  let bothSnapshots, snapshots = 0, registered
  const ready = new Promise(resolve => { bothSnapshots = resolve })
  const atReceiver = session => ({
    async baseline() {
      if (++snapshots === 2) bothSnapshots()
      await ready
      return { rows: [], total: 0 }
    },
    submit(name) {
      assert.equal(name, 'create_soc_asset')
      const created = !registered
      registered ??= { assetId: '321', ip: '192.0.2.1', hostname: 'fixture-1', assetType: 'host' }
      received.push({ session, created })
      return { structuredContent: { code: 200, data: { assetId: registered.assetId, created } } }
    },
    readback: () => registered,
  })
  const sessions = [await fixture(t, atReceiver('first')), await fixture(t, atReceiver('second'))]
  assert.notEqual(sessions[0].preview.session_id, sessions[1].preview.session_id)
  assert.deepEqual(received, [])
  sessions.forEach(f => f.confirmText('确认纳管'))
  const receipts = await Promise.all(sessions.map(f => f.commit()))
  assert.deepEqual(received.map(row => row.created), [true, false])
  assert.equal(new Set(received.map(row => row.session)).size, 2)
  assert.deepEqual(receipts.map(value => value.results[0].registration_effect).sort(), ['newly_created', 'reused'])
  assert.ok(receipts.every(value => value.readback_verified && value.results[0].assetId === '321'))
  assert.match(receipts.find(value => value.results[0].registration_effect === 'reused').display_markdown, /复用或沿用原回执 1 台/u)
  assert.equal(receipts.filter(value => /已核验本次新增 1 台/u.test(value.display_markdown)).length, 1)
  assert.ok((await Promise.all(sessions.map(f => f.commit()))).every(value => value.replayed))
  assert.equal(received.length, 2, 'each request reached the isolated endpoint once; no harness-wide guarantee is implied')
})

test('batch adoption correlates each receipt without claiming duplicate, contradictory or wrongly attributed IDs', async t => {
  const dispatched = [], detailed = []
  const f = await fixture(t, { adopt: true, assetCount: 6, submit(name, args) {
    assert.equal(name, 'create_soc_discovery_tasks_adopt')
    dispatched.push(args.body.map(row => row.findingId))
    return { structuredContent: { code: 200, data: { adopted: 6, failed: 0, results: [
      {findingId: '10', assetId: '321', created: true}, null,
      {findingId: '11', assetId: '322'}, {findingId: '12', assetId: '322'},
      {findingId: '13', assetId: '323', error: 'inconsistent result'},
      {findingId: '14', ip: '192.0.2.99', error: 'wrong target'},
      {findingId: '15', error: '字段无效 apiKey=fixture-secret'},
    ] } } }
  }, readback(asset, args) {
    detailed.push(args.assetId)
    return {...asset, assetId: '321'}
  } })
  f.confirmText('确认纳管')
  const receipt = await f.commit()
  assert.deepEqual(dispatched, [['10','11','12','13','14','15']])
  assert.deepEqual(receipt.results.map(row => row.status), ['registered','unknown','unknown','unknown','unknown','failed'])
  assert.equal(receipt.results[0].readback.verified, true)
  assert.deepEqual(detailed, [321])
  assert.equal(receipt.readback_verified, false)
  assert.doesNotMatch(JSON.stringify(receipt), /fixture-secret/u)
  assert.deepEqual((await f.receipt()).results, receipt.results)
  assert.deepEqual(f.writes, ['create_soc_discovery_tasks_adopt'])
})

test('a positive batch count alone does not prove registration', async t => {
  const f = await fixture(t, { adopt: true, submit: () => ({ structuredContent: { code: 200, data: {adopted: 1, failed: 0} } }),
    readback: () => assert.fail('no asset identity to read') })
  f.confirmText('确认纳管')
  const receipt = await f.commit()
  assert.equal(receipt.adopt_summary.adopted, 1)
  assert.equal(receipt.saved, false)
  assert.equal(receipt.results[0].status, 'unknown')
  assert.deepEqual(f.writes, ['create_soc_discovery_tasks_adopt'])
})

test('explicit SOC rejection and lost registration reply stay distinct; an unknown target never resends from a new batch', async t => {
  await t.test('explicit rejection', async t => {
    const f = await fixture(t, { submit: () => ({ structuredContent: { code: 422, msg: '固定回执：设备字段校验被拒绝' } }) })
    f.confirmText('确认纳管')
    const result = await f.commit()
    assert.equal(result.state, 'rejected')
    assert.equal(result.results[0].status, 'failed')
    assert.equal(result.readback_verified, false)
    assert.equal(result.results[0].submission, 'rejected')
    assert.match(result.display_markdown, /失败 1 台，写入待核实 0 台/u)
    assert.equal((await f.commit()).replayed, true)
    assert.deepEqual(f.writes, ['create_soc_asset'])
  })
  await t.test('business timeout is not proof of rejection and cannot be resent', async t => {
    const f = await fixture(t, { submit: () => ({ structuredContent: { code: 408, msg: '固定回执：处理超时' } }) })
    f.confirmText('确认纳管')
    const first = await f.commit()
    assert.equal(first.results[0].status, 'unknown')
    assert.equal(first.results[0].submission, 'acceptance_unknown')
    f.confirmText('请更新预览，不写入')
    const next = await f.rePreview()
    f.confirmText('确认纳管')
    assert.equal((await next.commit()).results[0].status, 'blocked_unknown')
    assert.deepEqual(f.writes, ['create_soc_asset'])
  })
  await t.test('one success and one reply lost', async t => {
    let requests = 0
    const f = await fixture(t, { assetCount: 2, excel: true, submit() {
      if (++requests === 2) throw Error('固定回执：接收后回复中断')
      return { structuredContent: { code: 200, data: { assetId: '321', created: true } } }
    } })
    f.confirmText('确认纳管')
    const initial = await f.commit()
    assert.deepEqual(initial.results.map(item => item.status), ['registered', 'unknown'])
    assert.equal(initial.state, 'partial_or_unknown')
    assert.equal(initial.readback_verified, false)
    assert.equal((await f.commit()).replayed, true)
    f.confirmText('重看相同清单，先不要登记')
    const second = await f.rePreview()
    f.confirmText('确认纳管')
    const replay = await second.commit()
    assert.deepEqual(replay.results.map(item => item.status), ['previously_registered', 'blocked_unknown'])
    assert.match(replay.display_markdown, /沿用原回执 1 台/u)
    assert.deepEqual(f.writes, ['create_soc_asset', 'create_soc_asset'])
    assert.equal(requests, 2)
  })
})
