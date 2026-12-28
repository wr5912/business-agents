import { markAgentLoopRequest } from '@deepseek-ai/dsh-llm'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import { createHash, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import test from 'node:test'
import { renderAssetPreview } from '../dsh-home/profiles/web/harness-bundle/plugins/asset-onboarding-presentation.mjs'
import { isolateAssetState } from './asset-test-state.mjs'

const receiptKey = Symbol.for('dsh.ui-html.receipts')
const state = await isolateAssetState()
const runtime = await import(process.env.ASSET_RUNTIME_PATH || '../dsh-home/profiles/web/harness-bundle/plugins/asset-onboarding-runtime.mjs')
const publishedBindings = ['discover_assets']
  .map(tool => [tool, 'platform-compositions'])

async function compositionFixture({ single = false, request = single ? '帮我发现并纳管192.0.2.1的设备。' : '对192.0.2.1-192.0.2.3进行资产扫描和纳管，排除192.0.2.3',
  scope = single ? { ranges: '192.0.2.1' } : { ranges: '192.0.2.1-192.0.2.3', excluded_ranges: '192.0.2.3' },
  bindings = publishedBindings, resultSupport = true, alterArtifact, pageBytes, alterArtifactPage, startReplyLost = false, firstStartNotSent = false, firstReadFails = false,
  firstRunUnknown = false, registration = false,
  attachmentBytes, inventoryPage, inventoryHandoff = false, created, manualRegistration, externalTools = {},
  targetDigest = () => 'b'.repeat(64), taskId = '2123781331989164033' } = {}) {
  const sid = `session-${randomUUID()}`, runId = `run-${randomUUID()}`
  const previewTaskId = '2123781279279345665', findingId = '2123781331989164061'
  const message = text => ({ id: randomUUID(), role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text }] })
  const user = message(request)
  const events = [{ type: 'turn/start', data: { turn: 1 } }]
  const agent = { id: sid, session: { id: sid, header: { id: sid, version: 4, createdAt: 0, isSeeded: false, delegationDepth: 0 },
    snapshotEvents: () => events.map((event, index) => ({ seq: index + 1, ...event })) } }
  let controller = new AbortController()
  const hooks = new Map(), calls = []
  const member = (name, serverId) => ({ name, _meta: { 'io.deepseek.dsh/mcp-group-tool': { serverId, sourceName: name, kind: 'tool',
      httpOperation: { method: 'GET', path: name === 'list_soc_asset' ? '/soc/asset/list' : '/soc/asset/{assetId}' } } },
    ...(name === 'list_soc_asset' && { inputSchema: { type: 'object', properties: { deptId: { type: 'integer' }, layerId: { type: 'string' } } } }) })
  const terminal = { schema_version: 'asset-discovery/v1', run_id: runId, ...scope, autoAdopt: false, completion: { status: 'completed', complete: true },
    ...(single ? { excluded_ranges: '', facts: { ip: scope.ranges, connectivity: { reachable: true }, identification: { hostname: 'fixture-host' } } }
      : { taskId, previewTaskId, facts: { task: { id: taskId, status: 'done', total: 2, doneCount: 2, pendingCount: 1, adoptedCount: 0, unreachableCount: 1,
      coverageJson: { includedRanges: scope.ranges, excludedRanges: scope.excluded_ranges, previewTaskId, autoAdopt: false } },
      findings: [{ findingId, taskId, ip: '192.0.2.1', suggestName: 'fixture-host', suggestAssetType: 'host', deployForm: 'physical', alive: 1, identifyStatus: 'done' }] } }) }
  const body = JSON.stringify(alterArtifact?.(terminal) ?? terminal)
  const bytes = Buffer.from(body)
  const artifact = { id: 'discovery', filename: 'asset-discovery.json', contentType: 'application/json', bytes: bytes.length }
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  const response = status => ({ ok: true, result: { run_id: runId, composition_id: 'asset-discovery', status,
    ...(status === 'completed' && { artifacts: [artifact] }) } })
  const reply = data => ({ structuredContent: { contents: [{ text: JSON.stringify({ code: 200, data }) }] } })
  const socTools = ['list_soc_asset', ...(registration || manualRegistration ? ['get_soc_asset_by_asset_id'] : []),
    ...(registration && !single ? ['create_soc_discovery_tasks_adopt'] : []),
    ...(manualRegistration || (registration && single) ? ['create_soc_asset'] : [])]
  const assetId = '321'
  const written = new Map()
  let registeredAsset
  let tool, modelCalls = 0, turn = 1, runReads = 0, startCalls = 0
  runtime.apply({ on: (name, fn) => hooks.set(name, fn), tools: { guard() {}, register: def => { tool = def }, get: name => externalTools[name] },
    ...(attachmentBytes && { attachments: { async *readFileStream(ref) {
      yield attachmentBytes instanceof Map ? attachmentBytes.get(ref.attachmentId) : attachmentBytes
    } } }),
    businessCompositionResults: { supports: group => resultSupport && group === 'asset-management', pageBytes,
      async read({ groupId, runId: original, kind, ...selector }, exec) {
        assert.equal(groupId, 'asset-management')
        assert.equal(original, runId)
        exec.signal.throwIfAborted()
        const name = 'get_composition_' + kind
        const args = { run_id: original, ...Object.fromEntries(Object.entries(selector).filter(([,value]) => value !== undefined)) }
        calls.push({ name, args })
        if (name === 'get_composition_run') {
          if (++runReads === 1 && firstReadFails) throw Error('fixture run read failed')
          if (runReads === 1 && firstRunUnknown) return { structuredContent: response('unknown') }
          return { structuredContent: response('completed') }
        }
        if (name === 'get_composition_artifact') {
          assert.equal(args.run_id, runId)
          assert.equal(args.artifactId, artifact.id)
          if (!pageBytes) {
            assert.deepEqual(Object.keys(args).sort(), ['artifactId', 'run_id'])
            return { structuredContent: { ok: true, result: { ...artifact, body } } }
          }
          if (args.offset === undefined) return { isError: true, error: { message: 'fixture whole output exceeds host limit' } }
          const limit = args.limit ?? pageBytes
          assert.ok(limit >= 4 && limit <= pageBytes)
          let end = Math.min(args.offset + limit, bytes.length)
          while ((bytes[end] & 0xc0) === 0x80) end--
          const result = { filename: artifact.filename, contentType: artifact.contentType,
            body: bytes.toString('utf8', args.offset, end), page: { offset: args.offset, next_offset: end === bytes.length ? null : end,
              total_bytes: bytes.length, sha256 } }
          return { isError: false, content: [{ type: 'text', text: JSON.stringify({ ok: true, result: alterArtifactPage?.(result, args) ?? result }) }] }
        }
        assert.fail('unexpected private read')
      }
    },
    mcpSessionManager: {
      ...(inventoryHandoff && { resolveTool: (group, operation) => `mcp__${group}__${operation}` }),
      async listGroupTools(group, version) {
        assert.equal(group, 'asset-management'); assert.equal(version, 2)
        return { tools: [...bindings.map(([name, serverId]) => member(name, serverId)), ...socTools.map(name => member(name, 'ai-soc-master'))],
          _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: targetDigest() } } }
      },
      async callGroupTool(group, version, name, args) {
        assert.equal(group, 'asset-management'); assert.equal(version, 2); calls.push({ name, args })
        if (name === 'discover_assets') {
          if (++startCalls === 1 && firstStartNotSent) return { isError: true, error: { notSent: true, message: 'fixture preflight denied' } }
          if (startReplyLost) throw Error('fixture start reply lost')
          return { structuredContent: response('accepted') }
        }
        if (name === 'list_soc_asset') return reply(inventoryPage ? inventoryPage(args) : { rows: [], total: 0 })
        if (manualRegistration && name === 'create_soc_asset') {
          const decided = manualRegistration(args.body, calls.filter(call => call.name === name && call.args.body.ip === args.body.ip).length)
          if (decided === 'unknown') throw Error('fixture write reply lost')
          if (decided === 'not_sent') return { isError: true, error: { notSent: true, message: 'fixture preflight rejected' } }
          if (decided === 'failed') return { structuredContent: { code: 422, msg: 'fixture business rejection' } }
          written.set(decided, { ...args.body, assetId: decided })
          return { structuredContent: { code: 200, data: { assetId: decided } } }
        }
        if (registration && single && name === 'create_soc_asset') {
          assert.equal(args.body.ip, scope.ranges)
          assert.equal(args.body.hostname, 'fixture-host')
          assert.equal(args.body.assetType, 'host')
          assert.deepEqual(Object.keys(args.body).sort(), ['assetType', 'hostname', 'ip'])
          registeredAsset = { ...args.body, assetId }
          return { structuredContent: { code: 200, data: { assetId, created: true } } }
        }
        if (name === 'get_soc_asset_by_asset_id' && written.has(String(args.assetId))) return reply(written.get(String(args.assetId)))
        if (registration && !single && name === 'create_soc_discovery_tasks_adopt') {
          assert.equal(args.taskId, taskId)
          assert.equal(args.body.length, 1)
          assert.equal(args.body[0].findingId, findingId)
          assert.deepEqual(Object.keys(args.body[0]).sort(), ['assetType', 'deployForm', 'findingId', 'hostname', 'ip', 'modelId'])
          assert.equal(args.body[0].modelId, -1)
          registeredAsset = { ...args.body[0], assetId }
          return { structuredContent: { code: 200, data: { adopted: 1, failed: 0, results: [{ findingId, assetId, created }] } } }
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
    const { signal } = controller
    for (const message of messages) events.push({ type: 'user/message', data: message })
    await hooks.get('agent/pre-step')({ agent, signal, turn, step: number, messages }, async () => ({ kind: 'enter', messages }))
    const stream = hooks.get('llm/stream')(markAgentLoopRequest({ sessionId: sid, signal }), async function* () { modelCalls++; yield { type: 'finish' } })
    const blocks = []
    for await (const chunk of stream) if (chunk.type === 'block-end') blocks.push(chunk.block)
    const action = blocks.find(block => block.type === 'tool-call')
    if (!action) return { blocks }
    const args = JSON.parse(action.arguments)
    const exec = { agent, signal, callId: action.id }
    const value = externalTools[action.name] ? await externalTools[action.name](args, exec) : await tool.execute(args, exec)
    events.push({ type: 'tool/call', data: { turn, step: number, name: action.name, callId: action.id, arguments: action.arguments } },
      { type: 'tool/result', time: Date.now(), data: { turn, step: number, message: { role: 'tool', toolCallId: action.id,
        source: { kind: 'tool', callId: action.id }, content: [{ type: 'text', text: JSON.stringify(value) }] } } })
    return { value, args, name: action.name }
  }
  return { sid, user, scope, calls, runId, taskId, findingId, step, get modelCalls() { return modelCalls },
    previewFrom: evidence_id => tool.execute({ action: 'preview', source: { kind: 'discovery', evidence_id },
      assets: [{ ip: scope.ranges, hostname: 'fixture-host', assetType: 'host' }] }, { agent, signal: controller.signal, callId: 'direct-preview-fixture' }),
    interrupt() { controller.abort(new Error('fixture comparison interrupted')) },
    resume() { controller = new AbortController() },
    addEvent(event) { events.push(event) },
    dropLatestToolResult() { assert.equal(events.pop()?.type, 'tool/result') },
    showPreview(markdown) {
      events.push({ type: 'assistant/message', data: { content: [{ type: 'text', text: markdown }] } })
    },
    nextTurn(text) {
      events.push({ type: 'turn/end', data: { turn } }, { type: 'turn/start', data: { turn: ++turn } })
      return step(1, [message(text)])
    } }
}

test('an overlapping range counts each authorized address once without rewriting that scope', () => {
  const ranges = '192.0.2.0/24,192.0.2.1-192.0.2.10,192.0.2.7'
  assert.deepEqual(runtime.normalizeRange(ranges), { ranges, count: 256 })
  assert.equal(runtime.normalizeRange('192.0.16.0/20,192.0.17.3').count, 4096)
  assert.throws(() => runtime.normalizeRange('192.0.16.0/20,192.0.32.5'), /4096/)
})

test('a continued inventory gap independently rechecks the exact asset and cannot submit a scan or registration', async () => {
  const ip = '192.0.2.11', observed_at = '2026-11-22T08:00:00.000Z'
  const f = await compositionFixture({ inventoryHandoff: true, inventoryPage: () => ({ total: 1, rows: [{ assetId: '10', ip }] }) })
  const data = { turn: 1, step: 1, callId: 'inventory-read' }
  f.addEvent({ type: 'user/message', data: f.user })
  f.addEvent({ type: 'tool/call', data: { ...data, name: 'mcp__soc-readonly__list_soc_asset', arguments: JSON.stringify({ ip, pageNum: 1, pageSize: 20 }) } })
  f.addEvent({ type: 'tool/result', time: Date.parse(observed_at), data: { ...data, message: { role: 'tool', toolCallId: data.callId,
    createdAt: observed_at, source: { kind: 'tool', callId: data.callId }, content: [{ type: 'text', text: '{"code":200,"data":{"total":0,"rows":[]}}' }] } } })
  const { value, args } = await f.nextTurn('这个 IP 帮我看看能不能纳管')
  assert.deepEqual(args, { action: 'inventory_lookup' })
  assert.equal(value.state, 'listed')
  assert.equal(value.original_observed_at, observed_at)
  assert.deepEqual(f.calls, [{ name: 'list_soc_asset', args: { ip, pageNum: 1, pageSize: 200 } }])
  assert.equal(f.modelCalls, 0)
})

test('an explicit event inventory follow-up resolves its target, reads it and independently rechecks a genuine gap', async () => {
  const ip = '192.0.2.11', incident_id = 'INC-20261124-000001'
  const f = await compositionFixture({ inventoryHandoff: true, externalTools: {
    read_cross_module_evidence(args) {
      assert.deepEqual(args, { domain: 'threat-inventory-target' })
      return { state: 'target', ip, scope: {}, incident_ref: { incident_id, source_id: 'ai-soc-correlate', operation: 'get_correlate_incident_by_incident_id',
        target_digest: 'a'.repeat(64), observed_at: '2026-11-24T03:00:00.000Z' } }
    },
    'mcp__soc-readonly__list_soc_asset'(args) {
      assert.deepEqual(args, { ip, pageNum: 1, pageSize: 200 })
      return { code: 200, data: { total: 0, rows: [] } }
    },
  } })
  assert.equal((await f.nextTurn(`帮我核对事件 ${incident_id} 的目标设备是否已纳管`)).name, 'read_cross_module_evidence')
  assert.equal((await f.step(2)).name, 'mcp__soc-readonly__list_soc_asset')
  const { value } = await f.step(3)
  assert.equal(value.kind, 'inventory_lookup')
  assert.equal(value.state, 'not_listed')
  assert.equal(value.source.incident_ref.incident_id, incident_id)
  assert.match((await f.step(4)).blocks[0].text, /未找到该 IP/u)
  assert.deepEqual(f.calls, [{ name: 'list_soc_asset', args: { ip, pageNum: 1, pageSize: 200 } }])
  assert.equal(f.modelCalls, 0)
})

test('inventory questions read complete pages and the unmanaged follow-up cannot infer coverage or scan', async () => {
  const location = '园区A'
  const switches = Array.from({ length: 199 }, (_, index) => ({ assetId: String(index + 1), assetType: 'switch', location }))
  const f = await compositionFixture({ request: `${location}现场有多少网络设备？`, inventoryPage({ pageNum }) {
    return { total: 201, rows: pageNum === 1 ? [...switches, { assetId: '200', assetType: 'server', location }]
      : [{ assetId: '201', assetType: 'firewall', location }] }
  } })
  const inventory = await f.step(1, [f.user])
  assert.equal(inventory.value.kind, 'inventory')
  assert.equal(inventory.value.inventory_total, 201)
  assert.equal(inventory.value.network_total, 200)
  assert.equal(inventory.value.type_counts.switch, 199)
  const next = await f.nextTurn('有哪些资产还没有纳管，进行扫描和纳管')
  assert.ok(next.blocks?.some(block => block.type === 'text' && /范围/u.test(block.text)), JSON.stringify(next))
  assert.deepEqual(f.calls.map(({ name, args }) => [name, args.pageNum]), [['list_soc_asset', 1], ['list_soc_asset', 2]])
  assert.equal(f.modelCalls, 0)
})

test('partial inventory pagination does not produce a confirmed count', async () => {
  const f = await compositionFixture({ request: '园区A现场有多少网络设备？',
    inventoryPage: () => ({ total: 10, rows: [{ assetId: '1', assetType: 'switch', location: '园区A' }] }) })
  const result = (await f.step(1, [f.user])).value
  assert.equal(result.complete, false)
  assert.equal(result.inventory_total, null)
  assert.equal(result.network_total, null)
  assert.deepEqual(f.calls.map(({ name }) => name), ['list_soc_asset'])
})

test('site inventory counts only exact registered locations and keeps unlabelled records separate', async () => {
  const f = await compositionFixture({ inventoryPage: () => ({ total: 3, rows: [
    { assetId: '1', assetType: 'switch', location: '园区A' }, { assetId: '2', assetType: 'firewall', location: '园区AB' },
    { assetId: '3', assetType: 'router', location: null },
  ] }) })
  const { value } = await f.nextTurn('园区A现场有多少网络设备？')
  assert.equal(value.inventory_total, 1)
  assert.equal(value.network_total, 1)
  assert.equal(value.location_unassigned, 1)
  assert.equal(value.scope.location, '园区A')
  assert.match((await f.step(2)).blocks[0].text, /位置未登记/u)
  assert.deepEqual(f.calls, [{ name: 'list_soc_asset', args: { pageNum: 1, pageSize: 200 } }])
})

test('department and layer IDs use the actual independent SOC list filters and named discovery asks for a range', async () => {
  const f = await compositionFixture({ inventoryPage: () => ({ total: 0, rows: [] }) })
  await f.nextTurn('部门编号 7 的图层编号 9 有多少网络设备？')
  assert.deepEqual(f.calls, [{ name: 'list_soc_asset', args: { pageNum: 1, pageSize: 200, deptId: 7, layerId: '9' } }])
  const result = await f.nextTurn('对园区A区域执行资产发现')
  assert.match(result.blocks[0].text, /获准发现的 IP 范围/u)
  assert.equal(f.calls.length, 1)
  assert.equal(f.modelCalls, 0)
})

test('a censused scope never drops the requested online state or another department selector', async () => {
  const f = await compositionFixture()
  const online = await f.nextTurn('现在有多少在线的网络设备？')
  assert.equal(online.args, undefined)
  assert.equal(f.modelCalls, 1, 'inspect the actual requested state through the existing route')
  const departments = await f.nextTurn('部门编号 7 和部门编号 8 各有多少网络设备？')
  assert.equal(departments.value.complete, false)
  assert.match(departments.value.message, /多个部门/u)
  assert.deepEqual(f.calls, [])
})

test('an explicit historical range follow-up after a separate turn uses the original evidence plus current inventory', async () => {
  const f = await compositionFixture()
  await f.step(1, [f.user])
  const { value: evidence } = await f.step(2)
  await f.step(3)
  await f.nextTurn('现在有多少网络设备？')
  const { value } = await f.nextTurn('核对 192.0.2.1-192.0.2.3 那次发现，还有哪些没纳管？')
  assert.equal(value?.kind, 'preview')
  assert.equal(value.source.evidence_id, evidence.evidence_id)
  assert.deepEqual(value.assets.map(item => item.ip), ['192.0.2.1'])
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
  assert.equal(f.calls.at(-1).name, 'list_soc_asset')
  assert.equal(f.modelCalls, 0)
})

test('published asset-management preserves a 260-digit task ID from discovery through preview with zero model calls', async () => {
  const f = await compositionFixture({ taskId: '2123781331989164033' + '7'.repeat(241) })
  const start = await f.step(1, [f.user])
  assert.equal(start.value.native_run_id, f.runId)
  const completed = await f.step(2)
  assert.equal(completed.value.taskId, f.taskId)
  assert.equal(completed.args.task_id, undefined)
  const preview = await f.step(3)
  assert.equal(preview.value.kind, 'preview')
  assert.ok(Number.isFinite(preview.value.business_timing_ms.inventory_check))
  assert.ok(Number.isFinite(preview.value.business_timing_ms.preview_build))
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
  assert.ok(Number.isFinite(receipt.business_timing_ms.registration))
  assert.ok(Number.isFinite(receipt.business_timing_ms.readback))
  assert.equal(receipt.results[0].registration_effect, 'newly_observed')
  assert.match(receipt.display_markdown, /未能确认由本次创建/u)
  assert.deepEqual(receipt.handoff_assets.map(({ assetId, ip, registration_effect }) => ({ assetId, ip, registration_effect })),
    [{ assetId: '321', ip: '192.0.2.1', registration_effect: 'newly_observed' }])
  assert.deepEqual(f.calls.slice(4).map(call => call.name), ['list_soc_asset', 'create_soc_discovery_tasks_adopt', 'get_soc_asset_by_asset_id'])
  assert.equal(f.modelCalls, 0)
})

test('a SOC registration receipt that explicitly reused an asset is not a new asset for inspection', async () => {
  const f = await compositionFixture({ registration: true, created: false })
  await f.step(1, [f.user])
  await f.step(2)
  const { value: preview } = await f.step(3)
  f.showPreview(preview.markdown)
  const { value: receipt } = await f.nextTurn('确认纳管')
  assert.equal(receipt.results[0].readback.verified, true)
  assert.equal(receipt.handoff_assets[0].registration_effect, 'reused')
  assert.match(receipt.display_markdown, /复用或沿用原回执 1 台/u)
  assert.match(receipt.display_markdown, /已核验本次新增 0 台/u)
})

test('explicitly retrying the last batch only previews its definite failures and requires a new confirmation', async () => {
  const f = await compositionFixture({ manualRegistration(asset, attempt) {
    const last = asset.ip.split('.').at(-1)
    return ({ 1: '901', 2: attempt === 1 ? 'failed' : '902', 3: 'not_sent', 4: 'unknown' })[last]
  } })
  await f.nextTurn('请预览资产纳管。\n| IP | 名称 | 设备类型 |\n| --- | --- | --- |\n' +
    Array.from({ length: 4 }, (_, i) => `| 192.0.2.${i + 1} | device-${i + 1} | 交换机 |`).join('\n'))
  const { value: original } = await f.step(2)
  f.showPreview(original.markdown)
  const { value: first } = await f.nextTurn('确认纳管')
  assert.deepEqual(first.results.map(item => item.status), ['registered', 'failed', 'not_submitted', 'unknown'])
  const { value: retry } = await f.nextTurn('只重试上一批明确失败的设备')
  assert.equal(retry?.kind, 'preview')
  assert.deepEqual(retry.assets.map(item => item.ip), ['192.0.2.2'])
  assert.equal(retry.source.retry_of, original.preview_digest)
  const writes = () => f.calls.filter(call => call.name === 'create_soc_asset').map(call => call.args.body.ip)
  assert.equal(writes().length, 4)
  f.showPreview(retry.markdown)
  assert.equal((await f.nextTurn('确认纳管')).value.results[0].status, 'registered')
  await f.nextTurn('确认纳管')
  const stale = await f.nextTurn(`只重试批次 ${original.preview_digest.slice(0, 12)} 明确失败的设备`)
  assert.equal(stale.value?.kind, 'retry_status')
  assert.deepEqual(writes(), ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.2'])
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
    _meta: { 'io.deepseek.dsh/mcp-group-tool': { serverId, sourceName: name, kind: 'tool',
      ...(!owner.kind && { httpOperation: { method: 'GET', path: name === 'list_soc_asset' ? '/soc/asset/list' : '/soc/asset/{assetId}' } }), ...owner } } })
  const taskTemplate = (name, suffix) => ({
    ...member(name, 'ai-soc-master', { kind: 'template', sourceUri: `/soc/discovery/tasks/{taskId}${suffix}` }),
    inputSchema: { type: 'object', properties: { taskId: { type: 'string' } }, required: ['taskId'] },
  })
  const socDirectory = [...socTools.map(name => member(name, 'ai-soc-master')),
    taskTemplate('get_soc_discovery_tasks_by_task_id', ''), taskTemplate('get_soc_discovery_tasks_scope', '/scope')]
  const operation = 'discover_assets'
  const foreign = [operation, 'other-server']
  const missing = bindings => ({ code: 'ASSET_GROUP_BINDING_MISSING', operation: bindings[0][0], missing_operations: bindings.map(([name]) => name) })
  const cases = [
    { bindings: [], diagnostic: missing(publishedBindings) },
    { bindings: [...publishedBindings, foreign], diagnostic: { code: 'ASSET_GROUP_BINDING_NOT_UNIQUE', operation } },
    { bindings: [foreign], diagnostic: { code: 'ASSET_GROUP_BINDING_SOURCE_MISMATCH', operation } },
    { bindings: publishedBindings, diagnostic: null },
  ]
  const id = `session-${randomUUID()}`, targetDigest = 'b'.repeat(64)
  const events = [{ type: 'turn/start' }, { type: 'user/message', data: { id: randomUUID(), source: { kind: 'user' }, content: '检查资产纳管状态' } }]
  const agent = { id, session: { id, header: { id, version: 4, createdAt: 0, isSeeded: false }, snapshotEvents: () => events } }
  for (const { bindings, diagnostic } of cases) {
    let tool, directoryReads = 0
    runtime.apply({ businessCompositionResults: { supports: () => true, read: assert.fail }, on() {}, tools: { guard() {}, register: def => { tool = def } }, mcpSessionManager: {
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

test('an instance without a trusted result reader stops before submission', async () => {
  const f = await compositionFixture({ resultSupport: false })
  const { value } = await f.step(1, [f.user])
  assert.equal(value.phase, 'group_preflight')
  assert.equal(value.submission, 'not_sent')
  assert.deepEqual(value.diagnostic, { code: 'ASSET_RESULT_CHANNEL_UNAVAILABLE' })
  const finish = await f.step(2)
  assert.ok(finish.blocks.some(block => block.type === 'text' && block.text.includes('受信的原运行结果读取通道')))
  assert.deepEqual(f.calls, [])
  assert.equal(f.modelCalls, 0)
})

test('duplicate and foreign discovery bindings fail with distinct diagnostics', async () => {
  const foreign = ['discover_assets', 'other-server']
  for (const [bindings, code] of [
    [[...publishedBindings, foreign], 'ASSET_GROUP_BINDING_NOT_UNIQUE'],
    [[foreign], 'ASSET_GROUP_BINDING_SOURCE_MISMATCH'],
  ]) {
    const f = await compositionFixture({ bindings })
    const { value } = await f.step(1, [f.user])
    assert.equal(value.phase, 'group_preflight')
    assert.equal(value.submission, 'not_sent')
    assert.deepEqual(value.diagnostic, { code, operation: 'discover_assets' })
    assert.deepEqual(f.calls, [])
    assert.equal(f.modelCalls, 0)
  }
})

test('a mismatched native discovery artifact cannot render an adoption preview', async () => {
  const f = await compositionFixture({ alterArtifact: artifact => ({ ...artifact, excluded_ranges: '' }) })
  await f.step(1, [f.user])
  const { value } = await f.step(2)
  assert.equal(value.evidence_complete, false)
  assert.equal(value.business_progress.phase, 'evidence_unavailable')
  assert.equal(value.business_progress.last_verified_state, 'completed')
  assert.equal(value.business_progress.percent, null)
  assert.match(value.user_message, /候选证据仍待核实/u)
  const end = await f.step(3)
  assert.equal(end.args, undefined)
  assert.deepEqual(f.calls.map(x => x.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact'])
  assert.equal(f.modelCalls, 0)
})

test('an oversized UTF-8 discovery artifact is verified page by page before preview', async () => {
  const pageBytes = 16 * 1024, offsets = [], received = []
  const f = await compositionFixture({ pageBytes,
    alterArtifact: artifact => ({ ...artifact, diagnostic: '设备🔧"\\'.repeat(65_000) }),
    alterArtifactPage(result) {
      received.push(result.body)
      offsets.push(result.page.offset)
      return result
    },
  })
  await f.step(1, [f.user])
  const { value } = await f.nextTurn(`查${f.runId}的扫描进度。`)
  assert.equal(value.evidence_complete, true)
  assert.equal(value.native_run_id, f.runId)
  assert.ok(offsets.length > 2)
  assert.ok(received.slice(0, -1).some(body => Buffer.byteLength(body) < pageBytes))
  let bytes = 0
  for (const [index, offset] of offsets.entries()) {
    assert.equal(offset, bytes)
    bytes += Buffer.byteLength(received[index])
  }
  assert.ok(bytes > 512 * 1024)
  assert.equal((await f.step(2)).args, undefined)
  assert.equal((await f.nextTurn(`核对${f.runId}那次发现，还有哪些没纳管？`)).value.kind, 'preview')
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
  assert.equal(f.modelCalls, 0)
})

test('paging rejects incomplete, shifted and corrupted discovery evidence and continues only the original run', async () => {
  const mutations = {
    'missing page': result => ({ ...result, page: undefined }),
    'shifted page': result => ({ ...result, page: { ...result.page, offset: result.page.offset + 1 } }),
    'repeated cursor': result => ({ ...result, page: { ...result.page, next_offset: result.page.offset } }),
    'early end': result => ({ ...result, page: { ...result.page, next_offset: null } }),
    'changed length': result => ({ ...result, page: { ...result.page, total_bytes: result.page.total_bytes + 1 } }),
    'changed digest': result => ({ ...result, page: { ...result.page, sha256: 'c'.repeat(64) } }),
    'swapped file': result => ({ ...result, filename: 'other.json' }),
    'same-size corruption': result => ({ ...result, body: `!${result.body.slice(1)}` }),
  }
  for (const [scenario, mutate] of Object.entries(mutations)) {
    let tamper = true, hits = 0
    const f = await compositionFixture({ pageBytes: 128, alterArtifactPage(result, { offset }) {
      if (!tamper || offset === 0) return result
      hits++
      return mutate(result)
    } })
    await f.step(1, [f.user])
    const { value } = await f.step(2)
    assert.equal(value.business_progress.phase, 'evidence_unavailable', scenario)
    if (scenario === 'same-size corruption') assert.match(value.user_message, /SHA-256 校验失败/u)
    assert.ok(hits > 0, scenario)
    assert.equal((await f.step(3)).args, undefined, scenario)
    assert.equal(f.calls.filter(call => call.name === 'list_soc_asset').length, 0, scenario)
    tamper = false
    assert.equal((await f.nextTurn('继续')).value.evidence_complete, true, scenario)
    assert.equal((await f.step(2)).value.kind, 'preview', scenario)
    assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1, scenario)
    const reads = f.calls.filter(call => call.name === 'get_composition_artifact')
    assert.equal(reads.filter(call => call.args.offset === 0).length, 2, scenario)
    assert.ok(reads.every(call => call.args.run_id === f.runId), scenario)
  }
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

test('an explicit progress question after another topic still reads the same Run without submitting a new task', async () => {
  const f = await compositionFixture()
  await f.step(1, [f.user])
  await f.nextTurn('刚才的附件导入支持哪些格式？')
  const result = await f.nextTurn('查看刚才的扫描进度')
  assert.deepEqual(result.args, { action: 'query' })
  assert.equal(result.value.native_run_id, f.runId)
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
  const reply = await f.step(2)
  assert.equal(reply.args, undefined, 'a status question does not open a new preview')
  const selected = await f.nextTurn('查192.0.2.1-192.0.2.3的那一笔')
  assert.equal(selected.value.native_run_id, f.runId)
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
})

test('an explicit rescan of a finished range is distinct from querying or retrying an unknown start', async () => {
  const f = await compositionFixture()
  await f.step(1, [f.user])
  await f.step(2)
  const result = await f.nextTurn('重新' + f.user.content[0].text)
  assert.equal(result.value.submission, 'accepted')
  assert.notEqual(result.value.replayed, true)
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 2)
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

test('a proven not-sent start can be retried after a fresh explicit user request', async () => {
  const f = await compositionFixture({ firstStartNotSent: true })
  const { value: refused } = await f.step(1, [f.user])
  assert.equal(refused.submission, 'not_sent')
  const { value: retry } = await f.nextTurn(f.user.content[0].text)
  assert.equal(retry.submission, 'accepted')
  assert.equal(retry.native_run_id, f.runId)
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'discover_assets'])
})

test('equivalent range spelling cannot submit an accepted discovery again', async () => {
  const f = await compositionFixture({ request: '对192.0.2.0/31执行资产发现', scope: { ranges: '192.0.2.0/31' } })
  assert.equal((await f.step(1, [f.user])).value.submission, 'accepted')
  f.dropLatestToolResult()
  const { value: repeated } = await f.nextTurn('对192.0.2.1,192.0.2.0执行资产发现')
  assert.equal(repeated.replayed, true)
  assert.equal(repeated.native_run_id, f.runId)
  assert.equal(repeated.ranges, '192.0.2.0/31')
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets'])
})

test('a platform unknown state remains attached to the original Run and never becomes a new start', async () => {
  const f = await compositionFixture({ firstRunUnknown: true })
  await f.step(1, [f.user])
  const { value: unknown } = await f.step(2)
  assert.equal(unknown.state, 'unknown')
  assert.equal(unknown.native_run_status, 'unknown')
  assert.equal(unknown.native_run_id, f.runId)
  assert.equal(unknown.ready_for_preview, false)
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'get_composition_run'])
  const { value: resolved } = await f.nextTurn('继续')
  assert.equal(resolved.state, 'completed')
  assert.equal(resolved.native_run_id, f.runId)
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
})

test('a confirmation cannot write to a different group target than the one shown in the preview', async () => {
  let digest = 'b'.repeat(64)
  const f = await compositionFixture({ targetDigest: () => digest, manualRegistration: () => assert.fail('Registration escaped its reviewed target') })
  await f.nextTurn('请预览资产纳管。\n| IP | 名称 | 设备类型 |\n| --- | --- | --- |\n| 192.0.2.1 | device | 交换机 |')
  const { value: preview } = await f.step(2)
  f.showPreview(preview.markdown)
  digest = 'c'.repeat(64)
  await assert.rejects(f.nextTurn('确认纳管'), /分组目标已变更/u)
  assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset'])
})

test('old discovery evidence cannot be repreviewed against another group target', async () => {
  let digest = 'b'.repeat(64)
  const f = await compositionFixture({ targetDigest: () => digest })
  await f.step(1, [f.user]); await f.step(2)
  digest = 'c'.repeat(64)
  await assert.rejects(f.step(3), /分组目标已变更/u)
  assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact'])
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
    await assert.rejects(f.previewFrom(value.evidence_id), /初始清单必须与已核实的源行一致|没有所选来源的实际设备记录/u)
    const end = await f.step(3)
    assert.ok(end.blocks.every(block => block.type !== 'tool-call'))
    assert.deepEqual(f.calls.map(call => call.name), ['discover_assets', 'get_composition_run', 'get_composition_artifact'])
    assert.equal(f.modelCalls, 0)
  })
})

test('an explicitly pasted Markdown asset table becomes a read-only preview without a scan or model polling', async () => {
  const f = await compositionFixture()
  const prepared = await f.nextTurn('按下面的 Markdown 表格预览纳管，先不登记。\n\n| IP | 名称 | 设备类型 |\n| --- | --- | --- |\n| 192.0.2.1 | 汇聚\\|机房 | 交换机 |')
  assert.deepEqual(prepared.args, { action: 'read_markdown' })
  const { value } = await f.step(2)
  assert.equal(value.kind, 'preview')
  assert.equal(value.route, 'manual')
  assert.deepEqual(value.assets.map(asset => [asset.ip, asset.hostname, asset.assetType]), [['192.0.2.1', '汇聚|机房', 'switch']])
  assert.equal(value.table.rows[0][2], '汇聚|机房')
  assert.ok(value.markdown.includes('汇聚\\|机房'))
  assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset'])
  assert.equal(f.modelCalls, 0)
})

test('replying with the address column continues the original asset table without a scan or write', async () => {
  const f = await compositionFixture()
  const first = await f.nextTurn('帮我纳管这份清单。\n| 业务 IP | 管理地址 | 设备名称 |\n| --- | --- | --- |\n| 192.0.2.8 | 192.0.2.1 | 汇聚 |')
  assert.equal(first.value.code, 'AMBIGUOUS_IP_HEADER')
  assert.deepEqual(f.calls, [])
  const invalid = await f.nextTurn('第 99 列')
  assert.match(invalid.blocks?.find(block => block.type === 'text')?.text ?? '', /第 2 列「管理地址」/u)
  assert.deepEqual(f.calls, [])
  const selected = await f.nextTurn('第二列')
  assert.equal(selected.value.kind, 'workbook')
  const { value } = await f.step(2)
  assert.equal(value.kind, 'preview')
  assert.deepEqual(value.assets.map(asset => asset.ip), ['192.0.2.1'])
  assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset'])
  assert.equal(f.modelCalls, 0)
})

test('isolating one bad Markdown row requires an explicit follow-up to its verified source', async () => {
  const f = await compositionFixture()
  const first = await f.nextTurn('请按下面的 Markdown 表格预览资产纳管。\n| IP | 名称 | 设备类型 |\n| --- | --- | --- |\n| 192.0.2.1 | 汇聚 | 交换机 |\n| 错误IP | 边界 | 防火墙 |')
  assert.equal(first.value.kind, 'error')
  assert.equal(first.value.row_errors[0].row, 5)
  assert.deepEqual(f.calls, [])
  const optedIn = await f.nextTurn('跳过错误行，继续预览清单')
  assert.equal(optedIn.value.kind, 'workbook')
  assert.equal(optedIn.value.import_audit.skipped_rows[0].row, 5)
  const { value } = await f.step(2)
  assert.equal(value.business_progress.phase, 'awaiting_confirmation')
  assert.deepEqual(value.assets.map(asset => asset.ip), ['192.0.2.1'])
  assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset'])
  assert.equal(f.modelCalls, 0)
})

test('the compiled runtime imports CSV, BIFF8 and XLSX into the same preview with no model calls or scan', async t => {
  const samples = [
    ['设备.csv', Buffer.from('IP,名称,设备类型\n192.0.2.1,机房汇聚,交换机\n')],
    ['设备.xlx', await fs.readFile(new URL('./fixtures/assets/import-biff8.xls', import.meta.url))],
    ['设备.xlsx', await fs.readFile(new URL('./fixtures/assets/import-xlsx.xlsx', import.meta.url))],
  ]
  for (const [name, attachmentBytes] of samples) await t.test(name, async () => {
    const f = await compositionFixture({ request: '预览这份资产清单，先不登记。', attachmentBytes })
    const attachmentId = 'sha256:' + createHash('sha256').update(attachmentBytes).digest('hex')
    f.user.content.push({ type: 'file', attachment: { attachmentId, name, bytes: attachmentBytes.length } })
    assert.equal((await f.step(1, [f.user])).value.kind, 'workbook')
    const { value } = await f.step(2)
    assert.deepEqual(value.assets.map(asset => [asset.ip, asset.hostname, asset.assetType]), [['192.0.2.1', '机房汇聚', 'switch']])
    assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset'])
    assert.equal(f.modelCalls, 0)
  })
})

test('explicitly combining two verified attachments preserves both sources and only previews the combined candidates', async () => {
  const buffers = new Map(), blocks = []
  for (const [suffix, hostname] of [[1, '第一台'], [2, '第二台']]) {
    const bytes = Buffer.from('IP,名称,设备类型\n192.0.2.' + suffix + ',' + hostname + ',交换机\n')
    const attachmentId = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
    buffers.set(attachmentId, bytes)
    blocks.push({ type: 'file', attachment: { attachmentId, name: '设备' + suffix + '.csv', bytes: bytes.length } })
  }
  const f = await compositionFixture({ request: '把这两份附件合并预览资产纳管，先不登记。', attachmentBytes: buffers })
  f.user.content.push(...blocks)
  const parsed = await f.step(1, [f.user])
  assert.equal(parsed.args.action, 'read_files')
  assert.equal(parsed.value.import_rows.length, 2)
  assert.deepEqual(new Set(parsed.value.import_rows.map(row => row.filename)), new Set(['设备1.csv', '设备2.csv']))
  const { value } = await f.step(2)
  assert.deepEqual(value.assets.map(asset => asset.ip).sort(), ['192.0.2.1', '192.0.2.2'])
  assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset', 'list_soc_asset'])
  assert.equal(f.modelCalls, 0)
})

test('explicitly requesting attachment preview and discovery keeps two independent sources and compares their facts once', async () => {
  const attachmentBytes = Buffer.from('IP,名称,设备类型\n192.0.2.1,attachment-name,交换机\n192.0.2.50,only-in-file,防火墙')
  const ranges = '192.0.2.1-192.0.2.3'
  const f = await compositionFixture({ request: `预览这份资产清单，同时对 ${ranges} 执行资产发现`, attachmentBytes, scope: { ranges } })
  const attachmentId = 'sha256:' + createHash('sha256').update(attachmentBytes).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'inventory.csv', bytes: attachmentBytes.length } })
  assert.equal((await f.step(1, [f.user])).args.action, 'read_files')
  assert.equal((await f.step(2)).args?.action, 'discover')
  assert.equal((await f.step(3)).args.action, 'query')
  const { value } = await f.step(4)
  assert.equal(value.kind, 'compound_review')
  assert.equal(value.comparison.same_ip_conflict, 1)
  assert.equal(value.comparison.attachment_only, 1)
  assert.equal(value.saved, false)
  const attachment = await f.nextTurn('查看本次附件清单')
  assert.equal(attachment.value.source.kind, 'excel')
  const discovered = await f.nextTurn('查看本次发现清单')
  assert.equal(discovered.value.source.kind, 'discovery')
  assert.deepEqual(f.calls.filter(item => item.name === 'discover_assets'), [{ name: 'discover_assets', args: { ranges } }])
  assert.equal(f.modelCalls, 0)
})

test('a 430-row comparison resumes after interruption without rereading its saved identities or restarting discovery', async () => {
  const total = 430
  const rows = Array.from({ length: total }, (_, index) => ({ hostname: `asset-${index + 1}`,
    ip: `198.51.${100 + Math.floor((index + 1) / 256)}.${(index + 1) % 256}` }))
  const ranges = `${rows[0].ip}-${rows.at(-1).ip}`
  const attachmentBytes = Buffer.from('IP,名称,设备类型\n' + rows.map(row => `${row.ip},${row.hostname},交换机`).join('\n'))
  const byIp = new Map(rows.map((row, index) => [row.ip, index]))
  const succeeded = new Map()
  let interrupted = false, digest = 'b'.repeat(64)
  const f = await compositionFixture({ attachmentBytes, scope: { ranges }, request: `预览这份资产清单，同时对 ${ranges} 执行资产发现`,
    targetDigest: () => digest,
    alterArtifact(artifact) {
      Object.assign(artifact.facts.task, { total, doneCount: total, pendingCount: total, unreachableCount: 0 })
      artifact.facts.findings = rows.map(({ ip, hostname }, index) => ({ ip, suggestName: hostname, suggestAssetType: 'switch',
        findingId: String(index + 1), taskId: artifact.taskId, alive: 1, identifyStatus: 'done' }))
      return artifact
    }, inventoryPage({ ip }) {
      const index = byIp.get(ip)
      assert.ok(Number.isInteger(index))
      if (index === 204 && !interrupted) {
        interrupted = true
        f.interrupt()
        throw Error('fixture read interrupted')
      }
      succeeded.set(ip, (succeeded.get(ip) ?? 0) + 1)
      const entry = { ...rows[index], assetId: String(index + 101), assetType: 'switch' }
      if (index === 202) return { total: 0, rows: [] }
      if (index === 203) return { total: 2, rows: [entry, { ...entry, assetId: '9999' }] }
      return { total: 1, rows: [entry] }
    } })
  const attachmentId = 'sha256:' + createHash('sha256').update(attachmentBytes).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'inventory.csv', bytes: attachmentBytes.length } })
  await f.step(1, [f.user]); await f.step(2); await f.step(3)
  const { value: initial } = await f.step(4)
  assert.equal(initial.comparison_status?.processed, 200)
  assert.equal(initial.comparison_status.total, total)
  assert.equal(initial.comparison_status.remaining, 230)
  assert.match(initial.user_message, /200 \/ 430/u)
  const id = initial.comparison_status.id.slice(0, 12)
  digest = 'c'.repeat(64)
  const { value: paused } = await f.nextTurn('继续对账')
  assert.equal(paused.comparison_status.processed, 200)
  assert.match(paused.comparison_status.pause_reason, /分组目标/u)
  assert.equal(succeeded.size, 200)
  digest = 'b'.repeat(64)
  await assert.rejects(f.nextTurn(`继续对账 ${id}`), /fixture comparison interrupted/u)
  f.resume()
  const { value: resumed } = await f.nextTurn(`继续对账 ${id}`)
  assert.ok(resumed.comparison_status.processed >= 404)
  assert.equal(resumed.comparison_status.id, initial.comparison_status.id)
  const { value: final } = await f.nextTurn('继续对账')
  assert.equal(final.comparison_status.state, 'completed')
  assert.equal(final.comparison_status.processed, total)
  assert.equal(final.comparison.same_ip_unverified, 1)
  assert.equal(final.comparison.same_ip_conflict, 1)
  assert.equal(final.comparison.verified_existing_identity, total - 2)
  const reads = f.calls.filter(call => call.name === 'list_soc_asset').length
  await f.nextTurn(`继续对账 ${id}`)
  assert.equal(f.calls.filter(call => call.name === 'list_soc_asset').length, reads)
  assert.deepEqual([...succeeded.values()], Array.from({ length: total }, () => 1))
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
  assert.equal(f.calls.some(call => /^create_soc|^start_soc/u.test(call.name)), false)
  assert.equal(f.modelCalls, 0)
})

test('a failed discovery binding leaves the compound request attachment independently available', async () => {
  const attachmentBytes = Buffer.from('IP,名称,设备类型\n192.0.2.50,only-in-file,防火墙')
  const f = await compositionFixture({ request: '预览这份资产清单，同时对 192.0.2.1-192.0.2.3 执行资产发现', attachmentBytes, bindings: [] })
  const attachmentId = 'sha256:' + createHash('sha256').update(attachmentBytes).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'inventory.csv', bytes: attachmentBytes.length } })
  await f.step(1, [f.user])
  await f.step(2)
  const { value } = await f.step(3)
  assert.equal(value.kind, 'compound_review')
  assert.equal(value.discovery.status, 'not_submitted')
  assert.equal(value.attachment.status, 'parsed')
  const attachment = await f.nextTurn('查看本次附件清单')
  assert.deepEqual(attachment.value.assets.map(item => item.ip), ['192.0.2.50'])
  assert.equal(f.calls.some(item => item.name === 'discover_assets'), false)
})

test('a rejected attachment leaves explicitly requested discovery independent and available', async () => {
  const attachmentBytes = Buffer.from('IP,名称,设备类型\n不是地址,边界,防火墙')
  const ranges = '192.0.2.1-192.0.2.3'
  const f = await compositionFixture({ request: `预览这份资产清单，同时对 ${ranges} 执行资产发现`, attachmentBytes, scope: { ranges } })
  const attachmentId = 'sha256:' + createHash('sha256').update(attachmentBytes).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'invalid.csv', bytes: attachmentBytes.length } })
  assert.equal((await f.step(1, [f.user])).value.kind, 'error')
  await f.step(2)
  await f.step(3)
  const { value } = await f.step(4)
  assert.equal(value.attachment.status, 'unavailable')
  assert.equal(value.discovery.status, 'completed')
  assert.equal(value.comparison, undefined)
  assert.equal((await f.nextTurn('查看本次发现清单')).value.kind, 'preview')
  assert.deepEqual(f.calls.filter(item => item.name === 'discover_assets'), [{ name: 'discover_assets', args: { ranges } }])
})

test('a large verified discovery still keeps the original evidence reference and the preview action', async () => {
  const f = await compositionFixture({ alterArtifact: artifact => {
    artifact.facts.findings[0].nameSourceLabel = '多余的证据投影'.repeat(28000)
    return artifact
  } })
  await f.step(1, [f.user])
  const { value } = await f.step(2)
  assert.equal(value.output_limited, true)
  assert.equal(value.evidence_complete, true)
  assert.equal(value.ready_for_preview, true)
  assert.equal(value.next_action, 'preview')
  assert.ok(value.raw_evidence?.evidence_id)
  const preview = await f.step(3)
  assert.equal(preview.value.kind, 'preview')
  assert.deepEqual(preview.value.assets.map(asset => asset.ip), ['192.0.2.1'])
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
})

test('a complete 201-candidate discovery keeps the source and previews the explicitly selected second batch', async () => {
  const ranges = '198.51.100.1-198.51.100.201'
  const f = await compositionFixture({ request: '对' + ranges + '执行资产纳管', scope: { ranges, excluded_ranges: '' },
    alterArtifact(artifact) {
      const { task, findings } = artifact.facts
      Object.assign(task, { total: 201, doneCount: 201, pendingCount: 201, unreachableCount: 0 })
      artifact.facts.findings = Array.from({ length: 201 }, (_, index) => ({
        ...findings[0], ip: '198.51.100.' + (index + 1), findingId: String(3101 + index),
      }))
      return artifact
    } })
  await f.step(1, [f.user])
  await f.step(2)
  const selection = (await f.step(3)).value
  assert.equal(selection.kind, 'batch_selection')
  assert.equal(selection.count, 201)
  assert.equal(selection.batch_count, 2)
  const { value } = await f.nextTurn('查看第2批待纳管清单')
  assert.equal(value.kind, 'preview')
  assert.equal(value.source.batch_index, 2)
  assert.equal(value.source.evidence_id, selection.source.evidence_id)
  assert.deepEqual(value.assets.map(row => row.ip), ['198.51.100.201'])
  assert.deepEqual(f.calls.filter(call => call.name === 'list_soc_asset').map(call => call.args.ip), ['198.51.100.201'])
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
})

test('oversized discovery preview can continue within the same ordered evidence without rescanning', async () => {
  const ranges = '198.51.100.1-198.51.100.120', count = 120
  const f = await compositionFixture({ request: `对 ${ranges} 执行资产纳管`, scope: { ranges }, alterArtifact(artifact) {
    Object.assign(artifact.facts.task, { total: count, doneCount: count, pendingCount: count, unreachableCount: 0 })
    artifact.facts.findings = Array.from({ length: count }, (_, index) => ({ findingId: String(index + 1), taskId: artifact.taskId,
      ip: `198.51.100.${index + 1}`, suggestName: '设备'.repeat(115), osName: '系统'.repeat(115),
      suggestAssetType: 'switch', deployForm: 'physical', alive: 1, identifyStatus: 'done' }))
    return artifact
  } })
  await f.step(1, [f.user])
  const { value: evidence } = await f.step(2)
  const { value: selection } = await f.step(3)
  assert.equal(selection.kind, 'batch_selection')
  assert.ok(selection.batch_count > 1)
  assert.equal(selection.count, count)
  const covered = []
  for (let index = 1; index <= selection.batch_count; index++) {
    const { value } = await f.nextTurn(index === 1 ? `查看清单 ${selection.list_id} 第1批待纳管清单` : '继续看下一小批')
    assert.equal(value.kind, 'preview')
    assert.equal(value.source.evidence_id, evidence.evidence_id)
    assert.equal(value.batch.index, index)
    covered.push(...value.assets.map(item => item.ip))
  }
  assert.deepEqual(covered, Array.from({ length: count }, (_, index) => `198.51.100.${index + 1}`))
  assert.equal(f.calls.filter(call => call.name === 'discover_assets').length, 1)
  assert.equal(f.modelCalls, 0)
})

test('a 201-row CSV remains a single verified source and is never re-read or truncated on a later preview', async () => {
  const input = Buffer.from('IP,名称,设备类型\n' + Array.from({ length: 201 }, (_, index) =>
    `198.51.100.${index + 1},设备-${index + 1},交换机`).join('\n'))
  const f = await compositionFixture({ request: '请预览这份资产清单', attachmentBytes: input })
  const attachmentId = 'sha256:' + createHash('sha256').update(input).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'devices.csv', bytes: input.length } })
  const { value: workbook } = await f.step(1, [f.user])
  assert.equal(workbook.kind, 'workbook')
  assert.equal(workbook.import_candidate_count, 201)
  assert.match(workbook.import_cache_id, /^[a-f0-9]{64}$/u)
  assert.equal(workbook.import_candidates, undefined)
  const { value: plan } = await f.step(2)
  assert.equal(plan.kind, 'batch_selection')
  const { value: preview } = await f.nextTurn(`查看清单 ${plan.list_id} 第2批待纳管清单`)
  assert.deepEqual(preview.assets.map(item => item.ip), ['198.51.100.201'])
  assert.deepEqual(f.calls.map(item => item.name), ['list_soc_asset'])
})

test('too much inventory evidence subdivides just that slice without losing the next original slice', async () => {
  const input = Buffer.from('IP,名称,设备类型\n192.0.2.1,first,交换机\n192.0.2.2,second,交换机\n192.0.2.3,third,交换机\n192.0.2.4,fourth,交换机')
  const f = await compositionFixture({ request: '请预览这份资产清单', attachmentBytes: input, inventoryPage: ({ ip }) => ({ total: 1,
    rows: [{ assetId: '811', ip, hostname: '已登记场景的不同设备名称'.repeat(3400), assetType: 'switch' }] }) })
  const attachmentId = 'sha256:' + createHash('sha256').update(input).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'devices.csv', bytes: input.length } })
  await f.step(1, [f.user])
  const { value: root } = await f.step(2)
  assert.equal(root.kind, 'batch_selection')
  const { value: nested } = await f.nextTurn('继续看下一小批')
  assert.equal(nested.kind, 'batch_selection')
  assert.equal(nested.parent.list_id, root.list_id)
  assert.equal(nested.parent.index, 1)
  const { value: first } = await f.nextTurn('继续看下一小批')
  const { value: second } = await f.nextTurn('继续看下一小批')
  const { value: nextParentSlice } = await f.nextTurn('继续看下一小批')
  assert.equal(nextParentSlice.parent.list_id, root.list_id)
  assert.equal(nextParentSlice.parent.index, 2)
  const { value: third } = await f.nextTurn('继续看下一小批')
  const { value: fourth } = await f.nextTurn('继续看下一小批')
  assert.deepEqual([first, second, third, fourth].flatMap(value => value.conflicts.map(row => row.ip)), ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4'])
  assert.equal(f.calls.some(item => item.name !== 'list_soc_asset'), false)
})

test('one oversized conflict keeps the existing read-only preview and the exact SOC receipt is recoverable by segments', async () => {
  const ip = '192.0.2.11', input = Buffer.from(`IP,名称,设备类型\n${ip},计划设备,交换机`)
  const socRows = [{ ip, assetId: '811', assetType: 'router', hostname: '边界设备🛰️'.repeat(13000) },
    { ip, assetId: '812', assetType: 'switch', hostname: '原设备🔧'.repeat(11000) }]
  const inventory = { total: socRows.length, rows: socRows }
  const f = await compositionFixture({ request: '请预览这份资产清单', attachmentBytes: input, inventoryPage: () => inventory,
    manualRegistration: () => assert.fail('A conflicting device must not be registered') })
  const attachmentId = 'sha256:' + createHash('sha256').update(input).digest('hex')
  f.user.content.push({ type: 'file', attachment: { attachmentId, name: 'devices.csv', bytes: input.length } })
  await f.step(1, [f.user])
  const { value: preview } = await f.step(2)
  assert.equal(preview.kind, 'preview')
  assert.equal(preview.blocked, true)
  assert.deepEqual(preview.assets, [])
  const evidence = preview.inventory_evidence
  assert.deepEqual(evidence.asset_ids, ['811', '812'])
  assert.deepEqual(evidence.conflict_fields, ['资产名称', '设备类型', '资产编号'])
  assert.equal(evidence.ip, ip)
  assert.ok(evidence.page_count > 1)
  const id = evidence.id.slice(0, 12)
  assert.match((await f.step(3)).blocks[0].text, new RegExp(id, 'u'))
  assert.equal(renderAssetPreview(preview).includes(socRows[0].hostname), false)
  f.showPreview(preview.markdown)
  await assert.rejects(f.nextTurn('确认纳管'), /同IP冲突/u)
  const chunks = []
  for (let i = 1; i <= evidence.page_count; i++) {
    const page = (await f.nextTurn(`查看台账证据 ${id} 第${i}段`)).value
    assert.equal(page.kind, 'inventory_evidence')
    assert.equal(page.page, i)
    chunks.push(page.segment)
  }
  assert.equal(chunks.join(''), JSON.stringify({ code: 200, data: inventory }))
  const invalid = (await f.nextTurn(`查看台账证据 ${id} 第${evidence.page_count + 1}段`)).value
  assert.equal(invalid.kind, 'inventory_evidence_not_found')
  const foreign = await compositionFixture()
  assert.match((await foreign.nextTurn(`查看台账证据 ${id}`)).blocks[0].text, /本会话/u)
  assert.deepEqual(f.calls.map(call => call.name), ['list_soc_asset'])
  assert.equal(f.modelCalls, 0)
})

async function fixture(t, { baseline, previewBaseline, excel = false, adopt = false, nativeCard = false, assetCount = 1,
  inventorySnapshot, readback, submit, noDeployForm = false, legacyWorkbook = false, showMarkdown = value => value,
  alterCard, showUiOnly = false, cardStatus = 'presented' } = {}) {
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
          'io.deepseek.dsh/mcp-group-tool': { serverId: 'ai-soc-master', sourceName: name, kind: 'tool',
            httpOperation: { method: 'GET', path: name === 'list_soc_asset' ? '/soc/asset/list' : '/soc/asset/{assetId}' } },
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
    async showIndependentBatch() {
      const nextSource = { kind: 'excel', attachment_id: 'second.xlsx' }
      const assets = [{ ip: '192.0.2.99', hostname: 'second-host', assetType: 'host', deployForm: 'physical' }]
      user('预览另一份附件')
      result({ schema_version: 'asset-onboarding/v1', group_id: runtime.GROUP_ID, session_id: sid,
        kind: 'workbook', evidence_complete: true, attachment_id: nextSource.attachment_id, complete: true, attachment: { digest_verified: true },
        sheets: [{ name: '合成清单', rows: [{ row: 1, cells: [{ index: 0, value: '设备IP' }] },
          { row: 2, cells: [{ index: 0, value: assets[0].ip }] }] }] }, 'second-source')
      const other = await tool.execute({ action: 'preview', source: nextSource, assets }, exec)
      const otherUi = 'second-preview'
      result(other, otherUi, tool.output.presentationMeta({}, { ...other,
        presentation: { schema: 'asset-preview/v1', status: 'presented', ui_id: otherUi, html: renderAssetPreview(other, runtime.scanOverviewRows(other)) } }))
      return { commit: () => tool.execute({ action: 'commit', preview_digest: other.preview_digest }, exec) }
    },
    async executeCurrentAction(expected) {
      const { agent, signal } = exec
      const messages = [events.at(-1).data]
      await hooks.get('agent/pre-step')({ agent, signal, turn: 2, step: 1, messages }, async () => ({ kind: 'enter', messages }))
      let reply = ''
      for await (const part of hooks.get('llm/stream')(markAgentLoopRequest({ sessionId: sid, signal }), () => assert.fail('an explicit action must not call the model'))) {
        if (part.type === 'text-delta') reply += part.text
        if (part.type === 'block-end' && part.block.type === 'tool-call') {
          assert.ok(expected, 'a rejected user action must not dispatch a tool')
          assert.equal(part.block.name, 'asset_onboarding')
          const args = JSON.parse(part.block.arguments)
          assert.deepEqual(args, { action: expected, preview_digest: digest })
          const value = await tool.execute(args, exec)
          result(value, part.block.id)
          return value
        }
      }
      if (!expected) return reply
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
  await assert.rejects(f.commit(), /清单摘要与当前会话或冻结字段不符|旧版 Excel 清单未冻结/u)
  assert.equal(await f.hasJournal(), false)
  assert.deepEqual(f.reads, ['192.0.2.1'])
  assert.deepEqual(f.writes, [])
  await f.seedLegacyReceipt()
  assert.equal((await f.receipt()).results[0].status, 'unknown')
  await assert.rejects(f.commit(), /清单摘要与当前会话或冻结字段不符|旧版 Excel 清单未冻结/u)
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

test('partial SOC inventory is unknown and identical labels with different asset IDs do not select the first identity', async t => {
  const { preview, writes } = await fixture(t, { assetCount: 2, excel: true, previewBaseline(ip) {
    if (ip.endsWith('.1')) return { rows: [], total: 2 }
    return { rows: [
      { ip, assetId: '1', hostname: 'fixture-2', assetType: 'host' },
      { ip, assetId: '2', hostname: 'fixture-2', assetType: 'host' },
    ], total: 2 }
  } })
  assert.equal(preview.summary.baseline_unknown, 1)
  assert.equal(preview.summary.already_managed, 0)
  assert.equal(preview.conflicts[0].ip, '192.0.2.2')
  assert.deepEqual(writes, [])
})

test('a SOC inventory row with no observed IP is not evidence that the requested IP is already managed', async t => {
  const { preview, writes } = await fixture(t, { excel: true, previewBaseline() {
    return { rows: [{ assetId: '1', hostname: 'fixture-1', assetType: 'host' }], total: 1 }
  } })
  assert.equal(preview.summary.already_managed, 0)
  assert.equal(preview.summary.baseline_unknown, 1)
  assert.deepEqual(writes, [])
})

test('an oversized UTF-8 conflict uses the evidence path even when it fits the character count', async t => {
  const { preview } = await fixture(t, { excel: true, previewBaseline(ip) {
    return { total: 1, rows: [{ ip, assetId: '811', assetType: 'switch', hostname: '未知设备'.repeat(8500) }] }
  } })
  assert.equal(preview.blocked, true)
  assert.equal(preview.inventory_evidence?.ip, '192.0.2.1')
  assert.ok(Buffer.byteLength(JSON.stringify(preview), 'utf8') <= 128 * 1024)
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
  assert.match(await f.executeCurrentAction(), /确认回执与当前清单不匹配/u)
  await assert.rejects(f.stageUi(), /确认回执与当前清单不匹配/u)
  await assert.rejects(f.commit(), /确认回执与当前清单不匹配/u)
  assert.equal(await f.hasJournal(), false)
  assert.deepEqual(f.reads, ['192.0.2.1'])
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

test('an ambiguous text confirmation cannot submit either independently presented batch', async t => {
  const f = await fixture(t, { nativeCard: true })
  const other = await f.showIndependentBatch()
  f.confirmText('确认纳管')
  await assert.rejects(other.commit(), /多份.*清单/)
  assert.deepEqual(f.writes, [])
})

test('the button for an independent batch still uses its own draft after another card arrives', async t => {
  const f = await fixture(t, { nativeCard: true })
  await f.showIndependentBatch()
  const receipt = f.confirmUi('asset-preview', { withDraft: true })
  const result = await f.executeCurrentAction('commit')
  assert.equal(result.results[0].ip, '192.0.2.1')
  assert.equal(receipt.consumed, true)
  assert.deepEqual(f.writes, ['create_soc_asset'])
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
  assert.match(await f.executeCurrentAction(), /取消回执与当前清单不匹配/u)
  await assert.rejects(f.cancelUi(), /取消回执与当前清单不匹配/u)
  f.confirmUi('asset-preview', { cancel: true, foreignSession: true })
  assert.match(await f.executeCurrentAction(), /取消回执与当前清单不匹配/u)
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

test('批量候选只接受识别为 done 的有效记录', () => {
  const task = { id: '11', status: 'done', total: 1, doneCount: 1, adoptedCount: 0, pendingCount: 1, unreachableCount: 0 }
  for (const identifyStatus of [undefined, '', 'pending', 'identifying', 'failed', 'unknown', 'identified', 'completed', 'done']) {
    const row = { taskId: '11', findingId: '1', ip: '192.0.2.1', alive: 1, identifyStatus }
    const result = runtime.discoveryCompletion({ task, findings: [row] }, '11')
    assert.equal(result.registration_ready, identifyStatus === 'done')
    assert.equal(result.eligible_findings.length, Number(identifyStatus === 'done'))
  }
})

test('原组合执行结束时按业务回执区分拒绝、未派发、未知、失败及结果不全', async () => {
  for (const [code, dispatch, state] of [['not_sent', 'not_sent', 'not_submitted'], ['soc_rejected', 'rejected', 'failed'],
    ['acceptance_unknown', 'unknown', 'unknown'], ['soc_task_failed', 'accepted', 'failed'],
    ['incomplete_result', 'accepted', 'incomplete'], ['not_sent', 'accepted', 'unknown']]) {
    const f = await compositionFixture({ single: true, alterArtifact: value => ({ ...value, facts: {},
      completion: { code, dispatch, complete: false, status: code === 'acceptance_unknown' ? 'unknown' : 'failed' } }) })
    await f.step(1, [f.user])
    const { value } = await f.step(2)
    assert.equal(value.state, state, code)
    assert.equal(value.business_code, code)
    assert.deepEqual(JSON.parse(JSON.stringify(value)), value)
    assert.equal(value.ready_for_preview, false)
    assert.equal(f.calls.filter(item => item.name === 'discover_assets').length, 1)
    assert.equal(f.calls.length, 3)
  }
})

test('已受理的组合明确证明首个业务步骤未派发时，仅允许新的用户请求再次尝试', async () => {
  const f = await compositionFixture({ single: true, alterArtifact: value => ({ ...value, facts: {},
    completion: { code: 'not_sent', status: 'failed', complete: false, dispatch: 'not_sent' } }) })
  await f.step(1, [f.user])
  assert.equal((await f.step(2)).value.state, 'not_submitted')
  assert.equal(f.calls.filter(item => item.name === 'discover_assets').length, 1)
  const retry = await f.nextTurn(f.user.content[0].text)
  assert.equal(retry.value.submission, 'accepted')
  assert.equal(f.calls.filter(item => item.name === 'discover_assets').length, 2)
})

test('同一 IP 的全部发现回执先合并再判断是否可纳管', async t => {
  for (const [name, extra] of [
    ['同地址已纳管', { adoptedAssetId: '201' }],
    ['同地址身份冲突', { identityConflict: true }],
    ['同地址重复候选', {}],
  ]) await t.test(name, async () => {
    const f = await compositionFixture({ registration: true, alterArtifact(artifact) {
      const [first] = artifact.facts.findings
      artifact.facts.findings.unshift({ ...first, findingId: '201', ...extra })
      return artifact
    } })
    await f.step(1, [f.user])
    const { value: discovery } = await f.step(2)
    assert.equal(discovery.registration_ready, false)
    assert.deepEqual(discovery.finding_conflicts[0].finding_ids, ['201', '2123781331989164061'])
    assert.equal(discovery.finding_conflicts[0].ip, '192.0.2.1')
    const { value: preview } = await f.step(3)
    assert.equal(preview.kind, 'preview')
    assert.equal(preview.blocked, true)
    assert.deepEqual(preview.assets, [])
    assert.equal(preview.summary.conflicts, 1)
    f.showPreview(preview.markdown)
    await assert.rejects(f.nextTurn('确认纳管'), /清单|冲突|纳管/u)
    assert.deepEqual(f.calls.filter(call => /^(?:create_soc_asset|adopt)/u.test(call.name)), [])
  })
})

test('单设备只返回 IP 时不生成可确认清单', async () => {
  const f = await compositionFixture({ single: true, registration: true, alterArtifact(artifact) {
    artifact.facts.identification = { ip: artifact.facts.ip }
    return artifact
  } })
  await f.step(1, [f.user])
  const { value } = await f.step(2)
  assert.equal(value.ready_for_preview, false)
  assert.equal((await f.step(3)).args, undefined)
  await f.nextTurn('确认纳管')
  assert.deepEqual(f.calls.filter(call => /^(?:create_soc_asset|adopt)/u.test(call.name)), [])
})

test('派发回执保留预览号，只有可信未派发和新的明确请求允许新单', async t => {
  for (const [code, dispatch, started, expected, starts] of [
    ['not_sent', 'not_sent', false, 'not_submitted', 2],
    ['not_sent', 'accepted', false, 'unknown', 1],
    ['not_sent', 'not_sent', true, 'unknown', 1],
    ['acceptance_unknown', 'unknown', false, 'unknown', 1],
  ]) await t.test(`${code}/${dispatch}/${started}`, async () => {
    const f = await compositionFixture({ alterArtifact(artifact) {
      const { taskId, ...rest } = artifact
      return { ...rest, ...(started && { taskId }), facts: {},
        completion: { code, dispatch, status: code === 'acceptance_unknown' ? 'unknown' : 'failed', complete: false } }
    } })
    await f.step(1, [f.user])
    const { value } = await f.step(2)
    assert.equal(value.state, expected)
    assert.equal(value.previewTaskId, '2123781279279345665')
    assert.equal(value.business_dispatch, dispatch)
    const countStarts = () => f.calls.filter(call => call.name === 'discover_assets').length
    await f.nextTurn('继续')
    assert.equal(countStarts(), 1)
    await f.nextTurn(f.user.content[0].text)
    assert.equal(countStarts(), starts)
  })
})
