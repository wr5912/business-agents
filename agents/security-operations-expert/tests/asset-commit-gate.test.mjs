import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import { createHash, randomUUID } from 'node:crypto'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after, before, mock } from 'node:test'
import { renderAssetPreview } from '../dsh/managed/asset-onboarding-presentation.mjs'

const stateRoot = '/var/lib/dsh/asset-onboarding'
const receiptKey = Symbol.for('dsh.ui-html.receipts')
const state = await fs.mkdtemp(join(tmpdir(), 'asset-commit-gate-'))
let runtime
before(async () => {
  for (const name of ['mkdir', 'readFile', 'writeFile']) {
    const original = fs[name]
    mock.method(fs, name, (path, ...args) => original(
      typeof path === 'string' && path.startsWith(stateRoot + '/') ? state + path.slice(stateRoot.length) : path, ...args))
  }
  syncBuiltinESMExports()
  runtime = await import(process.env.ASSET_RUNTIME_PATH || '../dsh/managed/asset-onboarding-runtime.ts')
})
after(async () => {
  mock.restoreAll()
  syncBuiltinESMExports()
  await fs.rm(state, { recursive: true, force: true })
})

async function compositionFixture({ single = false, request = single ? '帮我发现并纳管192.0.2.1的设备。' : '对192.0.2.1-192.0.2.3进行资产扫描和纳管，排除192.0.2.3',
  available = true, alterArtifact, startReplyLost = false, firstReadFails = false } = {}) {
  const sid = `session-${randomUUID()}`, runId = `run-${randomUUID()}`
  const taskId = '2123781331989164033', previewTaskId = '2123781279279345665', findingId = '2123781331989164061'
  const scope = single ? { ranges: '192.0.2.1' } : { ranges: '192.0.2.1-192.0.2.3', excluded_ranges: '192.0.2.3' }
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
      findings: [{ findingId, taskId, ip: '192.0.2.1', suggestName: 'fixture-host', suggestAssetType: 'host', alive: 1, identifyStatus: 'done' }] } }) }
  const body = JSON.stringify(alterArtifact?.(terminal) ?? terminal)
  const artifact = { id: 'discovery', filename: 'asset-discovery.json', contentType: 'application/json', bytes: Buffer.byteLength(body) }
  const response = status => ({ ok: true, result: { run_id: runId, composition_id: 'asset-discovery', status,
    ...(status === 'completed' && { artifacts: [artifact] }) } })
  let tool, modelCalls = 0, turn = 1, runReads = 0
  runtime.apply({ on: (name, fn) => hooks.set(name, fn), tools: { guard() {}, register: def => { tool = def } },
    mcpSessionManager: {
      async listGroupTools(group, version) {
        assert.equal(group, 'asset-management'); assert.equal(version, 2)
        return { tools: [...(available ? ['discover_assets', 'get_composition_run', 'get_composition_artifact'].map(name => member(name, 'platform-compositions')) : []),
          member('list_soc_asset', 'ai-soc-master')], _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: 'b'.repeat(64) } } }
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
        assert.equal(name, 'list_soc_asset', 'Discovery preview must perform zero SOC writes')
        return { structuredContent: { contents: [{ text: JSON.stringify({ code: 200, data: { rows: [], total: 0 } }) }] } }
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
    nextTurn(text) {
      events.push({ type: 'turn/end', data: { turn } }, { type: 'turn/start', data: { turn: ++turn } })
      return step(1, [message(text)])
    } }
}

test('explicit range runs one published asset-management composition, then queries and previews without model calls', async () => {
  const f = await compositionFixture()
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
  const f = await compositionFixture({ available: false })
  const { value } = await f.step(1, [f.user])
  assert.equal(value.state, 'not_submitted')
  await f.step(2)
  assert.deepEqual(f.calls, [])
  assert.equal(f.modelCalls, 0)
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

test('consultation is not admitted as an automatic discovery request', async () => {
  const f = await compositionFixture({ request: '能否对192.0.2.1-192.0.2.3进行资产扫描和纳管？' })
  await f.step(1, [f.user])
  assert.deepEqual(f.calls, [])
  assert.equal(f.modelCalls, 1)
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

async function fixture(t, { baseline, previewBaseline, excel = false, adopt = false, nativeCard = false, assetCount = 1 } = {}) {
  const sid = `session-${randomUUID()}`
  const batch = Array.from({ length: assetCount }, (_, index) => ({ ip: `192.0.2.${index + 1}`,
    hostname: `fixture-${index + 1}`, assetType: 'host', deployForm: 'physical', ...(adopt && { findingId: String(10 + index) }) }))
  const taskId = '4321'
  const events = [{ type: 'turn/start' }]
  function user(text, source = {}) {
    events.push({ type: 'user/message', data: { id: randomUUID(), source: { kind: 'user', ...source }, content: [{ type: 'text', text }] } })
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
    ...(excel && { attachment_id: source.attachment_id, rows: batch }),
    ...(adopt && { taskId, candidate_complete: true, completion_contract_verified: true }),
    facts: { findings: batch.map(asset => ({ ...asset, alive: 1, identifyStatus: 'done' })) } }, 'discovery')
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
          reads.push(args.ip)
          return readReply(confirming && baseline ? baseline(args.ip, user) :
            !confirming && previewBaseline ? await previewBaseline(args.ip) : { rows: [], total: 0 })
        }
        if (name === 'get_soc_asset_by_asset_id') return readReply({ ...batch[0], assetId: '321' })
        assert.ok(['create_soc_asset', 'create_soc_discovery_tasks_adopt'].includes(name))
        writes.push(name)
        return { structuredContent: { code: 200, data: adopt
          ? { adopted: 1, failed: 0, results: [{ findingId: batch[0].findingId, assetId: '321' }] }
          : { assetId: '321', created: true } } }
      },
    },
  })
  const preview = await tool.execute({ action: 'preview', source, assets: batch }, exec)
  if (previewBaseline) return { preview, reads, writes }
  const digest = preview.preview_digest
  const uiId = 'asset-preview'
  const meta = nativeCard ? tool.output.presentationMeta({}, { ...preview,
    presentation: { schema: 'asset-preview/v1', status: 'presented', ui_id: uiId, html: renderAssetPreview(preview) } }) : undefined
  result(preview, uiId, meta)
  if (!nativeCard) events.push({ type: 'assistant/message', data: { content: [{ type: 'text', text: preview.markdown }] } })
  events.push({ type: 'turn/end' }, { type: 'turn/start' })
  confirming = true

  return {
    writes, reads, confirmText: user,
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
  assert.deepEqual(preview.assets.map(asset => asset.ip), reads)
  assert.equal(preview.summary.baseline_unknown, 1)
  assert.match(preview.display_markdown, /附件导入未执行网络扫描/)
  assert.deepEqual(writes, [])
})

test('the entire text-confirmed batch stops when a later asset baseline cannot be read', async t => {
  const f = await fixture(t, { assetCount: 2, baseline(ip) {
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

test('a native button confirmation with its own draft can commit directly', async t => {
  const f = await fixture(t, { nativeCard: true, adopt: true })
  const receipt = f.confirmUi('asset-preview', { withDraft: true })
  assert.equal((await f.executeCurrentAction('commit')).results[0].status, 'registered')
  assert.equal(receipt.consumed, true)
  assert.deepEqual(f.writes, ['create_soc_discovery_tasks_adopt'])
})

test('explicit cancellation disables the original draft and confirmation makes no SOC write', async t => {
  const f = await fixture(t, { nativeCard: true })
  f.confirmText('取消纳管')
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
