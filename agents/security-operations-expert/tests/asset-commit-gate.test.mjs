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

async function fixture(t, { baseline, adopt = false, nativeCard = false, assetCount = 1 } = {}) {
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
  user('预览已完成的发现结果')
  result({ schema_version: 'asset-onboarding/v1', group_id: runtime.GROUP_ID, session_id: sid,
    kind: adopt ? 'discovery-result' : 'discovery', evidence_id, evidence_complete: true, state: 'completed',
    ...(adopt && { taskId, candidate_complete: true, completion_contract_verified: true }),
    facts: { findings: batch.map(asset => ({ ...asset, alive: 1, identifyStatus: 'done' })) } }, 'discovery')
  const exec = { callId: 'fixture', signal: new AbortController().signal, agent: { id: sid,
    session: { id: sid, header: { id: sid, version: 4, createdAt: 0, isSeeded: false }, snapshotEvents: () => events } } }
  const names = ['list_soc_asset', 'create_soc_asset', 'create_soc_discovery_tasks_adopt', 'get_soc_asset_by_asset_id']
  const writes = [], reads = []
  let confirming = false, tool
  const readReply = data => ({ structuredContent: { contents: [{ text: JSON.stringify({ code: 200, data }) }] } })
  runtime.apply({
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
          return readReply(confirming && baseline ? baseline(args.ip, user) : { rows: [], total: 0 })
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
  const preview = await tool.execute({ action: 'preview', source: { kind: 'discovery', evidence_id }, assets: batch }, exec)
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
    async hasJournal() {
      const session = createHash('sha256').update(JSON.stringify([runtime.GROUP_ID, sid])).digest('hex')
      try { await fs.access(join(state, session, `${digest}.json`)); return true }
      catch (error) { if (error.code !== 'ENOENT') throw error; return false }
    },
    confirmUi(cardId, { withDraft = false } = {}) {
      const token = randomUUID()
      const registry = (globalThis[receiptKey] ??= new Map())
      const record = { sessionId: sid, digest, eventName: 'asset-table:confirm', uiId: cardId, consumed: false,
        ...(withDraft && { payload: { session: sid, preview_digest: digest,
          draft_rows: batch.map(asset => [asset.ip, asset.hostname, asset.assetType, '', asset.deployForm]) } }) }
      registry.set(token, record)
      t.after(() => registry.delete(token))
      user('确认纳管', { dshUiReceipt: token })
      return record
    },
    stageUi: () => tool.execute({ action: 'ui_event', preview_digest: digest, event: { type: 'confirm', session: sid } }, exec),
    commit: () => tool.execute({ action: 'commit', preview_digest: digest }, exec),
  }
}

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
  assert.equal((await f.commit()).results[0].status, 'registered')
  assert.equal((await f.commit()).replayed, true)
  assert.deepEqual(f.writes, ['create_soc_asset'])
  assert.equal(f.reads.length, 2)
})

test('a native button confirmation with its own draft can commit directly', async t => {
  const f = await fixture(t, { nativeCard: true, adopt: true })
  const receipt = f.confirmUi('asset-preview', { withDraft: true })
  assert.equal((await f.commit()).results[0].status, 'registered')
  assert.equal(receipt.consumed, true)
  assert.deepEqual(f.writes, ['create_soc_discovery_tasks_adopt'])
})
