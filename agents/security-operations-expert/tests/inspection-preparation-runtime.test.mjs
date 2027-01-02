import { markAgentLoopRequest } from '@deepseek-ai/dsh-llm'
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { runtimeRequire } from '../dsh-home/profiles/web/harness-bundle/plugins/runtime-require.mjs'
import * as preparation from '../dsh-home/profiles/web/harness-bundle/plugins/inspection-preparation-runtime.mjs'
import { createSecurityOperationsGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

const require = runtimeRequire()
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime, projectToolSchema } = require('@deepseek-ai/dsh-tools')
const { ToolStep } = require('@deepseek-ai/dsh-tools/pipeline')
const { apply: applyNative } = require('@deepseek-ai/dsh-tool-registry-native')
const { createScope, scopeTarget } = require('@deepseek-ai/dsh-scope')
const marker = Symbol.for('security-operations.inspection.runtime')
const tools = ['inspection_routine', 'inspection_deep', 'inspection_reachability', 'get_composition_run']
const statusTools = ['get_soc_asset_by_asset_id', 'list_soc_asset']
const toolName = raw => raw === 'inspect_device_status' ? raw
  : `mcp__${statusTools.includes(raw) ? 'soc-readonly' : 'inspection-compositions'}__${raw}`
const scopeSchema = { type: 'object', properties: {
  all: { type: 'boolean' }, assetIds: { type: 'array', items: { type: 'integer' } },
  ips: { type: 'array', items: { type: 'string' } }, deptIds: { type: 'array', items: { type: 'integer' } },
} }

async function fixture(t, { nativeGroup = false, foreignOwner = false, unavailable = false, supportsBatch = true,
  statusRow = assetId => ({ assetId, ip: `192.0.2.${assetId}`, online: 'online' }) } = {}) {
  const ctx = new Context(), scopes = []
  const calls = []
  const presented = new Map()
  let groupDigest = 'initial-group'
  const services = await ctx.plugin({ name: 'inspection-native-services', apply(inner) {
    new SystemPrompt(inner, SystemPrompt.Config({}))
    new ToolRuntime(inner); applyNative(inner)
    inner.on('tools/pre-execute', (exec, next) => {
      presented.set(exec.token, structuredClone(exec.arguments))
      return next()
    })
    inner.provide('mcpSessionManager', {
      resolveTool: (group, raw) => !nativeGroup && (group === 'inspection-compositions' && tools.includes(raw)
        || group === 'soc-readonly' && statusTools.includes(raw)) ? toolName(raw) : undefined,
      currentGroup: () => ({ targetDigest: groupDigest }),
      listGroupTools: async group => {
        if (unavailable) throw Error('controlled unavailable directory')
        return { tools: (group === 'soc-readonly' ? statusTools : tools).map(raw => ({ name: raw, _meta: { 'io.deepseek.dsh/mcp-group-tool': {
          ...(raw === 'get_soc_asset_by_asset_id' ? { kind: 'template', sourceUri: '/soc/asset/{assetId}' } : { kind: 'tool' }),
          serverId: foreignOwner ? 'unrelated-server' : group === 'soc-readonly' ? 'ai-soc-master' : 'platform-compositions', sourceName: raw,
        } } })), _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: groupDigest } } }
      },
    })
    for (const raw of [...tools, ...statusTools, 'inspect_device_status']) inner.tools.register({ name: toolName(raw), description: 'Controlled SOC boundary; native scope, preparation and guard are real',
      parameters: { type: 'object', ...(supportsBatch && tools.includes(raw) && { properties: { scope: scopeSchema } }) },
      output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] },
      execute: (args, exec) => {
        if (raw === 'inspection_routine' || raw === 'inspection_deep') {
          assert.deepEqual(args, presented.get(exec.token), '下游范围须与原生预检参数一致')
          assert.deepEqual(args, exec.arguments, '下游范围须与原生执行上下文一致')
        }
        calls.push({ raw, args })
        if (raw === 'get_soc_asset_by_asset_id') {
          const text = JSON.stringify({ code: 200, data: statusRow(args.assetId) })
          const structuredContent = { contents: [{ uri: 'fixture:asset', text }] }
          return { structuredContent, content: [{ type: 'text', text: JSON.stringify(structuredContent) }] }
        }
        return { run_id: 'run-controlled-result', status: 'accepted', requestIdentity: exec.callId, sessionId: exec.agent.id }
      } })
    const guard = createSecurityOperationsGuard({ trustedRuntime: exec => inner.tools.get(exec.name, exec.agent)?.[marker] === true })
    inner.tools.guard(exec => guard.decide(exec))
  } })
  const plugin = await ctx.plugin(preparation)
  t.after(async () => { await plugin.dispose(); for (const scope of scopes) await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() })
  function agent(id, depth = 0, request = '', earlier = []) {
    const value = { id, session: { id, header: { delegationDepth: depth }, snapshotEvents: () => [
      ...earlier.map((text, index) => typeof text !== 'string' ? text : ({ type: 'user/message', data: { id: `past-${index}`, source: { kind: 'user' }, content: [{ type: 'text', text }] } })),
      { type: 'user/message', data: { id: 'same-user-request', source: { kind: 'user' }, content: [{ type: 'text', text: request }] } },
    ] } }
    const scope = createScope(ctx, value); value.ctx = scope.ctx; scopes.push(scope)
    return value
  }
  async function prepare(agent) {
    await ctx.serial(scopeTarget(agent, agent), 'agent/created', { agent, source: 'startup' })
  }
  async function execute(agent, raw, id, args = {}) {
    const signal = new AbortController().signal
    const toolStep = ToolStep.capture(ctx.tools, agent)
    await ctx.waterfall(scopeTarget(agent, agent), 'agent/pre-step', { agent, signal }, async () => {})
    const batch = await ctx.tools.execute({ agent, signal, toolStep, calls: [{ id, name: toolName(raw), arguments: JSON.stringify(args) }] })
    return batch.results[0].result
  }
  async function program(agent, modelTools = ctx.tools.getAll(agent).map(tool => projectToolSchema(tool, false))) {
    const signal = new AbortController().signal
    const message = agent.session.snapshotEvents().at(-1).data
    await ctx.waterfall(scopeTarget(agent, agent), 'agent/pre-step', { agent, step: 1, signal }, async () => ({ kind: 'enter', messages: [message] }))
    const blocks = []
    for await (const chunk of ctx.waterfall('llm/stream', markAgentLoopRequest({ sessionId: agent.id, signal, tools: modelTools }), async function* () {
      yield { type: 'ordinary-model-stream' }
    })) blocks.push(chunk)
    return blocks
  }
  return { ctx, plugin, agent, prepare, execute, program, calls, changeGroup: () => { groupDigest = 'changed-group' } }
}

const digest = 'a'.repeat(64)
const observed = (assetId, ip, registration_effect = 'newly_observed') => ({
  assetId: String(assetId), ip, registration_effect, observed_at: '2026-11-24T17:03:00.000Z',
})
function assetResult(session, kind, fields, { name = 'asset_onboarding', action = kind === 'receipt' ? 'commit' : kind,
  id = `${kind}-${fields.preview_digest ?? digest}`, turn = 1, failed = false } = {}) {
  const value = { schema_version: 'asset-onboarding/v1', group_id: 'asset-management', session_id: session, kind, preview_digest: digest, ...fields }
  const content = [{ type: 'text', text: JSON.stringify(value) }]
  return [
    { type: 'tool/call', data: { turn, step: 1, name, callId: id, arguments: JSON.stringify({ action, ...(action !== 'preview' && { preview_digest: value.preview_digest }) }) } },
    { type: 'tool/result', data: { turn, step: 1, message: { role: 'tool', toolCallId: id, isError: failed, source: { kind: 'tool', callId: id }, content } } },
  ]
}
const first = observed(21, '192.0.2.21'), reused = observed(22, '192.0.2.22', 'reused')
const originalReceipt = session => assetResult(session, 'receipt', { saved: true, state: 'partial_or_unknown', handoff_assets: [first, reused] })

test('a fresh batch start requires exact readback-confirmed new identities and rejects unrelated/default selectors', async t => {
  const f = await fixture(t), session = 'new-only'
  const agent = f.agent(session, 0, '对刚纳管成功的设备做常规巡检', ['确认纳管', ...originalReceipt(session)])
  await f.prepare(agent)
  for (const scope of [undefined, {}, { all: true }, { assetIds: [21] }, { ips: [first.ip] },
    { assetIds: [21, 22], ips: [first.ip] }, { assetIds: [21], ips: [first.ip], deptIds: [1] }, { assetIds: [21], ips: [reused.ip] }]) {
    const blocked = await f.execute(agent, 'inspection_routine', 'bad-scope', { scope })
    assert.equal(blocked.isError, true)
    assert.match(blocked.content[0].text, /回执|范围/u)
  }
  assert.equal(f.calls.length, 0)
  assert.equal((await f.execute(agent, 'inspection_routine', 'valid-scope', { scope: { assetIds: [21], ips: [first.ip] } })).isError, false)
  assert.deepEqual(f.calls, [{ raw: 'inspection_routine', args: { scope: { assetIds: [21], ips: ['192.0.2.21'] } } }])
})

test('a batch cannot be inferred from assistant text, another group or session, a failed tool result, or a newer unresolved preview', async t => {
  const f = await fixture(t)
  const other = 'b'.repeat(64)
  for (const [session, earlier] of [
    ['assistant-copy', [{ type: 'assistant/message', data: { content: [{ type: 'text', text: JSON.stringify({ handoff_assets: [first] }) }] } }]],
    ['wrong-tool', assetResult('wrong-tool', 'receipt', { saved: true, state: 'completed', handoff_assets: [first] }, { name: 'get_composition_run' })],
    ['wrong-session', originalReceipt('unrelated')],
    ['error-result', assetResult('error-result', 'receipt', { saved: true, state: 'completed', handoff_assets: [first] }, { failed: true })],
    ['new-preview', [...originalReceipt('new-preview'), '预览下一批纳管资产', ...assetResult('new-preview', 'preview', { preview_digest: other }, { turn: 2 })]],
  ]) {
    const agent = f.agent(session, 0, '巡检刚纳管成功的设备', earlier)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'start', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true, session)
  }
  assert.equal(f.calls.length, 0)
})

test('receipt discussion does not authorize a start and a follow-up choice retains the real batch scope', async t => {
  const f = await fixture(t), session = 'follow-up'
  const earlier = ['确认纳管', ...originalReceipt(session)]
  for (const request of ['核对原登记回执', '谢谢', '看看刚纳管成功的巡检报告']) {
    const agent = f.agent(session, 0, request, earlier)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'start', { scope: { all: true } })).isError, true)
  }
  const agent = f.agent(session, 0, '深度巡检', [...earlier, '先预览对刚纳管成功的设备做巡检，暂不执行'])
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_deep', 'unscoped', { scope: { all: true } })).isError, true)
  assert.equal((await f.execute(agent, 'inspection_deep', 'exact', { scope: { assetIds: [21], ips: [first.ip] } })).isError, false)
  const ordinary = f.agent(session, 0, '请对全部已纳管资产做一次常规巡检，新纳管设备也要纳入。', earlier)
  await f.prepare(ordinary)
  assert.equal((await f.execute(ordinary, 'inspection_routine', 'ordinary', { scope: { all: true } })).isError, false)
})

test('a batch preview and the quantifier for newly managed devices cannot turn into whole-batch execution', async t => {
  const f = await fixture(t), session = 'only-new-in-batch'
  const earlier = ['确认纳管', ...originalReceipt(session)]
  const preview = f.agent(session, 0, '请先预览对这批新纳管成功的所有设备做常规巡检', earlier)
  await f.prepare(preview)
  assert.equal((await f.execute(preview, 'inspection_routine', 'preview', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal(f.calls.length, 0)
  const request = f.agent(session, 0, '对这批新纳管成功的所有设备做常规巡检', earlier)
  await f.prepare(request)
  assert.equal((await f.execute(request, 'inspection_routine', 'new-only', { scope: { assetIds: [21], ips: [first.ip] } })).isError, false)
})

test('a batch selection can resolve ambiguous receipts without restating a previously authorized inspection', async t => {
  const f = await fixture(t), session = 'choose-batch'
  const other = 'b'.repeat(64)
  const history = ['确认两批纳管', ...originalReceipt(session),
    ...assetResult(session, 'receipt', { preview_digest: other, saved: true, state: 'completed', handoff_assets: [observed(23, '192.0.2.23')] })]
  const request = '对刚纳管成功的设备做常规巡检'
  const ambiguous = f.agent(session, 0, request, history)
  await f.prepare(ambiguous)
  assert.equal((await f.execute(ambiguous, 'inspection_routine', 'ambiguous', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  for (const form of ['就用批次', '确认使用批次']) {
    const chosen = f.agent(session, 0, `${form} ${digest.slice(0, 12)}`, [...history, request])
    await f.prepare(chosen)
    assert.equal((await f.execute(chosen, 'inspection_routine', 'chosen', { scope: { assetIds: [21], ips: [first.ip] } })).isError, false)
  }
})

test('confirmation following a prior exact batch start only continues the original run', async t => {
  const f = await fixture(t), session = 'original-batch-run'
  const prior = { type: 'tool/call', data: { turn: 2, step: 1, name: toolName('inspection_routine'), callId: 'prior-run',
    arguments: JSON.stringify({ scope: { assetIds: [21], ips: ['192.0.2.21'] } }) } }
  const agent = f.agent(session, 0, '确认执行', ['确认纳管', ...originalReceipt(session), '对刚纳管成功的设备做常规巡检', prior])
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_routine', 'duplicate', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal((await f.execute(agent, 'get_composition_run', 'original')).isError, true)
  assert.deepEqual(f.calls, [])
})

test('batch paraphrases and unresolved asset references cannot use the fleet default', async t => {
  const f = await fixture(t), session = 'scoped-language'
  const history = ['确认纳管', ...originalReceipt(session)]
  for (const request of [
    '对刚刚成功纳管的设备做常规巡检',
    '这些设备做一下常规巡检',
    '对刚纳管成功设备中的防火墙做常规巡检',
  ]) {
    const agent = f.agent(session, 0, request, history)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'wide', { scope: { all: true } })).isError, true, request)
  }
  const fresh = f.agent(session, 0, '对刚刚成功纳管的设备做常规巡检', history)
  await f.prepare(fresh)
  assert.equal((await f.execute(fresh, 'inspection_routine', 'exact', { scope: { assetIds: [21], ips: [first.ip] } })).isError, false)
  assert.deepEqual(f.calls, [{ raw: 'inspection_routine', args: { scope: { assetIds: [21], ips: [first.ip] } } }])
})

test('old onboarding evidence does not interfere with explicitly requested ordinary inspections', async t => {
  const f = await fixture(t), session = 'ordinary-inspections'
  for (const [raw, request] of [
    ['inspection_reachability', '按现有规则检查业务互联'],
    ['inspection_routine', '帮我做一次常规巡检'],
    ['inspection_deep', '请对全部已纳管设备做深度巡检'],
  ]) {
    const agent = f.agent(session, 0, request, ['确认纳管', ...originalReceipt(session)])
    await f.prepare(agent)
    assert.equal((await f.execute(agent, raw, 'ordinary', { scope: { all: true } })).isError, false, request)
  }
})

test('an accepted scoped run survives a host restart and short confirmation does not widen or restart it', async t => {
  const f = await fixture(t), session = 'host-restarted'
  const cid = 'accepted-scoped-run'
  const call = { type: 'tool/call', data: { turn: 3, step: 1, name: toolName('inspection_routine'), callId: cid,
    arguments: JSON.stringify({ scope: { assetIds: [21], ips: [first.ip] } }) } }
  const receipt = { type: 'tool/result', data: { turn: 3, step: 1, message: { role: 'tool', source: { kind: 'tool', callId: cid },
    toolCallId: cid, content: [{ type: 'text', text: JSON.stringify({ run_id: 'run-original', status: 'accepted' }) }] } } }
  const history = ['确认纳管', ...originalReceipt(session), '先预览对刚纳管成功设备做巡检，暂不执行', '常规巡检', call, receipt]
  const restarted = f.agent(session, 0, '确认执行', history)
  await f.prepare(restarted)
  assert.equal((await f.execute(restarted, 'inspection_routine', 'wide', { scope: { all: true } })).isError, true)
  assert.equal((await f.execute(restarted, 'inspection_routine', 'repeat', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal((await f.execute(restarted, 'get_composition_run', 'original', { run_id: 'run-original' })).isError, true)
  assert.deepEqual(f.calls, [])
})

test('an inspection call waits for a pending new user message and denies management queries', async t => {
  const f = await fixture(t), session = 'queued-cancellation'
  const agent = f.agent(session, 0, '对刚纳管成功的设备做常规巡检', ['确认纳管', ...originalReceipt(session)])
  agent.inbox = { nextStep: [{ role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '取消本次巡检' }] }] }
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_routine', 'stale', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal((await f.execute(agent, 'get_composition_run', 'allowed-read')).isError, true)
  assert.deepEqual(f.calls, [])
})

test('cancelling a batch inspection by naming the batch does not launch it', async t => {
  const f = await fixture(t), session = 'cancel-by-batch'
  const agent = f.agent(session, 0, '取消对刚纳管成功设备的常规巡检。', originalReceipt(session))
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_routine', 'unexpected', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal(f.calls.length, 0)
})

test('a whole batch requires a complete verified preview and readbacks for all pending members', async t => {
  const f = await fixture(t), session = 'whole-batch'
  const previewUser = { type: 'user/message', data: { id: 'preview-user', source: { kind: 'user' }, content: [{ type: 'text', text: '预览资产纳管' }] } }
  const source = { kind: 'manual' }, pending = [{ ip: first.ip }], route = 'manual'
  const preview_digest = createHash('sha256').update(JSON.stringify(['asset-management', session, previewUser.data.id, pending, source, route, null])).digest('hex')
  const preview = { preview_digest, preview_user_message_id: previewUser.data.id, source, route, taskId: null,
    assets: pending, summary: { candidates: 2, pending: 1, already_managed: 1, conflicts: 0, baseline_unknown: 0 }, conflicts: [], blocked: false,
    skipped: [{ assetId: reused.assetId, ip: reused.ip, lookup_verified: true, reason: 'SOC已有身份一致资产' }] }
  const receipt = { preview_digest, saved: true, state: 'completed', handoff_assets: [first] }
  for (const [name, view, outcome] of [
    ['unproven-skipped', { ...preview, skipped: [{ ...preview.skipped[0], lookup_verified: false }] }, receipt],
    ['missing-pending', preview, { ...receipt, state: 'partial_or_unknown', handoff_assets: [] }],
    ['wrong-digest', { ...preview, preview_digest: digest }, receipt],
  ]) {
    const agent = f.agent(session, 0, '对这批全部设备做常规巡检', [previewUser, ...assetResult(session, 'preview', view), '确认纳管', ...assetResult(session, 'receipt', outcome, { turn: 2 })])
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', name, { scope: { assetIds: [21, 22], ips: [first.ip, reused.ip] } })).isError, true)
  }
  const agent = f.agent(session, 0, '对这批全部设备做常规巡检', [previewUser, ...assetResult(session, 'preview', preview), '确认纳管', ...assetResult(session, 'receipt', receipt, { turn: 2 })])
  await f.prepare(agent)
  const args = { scope: { assetIds: [22, 21], ips: [reused.ip, first.ip] } }
  assert.equal((await f.execute(agent, 'inspection_routine', 'valid', args)).isError, false)
  assert.deepEqual(f.calls, [{ raw: 'inspection_routine', args }])
})

test('a fully managed batch with a bound inventory target admits only the original preview digest', async t => {
  const f = await fixture(t), session = 'whole-bound-batch'
  const previewUser = { type: 'user/message', data: { id: 'preview-user', source: { kind: 'user' },
    content: [{ type: 'text', text: '预览资产纳管' }] } }
  const source = { kind: 'manual' }, route = 'manual', assets = [], inventory_target_digest = 'b'.repeat(64)
  const preview_digest = createHash('sha256').update(JSON.stringify([
    'asset-management', session, previewUser.data.id, assets, source, route, null, inventory_target_digest,
  ])).digest('hex')
  const preview = { preview_digest, preview_user_message_id: previewUser.data.id, source, route, taskId: null,
    assets, inventory_target_digest, blocked: false, conflicts: [],
    summary: { candidates: 2, pending: 0, already_managed: 2, conflicts: 0, baseline_unknown: 0 },
    skipped: [first, reused].map(({ ip, assetId }) => ({ ip, assetId, lookup_verified: true })) }
  const args = { scope: { assetIds: [21, 22], ips: [first.ip, reused.ip] } }
  const tampered = f.agent(session, 0, '对这批全部设备做一次常规巡检，只检查该批设备。',
    [previewUser, ...assetResult(session, 'preview', { ...preview, inventory_target_digest: 'c'.repeat(64) })])
  await f.prepare(tampered)
  assert.equal((await f.execute(tampered, 'inspection_routine', 'tampered', args)).isError, true)
  const incomplete = f.agent(session, 0, '帮我巡检一下这批设备', [
    previewUser, ...assetResult(session, 'preview', { ...preview, summary: { ...preview.summary,
      scope_inventory: { skipped: 3, matched: 2, checked_at: '2026-11-24T17:03:00.000Z' } } }),
  ])
  await f.prepare(incomplete)
  assert.equal((await f.execute(incomplete, 'inspection_routine', 'incomplete', args)).isError, true)
  assert.equal(f.calls.length, 0)
  const valid = f.agent(session, 0, '帮我巡检一下这批设备', [
    previewUser, ...assetResult(session, 'preview', preview), '这份清单里还有哪些没纳管？',
  ])
  await f.prepare(valid)
  const block = (await f.program(valid)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(block?.name, toolName('inspection_routine'))
  const frozen = { scope: { assetIds: [21, 22], ips: [first.ip, reused.ip] } }
  assert.deepEqual(JSON.parse(block.arguments), frozen)
  assert.equal((await f.execute(valid, 'inspection_routine', 'wide', { scope: { all: true } })).isError, true)
  const result = await f.execute(valid, 'inspection_routine', block.id, JSON.parse(block.arguments))
  assert.equal(result.isError, false, result.content[0]?.text)
  assert.deepEqual(f.calls, [{ raw: 'inspection_routine', args: frozen }])
})

test('a scoped status request uses only verified asset identities through the existing read route', async t => {
  const f = await fixture(t, { nativeGroup: true }), session = 'batch-status'
  const agent = f.agent(session, 0, '看一下刚纳管成功的设备在线状态', originalReceipt(session))
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspect_device_status', 'all-status')).isError, true)
  assert.equal((await f.execute(agent, 'inspection_routine', 'wrong-kind', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal((await f.execute(agent, 'list_soc_asset', 'all-inventory')).isError, true)
  assert.equal((await f.execute(agent, 'get_soc_asset_by_asset_id', 'outside', { assetId: 22 })).isError, true)
  assert.equal((await f.execute(agent, 'get_soc_asset_by_asset_id', 'inside', { assetId: 21 })).isError, false)
  assert.deepEqual(f.calls, [{ raw: 'get_soc_asset_by_asset_id', args: { assetId: 21 } }])
})

test('a batch online status question still requires matching original asset identity on readback', async t => {
  const f = await fixture(t, { nativeGroup: true, statusRow: assetId => ({ assetId, ip: '192.0.2.99', online: 'online' }) })
  const session = 'status-readback'
  const agent = f.agent(session, 0, '刚纳管成功的设备都在线吗？', originalReceipt(session))
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'get_soc_asset_by_asset_id', 'outside', { assetId: 22 })).isError, true)
  assert.equal(f.calls.length, 0)
  const wrong = await f.execute(agent, 'get_soc_asset_by_asset_id', 'wrong-ip', { assetId: 21 })
  assert.equal(wrong.isError, true)
  assert.match(wrong.content[0].text, /身份|IP/u)
  assert.deepEqual(f.calls, [{ raw: 'get_soc_asset_by_asset_id', args: { assetId: 21 } }])
})

test('an inspection tool without the required batch scope schema cannot start a batch inspection', async t => {
  const f = await fixture(t, { supportsBatch: false }), session = 'missing-contract'
  const agent = f.agent(session, 0, '对刚纳管成功的设备做深度巡检', originalReceipt(session))
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_deep', 'no-contract', { scope: { assetIds: [21], ips: [first.ip] } })).isError, true)
  assert.equal(f.calls.length, 0)
})

test('接班查询和追问缺口不允许启动，新常规巡检只启动一次', async t => {
  const f = await fixture(t)
  for (const request of ['现在有哪些巡检问题？', '这次巡检有哪些没查清？', '哪些问题需要先处理？']) {
    const agent = f.agent('read', 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'unexpected', { scope: { all: true } })).isError, true, request)
  }
  const agent = f.agent('execute', 0, '帮我做一次常规巡检')
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_routine', 'start', { scope: { all: true } })).isError, false)
  assert.equal((await f.execute(agent, 'inspection_routine', 'again', { scope: { all: true } })).isError, true)
  assert.deepEqual(f.calls.map(call => call.raw), ['inspection_routine'])
})

test('consultation or preview cannot start an inspection or invoke management queries', async t => {
  const f = await fixture(t)
  for (const request of ['常规巡检都检查哪些内容？先不要执行。', '范围用全部已纳管设备。请回显范围和周期，先不要创建。', '取消本次巡检']) {
    const agent = f.agent(request, 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'start')).isError, true)
    assert.equal((await f.execute(agent, 'get_composition_run', 'read')).isError, true)
  }
  const cancelled = f.agent('cancelled', 0, '确认执行', ['取消本次巡检'])
  await f.prepare(cancelled)
  assert.equal((await f.execute(cancelled, 'inspection_routine', 'start')).isError, true)
})

test('business allow/isolation and traversal requests use reachability only', async t => {
  const f = await fixture(t)
  for (const request of ['按已经配置的业务访问规则，检查当前纳管范围内该通的是否通、该隔离的是否隔离，给我报告；不要改规则。仅只读已有 SOC 数据，不主动探测、不扫描、不修改配置。',
    '按全部适用规则做一次业务互联可达性巡检。仅只读已有 SOC 数据，不主动探测、不扫描、不修改配置。']) {
    const agent = f.agent(request, 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'wrong')).isError, true)
    assert.equal((await f.execute(agent, 'inspection_reachability', 'right')).isError, false)
  }
  const routine = f.agent('routine', 0, '执行一次常规巡检，其中用现有启用规则检查业务互联。')
  await f.prepare(routine)
  assert.equal((await f.execute(routine, 'inspection_routine', 'routine')).isError, false)
})

test('native agent scope prepares routine/deep and stops repeated starts in the same request', async t => {
  const f = await fixture(t), agent = f.agent('inspection-primary')
  assert.equal((await f.execute(agent, 'inspection_deep', 'unprepared')).isError, true)
  await assert.doesNotReject(f.prepare(agent))
  for (const raw of ['inspection_routine', 'inspection_deep']) {
    const first = await f.execute(agent, raw, 'first-call'), second = await f.execute(agent, raw, 'second-call')
    assert.equal(first.isError, false)
    assert.equal(first.value.run_id, 'run-controlled-result')
    assert.match(first.value.requestIdentity, /^inspection-[a-f0-9]{64}$/)
    assert.equal(second.isError, true)
    assert.match(second.content[0].text, /已发起|保留原运行/u)
  }
})

test('inspection preparation is scoped, idempotent and never admits a child agent', async t => {
  const f = await fixture(t), first = f.agent('first'), second = f.agent('second'), child = f.agent('child', 1)
  await f.prepare(first)
  assert.equal((await f.execute(first, 'inspection_deep', 'prepared')).isError, false)
  assert.equal((await f.execute(second, 'inspection_deep', 'unprepared-other')).isError, true)
  await f.prepare(second); await f.prepare(child)
  const result = await f.execute(second, 'inspection_deep', 'other')
  assert.equal(result.isError, false); assert.equal(result.value.sessionId, 'second')
  assert.equal((await f.execute(child, 'inspection_deep', 'child')).isError, true)
})

test('management queries remain blocked and unloading preparation restores the guard denial', async t => {
  const f = await fixture(t), agent = f.agent('inspection-query')
  await f.prepare(agent)
  const query = await f.execute(agent, 'get_composition_run', 'original-query')
  assert.equal(query.isError, true)
  assert.deepEqual(f.calls, [])
  await f.plugin.dispose()
  assert.equal((await f.execute(agent, 'inspection_deep', 'after-unload')).isError, true)
})

test('native MCP group tools are prepared from the trusted directory even without a direct-server alias', async t => {
  const f = await fixture(t, { nativeGroup: true }), agent = f.agent('native-group')
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'inspection_deep', 'native')).isError, false)
  const admitted = f.ctx.tools.get(toolName('inspection_deep'), agent)
  f.changeGroup()
  const stale = await f.execute(agent, 'inspection_deep', 'stale')
  assert.equal(stale.isError, true)
  assert.match(stale.content[0].text, /分组来源已变化/u)
  assert.equal(f.ctx.tools.get(toolName('inspection_deep'), agent), admitted)
  const fresh = f.agent('native-group-new', 0, '重新执行深度巡检')
  await f.prepare(fresh)
  assert.equal((await f.execute(fresh, 'inspection_deep', 'new-group')).isError, false)
})

test('an unverified status definition cannot read a managed batch', async t => {
  const f = await fixture(t, { nativeGroup: true, unavailable: true })
  const session = 'unprepared-status'
  const agent = f.agent(session, 0, '刚纳管成功的设备都在线吗？', originalReceipt(session))
  await f.prepare(agent)
  assert.equal((await f.execute(agent, 'get_soc_asset_by_asset_id', 'unverified', { assetId: 1 })).isError, true)
  assert.deepEqual(f.calls, [])
  const regular = f.agent('unprepared-ordinary', 0, '核对编号 1 的资产')
  await f.prepare(regular)
  assert.equal((await f.execute(regular, 'get_soc_asset_by_asset_id', 'ordinary', { assetId: 1 })).isError, false)
})

test('an unavailable or foreign group directory never grants inspection trust or blocks agent preparation', async t => {
  for (const options of [{ unavailable: true }, { foreignOwner: true }]) {
    const f = await fixture(t, { nativeGroup: true, ...options }), agent = f.agent('untrusted-group')
    await assert.doesNotReject(f.prepare(agent))
    assert.equal((await f.execute(agent, 'inspection_deep', 'blocked')).isError, true)
  }
})

test('口语常规巡检落到同一个组合，既有结果、周期和取消不启动即时巡检', async t => {
  const f = await fixture(t)
  for (const request of ['帮我巡检', '帮我做一次巡检', '做常规巡检', '帮我做个例行检查']) {
    assert.equal(preparation.inspectionIntent(request), 'inspection_routine', request)
    const agent = f.agent(request, 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_deep', 'wrong', { scope: { all: true } })).isError, true)
    for (const args of [{}, { scope: {} }, { scope: { all: true, assetIds: [21] } }]) {
      const previousCalls = f.calls.length
      assert.equal((await f.execute(agent, 'inspection_routine', 'incomplete', args)).isError, true)
      assert.equal(f.calls.length, previousCalls)
    }
    assert.equal((await f.execute(agent, 'inspection_routine', 'right', { scope: { all: true } })).isError, false)
    assert.equal((await f.execute(agent, 'inspection_routine', 'duplicate', { scope: { all: true } })).isError, true)
  }
  for (const request of ['每天早上八点做常规巡检', '常规巡检报告给我看一下', '帮我取消常规巡检', '先别巡检']) {
    const agent = f.agent(request, 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'wrong', { scope: { all: true } })).isError, true, request)
  }
  assert.deepEqual(f.calls, Array.from({ length: 4 }, () => ({ raw: 'inspection_routine', args: { scope: { all: true } } })))
})

test('含名称的巡检范围解析失败时不得扩大为全部设备', async t => {
  const f = await fixture(t)
  for (const request of ['帮我巡检一下接入区', '请对研发一区做一次巡检', '对测试区做常规巡检']) {
    const agent = f.agent(request, 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'all', { scope: { all: true } })).isError, true, request)
    assert.equal((await f.execute(agent, 'inspection_routine', 'missing')).isError, true, request)
  }
  assert.deepEqual(f.calls, [])
})

test('口语巡检首步只有在当前模型工具集合准入时才程序发出组合', async t => {
  const f = await fixture(t)
  const agent = f.agent('native-admission', 0, '帮我巡检')
  await f.prepare(agent)
  const name = toolName('inspection_routine')
  const deferred = [{ name, deferLoading: true }]
  assert.deepEqual(await f.program(agent, deferred), [{ type: 'ordinary-model-stream' }])
  const block = (await f.program(agent)).find(chunk => chunk.block?.type === 'tool-call')?.block
  assert.equal(block?.name, name)
  assert.deepEqual(JSON.parse(block.arguments), { scope: { all: true } })
})

test('compound regional limits cannot turn into fleet-wide or guessed-scope inspection', async t => {
  const f = await fixture(t)
  for (const request of [
    '帮我巡检一下接入层，别查其他区域',
    '给接入层做一次巡检',
    '巡检一下，范围是接入层',
    '帮我做一次常规巡检，排除研发区',
  ]) {
    const agent = f.agent(request, 0, request)
    await f.prepare(agent)
    assert.equal((await f.execute(agent, 'inspection_routine', 'all', { scope: { all: true } })).isError, true, request)
    assert.equal((await f.execute(agent, 'inspection_routine', 'guessed', { scope: { deptIds: [2] } })).isError, true, request)
  }
  assert.equal(preparation.explicitInspectionScope('帮我巡检一下接入层，别查其他区域'), '接入层')
  assert.deepEqual(f.calls, [])
})
