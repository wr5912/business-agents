import test from 'node:test'
import assert from 'node:assert/strict'
import { runtimeRequire } from '../dsh/managed/mcp-manager/runtime.mjs'
import * as preparation from '../dsh/managed/inspection-preparation-runtime.mjs'
import { createSecurityOperationsGuard } from '../dsh/managed/security-operations-guard.mjs'

const require = runtimeRequire()
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
const { apply: applyNative } = require('@deepseek-ai/dsh-tool-executor-native')
const { createScope } = require('@deepseek-ai/dsh-scope')
const marker = Symbol.for('security-operations.inspection.runtime')
const tools = ['inspection_routine', 'inspection_deep', 'get_composition_run']
const toolName = raw => `mcp__inspection-compositions__${raw}`

async function fixture(t) {
  const ctx = new Context(), scopes = []
  const services = await ctx.plugin({ name: 'inspection-native-services', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner); applyNative(inner)
    inner.provide('mcpSessionManager', { resolveTool: (group, raw) => group === 'inspection-compositions' && tools.includes(raw) ? toolName(raw) : undefined })
    for (const raw of tools) inner.tools.register({ name: toolName(raw), description: 'Controlled SOC boundary; native scope, preparation and guard are real',
      parameters: { type: 'object' }, output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] },
      execute: (_args, exec) => ({ run_id: 'run-controlled-result', status: 'accepted', requestIdentity: exec.callId, sessionId: exec.agent.id }) })
    const guard = createSecurityOperationsGuard({ trustedRuntime: exec => inner.tools.get(exec.name, exec.agent)?.[marker] === true })
    inner.tools.guard(exec => guard.decide(exec))
  } })
  const plugin = await ctx.plugin(preparation)
  t.after(async () => { await plugin.dispose(); for (const scope of scopes) await scope.dispose(); await services.dispose(); await ctx.fiber.dispose() })
  function agent(id, depth = 0) {
    const value = { id, session: { id, header: { delegationDepth: depth }, snapshotEvents: () => [
      { type: 'user/message', data: { id: 'same-user-request', source: { kind: 'user' } } },
    ] } }
    const scope = createScope(ctx, value); value.ctx = scope.ctx; scopes.push(scope)
    return value
  }
  async function prepare(agent) {
    await ctx.emit('agent/created', { agent })
    await ctx.waterfall('agent/pre-step', { agent }, async () => {})
  }
  async function execute(agent, raw, id) {
    const signal = new AbortController().signal
    const toolSet = await ctx.tools.resolve({ agent, signal, modelSelection: { provider: 'controlled', model: 'fixture' } })
    try {
      const batch = await ctx.tools.execute({ agent, signal, toolSet, calls: [{ id, name: toolName(raw), arguments: '{}' }] })
      return batch.results[0].result
    } finally { toolSet.dispose() }
  }
  return { ctx, plugin, agent, prepare, execute }
}

test('native agent scope prepares routine/deep before guard admission and binds repeated calls to the same request', async t => {
  const f = await fixture(t), agent = f.agent('inspection-primary')
  assert.equal((await f.execute(agent, 'inspection_deep', 'unprepared')).isError, true)
  await assert.doesNotReject(f.prepare(agent))
  for (const raw of ['inspection_routine', 'inspection_deep']) {
    const first = await f.execute(agent, raw, 'first-call'), second = await f.execute(agent, raw, 'second-call')
    assert.equal(first.isError, false)
    assert.equal(first.value.run_id, 'run-controlled-result')
    assert.match(first.value.requestIdentity, /^inspection-[a-f0-9]{64}$/)
    assert.equal(first.value.requestIdentity, second.value.requestIdentity)
  }
})

test('inspection preparation is scoped, idempotent and never admits a child agent', async t => {
  const f = await fixture(t), first = f.agent('first'), second = f.agent('second'), child = f.agent('child', 1)
  await f.prepare(first); await f.prepare(first)
  assert.equal((await f.execute(first, 'inspection_deep', 'prepared')).isError, false)
  assert.equal((await f.execute(second, 'inspection_deep', 'unprepared-other')).isError, true)
  await f.prepare(second); await f.prepare(child)
  const result = await f.execute(second, 'inspection_deep', 'other')
  assert.equal(result.isError, false); assert.equal(result.value.sessionId, 'second')
  assert.equal((await f.execute(child, 'inspection_deep', 'child')).isError, true)
})

test('same-Run queries retain call identity and unloading preparation restores the guard denial', async t => {
  const f = await fixture(t), agent = f.agent('inspection-query')
  await f.prepare(agent)
  const query = await f.execute(agent, 'get_composition_run', 'original-query')
  assert.equal(query.isError, false); assert.equal(query.value.requestIdentity, 'original-query')
  await f.plugin.dispose()
  assert.equal((await f.execute(agent, 'inspection_deep', 'after-unload')).isError, true)
})
