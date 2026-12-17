import assert from 'node:assert/strict'
import test from 'node:test'
import { apply } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'
import { apply as incidents } from '../dsh-home/profiles/web/harness-bundle/plugins/incident-response-runtime.mjs'
import { registerSpecialists as specialists } from '../dsh-home/profiles/web/harness-bundle/plugins/research-specialists.mjs'
import { apply as scope } from '../dsh-home/profiles/web/harness-bundle/plugins/research-scope.mjs'

const policy = 'specialist_policy_configuration', qa = 'specialist_security_knowledge'
const device = 'discover_policy_firewalls', search = 'mcp__knowledgebase__search_knowledge'
const incident = 'specialist_incident_response', prepare = 'prepare_incident_disposition'
const review = role => ({ role, child: 'child', analysis: '核对范围', authority: false })
const catalog = (assetId, partial = false) => ({ schema_version: 'policy-firewall-candidates/v1',
  diagnostics: { path: { reason: 'catalog_only' }, catalog: { checkedAt: new Date().toISOString(),
    status: partial ? 'verification_incomplete' : 'verified', unverified: partial ? [{}] : [], excluded: [{ reason: 'offline' }, { reason: 'not_firewall' }] } },
  candidates: [{ assetId, deviceId: `device-${assetId}`, assetType: 'firewall', online: 'online', supportedOperation: { configKind: 'ACL', operation: 'ADD' } }] })
function harness(plugin = apply) {
  const hooks = new Map(), guards = [], events = [], signal = new AbortController().signal
  const agent = { session: { id: 'root', header: { delegationDepth: 0, agentPreset: 'business-agent-research' }, snapshotEvents: () => events } }
  const tools = [incident, prepare, policy, device, qa, search, 'skill'].map(name => ({ name }))
  plugin({ tools: { register() {}, guard(fn) { guards.push(fn) }, get() {} }, on: (name, fn) => hooks.set(name, fn),
    mcpSessionManager: { resolveTool: (g, op) => `mcp__${g}__${op}` } })
  let turn = 0, step = 0
  const add = (type, data) => events.push({ seq: events.length + 1, type, data: { turn, step, ...data } })
  return { agent, tools, signal,
    user(text) {
      turn++; step = 0; add('turn/start', {}); add('user/message', { id: `msg-${turn}`, content: [{ type: 'text', text }], source: { kind: 'user' } })
    },
    record(name, args, value, isError = false, kind = 'tool') {
      const callId = `call-${events.length}`
      add('tool/call', { name, arguments: JSON.stringify(args), callId })
      add('tool/result', { message: { toolCallId: callId, source: { kind, callId }, isError, content: [{ type: 'text', text: JSON.stringify(value) }] } })
    },
    guard(name) { return guards.map(fn => fn({ agent, name, arguments: {}, signal })).find(Boolean) },
    async stream() {
      await hooks.get('agent/pre-step')({ agent, messages: [], step: ++step, turn, signal }, () => {})
      const stream = hooks.get('llm/stream')({ sessionId: 'root', signal, tools }, async function* () {})
      for await (const event of stream) if (event.type === 'block-end') return event.block
    },
  }
}

test('策略清单逐轮先委派后查询，刷新按身份比较，缺证不报无变化，取消不调用', async () => {
  const h = harness()
  for (const [id, expected] of [[1, /在线防火墙 \*\*1 台\*\*，离线 1 台/u], [1, /没有变化/u], [2, /新增候选：device-2/u], [3, /无法可靠比较/u]]) {
    h.user(id === 1 && !h.agent.session.snapshotEvents().length ? '请列一下能配置访问策略的防火墙。' : '再刷新一下设备清单')
    assert.match(h.guard(device), /specialist_policy_configuration/u)
    assert.equal((await h.stream()).name, policy)
    h.record(policy, {}, review('policy-configuration'))
    assert.equal(h.guard(device), undefined)
    const query = await h.stream()
    assert.equal(query.name, device)
    assert.deepEqual(JSON.parse(query.arguments), { catalogOnly: true })
    h.record(device, { catalogOnly: true }, catalog(id, id === 3))
    assert.match((await h.stream()).text, expected)
  }
  for (const text of ['取消办理', '介绍下访问策略', '只列某区域的防火墙', '今天有哪些资产']) {
    h.user(text); assert.equal(await h.stream(), undefined)
  }
})

test('知识与策略技能按原生选择自动委派，不接受跨岗、失败或假回执', async () => {
  for (const [role, tool] of [['security-knowledge', qa], ['policy-configuration', policy]]) {
    const h = harness(); h.user('请专业核对'); h.record('skill', { name: role }, '正文')
    assert.equal((await h.stream()).name, tool)
    h.record(tool, {}, review(role)); assert.equal(await h.stream(), undefined)
    assert.ok(h.guard(tool === qa ? device : search))
    for (const [error, kind] of [[true, 'tool'], [false, 'user']]) {
      h.record(tool, {}, review(role), error, kind)
      assert.ok(h.guard(tool === qa ? search : device))
      assert.match((await h.stream()).text, /已停止/u)
    }
  }
})

test('专岗连接失败不泄露原始错误，不继续查询，分析岗首步不暴露工具', async () => {
  const h = harness()
  h.user('列一下支持新增 ACL 的防火墙')
  h.record(policy, {}, 'Error: 专岗服务连接失败，本轮专业核对未完成', true)
  assert.match((await h.stream()).text, /无法连接专业核对服务/u)
  assert.ok(h.guard(device))
  for (const role of ['policy-configuration', 'incident-response']) {
    const hooks = new Map(), filters = []
    scope({ tools: { guard() {} }, on: (name, fn) => hooks.set(name, fn) }, { role })
    const agent = { session: { header: { agentPreset: `research-${role}`, delegationDepth: 1 } },
      ctx: { tools: { restrict: filter => { filters.push(filter); return () => filters.pop() } } } }
    hooks.get('agent/created')({ agent })
    assert.deepEqual(filters, [{ allow: [] }])
    hooks.get('agent/pre-step')({ agent }, () => {})
    hooks.get('agent/disposed')({ agent })
    assert.deepEqual(filters, [])
  }
})

test('事件处置先委派，回执失败、缺岗或新消息不得继续', async () => {
  const h = harness(incidents)
  h.user('按已有研判梳理 INC-20261010-000001 的处置事项，只核对候选')
  assert.equal((await h.stream()).name, incident)
  h.record(incident, {}, review('incident-response'))
  assert.equal((await h.stream()).name, prepare)
  h.agent.inbox = { nextStep: [{ source: { kind: 'user' } }] }
  assert.match((await h.stream()).text, /停止/u)
  h.agent.inbox = {}; h.record(incident, {}, {}, true)
  assert.match((await h.stream()).text, /停止/u)
  h.tools.splice(0, 1); assert.match((await h.stream()).text, /停止/u)
})

test('全部十二岗位按预设创建子会话，模型来源由预设绑定，不接收对话覆盖', async () => {
  const h = harness(), tools = []; h.user('只核对范围')
  let preset
  const selection = {
    'research-policy-configuration': { provider: 'expert', model: 'policy' },
    'research-threat-analysis': { provider: 'expert', model: 'analysis', reasoningEffort: 'low' },
  }
  const load = presetId => [{ id: 'harness-model-binding', name: 'file:///opt/harness-model-runtime/model-binding-runtime.mjs',
    config: { presetId, selection: { ...selection[presetId], ignored: true } } }]
  specialists({ tools: { register: def => tools.push(def) }, subagents: { resolveMaxDepth: x => x,
    startActivation(spec) {
      preset = spec.agentPreset; assert.equal(spec.maxDepth, 1); assert.equal(spec.parent, h.agent)
      assert.deepEqual(spec.agentOptions, selection[preset])
      return { childId: 'child', dispose() {}, result: Promise.resolve({ stopReason: 'completed', output: [{ type: 'text', text: '只读核对' }] }) }
    } } }, load)
  assert.equal(tools.length, 12)
  for (const tool of tools) {
    const role = tool.name.replace('specialist_', '').replaceAll('_', '-')
    const reply = await tool.execute({ task: '核对', model: 'ignored' }, { agent: h.agent, signal: h.signal })
    assert.equal(preset, `research-${role}`); assert.equal(reply.authority, false)
    if (selection[preset]) {
      const other = []
      specialists({ tools: { register: def => other.push(def) }, subagents: { startActivation: () => assert.fail('禁止回落主模型') } }, () => [])
      await assert.rejects(other.find(def => def.name === tool.name).execute({ task: '核对' }, { agent: h.agent, signal: h.signal }), /绑定/u)
    }
    let guard
    scope({ tools: { guard: fn => guard = fn }, on() {}, mcpSessionManager: { resolveTool() {} } }, { role })
    const agent = { session: { header: { agentPreset: preset, delegationDepth: 1 } } }
    for (const name of [policy, prepare, 'bash', 'write', 'read_mcp_resource']) assert.ok(guard({ name, agent }))
  }
})
