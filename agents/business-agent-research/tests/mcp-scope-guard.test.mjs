import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, createSecurityOperationsGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'
import { apply as applyChildGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-child-guard.mjs'
import { runtimeRequire } from '../dsh-home/profiles/web/harness-bundle/plugins/runtime-require.mjs'

const rawPolicyActions = [
  'preview_admin_dispatch_task', 'create_admin_dispatch_task', 'precheck_admin_dispatch_task',
  'submit_admin_dispatch_task', 'execute_admin_dispatch_task', 'rollback_admin_dispatch_task', 'approve_workflow_task',
]
const policyReadNames = [
  'get_ingest_dispatch_dispatchable_devices', 'get_admin_dispatch_task_policy_configs', 'get_admin_dispatch_task_input_fields',
  'get_admin_dispatch_task', 'get_admin_dispatch_task_by_id', 'get_admin_dispatch_task_tracking',
  'dry_run_admin_dispatch_task', 'get_dispatch_task_by_workflow_tracking',
  'get_workflow_instance_approval_summary', 'get_workflow_task_by_task_id',
].map(name => `mcp__policy-response__${name}`)

function captureGuards() {
  const callbacks = []
  return {
    guard(callback) { callbacks.push(callback) },
    decide(exec) {
      for (const callback of callbacks) {
        const denial = callback(exec)
        if (denial !== undefined) return denial
      }
    },
  }
}

test('策略原始动作的精确拒绝不关闭 policy-response 读取和应急能力', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const agent = { session: { header: { delegationDepth: 0 } } }
  const decide = name => guard.decide({ agent, name })
  for (const raw of rawPolicyActions) {
    const source = raw === 'approve_workflow_task' ? 'ai-soc-framework' : 'ai-soc-ingest'
    for (const name of [
      `mcp__policy-response__${raw}`, `mcp__policy-response__${source}__${raw}`,
      `mcp__policy-response__mcp__${source}__${raw}`, `mcp__${source}__${raw}`,
    ]) assert.match(decide(name), /永久禁用/u, name)
  }
  for (const name of [...policyReadNames, 'list_mcp_resources', 'list_mcp_resource_templates', 'read_mcp_resource',
    'discover_policy_firewalls', 'preview_single_acl_change',
    'mcp__policy-response-acceptance__policy_change', 'mcp__policy-response-acceptance__emergency_action',
    'mcp__policy-response__execute_resp_agent_actions', 'mcp__policy-response__get_resp_actions_target_candidates',
    'mcp__policy-response__get_resp_agent_actions_executions', 'mcp__policy-response__search_graph_assets',
    'mcp__host-management__sendHmCmdUsingPOST', 'mcp__host-management__sendHmPolicyUsingPOST',
    'mcp__unrelated-source__approve_workflow_task',
  ]) assert.equal(decide(name), undefined, name)
  for (const depth of [1, 2]) {
    assert.match(guard.decide({ agent: { session: { header: { delegationDepth: depth } } }, name: 'preview_single_acl_change' }), /主 Agent/u)
  }
})

test('原生主角色隐藏原始策略；已冻结的旧工具目录也不能派发', async t => {
  const require = runtimeRequire()
  const { Context } = require('@deepseek-ai/cordis')
  const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
  const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
  const { ToolStep } = require('@deepseek-ai/dsh-tools/pipeline')
  const { apply: applyNative } = require('@deepseek-ai/dsh-tool-registry-native')
  const { createScope } = require('@deepseek-ai/dsh-scope')
  const ctx = new Context(), calls = []
  const aliases = new Map([
    ['preview_admin_dispatch_task', 'mcp__renamed-policy__preview_admin_dispatch_task'],
    ['ai-soc-framework__approve_workflow_task', 'mcp__renamed-policy__workflow_approval_fixture'],
  ])
  const inherited = [...aliases.values(), policyReadNames[4]]
  await ctx.plugin({ name: 'policy-guard-native-services', apply(inner) {
    new SystemPrompt(inner, {})
    new ToolRuntime(inner)
    applyNative(inner)
    inner.provide('mcpSessionManager', { resolveTool: (source, raw) => source === 'policy-response' ? aliases.get(raw) : undefined })
  } })
  const agent = { session: { header: { delegationDepth: 0 } } }, other = { session: { header: { delegationDepth: 0 } } }
  await ctx.plugin({ name: 'policy-guard-native-scopes', inject: ['tools', 'mcpSessionManager'], apply(inner) {
    for (const name of inherited) inner.tools.register({ name, description: '离线夹具，不访问外部服务',
      parameters: { type: 'object' }, output: { schema: { type: 'object' }, render: () => [] },
      execute: () => { calls.push(name); return {} },
    })
    const preset = {}, presetScope = createScope(inner, preset)
    apply(presetScope.ctx)
    agent.ctx = createScope(inner, agent, { parent: preset }).ctx
    other.ctx = createScope(inner, other, { parent: {} }).ctx
  } })
  t.after(async () => { await ctx.fiber.dispose() })
  const signal = new AbortController().signal
  await ctx.serial('agent/created', { agent })
  const oldStep = ToolStep.capture(ctx.tools, agent)
  for (const name of inherited) assert.ok(oldStep.declarations.some(tool => tool.name === name), name)
  await ctx.waterfall('agent/pre-step', { agent, step: 1, messages: [] }, async () => ({ kind: 'enter', messages: [] }))
  for (const name of aliases.values()) {
    assert.equal(ctx.tools.get(name, agent), undefined, '主会话应隐藏原始操作')
    assert.ok(ctx.tools.get(name, other), '主会话限制不全局影响另一角色')
  }
  const call = async (name, caller, toolStep) => (await ctx.tools.execute({ agent: caller, signal, toolStep,
    calls: [{ id: `fixture-${name}`, name, arguments: '{}' }],
  })).results[0].result
  for (const name of aliases.values()) assert.match((await call(name, agent, oldStep)).error.message, /永久禁用/u)
  assert.deepEqual(calls, [], '即使旧工具目录可解析，Guard 也须发生在执行器派发前')
  assert.equal((await call(policyReadNames[4], agent)).isError, false, '原任务仍能读取')
  assert.deepEqual(calls, [policyReadNames[4]])
})

test('业务 Guard 按实际注册工具隔离角色，每步释放并刷新作用域限制', async () => {
  const resources = ['list_mcp_resources', 'list_mcp_resource_templates', 'read_mcp_resource']
  const tools = new Set([...resources, 'mcp__inspection__list_executable_inspections', 'mcp__sec-ops__get_event_by_id'])
  let preStep
  apply({
    mcpSessionManager: { resolveTool: (source, raw) => `mcp__${source}__${raw}` },
    on(event, callback) { if (event === 'agent/pre-step') preStep = callback },
    tools: {
      guard() {},
      get(name, agent) { return agent && tools.has(name) ? {} : undefined },
    },
  })
  for (const [depth, expected] of [
    [0, { deny: ['mcp__sec-ops__get_event_by_id'] }],
    [1, { allow: [...resources, 'mcp__sec-ops__get_event_by_id'] }],
  ]) {
    let restriction, restrictions = 0, released = 0
    const agent = { session: { header: { delegationDepth: depth } }, ctx: { tools: { restrict(value) { restriction = value; restrictions++; return () => released++ } } } }
    await preStep({ agent, messages: [], step: 1 }, async () => ({ kind: 'enter' }))
    assert.deepEqual(restriction, expected)
    await preStep({ agent, messages: [], step: 2 }, async () => ({ kind: 'enter' }))
    assert.equal(restrictions, 2)
    assert.equal(released, 1)
  }
})

test('故障子 Agent 按实际注册名授权，能力缺失和旧名均拒绝', async () => {
  let preStep, decide, allowed
  const registered = 'mcp__sec-ops-renamed__get_event_by_id'
  const agent = { ctx: { tools: { restrict({ allow }) { allowed = allow } } } }
  applyChildGuard({
    mcpSessionManager: { resolveTool: (source, raw) => source === 'sec-ops' && raw === 'get_event_by_id' ? registered : undefined },
    on(event, callback) { if (event === 'agent/pre-step') preStep = callback },
    tools: { get: name => name === registered ? {} : undefined, guard: callback => { decide = callback } },
  }, { role: 'fault' })
  await preStep({ agent }, async () => ({ kind: 'enter' }))
  assert.deepEqual(allowed, [registered])
  assert.equal(decide({ name: registered, agent }), undefined)
  assert.match(decide({ name: 'mcp__sec-ops__get_event_by_id', agent }), /未授权/)
  assert.match(decide({ name: 'mcp__sec-ops__search_graph_assets', agent }), /未授权/)
})

test('资源工具可调用，业务工具限制继续生效', () => {
  const guard = createSecurityOperationsGuard()
  for (const delegationDepth of [0, 1]) {
    const agent = { session: { header: { delegationDepth } } }
    for (const name of ['list_mcp_resources', 'list_mcp_resource_templates', 'read_mcp_resource']) {
      assert.equal(guard.decide({ name, agent, arguments: { server: 'fixture', uri: 'fixture://data' } }), undefined)
    }
    assert.ok(guard.decide({ name: 'mcp__unknown__write', agent, arguments: {} }))
    assert.ok(guard.decide({ name: 'bash', agent, arguments: {} }))
  }
  assert.match(guard.decide({ name: 'read_mcp_resource', agent: { session: { header: { delegationDepth: 2 } } }, arguments: {} }), /主 Agent 或子 Agent/)
})

test('原生作用域restrict不可用时保留逐调用Guard边界', async () => {
  let preStep
  const { guard, decide } = captureGuards()
  const agent = { session: { header: { delegationDepth: 0 } }, ctx: { tools: { restrict() { throw new Error('scoped tool restriction unavailable') } } } }
  apply({
    mcpSessionManager: { resolveTool: (source, raw) => `mcp__${source}__${raw}` },
    on(event, callback) { if (event === 'agent/pre-step') preStep = callback },
    tools: { get: () => undefined, guard },
    logger: { warn() {} },
  })
  await preStep({ agent, messages: [], step: 1 }, async () => ({ kind: 'enter' }))
  assert.equal(decide({ name: 'list_mcp_resources', agent, arguments: {} }), undefined)
  assert.ok(decide({ name: 'mcp__unknown__write', agent, arguments: {} }))
  assert.ok(decide({ name: 'mcp__policy-configuration__confirm_policy_configuration', agent, arguments: {} }))
})

test('主会话隐藏纳管组合和底层动作，保留其他分组的同名只读接口', async () => {
  const operations = ['create_soc_asset_probe', 'create_soc_discovery_identify', 'create_soc_discovery_tasks',
    'start_soc_discovery_tasks', 'create_soc_discovery_tasks_adopt', 'create_soc_asset']
  const sources = ['asset-management', 'ai-soc-master']
  const direct = sources.flatMap(source => operations.map(operation => `mcp__${source}__${operation}`))
  const reads = ['list_soc_asset', 'get_soc_asset_by_asset_id']
  const composition = ['discover_assets', 'get_composition_run', 'get_composition_artifact']
  const remapped = [...composition, ...reads]
  const readonly = [...reads.map(operation => `mcp__soc-readonly__${operation}`),
    'mcp__inspection-compositions__get_composition_run',
    'mcp__troubleshooting-compositions__get_composition_artifact']
  const denied = [...direct, ...remapped.map(operation => `mcp__managed-asset__${operation}`)]
  const mounted = new Set(['asset_onboarding', ...denied, ...readonly])
  let preStep, restriction
  const { guard, decide } = captureGuards()
  apply({
    mcpSessionManager: {
      resolveTool(source, raw) {
        const name = source === 'asset-management' && remapped.includes(raw) ? 'managed-asset' : source
        return `mcp__${name}__${raw}`
      },
    },
    on(event, callback) { if (event === 'agent/pre-step') preStep = callback },
    tools: { get: name => mounted.has(name) ? {} : undefined, guard },
  })
  const agent = { session: { header: { delegationDepth: 0 } }, ctx: { tools: { restrict(value) { restriction = value } } } }
  await preStep({ agent, messages: [], step: 1 }, async () => ({ kind: 'enter' }))
  assert.deepEqual(new Set(restriction.deny), new Set(denied))
  for (const name of denied) assert.match(decide({ name, agent, arguments: {} }), /受信纳管流程/u)
  for (const name of readonly) assert.equal(decide({ name, agent, arguments: {} }), undefined)
  assert.equal(decide({ name: 'asset_onboarding', agent, arguments: { action: 'status' } }), undefined)
})

test('后挂载的普通 MCP 仅在真实注册后向主会话开放，不扩大子角色权限', async () => {
  let preStep, resolverReady = false
  const { guard, decide } = captureGuards()
  const resolver = 'mcp__new-source__query'
  const agent = { session: { header: { delegationDepth: 0 }, snapshotEvents: () => [] }, ctx: { tools: { restrict() {} } } }
  apply({
    mcpSessionManager: { resolveTool: (source, raw) => `mcp__${source}__${raw}` },
    on(event, callback) { if (event === 'agent/pre-step') preStep = callback },
    tools: { get: name => name === resolver && resolverReady ? {} : undefined, guard },
    logger: { warn() {} },
  })
  const step = (number, text) => preStep({ agent, step: number, messages: [{ source: { kind: 'user' }, content: [{ type: 'text', text }] }] }, async () => ({ kind: 'enter' }))
  const allowed = () => decide({ name: resolver, agent, arguments: {} })
  await step(1, '查询事件')
  assert.match(allowed(), /真实注册目录/)
  resolverReady = true
  await step(2, '查询事件')
  assert.equal(allowed(), undefined)
  assert.match(decide({ name: resolver, agent: { session: { header: { delegationDepth: 1 } } } }), /当前子角色/)
  resolverReady = false
  await step(1, '下一轮查询')
  assert.match(allowed(), /真实注册目录/)
  assert.ok(decide({ name: 'mcp__unknown__write', agent, arguments: {} }))
  assert.ok(decide({ name: 'mcp__policy-configuration__confirm_policy_configuration', agent, arguments: {} }))
})
