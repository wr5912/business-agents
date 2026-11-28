import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { runtimeRequire } from '../dsh/managed/runtime-require.mjs'

const require = runtimeRequire()

test('Runtime 能力声明覆盖实际本地工具、委派和受信模型路由', async () => {
  const yaml = require('js-yaml')
  const matrix = yaml.load(readFileSync(new URL('../dsh/managed/role-tool-matrix.yaml', import.meta.url), 'utf8'))
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value }))
  const patch = yaml.load(readFileSync(new URL('../dsh/managed/security-operations-expert-mock.patch.yml', import.meta.url), 'utf8'), { schema })
  const definitions = new Map(), adapters = new Map(), hooks = new Map(), events = []
  const ctx = { tools: { register: tool => definitions.set(tool.name, tool), guard() {} },
    llm: { registerAdapter: (names, adapter) => names.forEach(name => adapters.set(name, adapter)) },
    on(event, hook) {
      const previous = hooks.get(event)
      hooks.set(event, previous ? (payload, next) => previous(payload, () => hook(payload, next)) : hook)
    } }
  const threat = await import('../dsh/managed/threat-analysis.mjs')
  threat.apply(ctx)
  for (const path of ['attachment-reader/index.mjs', 'asset-onboarding-runtime.mjs', 'security-report-runtime.mjs']) {
    const plugin = await import(`../dsh/managed/${path}`)
    plugin.apply(ctx)
  }
  const delegates = patch.flatMap(item => item.insert ?? []).filter(item => item.name === '@deepseek-ai/dsh-tool-subagent').map(item => item.config.toolName)
  const expectedTools = new Set([...matrix.parent_direct_tools.workspace, ...delegates, ...definitions.keys()])
  assert.deepEqual(new Set(matrix.runtime_capabilities.local_tools), expectedTools)

  const agent = { id: 'local-route-contract', session: { snapshotEvents: () => events } }
  const native = { provider: 'fixture', model: 'fixture' }, signal = new AbortController().signal
  const checkRoute = async turn => {
    const route = await hooks.get('agent/request')({ agent, turn, step: 1, signal }, async () => native)
    assert.strictEqual(route, native, '固定输出不得改变原生冻结模型')
    return route
  }
  const message = { id: 'trusted-contract', source: { kind: 'schedule' }, content: [{ type: 'text', text:
    `[SCHEDULE REMINDER]\nschedule_id_json: "schedule-contract"\noccurrence_at: ${new Date().toISOString()}\nreminder_prompt_json: ${JSON.stringify(JSON.stringify({ type: 'threat-analysis.pending', version: 1, batchSize: 1 }))}` }] }
  await hooks.get('agent/pre-step')({ agent, turn: 1, step: 1, messages: [message], signal }, async () => ({ kind: 'enter', messages: [message] }))
  const automation = await checkRoute(1)
  for await (const chunk of hooks.get('llm/stream')({ sessionId: agent.id }, () => assert.fail('本地调用不访问模型'))) {
    if (chunk.type === 'tool-call-delta') assert.ok(matrix.runtime_capabilities.local_tools.includes(chunk.name), '受信模型调用的工具也必须声明')
  }
  events.push({ type: 'tool/result', data: { turn: 2, meta: { threat_analysis_batch: { status: 'completed', found: 0, results: [] } } } })
  await checkRoute(2)
  assert.deepEqual(new Set(matrix.runtime_capabilities.local_model_routes.map(item => item.provider)), new Set(adapters.keys()))
})

test('新实例种子使用平台原生 MCP 入口并保留业务来源声明', () => {
  const { load, DEFAULT_SCHEMA, Type } = require('js-yaml')
  const seed = load(readFileSync(new URL('../dsh/managed/web-profile.seed.patch.yml', import.meta.url), 'utf8'))
  const declaration = seed.flatMap(item => item.insert ?? []).find(item => item.id === 'mcp-session-manager')
  assert.equal(declaration.name, 'file:///opt/harness-native-mcp/index.mjs')
  const { config } = declaration
  const groupIds = ['policy-response', 'policy-response-acceptance', 'xx-device-acceptance', 'host-management', 'asset-management', 'soc-readonly',
    'inspection-compositions', 'troubleshooting-compositions', 'threat-analysis-runtime']
  const relativeUrls = new Map(groupIds.map(id => [id, `/mcp/groups/${id}/v2`]))
  const sourceUrls = () => new Map(config.servers.filter(server => relativeUrls.has(server.id)).map(server => [server.id, server.url]))
  assert.deepEqual(sourceUrls(), relativeUrls)
  const openApiSources = config.servers.filter(server => server.enabled && server.specUrl)
  assert.equal(openApiSources.length, 2)
  assert.ok(openApiSources.every(server => !server.url && server.tools.mode === 'all'))
  assert.equal(config.groups.some(group => group.id === 'threat-analysis-runtime'), false)
  const platformLink = config.servers.find(server => server.id === 'threat-analysis-runtime')
  assert.equal(platformLink?.enabled, true)
  assert.equal(platformLink?.serverName, 'threat-analysis-runtime')
  const patch = load(readFileSync(new URL('../dsh/managed/security-operations-expert-mock.patch.yml', import.meta.url), 'utf8'),
    { schema: DEFAULT_SCHEMA.extend(new Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value })) })
  const threat = patch.flatMap(item => item.insert ?? []).find(item => item.id === 'threat-analysis')
  assert.equal(threat.config.connections.runtimeGroup.url, '')
})
