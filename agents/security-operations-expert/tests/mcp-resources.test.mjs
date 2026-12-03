import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { runtimeRequire } from '../dsh/managed/runtime-require.mjs'
import { TOOL_ROUTES } from '../dsh/managed/security-operations-guard.mjs'
import { apply as retireThreatSchedules } from '../dsh/managed/threat-schedule-retirement.mjs'

const require = runtimeRequire()

test('Runtime 能力声明覆盖实际本地工具、委派和受信模型路由', async () => {
  const yaml = require('js-yaml')
  const matrix = yaml.load(readFileSync(new URL('../dsh/managed/role-tool-matrix.yaml', import.meta.url), 'utf8'))
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value }))
  const patch = yaml.load(readFileSync(new URL('../dsh/managed/security-operations-expert.patch.yml', import.meta.url), 'utf8'), { schema })
  const definitions = new Map(), conditions = new Map(), adapters = new Map()
  const ctx = { tools: { register(tool, options) { definitions.set(tool.name, tool); conditions.set(tool.name, options?.when) }, guard() {} },
    llm: { registerAdapter: (names, adapter) => names.forEach(name => adapters.set(name, adapter)) }, on() {} }
  retireThreatSchedules(ctx)
  for (const path of ['attachment-reader/index.mjs', 'asset-onboarding-runtime.mjs', 'security-report-runtime.mjs']) {
    const plugin = await import(`../dsh/managed/${path}`)
    plugin.apply(ctx)
  }
  const delegates = patch.flatMap(item => item.insert ?? [])
    .filter(item => item.name === '@deepseek-ai/dsh-tool-subagent' && item.disabled !== true).map(item => item.config.toolName)
  assert.deepEqual(delegates, ['delegate_fault_analysis', 'delegate_response_planning'])
  assert.deepEqual(matrix.parent_direct_tools.delegates, delegates)
  assert.deepEqual(matrix.roles['threat-analysis'].tools, [])
  const expectedTools = new Set([...matrix.parent_direct_tools.workspace, ...delegates, ...definitions.keys()])
  assert.deepEqual(new Set(matrix.runtime_capabilities.local_tools), expectedTools)
  assert.equal(definitions.has('analyze_threat_incident'), false)
  assert.equal(definitions.has('analyze_pending_threat_incidents'), false)
  assert.deepEqual(matrix.runtime_capabilities.local_model_routes, [])
  assert.equal(adapters.size, 0)
})

test('停用旧研判日程的创建与恢复，保留查看、暂停和其他日程', async () => {
  const handlers = new Map()
  const prompt = JSON.stringify({ type: 'threat-analysis.pending', version: 1, batchSize: 1 })
  retireThreatSchedules({
    on: (event, handler) => handlers.set(event, handler),
    schedule: { view: async ({ id }) => ({ prompt: id === 'legacy' ? prompt : '提醒我巡检' }) },
  })
  const signal = new AbortController().signal
  const decide = (name, args) => handlers.get('tools/pre-execute')({ name, arguments: args, signal }, () => 'allowed')
  assert.equal((await decide('schedule_create', { prompt })).kind, 'deny')
  const edit = (id, options) => decide('schedule_edit', { action: 'update', id, ...options })
  assert.equal((await edit('legacy', { active: true })).kind, 'deny')
  assert.equal((await edit('legacy', { rrule: 'FREQ=DAILY' })).kind, 'deny')
  assert.equal(await edit('legacy', { active: false }), 'allowed')
  assert.equal(await edit('other', { active: true }), 'allowed')
  assert.equal(await decide('schedule_edit', { action: 'delete', id: 'legacy' }), 'allowed')
  assert.equal(await decide('schedule_view', { id: 'legacy' }), 'allowed')
})

test('新实例种子使用平台原生 MCP 入口并保留业务来源声明', () => {
  const { load, DEFAULT_SCHEMA, Type } = require('js-yaml')
  const seed = load(readFileSync(new URL('../dsh/managed/web-profile.seed.patch.yml', import.meta.url), 'utf8'))
  const declaration = seed.flatMap(item => item.insert ?? []).find(item => item.id === 'mcp-session-manager')
  assert.equal(declaration.name, 'file:///opt/harness-native-mcp/index.mjs')
  const { config } = declaration
  const groupIds = ['policy-response', 'emergency-action', 'policy-response-acceptance', 'xx-device-acceptance', 'host-management', 'asset-management', 'soc-readonly',
    'inspection-compositions', 'troubleshooting-compositions', 'threat-compositions', 'threat-analysis-runtime']
  const relativeUrls = new Map(groupIds.map(id => [id, `/mcp/groups/${id}/v2`]))
  const sourceUrls = () => new Map(config.servers.filter(server => relativeUrls.has(server.id)).map(server => [server.id, server.url]))
  assert.deepEqual(sourceUrls(), relativeUrls)
  const openApiSources = config.servers.filter(server => server.enabled && server.specUrl)
  assert.equal(openApiSources.length, 2)
  assert.ok(openApiSources.every(server => !server.url && server.tools.mode === 'all'))
  assert.equal(config.groups.some(group => group.id === 'threat-analysis-runtime'), false)
  const server = id => config.servers.find(item => item.id === id)
  for (const group of ['emergency-action', 'threat-analysis-runtime']) {
    assert.equal(server(group).enabled, true)
    assert.equal(server(group).serverName, group)
    assert.deepEqual(server(group).tools, { mode: 'selected', names: [] })
  }
  const threat = server('threat-compositions')
  assert.equal(threat.enabled, true)
  assert.equal(threat.serverName, 'threat-compositions')
  assert.deepEqual(threat.tools, { mode: 'selected', names: [
    'prepare_threat_evidence', 'submit_threat_judgement', 'get_threat_judgement_report', 'get_composition_run', 'get_composition_artifact', 'get_composition_details',
  ] })
  assert.equal(server('threat-schedule'), undefined)
  const matrix = load(readFileSync(new URL('../dsh/managed/role-tool-matrix.yaml', import.meta.url), 'utf8'))
  assert.deepEqual(matrix.parent_direct_tools.mcp['threat-compositions'],
    threat.tools.names.map(name => `mcp__threat-compositions__${name}`))
  assert.deepEqual(matrix.parent_direct_tools.mcp['threat-compositions'], TOOL_ROUTES.threatAnalysis)
  assert.ok(TOOL_ROUTES.deniedThreatWrites.every(name => matrix.denied_mcp_tools.includes(name)))
  assert.deepEqual(matrix.parent_direct_tools['threat-readonly-resources'], {
    'policy-response': 'get_correlate_incident', 'emergency-action': 'get_correlate_incident_judgements',
  })
  const patch = load(readFileSync(new URL('../dsh/managed/security-operations-expert.patch.yml', import.meta.url), 'utf8'),
    { schema: DEFAULT_SCHEMA.extend(new Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value })) })
  const plugins = patch.flatMap(item => item.insert ?? [])
  assert.ok(plugins.some(item => item.id === 'preset-security-operations-threat-analysis'))
  assert.ok(!plugins.some(item => item.id === 'security-operations-delegate-threat-analysis'))
})
