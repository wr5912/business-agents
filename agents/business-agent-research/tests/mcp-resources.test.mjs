import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { specialistTools } from '../dsh-home/profiles/web/harness-bundle/plugins/research-specialists.mjs'
import { runtimeRequire } from '../dsh-home/profiles/web/harness-bundle/plugins/runtime-require.mjs'
import { TOOL_ROUTES } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

const require = runtimeRequire()

test('Runtime 能力声明覆盖实际本地工具、委派和受信模型路由', async () => {
  const yaml = require('js-yaml')
  const matrix = yaml.load(readFileSync(new URL('../dsh-home/profiles/web/harness-bundle/plugins/role-tool-matrix.yaml', import.meta.url), 'utf8'))
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value }))
  const patch = yaml.load(readFileSync(new URL('../dsh-home/profiles/web/harness-bundle/cordis.patch.yml', import.meta.url), 'utf8'), { schema })
  const definitions = new Map(), conditions = new Map(), adapters = new Map()
  const ctx = { tools: { register(tool, options) { definitions.set(tool.name, tool); conditions.set(tool.name, options?.when) }, guard() {} },
    sessionProjections: { register: () => ({ stateOf: () => null }) },
    llm: { registerAdapter: (names, adapter) => names.forEach(name => adapters.set(name, adapter)) }, on() {}, effect() {}, provide() {} }
  for (const path of ['attachment-reader/index.mjs', 'asset-onboarding-runtime.mjs', 'security-report-runtime.mjs', 'policy-preview-runtime.mjs',
    'incident-response-runtime.mjs', 'research-specialists.mjs']) {
    const plugin = await import(`../dsh-home/profiles/web/harness-bundle/plugins/${path}`)
    await plugin.apply(ctx)
  }
  const delegates = patch.flatMap(item => item.insert ?? [])
    .filter(item => item.name === '@deepseek-ai/dsh-tool-subagent' && item.disabled !== true).map(item => item.config.toolName)
  assert.deepEqual(delegates, ['delegate_fault_analysis', 'delegate_response_planning'])
  assert.deepEqual(matrix.parent_direct_tools.delegates, [...specialistTools, ...delegates])
  assert.deepEqual(matrix.roles['threat-analysis'].tools, [])
  // 固定间隔入口由平台依本 Harness 的声明注册，与本地插件一起走角色限制。
  const expectedTools = new Set([...matrix.parent_direct_tools.workspace, ...delegates, ...definitions.keys(), 'schedule_create_interval'])
  assert.deepEqual(new Set(matrix.runtime_capabilities.local_tools), expectedTools)
  assert.equal(definitions.has('analyze_threat_incident'), false)
  assert.equal(definitions.has('analyze_pending_threat_incidents'), false)
  assert.deepEqual(matrix.runtime_capabilities.local_model_routes, [])
  assert.equal(adapters.size, 0)
})

test('新实例种子使用平台原生 MCP 入口并保留业务来源声明', () => {
  const { load, DEFAULT_SCHEMA, Type } = require('js-yaml')
  const seed = load(readFileSync(new URL('../dsh-home/profiles/web/cordis.patch.yml', import.meta.url), 'utf8'))
  const declaration = seed.flatMap(item => item.insert ?? []).find(item => item.id === 'mcp-session-manager')
  assert.equal(declaration.name, 'file:///opt/harness-native-mcp/index.mjs')
  const { config } = declaration
  const groupIds = ['policy-response', 'emergency-action', 'policy-response-acceptance', 'xx-device-acceptance', 'host-management', 'asset-management', 'soc-readonly',
    'inspection-compositions', 'troubleshooting-compositions', 'threat-compositions']
  const relativeUrls = new Map(groupIds.map(id => [id, `/mcp/groups/${id}/v2`]))
  const sourceUrls = () => new Map(config.servers.filter(server => relativeUrls.has(server.id)).map(server => [server.id, server.url]))
  assert.deepEqual(sourceUrls(), relativeUrls)
  const openApiSources = config.servers.filter(server => server.enabled && server.specUrl)
  assert.deepEqual(openApiSources.map(server => server.id), ['ai-soc-master'])
  assert.ok(openApiSources.every(server => !server.url && server.tools.mode === 'all'))
  assert.equal(config.groups.some(group => group.id === 'threat-analysis-runtime'), false)
  const server = id => config.servers.find(item => item.id === id)
  const history = server('emergency-action')
  assert.equal(history.enabled, true)
  assert.equal(history.serverName, 'emergency-action')
  assert.deepEqual(history.tools, { mode: 'selected', names: [] })
  assert.equal(server('threat-analysis-runtime'), undefined)
  assert.equal(server('ai-soc-correlate'), undefined)
  const threat = server('threat-compositions')
  assert.equal(threat.enabled, true)
  assert.equal(threat.serverName, 'threat-compositions')
  assert.deepEqual(threat.tools, { mode: 'selected', names: [
    'get_correlate_incident', 'get_correlate_incident_judgements', 'prepare_threat_evidence', 'submit_threat_judgement', 'get_threat_judgement_report', 'get_composition_run', 'get_composition_artifact', 'get_composition_details',
  ] })
  assert.equal(server('threat-schedule'), undefined)
  const matrix = load(readFileSync(new URL('../dsh-home/profiles/web/harness-bundle/plugins/role-tool-matrix.yaml', import.meta.url), 'utf8'))
  const readonlyResource = matrix.parent_direct_tools['threat-readonly-resources']['threat-compositions']
  assert.equal(readonlyResource, 'get_correlate_incident_judgements')
  assert.deepEqual(matrix.parent_direct_tools.mcp['threat-compositions'],
    threat.tools.names.filter(name => name !== readonlyResource).map(name => `mcp__threat-compositions__${name}`))
  assert.deepEqual(matrix.parent_direct_tools.mcp['threat-compositions'], TOOL_ROUTES.threatAnalysis)
  assert.ok(TOOL_ROUTES.deniedThreatWrites.every(name => matrix.denied_mcp_tools.includes(name)))
  assert.ok(!TOOL_ROUTES.policyResponse.includes('mcp__policy-response__get_correlate_incident'))
  const skill = readFileSync(new URL('../dsh-home/skills/threat-analysis/SKILL.md', import.meta.url), 'utf8')
  assert.match(skill, /统一使用 `threat-compositions` 分组/u)
  const rows = skill.split('\n').filter(line => line.startsWith('|'))
  assert.ok(rows.some(row => row.includes('`get_correlate_incident`') && row.includes('`judgeStatus: "NONE"`')))
  assert.ok(rows.some(row => row.includes('`get_correlate_incident_judgements`') && row.includes('`incidentId`')))
  const reference = readFileSync(new URL('../dsh-home/skills/threat-analysis/references/tool-contract.md', import.meta.url), 'utf8')
  assert.match(skill, /\]\(references\/tool-contract\.md#提交研判\)/u)
  assert.match(reference, /^## 提交研判$/mu)
  assert.doesNotMatch(`${skill}\n${reference}`, /list_mcp_resource_templates|read_mcp_resource/u)
  const patch = load(readFileSync(new URL('../dsh-home/profiles/web/harness-bundle/cordis.patch.yml', import.meta.url), 'utf8'),
    { schema: DEFAULT_SCHEMA.extend(new Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value })) })
  const plugins = patch.flatMap(item => item.insert ?? [])
  assert.ok(plugins.some(item => item.id === 'preset-security-operations-threat-analysis'))
  assert.ok(!plugins.some(item => item.id === 'security-operations-delegate-threat-analysis'))
})
