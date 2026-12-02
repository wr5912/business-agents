import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { runtimeRequire } from '../dsh/managed/runtime-require.mjs'
import { analysisModelRoute, pythonRuntimeConfig } from '../dsh/managed/threat-analysis.mjs'

const yaml = runtimeRequire()('js-yaml')

const path = new URL('../dsh/managed/security-operations-expert.patch.yml', import.meta.url)
function config(environment) {
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', {
    kind: 'scalar', construct: expression => Function('process', `return (${expression})`)({ env: environment }),
  }))
  const plugins = yaml.load(readFileSync(path, 'utf8'), { schema }).flatMap(row => row.insert ?? [])
  return {
    delegation: plugins.find(row => row.id === 'security-operations-delegate-threat-analysis'),
    schedule: plugins.find(row => row.id === 'threat-analysis'),
  }
}

test('生产定时配置不消费旧模型或执行连接；历史固定模型只供离线基准', () => {
  const environment = { THREAT_ANALYSIS_MODEL_PROVIDER: 'analysis-provider', THREAT_ANALYSIS_MODEL: 'analysis-model',
    THREAT_ANALYSIS_REASONING_EFFORT: 'high' }
  const { delegation, schedule } = config(environment)
  const expected = { provider: 'analysis-provider', model: 'analysis-model', reasoningEffort: 'high' }
  assert.equal(delegation.disabled, true)
  assert.deepEqual(delegation.config.agentOptions, expected)
  assert.equal(schedule.config, undefined)
  const exec = { agent: { options: { provider: 'parent', model: 'parent-model' }, session: { snapshotEvents: () => [] } } }
  assert.strictEqual(analysisModelRoute(exec, 'threat-analysis-delivery', expected), expected)
  const bridged = pythonRuntimeConfig({ analysisModel: expected }, { url: 'http://bridge', key: 'ephemeral' },
    { baseURL: 'http://model-bridge', model: expected.model, apiKeyEnv: 'THREAT_MODEL_BRIDGE_KEY' })
  assert.equal(bridged.analysisModel.baseURL, 'http://model-bridge')
  assert.equal(bridged.analysisModel.provider, undefined)
})

test('离线基准留空继承本次原生会话模型，配置缺项不悄悄换模型', () => {
  assert.equal(config({}).delegation.config.agentOptions, undefined)
  assert.equal(config({ THREAT_ANALYSIS_MODEL_PROVIDER: '', THREAT_ANALYSIS_MODEL: '' }).delegation.config.agentOptions, undefined)
  const route = { provider: 'selected', model: 'selected-model', reasoningEffort: 'off' }
  const exec = { agent: { options: { provider: 'default', model: 'default-model' }, session: {
    snapshotEvents: () => [{ type: 'request/header', data: { header: { config: route } } }],
  } } }
  assert.strictEqual(analysisModelRoute(exec, 'threat-analysis-delivery'), route)
  assert.throws(() => analysisModelRoute(exec, 'threat-analysis-delivery', { model: 'only-model' }), /同时配置/)
})
