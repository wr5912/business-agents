import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import yaml from 'js-yaml'
import { analysisModelRoute, pythonRuntimeConfig } from '../dsh/managed/threat-analysis.mjs'

const path = new URL('../dsh/managed/security-operations-expert-mock.patch.yml', import.meta.url)
function config(environment) {
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', {
    kind: 'scalar', construct: expression => Function('process', `return (${expression})`)({ env: environment }),
  }))
  const plugins = yaml.load(readFileSync(path, 'utf8'), { schema }).flatMap(row => row.insert ?? [])
  return {
    child: plugins.find(row => row.id === 'security-operations-delegate-threat-analysis').config.agentOptions,
    analysis: plugins.find(row => row.id === 'threat-analysis').config.analysisModel,
  }
}

test('部署配置同时指定原生子智能体与内部研判模型，地址和凭据由 Provider 持有', () => {
  const environment = { THREAT_ANALYSIS_MODEL_PROVIDER: 'analysis-provider', THREAT_ANALYSIS_MODEL: 'analysis-model',
    THREAT_ANALYSIS_REASONING_EFFORT: 'high' }
  const { child, analysis } = config(environment)
  const expected = { provider: 'analysis-provider', model: 'analysis-model', reasoningEffort: 'high' }
  assert.deepEqual(child, expected)
  assert.deepEqual(analysis, expected)
  const exec = { agent: { options: { provider: 'parent', model: 'parent-model' }, session: { snapshotEvents: () => [] } } }
  assert.strictEqual(analysisModelRoute(exec, 'threat-analysis-delivery', analysis), analysis)
  const bridged = pythonRuntimeConfig({ analysisModel: analysis }, { url: 'http://bridge', key: 'ephemeral' },
    { baseURL: 'http://model-bridge', model: analysis.model, apiKeyEnv: 'THREAT_MODEL_BRIDGE_KEY' })
  assert.equal(bridged.analysisModel.baseURL, 'http://model-bridge')
  assert.equal(bridged.analysisModel.provider, undefined)
})

test('留空继承本次原生会话模型；只配置一半不能悄悄换回主模型', () => {
  assert.deepEqual(config({}), { child: undefined, analysis: undefined })
  assert.deepEqual(config({ THREAT_ANALYSIS_MODEL_PROVIDER: '', THREAT_ANALYSIS_MODEL: '' }), { child: undefined, analysis: undefined })
  const route = { provider: 'selected', model: 'selected-model', reasoningEffort: 'off' }
  const exec = { agent: { options: { provider: 'default', model: 'default-model' }, session: {
    snapshotEvents: () => [{ type: 'request/header', data: { header: { config: route } } }],
  } } }
  assert.strictEqual(analysisModelRoute(exec, 'threat-analysis-delivery'), route)
  assert.throws(() => analysisModelRoute(exec, 'threat-analysis-delivery', config({ THREAT_ANALYSIS_MODEL: 'only-model' }).analysis), /同时配置/)
})
