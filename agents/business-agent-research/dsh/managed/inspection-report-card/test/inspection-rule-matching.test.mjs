import assert from 'node:assert/strict'
import test from 'node:test'
import { applicableRule, createInspectionPreparation, matches } from '../inspection-operations.mjs'

const config = { connections: { master: 'master', graph: 'graph' } }
const signal = new AbortController().signal
const layers = [
  ...['core', 'aggregation', 'access', 'unclassified'].map((code, index) => ({ id: index + 1, code, category: 'network_tier' })),
  { id: 328, code: 'dept_100', category: 'dept' },
]
const selector = networkTier => ({ scope: 'ASSETS', networkTiers: [networkTier] })
const missingLayer = { side: 'source', code: 'dmz', reason: 'LAYER_NOT_FOUND' }
const rules = [
  { id: 1, enabled: true, ruleType: 'FORBIDDEN', sourceSelector: selector('dmz'), destSelector: selector('core'), selectorIssues: [missingLayer] },
  { id: 2, enabled: true, ruleType: 'FORBIDDEN', sourceSelector: selector('access'), destSelector: selector('core') },
  { id: 3, enabled: true, ruleType: 'FORBIDDEN', sourceSelector: selector('dmz'), destSelector: { scope: 'ASSETS', assetTypes: ['database'] }, selectorIssues: [missingLayer] },
]
const assets = Array.from({ length: 21 }, (_, index) => ({
  assetId: 9106 + index,
  ip: `192.0.2.${index + 1}`,
  assetType: index === 1 ? 'database' : 'host',
  networkTier: index === 0 ? 'core' : null,
  layerId: index === 0 ? 1 : index % 2 ? 4 : null,
  ...(index === 2 ? { hostAssetId: 9106 } : {}),
}))

function fixture({ inventory = assets, policyRules = rules, layerError, pages = [inventory] } = {}) {
  const calls = []
  const { prepare } = createInspectionPreparation(async (connection, operation, args) => {
    calls.push({ connection, operation, args })
    if (operation === 'list_soc_asset') return { total: inventory.length, rows: pages[args.pageNum - 1] ?? [] }
    if (operation === 'get_graph_compliance_rules') return { data: policyRules }
    if (operation === 'list_soc_layer') {
      if (layerError) throw new Error(layerError)
      return { data: layers }
    }
    assert.fail(`未声明的离线操作 ${operation}`)
  }, id => `fixture:${id}`)
  return { calls, prepare: (input = { scope: { all: true } }) => prepare(input, config, signal, true) }
}

test('三条合法规则冻结完整资产和网络层，缺少匹配层时没有源资产', async () => {
  const { calls, prepare } = fixture()
  const frozen = await prepare()
  assert.equal(frozen.assets.length, 21)
  assert.equal(frozen.assets[2].hostAssetId, 9106)
  assert.equal(frozen.assets[2].networkTier, null)
  assert.deepEqual(frozen.rules.map(rule => rule.id), [1, 2, 3])
  assert.ok(frozen.layers_observed_at)
  assert.equal(calls.filter(({ operation }) => operation === 'list_soc_layer').length, 1)
  for (const rule of frozen.rules) {
    assert.doesNotThrow(() => applicableRule(rule))
    assert.deepEqual(frozen.assets.filter(asset => matches(asset, rule.sourceSelector, frozen.layers)), [])
  }
})

test('空 networkTier 从已冻结的网络层 ID 匹配实际资产', async () => {
  const inventory = [assets[0], { assetId: 9200, ip: '192.0.2.100', networkTier: null, layerId: 3 }]
  const { prepare } = fixture({ inventory })
  const frozen = await prepare()
  const access = frozen.rules.find(rule => rule.id === 2)
  assert.deepEqual(frozen.assets.filter(asset => matches(asset, access.sourceSelector, frozen.layers)).map(asset => asset.assetId), [9200])
  assert.deepEqual(frozen.assets.filter(asset => matches(asset, access.destSelector, frozen.layers)).map(asset => asset.assetId), [9106])
})

test('选取网络层规则时保留目录读失败，缺少目录时无法判定网络层条件', async () => {
  const { prepare } = fixture({ layerError: 'layer upstream unavailable' })
  const frozen = await prepare()
  assert.equal(frozen.rules.length, 3)
  assert.equal(frozen.layers, undefined)
  assert.equal(frozen.layers_observed_at, undefined)
  assert.equal(frozen.layers_error, 'layer upstream unavailable')
  assert.throws(() => matches(frozen.assets[0], frozen.rules[0].sourceSelector, frozen.layers), /目录未成功冻结/)
})

test('无网络层规则时无需读取目录，未知条件显式报错', async () => {
  const all = { scope: 'ALL' }
  const { calls, prepare } = fixture({ policyRules: [{ id: 4, enabled: true, ruleType: 'FORBIDDEN', sourceSelector: all, destSelector: all }] })
  const frozen = await prepare()
  assert.equal(matches(frozen.assets[0], frozen.rules[0].sourceSelector, frozen.layers), true)
  assert.equal(calls.some(({ operation }) => operation === 'list_soc_layer'), false)
  assert.throws(() => matches(frozen.assets[0], { scope: 'ASSETS', bizIds: [1] }, frozen.layers), /无法解析/)
})

test('分页、规则类型和范围校验决定需要冻结的目录', async () => {
  const { calls, prepare } = fixture({ pages: [assets.slice(0, 10), assets.slice(10)] })
  const frozen = await prepare({ scope: { all: true }, ruleTypes: ['FORBIDDEN'] })
  assert.equal(frozen.assets.length, 21)
  assert.equal(frozen.rules.length, 3)
  assert.deepEqual(calls.filter(({ operation }) => operation === 'list_soc_asset').map(({ args }) => args),
    [1, 2].map(pageNum => ({ pageNum, pageSize: 200, includeUnits: true })))
  const filtered = fixture()
  await assert.rejects(filtered.prepare({ scope: { all: true }, ruleTypes: ['REQUIRED'] }), { code: 'REACHABILITY_INPUT_REQUIRED' })
  assert.equal(filtered.calls.some(({ operation }) => operation === 'list_soc_layer'), false)
  await assert.rejects(fixture({ policyRules: [] }).prepare(), { code: 'REACHABILITY_INPUT_REQUIRED' })
  const guarded = fixture()
  await assert.rejects(guarded.prepare({ scope: { all: true, assetIds: [9106] } }), /全部资产不能与其他筛选混用/)
  assert.deepEqual(guarded.calls, [])
})
