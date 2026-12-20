import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, inject, name } from '../dsh-home/profiles/web/harness-bundle/plugins/policy-candidate-runtime.mjs'

const TARGET = 'io.deepseek.dsh/mcp-group-target'
const OWNER = 'io.deepseek.dsh/mcp-group-tool'
const READONLY = 'soc-readonly', POLICY = 'policy-response'
const GRAPH = 'get_graph_path_query', DETAIL = 'get_soc_asset_by_asset_id', CATALOG = 'get_ingest_dispatch_dispatchable_devices'
const query = { srcIp: '192.0.2.10', dstIp: '198.51.100.2' }
const addressQuery = (sourceAddresses = [query.srcIp], destinationAddresses = [query.dstIp]) => ({ sourceAddresses, destinationAddresses })
const fixedCapability = { configKind: 'ACL', operation: 'ADD' }
const types = fields => Object.fromEntries(Object.entries(fields).map(([key, type]) => [key, { type }]))
const discovered = (op, serverId, fields, required, sourceUri) => ({ name: op, inputSchema: { type: 'object', properties: types(fields), required },
  _meta: { [OWNER]: { serverId, sourceName: op, kind: sourceUri ? 'template' : 'tool', ...(sourceUri ? { sourceUri } : {}) } } })
const graph = () => discovered(GRAPH, 'ai-soc-graph', { srcIp: 'string', dstIp: 'string', protocol: 'string', port: 'integer', includeNetworkPath: 'boolean', includeTrafficEvidence: 'boolean' }, ['srcIp', 'dstIp'])
const detail = () => discovered(DETAIL, 'ai-soc-master', { assetId: 'integer' }, ['assetId'], '/soc/asset/{assetId}')
const catalog = () => discovered(CATALOG, 'ai-soc-ingest', { configKind: 'string', operation: 'string' }, ['configKind'], 'http://192.0.2.1/admin/ingest/dispatch/dispatchable-devices{?configKind,operation}')
const body = (data, extra = {}) => ({ code: 200, data, ...extra })
const textOnly = payload => ({ content: [{ type: 'text', text: JSON.stringify(payload) }] })
const template = payload => ({ ...textOnly(payload), structuredContent: { contents: [{ uri: 'mcp-group:/fixture', text: JSON.stringify(payload) }] } })
const paths = vids => textOnly(body({ verdict: 'UNKNOWN', networkPath: { candidates: vids.map(ids => ({ complete: false, firewallVids: ids })) } }))
const asset = (assetId, online = 'online', assetType = 'firewall') => template(body({ assetId, online, assetType, hostname: `fw-${assetId}`, ip: '192.0.2.11', extra: 'not exported' }))
const mapping = (assetId, deviceId = `dev-${assetId}`) => ({ assetId, deviceId, deviceName: 'catalog name', ip: '192.0.2.11' })

function fixture({ path = paths([['asset:11']]), directory = template(body([mapping(11), mapping(22)])), details = id => asset(id), adjust, signal, listError } = {}) {
  const calls = [], lists = []
  let tool
  const exec = { agent: { session: { id: 'real-fixture-session' } }, callId: 'native-call', signal: signal ?? new AbortController().signal }
  const digests = { [READONLY]: 'a'.repeat(64), [POLICY]: 'b'.repeat(64) }
  const manager = {
    async listGroupTools(group, version, actualSignal) {
      assert.equal(version, 2)
      assert.equal(actualSignal, exec.signal)
      assert.ok(Object.hasOwn(digests, group))
      lists.push(group)
      if (listError === group) throw Error('private transport error')
      const list = { tools: group === READONLY ? [graph(), detail()] : [catalog()], _meta: { [TARGET]: { version: 2, digest: digests[group] } } }
      return adjust?.(group, list) ?? list
    },
    async callGroupTool(group, version, operation, args, meta, actualExec) {
      assert.equal(version, 2)
      assert.equal(actualExec, exec)
      assert.deepEqual(meta, { [TARGET]: { version: 2, digest: digests[group] } })
      calls.push({ group, operation, args })
      if ([GRAPH, 'bound.graph-alias'].includes(operation) && group === READONLY) return typeof path === 'function' ? path(args) : path
      if (operation === CATALOG && group === POLICY) { assert.deepEqual(args, fixedCapability); return directory }
      if (operation === DETAIL && group === READONLY) return details(args.assetId)
      assert.fail(`unexpected read: ${group} / ${operation}`)
    },
  }
  apply({ tools: { register(value) { assert.equal(tool, undefined); tool = value } }, mcpSessionManager: manager }, { catalogOnly: true })
  return { tool, calls, lists, exec, run: (args = query) => tool.execute(args, exec) }
}

const detailIds = f => f.calls.filter(call => call.operation === DETAIL).map(call => call.args.assetId)
const candidateIds = result => result.candidates.map(row => row.assetId)

test('原生定义仅注册候选工具；拒绝非法端点、协议、端口和外部动作参数且无调用', () => {
  const f = fixture()
  assert.equal(name, 'policy-candidate-runtime')
  assert.deepEqual(inject, ['tools', 'mcpSessionManager'])
  assert.equal(f.tool.name, 'discover_policy_firewalls')
  assert.equal(f.tool.parameters.additionalProperties, false)
  for (const key of ['sourceAddresses', 'destinationAddresses']) {
    assert.equal(f.tool.parameters.properties[key].type, 'array')
    assert.deepEqual(f.tool.parameters.properties[key].items, { type: 'string' })
  }
  assert.equal(f.tool.parameters.properties.srcIp.type, 'string')
  assert.equal(f.tool.parameters.properties.dstIp.type, 'string')
  function assertNativeSchema(schema) {
    const supported = ['type', 'properties', 'required', 'additionalProperties', 'items', 'oneOf', 'const', 'enum', 'description']
    for (const key of Object.keys(schema)) assert.ok(supported.includes(key), `DSH 原生 Schema 不支持: ${key}`)
    for (const prop of Object.values(schema.properties ?? {})) assertNativeSchema(prop)
    if (schema.items) assertNativeSchema(schema.items)
    for (const option of schema.oneOf ?? []) assertNativeSchema(option)
  }
  assertNativeSchema(f.tool.parameters)
  assertNativeSchema(f.tool.output.schema)
  for (const args of [{ srcIp: query.srcIp }, { ...query, srcIp: '::1' }, { ...query, dstIp: '192.0.2.256' }, { ...query, port: '443' }, { ...query, port: 0 },
    { ...query, port: 65536 }, { ...query, protocol: 'tcp / udp' }, { ...query, operation: 'DELETE' }, { ...query, tool: 'preview' }, { ...query, includeNetworkPath: false },
    { ...addressQuery(), ...query }, { sourceAddresses: [query.srcIp] }, addressQuery([], [query.dstIp]), addressQuery(query.srcIp),
    addressQuery(['192.0.2.0/33']), addressQuery(['192.0.2.0/024']), addressQuery(['192.0.2.0/24\n']), addressQuery(['192.0.2.0/24/32']),
    addressQuery(undefined, ['未解析的主机名']), addressQuery(undefined, ['::1/32']), addressQuery(undefined, [{ kind: 'ip', value: query.dstIp }])]) {
    assert.throws(() => f.run(args))
  }
  assert.throws(() => f.tool.execute(query, { ...f.exec, callId: undefined }), /原生工具调用身份/u)
  assert.deepEqual(f.lists, [])
  assert.deepEqual(f.calls, [])
})

test('独立目录输入必须明确为 true，不接受混入规则条件或其他动作', () => {
  const f = fixture()
  assert.equal(f.tool.parameters.properties.catalogOnly.const, true)
  for (const args of [{}, { catalogOnly: false }, { catalogOnly: 'true' }, { catalogOnly: true, ...query },
    { catalogOnly: true, ...addressQuery() }, { catalogOnly: true, port: 443 }, { catalogOnly: true, protocol: 'tcp' },
    { catalogOnly: true, operation: 'DELETE' }]) assert.throws(() => f.run(args))
  assert.deepEqual(f.lists, [])
  assert.deepEqual(f.calls, [])
})

test('独立目录只列去重后的在线防火墙，保留排除和未核实原因，每次刷新重新核对', async () => {
  let first = true
  const f = fixture({ directory: template(body([11, 11, 22, 33, 44].map(id => mapping(id)))),
    details: id => id === 22 ? asset(id, first ? 'offline' : 'online') : id === 33 ? asset(id, 'unknown')
      : id === 44 ? asset(id, 'online', 'switch') : asset(id) })
  const before = await f.run({ catalogOnly: true })
  assert.equal(before.status, 'fallback_manual')
  assert.deepEqual(before.diagnostics.path, { status: 'not_queried', reason: 'catalog_only', firewallCount: 0 })
  assert.deepEqual(candidateIds(before), ['11'])
  const { catalog } = before.diagnostics
  assert.equal(catalog.status, 'verification_incomplete')
  assert.equal(new Date(catalog.checkedAt).toISOString(), catalog.checkedAt)
  assert.deepEqual(catalog.excluded, [{ assetId: '22', reason: 'offline' }, { assetId: '44', reason: 'not_firewall' }])
  assert.deepEqual(catalog.unverified, [{ assetId: '33', reason: 'asset_online_unverified' }])
  assert.deepEqual(JSON.parse(f.tool.output.render({}, before)[0].text), before)
  first = false
  assert.deepEqual(candidateIds(await f.run({ catalogOnly: true })), ['11', '22'])
  assert.deepEqual(f.lists, [POLICY, READONLY, POLICY, READONLY])
  assert.deepEqual(detailIds(f), [11, 22, 33, 44, 11, 22, 33, 44])
  assert.ok(f.calls.every(call => [CATALOG, DETAIL].includes(call.operation)))
})

test('独立目录仅在完整核实后报空，缺页不可冒充没有设备', async () => {
  for (const total of [0, 1]) {
    const f = fixture({ directory: template(body([], { total })) })
    const result = await f.run({ catalogOnly: true })
    assert.equal(result.status, total ? 'fallback_unavailable' : 'no_candidates')
    assert.equal(result.diagnostics.catalog.status, total ? 'unavailable' : 'verified')
    assert.deepEqual(result.candidates, [])
    assert.deepEqual(result.diagnostics.catalog.excluded, [])
    assert.deepEqual(result.diagnostics.catalog.unverified, [])
    assert.ok(Number.isFinite(Date.parse(result.diagnostics.catalog.checkedAt)))
    assert.deepEqual(f.lists, [POLICY])
  }
})

test('UNKNOWN/不完整图路径仍可推荐唯一候选，忽略确知不支持的路径资产且不读无关详情', async () => {
  const f = fixture({ path: paths([['asset:33', 'asset:11'], ['asset:11']]) })
  const result = await f.run({ ...query, protocol: 'tcp', port: 443 })
  assert.equal(result.schema_version, 'policy-firewall-candidates/v1')
  assert.equal(result.status, 'recommended_unique')
  assert.deepEqual(result.candidates, [{ assetId: '11', deviceId: 'dev-11', name: 'fw-11', ip: '192.0.2.11',
    assetType: 'firewall', online: 'online', supportedOperation: fixedCapability }])
  assert.deepEqual(f.calls, [
    { group: READONLY, operation: GRAPH, args: { ...query, protocol: 'tcp', port: 443, includeNetworkPath: true, includeTrafficEvidence: false } },
    { group: POLICY, operation: CATALOG, args: fixedCapability },
    { group: READONLY, operation: DETAIL, args: { assetId: 11 } },
  ])
  assert.deepEqual(f.lists, [READONLY, POLICY])
  assert.equal(result.diagnostics.path.incomplete, true)
  assert.deepEqual(result.diagnostics.path.excluded, [{ assetId: '33', reason: 'not_in_acl_add_catalog' }])
  assert.deepEqual(JSON.parse(f.tool.output.render({}, result)[0].text), result)
})

test('按路径顺序去重，多台推荐只包含路径候选且不会混用 assetId/deviceId', async () => {
  const f = fixture({ path: paths([['asset:22', 'asset:22'], ['asset:11']]), directory: template(body([mapping(11, 'A-01'), mapping(22, 'B-01'), mapping(33)])) })
  const result = await f.run()
  assert.equal(result.status, 'recommended_multiple')
  assert.deepEqual(result.candidates.map(({ assetId, deviceId }) => [assetId, deviceId]), [['22', 'B-01'], ['11', 'A-01']])
  assert.deepEqual(detailIds(f), [22, 11])
  assert.deepEqual(f.calls[0].args, { ...query, includeNetworkPath: true, includeTrafficEvidence: false })
})

test('路径不存在、查询失败、没有防火墙、已确认无合格候选均应进入目录兜底', async () => {
  const cases = [
    [textOnly(body({ verdict: 'UNKNOWN', networkPath: null })), id => asset(id), 'no_path', ['11', '22']],
    [{ isError: true, ...textOnly(body({})) }, id => asset(id), 'path_failed', ['11', '22']],
    [textOnly(body({ verdict: 'UNKNOWN' })), id => asset(id), 'path_failed', ['11', '22']],
    [paths([[]]), id => asset(id), 'no_firewall_ids', ['11', '22']],
    [paths([['asset:11']]), id => id === 11 ? asset(id, 'offline') : asset(id), 'no_eligible_path_candidates', ['22']],
    [paths([['asset:11']]), id => id === 11 ? asset(id, 'online', 'switch') : asset(id), 'no_eligible_path_candidates', ['22']],
    [paths([['device:11']]), id => asset(id), 'path_unverified', ['11', '22']],
  ]
  for (const [path, details, status, expected] of cases) {
    const f = fixture({ path, details })
    const result = await f.run()
    assert.equal(result.status, 'fallback_manual')
    assert.equal(result.diagnostics.path.status, status)
    assert.deepEqual(candidateIds(result), expected)
    assert.deepEqual(detailIds(f), [11, 22])
  }
})

test('仅单 IP 对查路径；任一侧含 CIDR 或多个地址始终进目录单选', async () => {
  const one = fixture()
  assert.equal((await one.run(addressQuery())).status, 'recommended_unique')
  assert.deepEqual(one.calls[0].args, { ...query, includeNetworkPath: true, includeTrafficEvidence: false })
  for (const args of [addressQuery(['192.0.2.0/24']), addressQuery(undefined, ['198.51.100.0/24']),
    addressQuery(['192.0.2.0/24'], ['198.51.100.0/24']), addressQuery(['192.0.2.10/32']),
    addressQuery(undefined, [query.dstIp, '198.51.100.3'])]) {
    const f = fixture({ path() { assert.fail('地址范围不应调用路径工具') },
      directory: template(body([mapping(11), mapping(22), mapping(33, 'ambiguous'), mapping(44, 'ambiguous'), mapping(55)])),
      details: id => id === 22 ? asset(id, 'offline') : id === 55 ? asset(id, 'online', 'switch') : asset(id) })
    const result = await f.run(args)
    assert.equal(result.status, 'fallback_manual')
    assert.deepEqual(candidateIds(result), ['11'])
    assert.deepEqual(result.diagnostics.path, { status: 'not_queried', firewallCount: 0, reason: 'address_range_outside_single_ip_contract' })
    assert.deepEqual(f.calls.map(call => call.operation), [CATALOG, DETAIL, DETAIL, DETAIL])
    assert.deepEqual(detailIds(f), [11, 22, 55])
    assert.deepEqual(f.lists, [POLICY, READONLY])
  }
})

test('网段目录区分确实没有候选和无法核实；目录不可核实时不发现图工具', async () => {
  const args = addressQuery(['192.0.2.0/24'])
  const empty = fixture({ directory: template(body([])) })
  assert.equal((await empty.run(args)).status, 'no_candidates')
  assert.deepEqual(empty.calls.map(call => call.operation), [CATALOG])
  const missing = fixture({ listError: POLICY })
  const result = await missing.run(args)
  assert.equal(result.status, 'fallback_unavailable')
  assert.equal(result.diagnostics.path.status, 'not_queried')
  assert.deepEqual(missing.lists, [POLICY])
  assert.deepEqual(missing.calls, [])
})

test('路径任何待核实项触发人工兜底；只返回已核实在线资产业务标识', async () => {
  const f = fixture({ path: paths([['asset:11', 'asset:22']]), directory: template(body([mapping(11), mapping(22), mapping(33), mapping(44)])),
    details: id => id === 22 ? asset(id, 'unknown') : id === 33 ? asset(934) : id === 44 ? asset(id, 'offline') : asset(id) })
  const result = await f.run()
  assert.equal(result.status, 'fallback_manual')
  assert.deepEqual(candidateIds(result), ['11'])
  assert.deepEqual(result.diagnostics.path.unverified, [{ assetId: '22', reason: 'asset_online_unverified' }])
  assert.equal(result.diagnostics.catalog.status, 'verification_incomplete')
  assert.deepEqual(result.diagnostics.catalog.unverified, [{ assetId: '22', reason: 'asset_online_unverified' }, { assetId: '33', reason: 'asset_identity_unverified' }])
  assert.deepEqual(result.diagnostics.catalog.excluded, [{ assetId: '44', reason: 'offline' }])
  assert.deepEqual(detailIds(f), [11, 22, 33, 44])
})

test('支持目录实际中文 ID，保留合格设备的 Unicode ID 原文并拒绝控制字符', async () => {
  const f = fixture({ directory: template(body([mapping(11, '企业防火墙-01'), mapping(994003, '华为交换机')])) })
  const result = await f.run()
  assert.equal(result.status, 'recommended_unique')
  assert.equal(result.candidates[0].deviceId, '企业防火墙-01')
  const bad = fixture({ directory: template(body([mapping(11, 'dev\n11')])) })
  assert.equal((await bad.run()).diagnostics.catalog.reason, 'catalog_identity_unverified')
})

test('路径详情的在线证据与返回状态冲突时保留待核实', async () => {
  const f = fixture({ details: id => id === 11
    ? template(body({ assetId: id, assetType: 'firewall', online: 'online', stateEvidence: { online: 'offline' } }))
    : asset(id) })
  const result = await f.run()
  assert.equal(result.status, 'fallback_manual')
  assert.deepEqual(candidateIds(result), ['22'])
  assert.deepEqual(result.diagnostics.path.unverified, [{ assetId: '11', reason: 'asset_online_conflict' }])
})

test('能力目录 ID 关联必须一对一，重复相同关联可去重、冲突保留未核实', async () => {
  const f = fixture({ path: paths([['asset:11']]), directory: textOnly(body([mapping(11, 'A'), mapping(11, 'B'), mapping(22, 'A'), mapping('33', 'C'), mapping(33, 'C')])) })
  const result = await f.run()
  assert.equal(result.status, 'fallback_manual')
  assert.deepEqual(candidateIds(result), ['33'])
  assert.deepEqual(detailIds(f), [33])
  assert.deepEqual(result.diagnostics.catalog.unverified, [11, 22].map(id => ({ assetId: String(id), reason: 'asset_device_mapping_ambiguous' })))
})

test('已读完整且确定为空才归无候选；目录失败、缺页及资产状态未知不冒充空列表', async () => {
  const cases = [
    [fixture({ directory: template(body([])) }), 'no_candidates', undefined],
    [fixture({ details: id => asset(id, 'offline') }), 'no_candidates', undefined],
    [fixture({ directory: template(body([], { total: 2 })) }), 'fallback_unavailable', 'catalog_incomplete'],
    [fixture({ directory: template(body([mapping(11)], { pagination: { nextCursor: 'not-projected' } })) }), 'fallback_unavailable', 'catalog_incomplete'],
    [fixture({ directory: template(body({ records: [], total: 2 })) }), 'fallback_unavailable', 'catalog_incomplete'],
    [fixture({ directory: template(body({ rows: [] })) }), 'fallback_unavailable', 'catalog_response_unverified'],
    [fixture({ directory: template(body([{ deviceId: 'does-not-imply-asset' }])) }), 'fallback_unavailable', 'catalog_identity_unverified'],
    [fixture({ details: id => asset(id, 'unknown') }), 'fallback_unavailable', undefined],
    [fixture({ listError: POLICY }), 'fallback_unavailable', 'group_directory_failed'],
  ]
  for (const [f, status, reason] of cases) {
    const result = await f.run()
    assert.equal(result.status, status)
    assert.deepEqual(result.candidates, [])
    assert.equal(result.diagnostics.catalog.reason, reason)
    assert.doesNotMatch(JSON.stringify(result), /private transport error|not-projected/u)
  }
})

test('组目录、工具来源、模板身份、输入合同任一漂移均不猜测或调用替代动作', async () => {
  const cases = [
    [list => delete list._meta[TARGET], 'group_directory_contract_unverified'],
    [list => { list.nextCursor = 'opaque' }, 'group_directory_contract_unverified'],
    [list => { list.tools[0]._meta[OWNER].serverId = 'other-ingest' }, 'source_binding_unverified'],
    [list => { list.tools[0]._meta[OWNER].sourceUri = '/admin/ingest/dispatch/preview{?configKind,operation}' }, 'source_binding_unverified'],
    [list => { list.tools.push(structuredClone(list.tools[0])) }, 'source_binding_unverified'],
    [list => { list.tools[0].annotations = { readOnlyHint: false } }, 'source_binding_unverified'],
    [list => { list.tools[0].inputSchema.properties.operation.type = 'object' }, 'source_input_schema_unverified'],
  ]
  for (const [mutate, reason] of cases) {
    const f = fixture({ adjust(group, list) { if (group === POLICY) mutate(list); return list } })
    const result = await f.run()
    assert.equal(result.status, 'fallback_unavailable')
    assert.equal(result.diagnostics.catalog.reason, reason)
    assert.deepEqual(f.calls.map(call => call.operation), [GRAPH])
  }
})

test('只用当前 scope 中已核实的公开别名，缺图合同则不丢弃端口来调用', async () => {
  const aliased = fixture({ adjust(group, list) { if (group === READONLY) list.tools[0].name = 'bound.graph-alias'; return list } })
  assert.equal((await aliased.run()).status, 'recommended_unique')
  assert.equal(aliased.calls[0].operation, 'bound.graph-alias')
  const missingPort = fixture({ adjust(group, list) { if (group === READONLY) delete list.tools[0].inputSchema.properties.port; return list } })
  const result = await missingPort.run({ ...query, port: 443 })
  assert.equal(result.status, 'fallback_manual')
  assert.equal(result.diagnostics.path.reason, 'source_input_schema_unverified')
  assert.equal(missingPort.calls.some(call => call.operation === GRAPH), false)
})

test('不能无损传入资产详情时保留待核实，不将另一个 ID 送往台账', async () => {
  const unsafeId = '9223372036854775807'
  const f = fixture({ path: paths([[`asset:${unsafeId}`]]), directory: template(body([mapping(unsafeId), mapping(22)])) })
  const result = await f.run()
  assert.equal(result.status, 'fallback_manual')
  assert.deepEqual(candidateIds(result), ['22'])
  assert.deepEqual(detailIds(f), [22])
  assert.deepEqual(result.diagnostics.path.unverified, [{ assetId: unsafeId, reason: 'asset_id_not_representable' }])
})

test('原生取消中止整个流程，不把取消转成目录兜底', async () => {
  const controller = new AbortController()
  const f = fixture({ signal: controller.signal, path() { controller.abort(); throw Error('cancelled') } })
  await assert.rejects(f.run(), { name: 'AbortError' })
  assert.deepEqual(f.calls.map(call => call.operation), [GRAPH])
})
