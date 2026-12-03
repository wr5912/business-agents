// 在锁定 Runtime 容器中执行，使用真实 SDK 生命周期和本地受控上游。
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { runtimeRequire } from '../dsh/managed/runtime-require.mjs'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { platform, platformIntegration, platformRequire } from './platform-mcp-fixture.mjs'

const require = runtimeRequire()
const { apply, applyClient, groupTargetDigest, validateConfiguration } = platform ?? {}
const { callOpenApiTool, loadOpenApi, readOpenApiResource, OPENAPI_RESPONSE_META_KEY } = platform?.openapi ?? {}
const token = randomBytes(32).toString('hex')
const configOf = (servers, groups) => ({
  servers: { get: () => servers }, groups: { get: () => groups }, sharedToken: { get: () => token },
})
const member = (extra = {}) => ({ serverId: 'fixture', names: [], resourceUris: [], resourceTemplates: [], ...extra })
const server = { id: 'fixture', enabled: true, url: 'http://127.0.0.1:1/mcp', tools: { mode: 'all', names: [] } }

test('Runtime 能力声明覆盖实际本地工具、委派和受信模型路由', async () => {
  const yaml = require('js-yaml')
  const matrix = yaml.load(readFileSync(new URL('../dsh/managed/role-tool-matrix.yaml', import.meta.url), 'utf8'))
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value }))
  const patch = yaml.load(readFileSync(new URL('../dsh/managed/security-operations-expert.patch.yml', import.meta.url), 'utf8'), { schema })
  const definitions = new Map(), adapters = new Map(), hooks = new Map(), events = []
  const ctx = { tools: { register: tool => definitions.set(tool.name, tool), guard() {} },
    mcpSessionManager: { resolveTool: () => undefined },
    sessionProjections: { register: async () => ({}) },
    effect() {}, provide() {},
    llm: { registerAdapter: (names, adapter) => names.forEach(name => adapters.set(name, adapter)) },
    on(event, hook) {
      const previous = hooks.get(event)
      hooks.set(event, previous ? (payload, next) => previous(payload, () => hook(payload, next)) : hook)
    } }
  const threat = await import('../dsh/managed/threat-analysis.mjs')
  threat.apply(ctx)
  for (const path of ['attachment-reader/index.mjs', 'asset-onboarding-runtime.mjs', 'security-report-runtime.mjs', 'policy-preview-runtime.mjs']) {
    const plugin = await import(`../dsh/managed/${path}`)
    await plugin.apply(ctx)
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

test('新实例 seed 使用标准 MCP 客户端并保留平台分组连接', () => {
  const { load, DEFAULT_SCHEMA, Type } = require('js-yaml')
  const seed = load(readFileSync(new URL('../dsh/managed/web-profile.seed.patch.yml', import.meta.url), 'utf8'))
  const row = seed.flatMap(item => item.insert ?? []).find(item => item.id === 'mcp-session-manager')
  assert.equal(row.name, 'file:///opt/dsh-standalone/mcp-client-manager.js')
  const value = row.config
  validateConfiguration?.(value)
  assert.equal(value.groups.some(group => group.id === 'threat-analysis-runtime'), false)
  const platformLink = value.servers.find(server => server.id === 'threat-analysis-runtime')
  assert.equal(platformLink?.enabled, true)
  assert.equal(platformLink?.serverName, 'threat-analysis-runtime')
  assert.match(new URL(platformLink.url).pathname, /\/mcp\/groups\/threat-analysis-runtime(?:\/v\d+)?$/)
  const hostGroup = value.servers.find(server => server.id === 'host-management')
  assert.equal(hostGroup?.enabled, true)
  assert.equal(hostGroup.serverName, 'host-management')
  assert.equal(hostGroup.url, 'http://172.16.1.140:18120/hep/mcp/groups/host-management/v2')
  assert.equal(hostGroup.tools.mode, 'all')
  const readonlyGroup = value.servers.find(server => server.id === 'soc-readonly')
  assert.equal(readonlyGroup?.enabled, true)
  assert.equal(readonlyGroup.serverName, 'soc-readonly')
  assert.match(new URL(readonlyGroup.url).pathname, /\/mcp\/groups\/soc-readonly\/v2$/)
  assert.equal(readonlyGroup.tools.mode, 'all')
  const patch = load(readFileSync(new URL('../dsh/managed/security-operations-expert.patch.yml', import.meta.url), 'utf8'),
    { schema: DEFAULT_SCHEMA.extend(new Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: value => value })) })
  const threat = patch.flatMap(item => item.insert ?? []).find(item => item.id === 'threat-analysis')
  assert.equal(threat.config.connections.runtimeGroup.url, '')

})

test('三模块均按发布的 v2 分组接线，纳管底层工具仅供受管入口使用', () => {
  const { load } = require('js-yaml')
  const seed = load(readFileSync(new URL('../dsh/managed/web-profile.seed.patch.yml', import.meta.url), 'utf8'))
  const config = seed.flatMap(item => item.insert ?? []).find(item => item.id === 'mcp-session-manager').config

  for (const id of ['asset-management', 'inspection-compositions', 'troubleshooting-compositions']) {
    const links = config.servers.filter(server => server.id === id)
    assert.equal(links.length, 1, `${id} 必须有唯一的发布分组连接`)
    const [link] = links
    assert.equal(link.enabled, true)
    assert.equal(link.serverName, id)
    assert.ok(new URL(link.url).pathname.endsWith(`/mcp/groups/${id}/v2`))
    assert.equal(config.groups.some(group => group.id === id), false)
  }

  assert.equal(config.servers.some(server => server.id === 'ai-soc-master'), false)
  const assetGroup = config.servers.find(server => server.id === 'asset-management')
  assert.equal(assetGroup.tools.mode, 'selected')
  assert.deepEqual(assetGroup.tools.names.toSorted(), [
    'create_soc_asset', 'create_soc_asset_probe', 'create_soc_discovery_identify',
    'create_soc_discovery_tasks', 'create_soc_discovery_tasks_adopt',
    'discover_assets', 'get_composition_artifact', 'get_composition_run', 'get_soc_asset_by_asset_id',
    'get_soc_discovery_tasks_by_task_id', 'get_soc_discovery_tasks_scope',
    'list_soc_asset', 'start_soc_discovery_tasks',
  ])
})

test('OpenAPI 工具结果在成功和失败时都保留结构化 HTTP 状态', platformIntegration, async () => {
  const { isCallToolResult } = platformRequire('@modelcontextprotocol/client')
  const spec = { openapi: '3.0.3', paths: {
    '/created': { post: { operationId: 'created', responses: { 201: { description: 'Created' } } } },
    '/conflict': { post: { operationId: 'conflict', responses: { 409: { description: 'Conflict' } } } },
  } }
  const http = createServer((req, res) => {
    if (req.url === '/openapi.json') {
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end(JSON.stringify(spec))
    }
    if (req.url === '/created') {
      res.writeHead(201, { 'content-type': 'application/json' })
      return res.end('{"result":"created"}')
    }
    res.writeHead(409, { 'content-type': 'application/json' })
    res.end('{"message":"claimed by another worker"}')
  })
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve))
  const base = new URL(`http://127.0.0.1:${http.address().port}`)
  try {
    const source = await loadOpenApi({ id: 'openapi-fixture', specUrl: new URL('/openapi.json', base).href, apiKey: '', authType: '' })
    const created = await callOpenApiTool(source, 'created', {})
    assert.equal(isCallToolResult(created), true)
    assert.equal(created.isError, false)
    assert.deepEqual(created._meta, { [OPENAPI_RESPONSE_META_KEY]: { status: 201 } })
    assert.equal(created.content[0].text, '{"result":"created"}')

    const conflict = await callOpenApiTool(source, 'conflict', {})
    assert.equal(isCallToolResult(conflict), true)
    assert.equal(conflict.isError, true)
    assert.deepEqual(conflict._meta, { [OPENAPI_RESPONSE_META_KEY]: { status: 409 } })
    assert.equal(conflict.content[0].text, '{"message":"claimed by another worker"}')
  } finally {
    await new Promise(resolve => http.close(resolve))
  }
})

test('OpenAPI 路径与查询参数同时生成可读 v2 资源模板和同名工具', platformIntegration, async () => {
  let base
  const http = createServer((req, res) => {
    res.setHeader('content-type', 'application/json')
    if (req.url === '/openapi.json') return res.end(JSON.stringify({ openapi: '3.0.0',
      servers: [{ url: base }], paths: { '/item/{id}': { get: { operationId: 'get_item',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'q', in: 'query', schema: { type: 'string' } }] } } } }))
    res.end(JSON.stringify({ path: req.url }))
  })
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${http.address().port}/`
  try {
    const source = await loadOpenApi({ id: 'query-fixture', specUrl: `${base}openapi.json`, authType: '', apiKey: '' })
    assert.deepEqual(source.resourceTemplates.map(item => item.uriTemplate), [`${base}item/{id}{?q}`])
    assert.deepEqual(source.tools.map(item => item.name), ['get_item'])
    assert.match((await readOpenApiResource(source, `${base}item/42?q=abc`)).contents[0].text, /item\/42\?q=abc/)
    assert.equal((await callOpenApiTool(source, 'get_item', { id: '42', q: 'abc' })).isError, false)
    await assert.rejects(readOpenApiResource(source, `${base}item/42?other=abc`), /不属于/)
  } finally { await new Promise(resolve => http.close(resolve)) }
})

test('旧分组可读取，资源成员与重复选择严格校验', platformIntegration, () => {
  const validate = groups => validateConfiguration({ servers: [server], groups, sharedToken: token })
  validate([{ id: 'old', members: [{ serverId: 'fixture', names: ['lookup'] }] }])
  validate([{ id: 'data', members: [member({ resourceUris: ['fixture://selected'], resourceTemplates: ['fixture://record/{id}'] })] }])
  assert.throws(() => validate([{ id: 'bad', members: [member()] }]), /未选择工具或资源/)
  assert.throws(() => validate([{ id: 'bad', members: [member({ resourceUris: ['same', 'same'] })] }]), /存在重复选择/)
  const duplicate = { id: 'legacy', members: [member({ names: ['lookup'] }), member({ names: ['other'] })] }
  validate([duplicate])
  assert.throws(() => groupTargetDigest({ kind: 'group', group: duplicate, servers: [server] }, 2), /服务 ID 重复/)
})

test('主机 OpenAPI 接受无需授权与两个指定工具，仍拒绝未知授权方式', platformIntegration, () => {
  const host = { id: 'host', enabled: true, specUrl: 'http://127.0.0.1/v2/api-docs', authType: '',
    tools: { mode: 'selected', names: ['sendHmCmdUsingPOST', 'sendHmPolicyUsingPOST'] } }
  const validate = server => validateConfiguration({ servers: [server], groups: [], sharedToken: token })
  validate(host)
  assert.throws(() => validate({ ...host, authType: 'invalid' }), /不支持的授权方式/)
})

test('主机通过独立的 SOC 只读和主机 V2 分组读详情与提交，保留主机 ID 与规则对象', platformIntegration, async t => {
  const { Client, StreamableHTTPClientTransport } = platformRequire('@modelcontextprotocol/client')
  const routes = [], receipts = []
  const names = ['sendHmCmdUsingPOST', 'sendHmPolicyUsingPOST']
  const assetReads = ['list_soc_asset', 'get_soc_asset_by_asset_id']
  const hostname = '52540070401F8AEE'
  const asset = { assetId: 42, hostname, ip: '192.0.2.10', source: 'XX3AG' }
  const detail = { ...asset, sourceSoftwareId: '00071', sourceDeviceId: 'different-device-id', HostId: 'legacy-host-id' }
  let origin
  const http = createServer(async (req, res) => {
    if (req.url === '/v2/api-docs') return res.setHeader('content-type', 'application/json').end(JSON.stringify({
      swagger: '2.0', paths: Object.fromEntries(['/ai/sendHmCmd', '/ai/sendHmPolicy', '/ai/other'].map((path, index) => [path, { post: {
        operationId: names[index] ?? 'unselected', parameters: [{ in: 'body', name: 'request', required: true, schema: {
          type: 'object', properties: { hostId: { type: 'string' }, fwPolicy: { type: 'array', items: { type: 'object' } } },
        } }],
      } }])) }))
    const url = new URL(req.url, 'http://localhost')
    if (url.pathname === '/soc/openapi.json') {
      return res.setHeader('content-type', 'application/json').end(JSON.stringify({
        openapi: '3.0.3', servers: [{ url: origin }], paths: {
          '/soc/asset/list': { get: { operationId: assetReads[0], parameters: [
            { name: 'hostname', in: 'query', schema: { type: 'string' } },
            { name: 'pageNum', in: 'query', schema: { type: 'integer' } },
          ] } },
          '/soc/asset/{assetId}': { get: { operationId: assetReads[1], parameters: [
            { name: 'assetId', in: 'path', required: true, schema: { type: 'integer' } },
          ] } },
        },
      }))
    }
    if (url.pathname.startsWith('/soc/asset/')) {
      receipts.push({ method: req.method, path: req.url })
      const page = url.searchParams.get('pageNum')
      const value = url.pathname === '/soc/asset/list'
        ? { code: 200, total: 2, rows: [page === '1' ? { ...asset, hostname: 'another-host' } : asset] }
        : { code: 200, data: detail }
      return res.setHeader('content-type', 'application/json').end(JSON.stringify(value))
    }
    const route = routes.find(route => req.url.split('?')[0].startsWith(route.path))
    if (route) return route.handler(req, res)
    let text = ''; for await (const chunk of req) text += chunk
    receipts.push({ method: req.method, path: req.url, body: JSON.parse(text) })
    res.setHeader('content-type', 'application/json').end('{"accepted":true}')
  })
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve))
  t.after(() => { http.closeAllConnections(); return new Promise(resolve => http.close(resolve)) })
  origin = `http://127.0.0.1:${http.address().port}`
  apply({ effect: fn => fn(), provide() {}, webServer: { register: route => routes.push(route) },
    connection: { requestRejection: () => undefined }, on() {} }, configOf([
      { id: 'host', enabled: true, specUrl: origin + '/v2/api-docs', authType: '', tools: { mode: 'selected', names } },
      { id: 'soc', enabled: true, specUrl: origin + '/soc/openapi.json', authType: '', tools: { mode: 'all', names: [] } },
    ], [
      { id: 'host-management', members: [{ serverId: 'host', names: [...names, 'unselected'] }] },
      { id: 'soc-readonly', members: [{ serverId: 'soc', names: [assetReads[0]], resourceTemplates: [origin + '/soc/asset/{assetId}'] }] },
      { id: 'asset-management', members: [{ serverId: 'soc', names: [], resourceTemplates: [
        origin + '/soc/asset/list{?hostname,pageNum}', origin + '/soc/asset/{assetId}',
      ] }] },
    ]))
  const connect = async id => {
    const client = new Client({ name: id + '-test', version: '1' })
    t.after(() => client.close())
    await client.connect(new StreamableHTTPClientTransport(new URL(origin + '/mcp/groups/' + id + '/v2'),
      { requestInit: { headers: { authorization: 'Bearer ' + token } } }))
    return client
  }
  const [host, readonly, onboarding] = await Promise.all(['host-management', 'soc-readonly', 'asset-management'].map(connect))
  assert.deepEqual((await host.listTools()).tools.map(tool => tool.name), names)
  assert.deepEqual(new Set((await onboarding.listTools()).tools.map(tool => tool.name)), new Set(assetReads))
  const { tools } = await readonly.listTools()
  assert.deepEqual(tools.map(tool => tool.name), assetReads)
  assert.equal(tools[1]._meta['io.deepseek.dsh/mcp-group-tool'].kind, 'template')
  await assert.rejects(() => host.callTool({ name: assetReads[0], arguments: {} }), /不属于当前 MCP 范围/)
  const lookup = async (name, args) => {
    const result = await readonly.callTool({ name, arguments: args })
    assert.notEqual(result.isError, true)
    return JSON.parse(result.content.find(item => item.type === 'text').text)
  }
  const page1 = await lookup(assetReads[0], { hostname, pageNum: 1 })
  const page2 = await lookup(assetReads[0], { hostname, pageNum: 2 })
  const rows = [...page1.rows, ...page2.rows]
  assert.equal(rows.length, page1.total)
  assert.deepEqual(rows.filter(row => row.hostname === hostname), [asset])
  const verified = (await lookup(assetReads[1], { assetId: asset.assetId })).data
  assert.deepEqual(verified, detail)
  assert.deepEqual(receipts, [
    { method: 'GET', path: '/soc/asset/list?hostname=52540070401F8AEE&pageNum=1' },
    { method: 'GET', path: '/soc/asset/list?hostname=52540070401F8AEE&pageNum=2' },
    { method: 'GET', path: '/soc/asset/42' },
  ])
  const command = { commandId: '12345678-1111-2222-3333-0123456789a7', hostIds: [verified.sourceSoftwareId], hostIp: verified.ip, params: {} }
  const policy = { hostId: verified.sourceSoftwareId, hostIp: verified.ip, devicePolicy: {}, loginPolicy: {}, fwPolicy: [{ rulename: '阻断vnc', fwcontrol: '1', ruleindex: '1',
    action: 'Deny', protocol: 'tcp', sourceip: '192.0.2.10', sourceport: '5900', targetip: 'any', targetport: '1-65535', reserved: '0' }] }
  for (const [index, body] of [command, policy].entries()) {
    assert.notEqual((await host.callTool({ name: names[index], arguments: { body } })).isError, true)
  }
  assert.deepEqual(receipts.slice(3), [
    { method: 'POST', path: '/ai/sendHmCmd', body: command },
    { method: 'POST', path: '/ai/sendHmPolicy', body: policy },
  ])
  await assert.rejects(() => host.callTool({ name: 'unselected', arguments: { body: policy } }), /不属于当前 MCP 范围/)
  assert.equal(receipts.length, 5)
})

test('业务 MCP 客户端解析已注册工具名并且只连接远端服务', platformIntegration, () => {
  let service
  const routes = []
  applyClient({ effect: fn => fn(), webServer: { register: route => routes.push(route) },
    provide(_name, value) { service = value }, on() {}, tools: { get() { return undefined } } },
  configOf([{ ...server, id: 'sec-ops', serverName: 'renamed-soc' }], []))
  assert.equal(typeof service.resolveTool, 'function')
  assert.equal(service.resolveTool('sec-ops', 'get_event_by_id'), undefined)
  assert.deepEqual(routes, [])
})

test('真实 MCP 分组发现、成员失败隔离、分页、工具调用、资源及模板读取', platformIntegration, async () => {
  const { Client, StreamableHTTPClientTransport } = platformRequire('@modelcontextprotocol/client')
  const { McpServer, createMcpHandler } = platformRequire('@modelcontextprotocol/server')
  const { toNodeHandler } = platformRequire('@modelcontextprotocol/node')
  const receipts = []
  const upstream = createMcpHandler(() => {
    const mcp = new McpServer({ name: 'fixture', version: '1' }, { capabilities: { tools: {}, resources: {} } })
    mcp.server.setRequestHandler('tools/list', async request => request.params?.cursor
      ? { tools: [{ name: 'hidden', inputSchema: { type: 'object' } }] }
      : { tools: [{ name: 'lookup', inputSchema: { type: 'object' } }], nextCursor: 'tools-2' })
    mcp.server.setRequestHandler('tools/call', async request => {
      receipts.push(request.params.name)
      return { content: [{ type: 'text', text: 'lookup receipt' }] }
    })
    mcp.server.setRequestHandler('resources/list', async request => request.params?.cursor
      ? { resources: [{ uri: 'fixture://selected', name: 'Selected' }] }
      : { resources: [{ uri: 'fixture://private', name: 'Private' }], nextCursor: 'resources-2' })
    mcp.server.setRequestHandler('resources/templates/list', async () => ({
      resourceTemplates: [{ uriTemplate: 'fixture://record/{id}', name: 'Record' }],
    }))
    mcp.server.setRequestHandler('resources/read', async request => {
      receipts.push(request.params.uri)
      return { contents: [{ uri: request.params.uri, mimeType: 'text/plain', text: 'fixture data 42' }] }
    })
    return mcp
  })
  const routes = []
  const http = createServer((req, res) => {
    const route = routes.find(route => req.url.split('?')[0].startsWith(route.path))
    if (route) void route.handler(req, res)
    else void toNodeHandler(upstream)(req, res)
  })
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve))
  const url = `http://127.0.0.1:${http.address().port}`
  const groups = [
    { id: 'mixed', members: [member({ names: ['lookup'], resourceUris: ['fixture://selected'], resourceTemplates: ['fixture://record/{id}'] })] },
    { id: 'data', members: [member({ resourceUris: ['fixture://selected'] })] },
    { id: 'resilient', members: [member({ names: ['lookup'] }), member({ serverId: 'unavailable', names: ['missing'] })] },
  ]
  apply({ effect: fn => fn(), provide() {}, webServer: { register: route => routes.push(route) },
    connection: { requestRejection: () => undefined }, on: () => {} },
    configOf([{ ...server, url: url + '/upstream' },
      { ...server, id: 'unavailable', url: 'http://127.0.0.1:1/mcp' }], groups))
  const connect = async (id, version = 'v2') => {
    const client = new Client({ name: 'test', version: '1' })
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(url + '/mcp/groups/' + id + (version ? '/' + version : '')),
        { requestInit: { headers: { authorization: 'Bearer ' + token } } }))
      return client
    } catch (error) { await client.close(); throw error }
  }
  const clients = []
  const { Context } = require('@deepseek-ai/cordis')
  const ctx = new Context()
  try {
    assert.equal((await fetch(url + '/mcp/groups/mixed')).status, 401)
    const discovered = await fetch(url + '/api/mcp-manager', { method: 'POST',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify({ serverId: 'fixture', action: 'test' }) }).then(r => r.json())
    assert.equal(discovered.tools.length, 2)
    assert.equal(discovered.resources.resources.length, 2)
    assert.equal(discovered.resourceTemplates.resourceTemplates.length, 1)
    const client = await connect('mixed'); clients.push(client)
    const staticUri = 'mcp-group:/mixed/fixture/r/' + Buffer.from('fixture://selected').toString('base64url')
    const templateUri = 'mcp-group:/mixed/fixture/t/' + Buffer.from('fixture://record/{id}').toString('base64url') + '{?id}'
    const catalog = await client.listTools()
    assert.deepEqual(catalog.tools.map(t => t.name), ['lookup', 'Selected', 'Record'])
    assert.deepEqual(catalog.tools[0]._meta['io.deepseek.dsh/mcp-group-tool'], {
      serverId: 'fixture', kind: 'tool', sourceName: 'lookup',
    })
    assert.deepEqual((await client.listResources()).resources.map(r => r.uri), [staticUri])
    assert.equal((await client.listResourceTemplates()).resourceTemplates[0].uriTemplate, templateUri)
    assert.equal((await client.callTool({ name: 'lookup', arguments: {} })).content[0].text, 'lookup receipt')
    assert.equal((await client.readResource({ uri: staticUri })).contents[0].text, 'fixture data 42')
    assert.equal((await client.readResource({ uri: templateUri.replace('{?id}', '?id=42') })).contents[0].text, 'fixture data 42')
    await assert.rejects(client.readResource({ uri: 'fixture://private' }), /不属于/)
    await assert.rejects(client.callTool({ name: 'fixture__hidden', arguments: {} }), /不属于/)
    const data = await connect('data'); clients.push(data)
    assert.deepEqual((await data.listTools()).tools.map(tool => tool.name), ['Selected'])
    const dataUri = 'mcp-group:/data/fixture/r/' + Buffer.from('fixture://selected').toString('base64url')
    assert.equal((await data.readResource({ uri: dataUri })).contents.length, 1)
    await assert.rejects(data.readResource({ uri: staticUri }), /不属于/)

    const legacy = await connect('mixed', ''); clients.push(legacy)
    assert.deepEqual((await legacy.listTools()).tools.map(tool => tool.name), ['mcp__fixture__lookup'])
    assert.deepEqual((await legacy.listResources()).resources, [])

    const broken = await connect('resilient'); clients.push(broken)
    const partial = await broken.listTools()
    assert.deepEqual(partial.tools.map(tool => tool.name), ['lookup'])
    assert.ok(partial._meta['io.deepseek.dsh/mcp-group-discovery'].unavailable.includes('unavailable'))
    await assert.rejects(broken.callTool({ name: 'missing', arguments: {} }))
    const resilient = await connect('resilient', ''); clients.push(resilient)
    await assert.rejects(resilient.listTools(), /MCP HTTP 请求失败/)
    await assert.rejects(resilient.callTool({ name: 'mcp__unavailable__missing', arguments: {} }))
    assert.deepEqual(receipts, ['lookup', 'fixture://selected', 'fixture://record/42', 'fixture://selected'])

    // 通过锁定 DSH 的模型工具执行器读取同一个真实分组，而非只验证协议客户端。
    await ctx.plugin(require('@deepseek-ai/dsh-system-prompt').default)
    await ctx.plugin(require('@deepseek-ai/dsh-tools').default)
    await ctx.plugin(require('@deepseek-ai/dsh-tool-executor-native'))
    await ctx.plugin(require('@deepseek-ai/dsh-mcp-resources').default)
    await ctx.plugin(require('@deepseek-ai/dsh-mcp-client'), {
      transport: 'streamable-http', serverName: 'mixed', url: url + '/mcp/groups/mixed/v2',
      headers: { authorization: 'Bearer ' + token }, toolCallTimeoutMs: 5000, failOnStartupError: true,
      reconnect: { enabled: false },
    })
    const agent = { session: { header: { delegationDepth: 0 } } }
    const { createSecurityOperationsGuard } = await import('../dsh/managed/security-operations-guard.mjs')
    const guard = createSecurityOperationsGuard()
    ctx.tools.guard(exec => guard.decide(exec))
    const call = async (name, args) => (await ctx.tools.execute({
      calls: [{ id: 'resource-fixture', name, arguments: JSON.stringify(args) }], agent,
      signal: new AbortController().signal })).results[0].result
    const listed = await call('list_mcp_resources', { server: 'mixed' })
    assert.equal(listed.isError, false, JSON.stringify(listed))
    assert.equal(listed.value.resources[0].uri, staticUri)
    const templates = await call('list_mcp_resource_templates', { server: 'mixed' })
    assert.equal(templates.isError, false, JSON.stringify(templates))
    assert.equal(templates.value.resourceTemplates[0].uriTemplate, templateUri)
    const read = await call('read_mcp_resource', { server: 'mixed', uri: templateUri.replace('{?id}', '?id=42') })
    assert.equal(read.isError, false, JSON.stringify(read))
    assert.equal(read.value.contents[0].text, 'fixture data 42')
    assert.equal((await call('read_mcp_resource', { server: 'mixed', uri: 'fixture://private' })).isError, true)
    assert.equal((await call('read_mcp_resource', { server: 'missing', uri: 'fixture://selected' })).isError, true)
    assert.equal(receipts.at(-1), 'fixture://record/42')
  } finally {
    await ctx.fiber.dispose()
    await Promise.all(clients.map(client => client.close()))
    await upstream.close()
    await new Promise(resolve => http.close(resolve))
  }
})
