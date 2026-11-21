// 用平台共享 MCP 管理入口发布实际分组，所有后端接口都由本地测试提供。
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtemp, rm, symlink } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'
import { runtimeRequire } from '../dsh/managed/mcp-manager/runtime.mjs'

const programRoot = process.env.HARNESS_PROGRAM_ROOT
test('平台 MCP 分组按 IP 定位 XX3AG 资产，以 sourceSoftwareId 执行主机命令和策略',
  { skip: !programRoot && '需设置 HARNESS_PROGRAM_ROOT 并安装平台依赖' }, async t => {
  const { Client, StreamableHTTPClientTransport } = runtimeRequire()('@modelcontextprotocol/client')
  const pluginRoot = join(programRoot, 'platform/plugin')
  const { build } = createRequire(join(pluginRoot, 'package.json'))('esbuild')
  const { managerSources } = await import(pathToFileURL(join(pluginRoot, 'build.mjs')))
  const directory = await mkdtemp(join(tmpdir(), 'host-mcp-groups-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  await symlink(join(pluginRoot, 'node_modules'), join(directory, 'node_modules'), 'dir')
  const managerFile = join(directory, 'manager.mjs')
  await build({ stdin: { contents: "export * from 'harness-mcp-manager-server'", resolveDir: pluginRoot, loader: 'ts' },
    outfile: managerFile, bundle: true, platform: 'node', format: 'esm', packages: 'external', plugins: [managerSources] })
  const { apply } = await import(pathToFileURL(managerFile))
  const routes = [], receipts = [], ip = '192.0.2.10'
  const assetId = 42, source = 'XX3AG', sourceSoftwareId = '00071', legacyHostId = 'legacy-host-id'
  const socNames = ['list_soc_asset', 'get_soc_asset_by_asset_id']
  const names = ['sendHmCmdUsingPOST', 'sendHmPolicyUsingPOST']
  const http = createServer(async (req, res) => {
    res.setHeader('content-type', 'application/json')
    const url = new URL(req.url, 'http://localhost')
    if (url.pathname === '/v2/api-docs') return res.end(JSON.stringify({ swagger: '2.0', paths:
      Object.fromEntries(['/ai/sendHmCmd', '/ai/sendHmPolicy'].map((path, index) => [path, { post: {
        operationId: names[index], parameters: [{ name: 'request', in: 'body', required: true, schema: { type: 'object' } }],
      } }])) }))
    if (url.pathname === '/soc/openapi.json') return res.end(JSON.stringify({ openapi: '3.0.3', paths: {
      '/soc/asset/list': { get: { operationId: 'list_soc_asset', parameters: ['ip', 'pageNum', 'pageSize'].map(name =>
        ({ name, in: 'query', schema: { type: name === 'ip' ? 'string' : 'integer' } })) } },
      '/soc/asset/{assetId}': { get: { operationId: 'get_soc_asset_by_asset_id', parameters: [
        { name: 'assetId', in: 'path', required: true, schema: { type: 'integer' } },
      ] } },
    } }))
    if (url.pathname === '/soc/asset/list') {
      assert.equal(url.searchParams.get('ip'), ip)
      receipts.push({ method: req.method, path: url.pathname })
      return res.end(JSON.stringify({ code: 200, total: 1, rows: [{ assetId, ip, source }] }))
    }
    if (url.pathname === `/soc/asset/${assetId}`) {
      receipts.push({ method: req.method, path: url.pathname })
      return res.end(JSON.stringify({ code: 200, data: { assetId, ip, source, sourceSoftwareId, sourceDeviceId: 'different-device-id', HostId: legacyHostId } }))
    }
    const route = routes.find(route => route.kind === 'exact' ? url.pathname === route.path : url.pathname.startsWith(route.path))
    if (route) return route.handler(req, res)
    assert.ok(['/ai/sendHmCmd', '/ai/sendHmPolicy'].includes(url.pathname), '不能调用主机查ID或模板读取接口')
    let text = ''; for await (const chunk of req) text += chunk
    receipts.push({ method: req.method, path: url.pathname, body: JSON.parse(text) })
    res.end('{"code":200,"accepted":true}')
  })
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve))
  t.after(() => { http.closeAllConnections(); return new Promise(resolve => http.close(resolve)) })
  const origin = `http://127.0.0.1:${http.address().port}`, token = 'a'.repeat(64)
  const servers = [
    { id: 'soc', enabled: true, specUrl: origin + '/soc/openapi.json', tools: { mode: 'all', names: [] } },
    { id: 'host', enabled: true, specUrl: origin + '/v2/api-docs', tools: { mode: 'selected', names } },
  ]
  const groups = [
    { id: 'soc-readonly', members: [{ serverId: 'soc', names: ['list_soc_asset'], resourceTemplates: [origin + '/soc/asset/{assetId}'] }] },
    { id: 'host-management', members: [{ serverId: 'host', names }] },
  ]
  const ctx = { effect: fn => fn(), provide(name, value) { this[name] = value },
    webServer: { register(route) { routes.push(route); return () => {} }, publicPath: path => path },
    connection: { requestRejection: () => undefined }, on() {} }
  apply(ctx, { servers: { get: () => servers }, groups: { get: () => groups }, sharedToken: { get: () => token } })
  const connect = async group => {
    const client = new Client({ name: 'host-flow-test', version: '1' })
    t.after(() => client.close())
    await client.connect(new StreamableHTTPClientTransport(new URL(`/mcp/groups/${group}/v2`, origin),
      { requestInit: { headers: { authorization: 'Bearer ' + token } } }))
    return client
  }
  const [soc, host] = await Promise.all(groups.map(group => connect(group.id)))
  assert.deepEqual((await soc.listTools()).tools.map(tool => tool.name).sort(), socNames.sort())
  assert.deepEqual((await host.listTools()).tools.map(tool => tool.name).sort(), [...names].sort())
  const assets = await soc.callTool({ name: 'list_soc_asset', arguments: { ip, pageNum: 1, pageSize: 200 } })
  assert.notEqual(assets.isError, true)
  const data = JSON.parse(assets.content.find(item => item.type === 'text').text)
  assert.equal(data.total, data.rows.length)
  const matched = data.rows.filter(row => row.ip === ip)
  assert.equal(matched.length, 1)
  const detailResult = await soc.callTool({
    name: 'get_soc_asset_by_asset_id', arguments: { assetId: matched[0].assetId },
  })
  assert.notEqual(detailResult.isError, true)
  const detail = JSON.parse(detailResult.content.find(item => item.type === 'text').text).data
  assert.equal(detail.source, 'XX3AG')
  assert.equal(detail.source, matched[0].source)
  const hostId = String(detail.sourceSoftwareId)
  const command = { commandId: '12345678-1111-2222-3333-0123456789a7', hostIds: [hostId], hostIp: ip, params: {} }
  const policy = { hostId, hostIp: ip, devicePolicy: { usbstor: '3' }, loginPolicy: {}, fwPolicy: [] }
  assert.deepEqual(receipts, [
    { method: 'GET', path: '/soc/asset/list' },
    { method: 'GET', path: `/soc/asset/${assetId}` },
  ], '资产查询和准备请求只产生只读调用')
  for (const [index, body] of [command, policy].entries()) {
    assert.notEqual((await host.callTool({ name: names[index], arguments: { body } })).isError, true)
    assert.deepEqual(receipts.at(-1), { method: 'POST', path: ['/ai/sendHmCmd', '/ai/sendHmPolicy'][index], body })
  }
  assert.equal(receipts.length, 4)
  assert.deepEqual(receipts[2].body.hostIds, [sourceSoftwareId])
  assert.equal(receipts[3].body.hostId, sourceSoftwareId)
})
