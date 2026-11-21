// 锁定镜像中运行，STANDALONE_ROOT指向待验收安装包；仅连接本地受控上游。
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'
import { runtimeRequire } from '../dsh/managed/mcp-manager/runtime.mjs'

test('实际安装入口：SOC按IP查XX3AG详情，两个主机POST携带sourceSoftwareId，准备期间不下发',
  { skip: !process.env.STANDALONE_ROOT }, async t => {
  const { Client, StreamableHTTPClientTransport } = runtimeRequire()('@modelcontextprotocol/client')
  const root = process.env.STANDALONE_ROOT
  const { apply } = await import(pathToFileURL(join(root, 'runtime/standalone-plugin.js')))
  const home = await mkdtemp(join(tmpdir(), 'host-standalone-'))
  t.after(() => rm(home, { recursive: true, force: true }))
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
    const route = routes.find(route => url.pathname.startsWith(route.path))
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
    { id: 'soc', enabled: true, specUrl: origin + '/soc/openapi.json', authType: 'none', tools: { mode: 'all', names: [] } },
    { id: 'host', enabled: true, specUrl: origin + '/v2/api-docs', authType: 'none', tools: { mode: 'selected', names } },
  ]
  const groups = [{ id: 'host-flow', members: [
    { serverId: 'soc', names: ['list_soc_asset'], resourceTemplates: [origin + '/soc/asset/{assetId}'] },
    { serverId: 'host', names },
  ] }]
  await mkdir(join(home, 'standalone'))
  await writeFile(join(home, 'standalone/config.json'), JSON.stringify({ agentId: 'security-operations-expert',
    presetId: 'security-operations-expert', experimentId: 'host-local-test', profilePatch: 'web-profile.seed.patch.yml',
    mcp: { servers, groups, sharedToken: token, mountServerIds: ['host-flow'] },
  }))
  const ctx = { effect: fn => fn(), provide(name, value) { this[name] = value },
    webServer: { register: route => routes.push(route), getOrigin: () => origin },
    workspaceRegistry: { async create() {} }, connection: { requestRejection: () => undefined }, on() {} }
  await apply(ctx, { home, root })
  const client = new Client({ name: 'host-installed-flow-test', version: '1' })
  t.after(() => client.close())
  await client.connect(new StreamableHTTPClientTransport(new URL(origin + '/mcp/groups/host-flow/v2'),
    { requestInit: { headers: { authorization: 'Bearer ' + token } } }))
  assert.deepEqual((await client.listTools()).tools.map(tool => tool.name).sort(), [...socNames, ...names].sort())
  const assets = await client.callTool({ name: 'list_soc_asset', arguments: { ip, pageNum: 1, pageSize: 200 } })
  assert.notEqual(assets.isError, true)
  const data = JSON.parse(assets.content.find(item => item.type === 'text').text)
  assert.equal(data.total, data.rows.length)
  const matched = data.rows.filter(row => row.ip === ip)
  assert.equal(matched.length, 1)
  const detailResult = await client.callTool({
    name: 'get_soc_asset_by_asset_id', arguments: { assetId: matched[0].assetId },
  })
  assert.notEqual(detailResult.isError, true)
  const detail = JSON.parse(detailResult.content.find(item => item.type === 'text').text).data
  assert.equal(detail.source, 'XX3AG')
  assert.equal(detail.source, matched[0].source)
  const hostId = String(detail.sourceSoftwareId)
  const command = { commandId: '12345678-1111-2222-3333-0123456789a3', hostIds: [hostId], hostIp: ip, params: {} }
  const policy = { hostId, hostIp: ip, devicePolicy: { usbstor: '3' }, loginPolicy: {}, fwPolicy: [] }
  assert.deepEqual(receipts, [
    { method: 'GET', path: '/soc/asset/list' },
    { method: 'GET', path: `/soc/asset/${assetId}` },
  ], '资产查询和准备请求只产生只读调用')
  for (const [index, body] of [command, policy].entries()) {
    assert.notEqual((await client.callTool({ name: names[index], arguments: { body } })).isError, true)
    assert.deepEqual(receipts.at(-1), { method: 'POST', path: ['/ai/sendHmCmd', '/ai/sendHmPolicy'][index], body })
  }
  assert.equal(receipts.length, 4)
  assert.deepEqual(receipts[2].body.hostIds, [sourceSoftwareId])
  assert.equal(receipts[3].body.hostId, sourceSoftwareId)
  const bootstrap = await readFile(join(root, 'runtime/standalone-bootstrap.js'), 'utf8')
  assert.match(bootstrap, /standalone-client\.mjs/, '重启后仍装载当前MCP配置界面')
  assert.match(await readFile(join(root, 'state/home/standalone/runtime.patch.yml'), 'utf8'), /standalone-client\.mjs/)
})
