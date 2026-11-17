import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import { loadOpenApi, callOpenApiTool } from '../dsh/managed/mcp-manager/openapi.mjs'

// 内部字段使用五图及用户最新确认的Map格式；目标IP和ID仅为本地测试数据。
const command = { type: 'object', required: ['commandId', 'hostIds', 'params'], properties: {
  commandId: { type: 'string' }, delay: { type: 'integer' }, hostIds: { type: 'array', items: { type: 'string' } },
  hostIp: { type: 'string' }, params: { type: 'object', properties: {}, additionalProperties: {} },
} }
const policy = { type: 'object', required: ['hostId', 'devicePolicy', 'loginPolicy', 'fwPolicy'], properties: {
  devicePolicy: { type: 'object', properties: {}, additionalProperties: {} }, fwPolicy: { type: 'array', items: { type: 'object', properties: {}, additionalProperties: {} } },
  hostId: { type: 'string' }, hostIp: { type: 'string' }, loginPolicy: { type: 'object', properties: {}, additionalProperties: {} },
} }

async function upstream(t, version, options = {}) {
  const calls = []
  let spec
  const server = createServer(async (req, res) => {
    if (req.url === '/v2/api-docs') return res.setHeader('content-type', 'application/json').end(JSON.stringify(spec))
    let text = ''
    for await (const chunk of req) text += chunk
    calls.push({ method: req.method, path: req.url, body: JSON.parse(text), headers: req.headers })
    res.writeHead(options.status ?? 200, { 'content-type': 'application/json' }).end('{"accepted":true}')
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)) })
  const origin = `http://127.0.0.1:${server.address().port}`
  const operation = (name, ref) => ({ operationId: name, summary: name, ...(version === 2
    ? { parameters: [{ name: 'request', in: 'body', required: true, schema: { $ref: `#/definitions/${ref}` } }] }
    : { requestBody: { required: true, content: { 'application/json': { schema: { $ref: `#/components/schemas/${ref}` } } } } }) })
  spec = { ...(version === 2 ? { swagger: '2.0', basePath: '/service', consumes: ['application/json'],
    definitions: { '主机/指令': command, Policy: policy },
    security: [{ token: [] }], securityDefinitions: { token: { type: 'apiKey', in: 'header', name: 'X-Token' } },
  } : { openapi: '3.0.3', servers: [{ url: '/service' }], components: { schemas: { '主机/指令': command, Policy: policy } } }), paths: {
    '/ai/sendHmCmd': { post: operation('sendHmCmdUsingPOST', '主机~1指令') },
    '/ai/sendHmPolicy': { post: operation('sendHmPolicyUsingPOST', 'Policy') },
  } }
  if (options.unrelatedUploads) {
    spec.paths['/files/upload'] = { post: { operationId: 'upload', ...(version === 2
      ? { consumes: ['multipart/form-data'], parameters: [{ name: 'file', in: 'formData', type: 'file' }] }
      : { requestBody: { content: { 'multipart/form-data': { schema: { type: 'object' } } } } }) } }
    spec.paths['/files/xml'] = { post: { operationId: 'xml', ...(version === 2
      ? { consumes: ['application/xml'], parameters: [{ name: 'request', in: 'body', schema: { type: 'string' } }] }
      : { requestBody: { content: { 'application/xml': { schema: { type: 'string' } } } } }) } }
  }
  return { calls, spec, source: await loadOpenApi({ id: 'local-host-test', specUrl: `${origin}/v2/api-docs`, ...options.config }) }
}

for (const version of [2, 3]) test(`OpenAPI ${version}: 两个主机 POST 保留字段、Map和空控制分支`, async t => {
  const { source, calls } = await upstream(t, version, { unrelatedUploads: true })
  assert.deepEqual(source.tools.map(tool => tool.name), ['sendHmCmdUsingPOST', 'sendHmPolicyUsingPOST'])
  assert.equal(source.operations.has('upload'), false)
  assert.equal(source.operations.has('xml'), false)
  for (const [index, expected] of [command, policy].entries()) {
    const tool = source.tools[index]
    assert.deepEqual(tool.inputSchema.required, ['body'])
    assert.deepEqual(tool.inputSchema.properties.body, expected)
    assert.match(tool.description, /HTTP: POST \/ai\/sendHm(Cmd|Policy)/)
  }
  const cmd = { commandId: '12345678-1111-2222-3333-0123456789a3', delay: 0, hostIds: ['test-host'], hostIp: '192.0.2.1', params: {} }
  const pol = { devicePolicy: { usbstor: '3', bluetooth: '2' }, fwPolicy: [
    { rulename: '阻断vnc', fwcontrol: '1', ruleindex: '1', action: 'Deny', protocol: 'tcp', sourceip: '192.0.2.1', sourceport: '5900', targetip: 'any', targetport: '1-65535', reserved: '0' },
    { rulename: '放行出站DNS', fwcontrol: '1', ruleindex: '2', action: 'allow', protocol: 'udp', sourceip: '192.0.2.1', sourceport: '1-65535', targetip: '192.0.2.53', targetport: '53', reserved: '1' },
  ], hostId: 'test-host', hostIp: '192.0.2.1', loginPolicy: { osuserloginpriv: '1', fingerlogin: '1' } }
  assert.equal((await callOpenApiTool(source, 'sendHmCmdUsingPOST', { body: cmd })).isError, false)
  assert.equal((await callOpenApiTool(source, 'sendHmPolicyUsingPOST', { body: pol })).isError, false)
  assert.deepEqual(calls.map(({ method, path, body }) => ({ method, path, body })), [
    { method: 'POST', path: '/service/ai/sendHmCmd', body: cmd },
    { method: 'POST', path: '/service/ai/sendHmPolicy', body: pol },
  ])
  // 尾号10/11不符合标准UUID长度，仍须原样送达。
  for (const suffix of [10, 11]) {
    const body = { ...cmd, commandId: `12345678-1111-2222-3333-0123456789a${suffix}` }
    await callOpenApiTool(source, 'sendHmCmdUsingPOST', { body })
    assert.deepEqual(calls.at(-1).body, body)
  }
  for (const controls of [
    { devicePolicy: { usbstor: '3' }, loginPolicy: {}, fwPolicy: [] },
    { devicePolicy: {}, loginPolicy: { osuserloginpriv: '1' }, fwPolicy: [] },
    { devicePolicy: {}, loginPolicy: {}, fwPolicy: pol.fwPolicy },
  ]) {
    const body = { hostId: 'test-host', hostIp: '192.0.2.10', ...controls }
    assert.equal((await callOpenApiTool(source, 'sendHmPolicyUsingPOST', { body })).isError, false)
    assert.deepEqual(calls.at(-1).body, body, 'Map键值及另外两个空控制字段必须原样送达')
  }
})

test('Swagger 2 header 认证与失败写入不重放', async t => {
  const { source, calls } = await upstream(t, 2, { status: 401, config: { apiKey: 'local-test-token' } })
  assert.equal((await callOpenApiTool(source, 'sendHmCmdUsingPOST', { body: { commandId: 'test', hostIds: ['test'], params: {} } })).isError, true)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].headers['x-token'], 'local-test-token')
})

test('无需授权不发送遗留凭据，Swagger 定义支持平铺参数兼容', async t => {
  const { source, calls } = await upstream(t, 2, { config: { authType: 'none', apiKey: 'unused-test-secret' } })
  const cmd = { commandId: 'test', hostIds: ['test'], params: { n: 1 } }
  await callOpenApiTool(source, 'sendHmCmdUsingPOST', cmd)
  assert.deepEqual(calls[0].body, cmd)
  assert.equal(calls[0].headers['x-token'], undefined)
  assert.equal(calls[0].headers.authorization, undefined)
})
