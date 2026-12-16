// 真正的分组、连接和 DSH 工具执行；仅本地知识服务数据为合成夹具，不调用模型或 SOC。
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { createSecurityOperationsGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'
import { platform, platformIntegration, platformRequire } from '../../../tools/platform-mcp-fixture.mjs'

const groupId = 'knowledgebase'
const groupPath = '/hep/mcp/groups/knowledgebase/v2'
const contract = {
  list_knowledge_bases: {},
  search_knowledge: { query: 'string', knowledge_base_ids: 'array' },
  read_document: { knowledge_id: 'string' },
  list_documents: { knowledge_base_id: 'string' },
  wiki_search: { query: 'string', knowledge_base_ids: 'array' },
  wiki_read_page: { slug: 'string', knowledge_base_id: 'string' },
  wiki_index: { knowledge_base_id: 'string' },
}
const names = Object.keys(contract)

function knowledgeConnection() {
  const yaml = platformRequire('js-yaml')
  const seed = yaml.load(readFileSync(new URL('../dsh-home/profiles/web/cordis.patch.yml', import.meta.url), 'utf8'))
  const manager = seed.flatMap(row => row.insert ?? []).find(row => row.id === 'mcp-session-manager')
  const matching = manager.config.servers.filter(server => server.id === groupId)
  assert.equal(matching.length, 1)
  return matching[0]
}

test('知识库连接使用一个受管 v2 分组，只声明七个读工具且不携带凭据', platformIntegration, () => {
  const connection = knowledgeConnection()
  assert.equal(connection.enabled, true)
  assert.equal(connection.serverName, groupId)
  assert.equal(new URL(connection.url).pathname, groupPath)
  assert.deepEqual(connection.headers, [])
  assert.deepEqual(connection.tools, { mode: 'selected', names })
  assert.equal(Object.hasOwn(connection, 'apiKey'), false)
})

test('同一 DSH 会话在工具目录不变时读到新增领域，能回查正文和同库 Wiki；拒绝后不返回资料', platformIntegration, async t => {
  const { McpServer, createMcpHandler } = platformRequire('@modelcontextprotocol/server')
  const { toNodeHandler } = platformRequire('@modelcontextprotocol/node')
  const programRoot = process.env.HARNESS_PROGRAM_ROOT
  const { runtimeRequire } = await import(pathToFileURL(join(programRoot, 'runtime/adapters/dsh-web/src/resolve-runtime.ts')).href)
  const client = '@deepseek-ai/dsh-mcp-client'
  const manifest = '/opt/dsh/apps/cli/package.json'
  // 管理器和测试会话共用原生 MCP 客户端的作用域注册表。
  const native = createRequire(runtimeRequire(client, existsSync(manifest) ? manifest : undefined).resolve(client))
  const [{ Context }, { SystemPrompt }, { ToolRuntime }, { apply: applyNativeExecutor }, { createScope }] = await Promise.all([
    '@deepseek-ai/cordis', '@deepseek-ai/dsh-system-prompt', '@deepseek-ai/dsh-tools',
    '@deepseek-ai/dsh-tool-registry-native', '@deepseek-ai/dsh-scope',
  ].map(name => import(pathToFileURL(native.resolve(name)).href)))
  const ctx = new Context()
  const token = randomBytes(32).toString('hex')
  const routes = [], receipts = []
  const general = { id: 'general', name: '安全通识', type: 'document', capabilities: ['semantic', 'keyword'] }
  const added = { id: 'recovery', name: '恢复演练', description: '备份恢复、演练证据和验收条件', type: 'document', capabilities: ['semantic', 'keyword', 'wiki'] }
  const doc = { knowledge_base_id: added.id, knowledge_id: 'dr-handbook', title: '备份恢复演练验收（夹具）', version: 'v3' }
  const chunk = { chunk_id: 'evidence-42', heading: '4.2 验收证据', content: '恢复清单必须包含校验摘要与复核人；缺任一项不通过。' }
  const slug = 'concept/recovery-evidence'
  let published = false, authorized = true, unavailable = false, scope
  const json = value => ({ content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value })
  const denied = () => ({ isError: true, content: [{ type: 'text', text: '知识资料不可访问' }] })
  const upstream = createMcpHandler(() => {
    const mcp = new McpServer({ name: 'knowledge-fixture', version: '1.0.0' }, { capabilities: { tools: {} } })
    mcp.server.setRequestHandler('tools/list', async () => ({ tools: [...names, 'ask'].map(name => ({
      name, inputSchema: { type: 'object', properties: Object.fromEntries(Object.entries(contract[name] ?? {}).map(([key, type]) =>
        [key, { type, ...(type === 'array' ? { items: { type: 'string' } } : {}) }])), required: Object.keys(contract[name] ?? {}) },
    })) }))
    mcp.server.setRequestHandler('tools/call', async ({ params: { name, arguments: args = {} } }) => {
      receipts.push({ name, args })
      const visible = published && authorized
      if (name === 'list_knowledge_bases') {
        const knowledge_bases = visible ? [general, added] : [general]
        return json({ knowledge_bases, total: knowledge_bases.length })
      }
      // 夹具按实际文档归属判断授权，而不是把知道 ID 当作许可。
      if (name === 'read_document') return visible && args.knowledge_id === doc.knowledge_id
        ? json({ ...doc, chunks: [chunk] }) : denied()
      const ids = args.knowledge_base_ids ?? [args.knowledge_base_id]
      if (!visible || ids.length !== 1 || ids[0] !== added.id) return denied()
      if (name === 'search_knowledge') return json({ results: args.query === '没有证据的主题' ? [] : [{ ...doc, ...chunk }] })
      if (name === 'list_documents') return json({ documents: [doc] })
      if (name === 'wiki_search' || name === 'wiki_index') return json({ pages: [{ slug, knowledge_base_id: added.id }] })
      if (name === 'wiki_read_page' && args.slug === slug) return json({ slug, knowledge_base_id: added.id, source: doc })
      return denied()
    })
    return mcp
  })
  const http = createServer((req, res) => {
    const path = new URL(req.url, 'http://localhost').pathname
    if (path === '/upstream') {
      if (unavailable) return res.writeHead(503).end('fixture unavailable')
      return void toNodeHandler(upstream)(req, res)
    }
    if (!path.startsWith('/hep/')) return res.writeHead(404).end()
    // 与平台 Web 路由一致：按公开站点前缀进入，再交给分组的内部路由。
    req.url = req.url.slice('/hep'.length)
    const internalPath = path.slice('/hep'.length)
    const route = routes.find(item => item.kind === 'exact' ? item.path === internalPath : internalPath.startsWith(item.path))
    if (route) return void route.handler(req, res)
    res.writeHead(404).end()
  })
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    await scope?.dispose()
    await ctx.fiber.dispose()
    await upstream.close()
    http.closeAllConnections()
    await new Promise(resolve => http.close(resolve))
  })
  const origin = `http://127.0.0.1:${http.address().port}`
  const settings = (servers, groups) => ({ servers: { get: () => servers }, groups: { get: () => groups }, sharedToken: { get: () => token } })
  const connection = knowledgeConnection()
  const upstreamServer = { id: 'ai-knowledge', enabled: true, url: `${origin}/upstream`, tools: { mode: 'all', names: [] } }
  platform.apply({ effect: fn => fn(), provide() {}, on() {}, connection: { requestRejection: () => undefined },
    webServer: { register: route => routes.push(route), publicPath: path => '/hep' + path } },
  settings([upstreamServer], [{ id: groupId, members: [{ serverId: upstreamServer.id, names: connection.tools.names }] }]))

  await ctx.plugin({ name: 'knowledge-test-web-services', apply(inner) {
    inner.provide('webServer', { register: () => () => {}, publicPath: path => path })
    inner.provide('connection', { requestRejection: () => undefined })
    new SystemPrompt(inner, {})
    new ToolRuntime(inner)
    applyNativeExecutor(inner)
  } })
  await ctx.plugin({ name: 'knowledge-test-mcp', inject: ['webServer', 'connection', 'tools'], apply(inner) {
    platform.applyClient(inner, settings([{ ...connection, url: `${origin}${groupPath}`,
      headers: [{ name: 'Authorization', value: `Bearer ${token}` }] }], []))
  } })
  const guard = createSecurityOperationsGuard({ registeredMcp: exec => Boolean(ctx.tools.get(exec.name, exec.agent)) })
  ctx.tools.guard(exec => guard.decide(exec))
  const agent = { id: 'knowledge-session', session: { id: 'knowledge-session', header: { delegationDepth: 0 } } }
  await ctx.plugin({ name: 'knowledge-test-session', inject: ['tools', 'systemPrompt'], apply(inner) {
    scope = createScope(inner, agent, { parent: {} })
    agent.ctx = scope.ctx
  } })
  await ctx.serial('agent/created', { agent })
  const publicName = name => `mcp__${groupId}__${name}`
  for (let i = 0; i < 300 && !ctx.tools.get(publicName('wiki_index'), agent); i++) await delay(10)
  const catalog = () => ctx.tools.getAll(agent).map(tool => tool.name).filter(name => name.startsWith(`mcp__${groupId}__`)).sort()
  const initialCatalog = catalog()
  assert.deepEqual(initialCatalog, names.map(publicName).sort())
  assert.equal(ctx.tools.get(publicName('ask'), agent), undefined)
  async function call(name, args = {}, caller = agent) {
    return (await ctx.tools.execute({ calls: [{ id: `knowledge-${receipts.length}`, name: publicName(name), arguments: JSON.stringify(args) }],
      agent: caller, signal: AbortSignal.timeout(3000) })).results[0].result
  }
  const ok = result => {
    assert.equal(result.isError, false, JSON.stringify(result))
    return result.value.structuredContent
  }
  const forbidden = await call('list_knowledge_bases', {}, { ...agent, session: { ...agent.session, header: { delegationDepth: 1 } } })
  assert.equal(forbidden.isError, true)
  assert.deepEqual(receipts, [], '子角色拒绝发生在访问上游之前')
  assert.deepEqual(ok(await call('list_knowledge_bases')).knowledge_bases.map(x => x.id), [general.id])
  published = true
  const directory = ok(await call('list_knowledge_bases'))
  assert.deepEqual(directory.knowledge_bases, [general, added])
  assert.deepEqual(catalog(), initialCatalog, '新库不是新 MCP 工具，不重建会话')
  const id = directory.knowledge_bases[1].id
  const search = await call('search_knowledge', { query: '备份恢复演练要留什么证据', knowledge_base_ids: [id] })
  const found = ok(search).results[0]
  assert.equal(found.knowledge_base_id, id)
  assert.equal(found.chunk_id, chunk.chunk_id)
  const document = await call('read_document', { knowledge_id: found.knowledge_id, query: '校验摘要' })
  assert.deepEqual(ok(document).chunks, [chunk])
  const visibleText = document.content.map(block => block.text ?? '').join('\n')
  for (const item of [doc.title, doc.version, chunk.heading, chunk.chunk_id, chunk.content]) assert.ok(visibleText.includes(item), item)
  assert.deepEqual(ok(await call('list_documents', { knowledge_base_id: id, keyword: '备份恢复' })).documents, [doc])
  const page = ok(await call('wiki_search', { query: '验收证据', knowledge_base_ids: [id], regex: false })).pages[0]
  assert.deepEqual(ok(await call('wiki_index', { knowledge_base_id: id })).pages, [page])
  assert.deepEqual(ok(await call('wiki_read_page', { knowledge_base_id: id, slug: page.slug })).source, doc)
  assert.deepEqual(ok(await call('search_knowledge', { query: '没有证据的主题', knowledge_base_ids: [id] })).results, [])
  authorized = false
  assert.deepEqual(ok(await call('list_knowledge_bases')).knowledge_bases, [general])
  for (const [name, args] of [
    ['search_knowledge', { query: '验收证据', knowledge_base_ids: [id] }],
    ['read_document', { knowledge_id: found.knowledge_id }],
    ['wiki_read_page', { knowledge_base_id: id, slug: page.slug }],
  ]) assert.equal((await call(name, args)).isError, true)
  unavailable = true
  const outage = await call('list_knowledge_bases')
  assert.equal(outage.isError, true, '服务不可用不能成为空目录或上轮结果')
  assert.ok(receipts.every(row => names.includes(row.name)))
})
