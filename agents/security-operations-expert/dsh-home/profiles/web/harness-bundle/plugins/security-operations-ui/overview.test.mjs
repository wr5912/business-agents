import assert from 'node:assert/strict'
import { apply, inject } from './index.js'
import { test } from 'node:test'

function createOverviewFixture(t) {
  const records = new Map()
  const activities = new Map()
  const notificationEvents = new Map()
  const notificationReads = new Map()
  const incidentActivity = new Map()
  const handlers = new Map()
  const routes = new Map()
  let dispose
  const sessions = [
    { sessionId: 'parent-1', running: true, blank: false, updatedAt: 10 },
    { sessionId: 'child-1', parentSessionId: 'parent-1', running: false, blank: false, updatedAt: 9 },
    { sessionId: 'child-2', parentSessionId: 'parent-1', running: false, blank: false, updatedAt: 8 },
  ]
  const ctx = {
    logger: { error() {} },
    effect: async callback => { dispose = await callback() },
    on: (name, handler) => { handlers.set(name, handler); return () => handlers.delete(name) },
    storageDomain: { open: async spec => {
      assert(['security_operations_overview', 'security_operations_notifications', 'security_operations_notification_activity'].includes(spec.name))
      const notification = spec.name === 'security_operations_notifications'
      const table = name => spec.name === 'security_operations_notification_activity' ? incidentActivity
        : notification ? name === 'events' ? notificationEvents : notificationReads : name === 'calls' ? records : activities
      return { table: name => ({
        get: key => table(name).get(key),
        put: async (key, value) => {
          const target = table(name)
          target.set(key, spec.tables[name].valueSchema.parse(value))
        },
        delete: async key => { table(name).delete(key) },
        entries: () => table(name).entries(),
      }), close: async () => {} }
    } },
    webServer: { register: options => {
      routes.set(options.path, options.handler)
      return () => routes.delete(options.path)
    } },
    sessionController: { list: async () => {
      return { items: sessions }
    } },
  }

  const invoke = (path, method = 'GET', body = '') => new Promise(resolve => {
    const handler = routes.get(path)
    let status = 200
    let output = ''
    const req = { method, on(name, callback) { if (name === 'data' && body) callback(Buffer.from(body)); if (name === 'end') queueMicrotask(callback) } }
    const res = { writeHead(code) { status = code }, end(value = '') { output += String(value); resolve({ status, body: output ? JSON.parse(output) : undefined }) } }
    handler(req, res)
  })
  const read = async () => {
    const response = await invoke('/api/security-operations/overview')
    assert.equal(response.status, 200)
    return response.body
  }
  const readNotifications = async () => {
    const response = await invoke('/api/security-operations/notifications')
    assert.equal(response.status, 200)
    return response.body
  }

  function start(anonymousUserName = 'admin', dependencies) {
    return apply(ctx, { anonymousUserName, nats: { url: 'not-a-nats-url' } }, dependencies)
  }

  async function close() {
    const cleanup = dispose
    dispose = undefined
    await cleanup?.()
  }

  t.after(close)
  return { records, activities, notificationEvents, notificationReads, incidentActivity, handlers,
    ctx, start, close, invoke, read, readNotifications }
}

test('通知存储打开失败时关闭此前已打开的概览存储', async t => {
  const { ctx, start, handlers } = createOverviewFixture(t)
  const open = ctx.storageDomain.open
  const closed = []
  ctx.storageDomain.open = async spec => {
    if (spec.name === 'security_operations_notifications') throw new Error('通知存储未就绪')
    const domain = await open(spec)
    return { ...domain, close: async () => { closed.push(spec.name); await domain.close() } }
  }
  await assert.rejects(start(), /通知存储未就绪/u)
  assert.deepEqual(closed, ['security_operations_overview'])
  assert.equal(handlers.size, 0)
})

test('后续路由注册失败时注销已注册路由和原生事件监听', async t => {
  const { ctx, start, handlers } = createOverviewFixture(t)
  const register = ctx.webServer.register
  const registeredPaths = new Set()
  ctx.webServer.register = options => {
    if (options.path.endsWith('/overview')) throw new Error('概览路由注册失败')
    const unregister = register(options)
    registeredPaths.add(options.path)
    return () => { unregister(); registeredPaths.delete(options.path) }
  }
  await assert.rejects(start(), /概览路由注册失败/u)
  assert.equal(registeredPaths.size, 0)
  assert.equal(handlers.size, 0)
})

test('概览按会话汇总活动并处理失败和注销', async (t) => {
  assert(inject.includes('mcpSessionManager'), '原生服务依赖必须声明，避免启动后查询不可用')
  const { records, activities, handlers, ctx, start, close, invoke, read } = createOverviewFixture(t)
  await start()

  let overview = await read()
  assert.equal(overview.parent.active, 1)
  assert.equal(overview.parent.sessions, 1)
  assert.equal(overview.roles.length, 3)
  assert(overview.roles.every(role => role.state === 'idle'))
  assert.deepEqual([overview.parent.toolCalls, overview.parent.skillLoads], [0, 0])
  assert(overview.roles.every(role => role.toolCalls === 0 && role.skillLoads === 0))

  const exec = (name, callId, sessionId = 'parent-1') => ({ name, callId, agent: { session: { id: sessionId } } })
  activities.set('old', { sessionId: 'parent-1', at: Date.now() - 25 * 3_600_000, toolCalls: 1, skillLoads: 1 })
  await handlers.get('tools/execute')(exec('delegate_threat_analysis', 'call-1'), async () => {
    handlers.get('subagent/start')({ runId: 'run-1', id: 'child-1' })
    handlers.get('subagent/end')({ runId: 'run-1', stopReason: 'completed' })
  })
  handlers.get('tools/result')(exec('delegate_threat_analysis', 'call-1'), { isError: false })
  overview = await read()
  assert.equal(overview.roles[0].completed, 1)
  assert.equal(overview.roles[0].recent[0].childSessionId, 'child-1')
  assert.deepEqual([overview.parent.toolCalls, overview.parent.skillLoads], [1, 0])
  assert.equal(activities.has('old'), false)

  handlers.get('tools/result')(exec('skill', 'skill-1', 'child-1'), { isError: false })
  handlers.get('tools/result')(exec('skill', 'skill-2', 'child-1'), { isError: true })
  handlers.get('tools/result')(exec('read_file', 'read-1', 'child-1'), { isError: false })
  handlers.get('session/event')({ id: 'child-1' }, {
    type: 'user/message', seq: 12, time: Date.now(), data: { source: { kind: 'skill-invocation', name: 'incident-response' } },
  })
  handlers.get('session/event')({ id: 'child-1' }, {
    type: 'user/message', seq: 13, time: Date.now(), data: { source: { kind: 'user' } },
  })
  handlers.get('tools/result')(exec('skill', 'skill-main'), { isError: false })
  handlers.get('tools/result')({ name: 'unowned', callId: 'no-agent' }, { isError: false })
  overview = await read()
  assert.deepEqual([overview.parent.toolCalls, overview.parent.skillLoads], [2, 1])
  assert.deepEqual([overview.roles[0].toolCalls, overview.roles[0].skillLoads], [3, 2])
  assert(overview.roles.slice(1).every(role => role.toolCalls === 0 && role.skillLoads === 0))

  await handlers.get('tools/execute')(exec('delegate_fault_analysis', 'call-2'), async () => {
    handlers.get('subagent/start')({ runId: 'run-2', id: 'child-2' })
  })
  handlers.get('tools/result')(exec('delegate_fault_analysis', 'call-2'), { isError: false })
  overview = await read()
  assert.equal(overview.roles[1].unknown, 1)
  handlers.get('subagent/end')({ runId: 'run-2', stopReason: 'completed' })
  overview = await read()
  assert.equal(overview.roles[1].completed, 1)
  handlers.get('tools/result')(exec('read_file', 'read-2', 'child-2'), { isError: false })
  overview = await read()
  assert.deepEqual([overview.roles[0].toolCalls, overview.roles[1].toolCalls], [3, 1])

  await handlers.get('tools/execute')(exec('delegate_threat_analysis', 'call-3'), async () => {
    handlers.get('subagent/start')({ runId: 'run-3', id: 'child-1' })
  })
  handlers.get('tools/result')(exec('delegate_threat_analysis', 'call-3'), { isError: true })
  handlers.get('subagent/end')({ runId: 'run-3', stopReason: 'completed' })
  overview = await read()
  assert.equal(overview.roles[0].failed, 1)

  handlers.get('tools/result')(exec('delegate_response_planning', 'blocked'), { isError: true })
  overview = await read()
  assert.equal(overview.roles[2].noChild, 1)
  assert.equal(overview.roles[2].recent[0].childSessionId, undefined)
  assert.equal(JSON.stringify([...records.values()]).includes('prompt'), false)
  assert.equal(JSON.stringify([...activities.values()]).includes('incident-response'), false)

  ctx.sessionController.list = async () => { throw new Error('list unavailable') }
  assert.equal((await invoke('/api/security-operations/overview')).status, 503)
  await close()
  assert.equal(handlers.size, 0)
})

test('通知校验请求、合并事件并抵御延迟已读回执', async (t) => {
  const { notificationEvents, notificationReads, incidentActivity, start, invoke, readNotifications } = createOverviewFixture(t)
  await start()

  const notifications = await readNotifications()
  assert.deepEqual(notifications.items, [])
  assert.equal(notifications.unreadCount, 0)
  assert.equal((await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: 'missing' }))).status, 404)

  notificationEvents.set('incident-details', { eventKey: 'incident-details', topic: 'notify.ws.incident', type: 'INCIDENT',
    userNames: ['admin'], receivedAt: Date.now(), payload: { type: 'INCIDENT', incident_id: 'INC-DETAILS', status: 'NEW',
      incident_name: '异常登录', description: '同一账号在异地频繁登录。' } })
  const detailedIncident = (await readNotifications()).items[0]
  assert.equal(detailedIncident.incidentName, '异常登录')
  assert.equal(detailedIncident.incidentDescription, '同一账号在异地频繁登录。')
  assert.equal(detailedIncident.status, 'NEW')
  assert.equal(detailedIncident.eventKey, 'incident:INC-DETAILS')
  for (const body of ['{', '{}', '{"incidentIds":[]}', '{"incidentIds":["../other"]}',
    '{"incidentIds":["INC-DETAILS"],"refresh":"true"}']) {
    assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', body)).status, 400)
  }
  assert.equal((await invoke('/api/security-operations/incidents/state')).status, 405)
  assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', '{"incidentIds":["INC-HIDDEN"]}')).status, 404)
  assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', '{"incidentIds":["INC-DETAILS","INC-HIDDEN"]}')).status, 404)
  notificationEvents.clear()

  const message = (key, at, payload) => ({ eventKey: key, topic: 'notify.ws.incident', type: payload.type,
    userNames: ['admin'], receivedAt: at, payload })
  notificationEvents.set('a-new', message('a-new', 100, { type: 'INCIDENT', incident_id: 'INC-A', incident_name: '异常登录' }))
  notificationEvents.set('batch', message('batch', 200, { type: 'INCIDENT_ACTIVITY', incident_ids: ['INC-A', 'INC-B', 'INC-A'] }))
  let feed = await readNotifications()
  assert.equal(feed.items.length, 2)
  assert.equal(feed.unreadCount, 2)
  assert(feed.items.every(row => row.incidentIds.length === 1))
  assert.equal(feed.items.find(row => row.incidentId === 'INC-A').incidentName, '异常登录')
  await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: 'incident:INC-A', updatedAt: 200 }))
  feed = await readNotifications()
  assert.equal(feed.items.find(row => row.incidentId === 'INC-A').isRead, true)
  assert.equal(feed.items.find(row => row.incidentId === 'INC-B').isRead, false, '同批次的其他事件独立保留未读')
  notificationEvents.set('a-ready', message('a-ready', 300, { type: 'AI_INVESTIGATION_READY', incident_id: 'INC-A', conclusion: '攻击' }))
  feed = await readNotifications()
  assert.equal(feed.items.length, 2)
  assert.equal(feed.items[0].eventKey, 'incident:INC-A')
  assert.equal(feed.items[0].conclusion, '攻击')
  assert.equal(feed.items[0].isRead, false)
  await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: 'incident:INC-A', updatedAt: 200 }))
  assert.equal((await readNotifications()).items[0].isRead, false, '延迟的已读请求不能覆盖新版本')
  await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: 'incident:INC-A', updatedAt: 300 }))
  await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: 'incident:INC-A', updatedAt: 200 }))
  assert.equal((await readNotifications()).items[0].isRead, true, '延迟的旧已读请求也不能撤销已读的新版本')
  incidentActivity.set(JSON.stringify(['admin', 'INC-B']), { userKey: 'admin', incidentId: 'INC-B', signature: 'state-change', updatedAt: 400 })
  feed = await readNotifications()
  assert.equal(feed.items[0].eventKey, 'incident:INC-B', '没有新通知时，状态更新也使原卡片前移')
  assert.equal(feed.items[0].updatedAt, 400)
  assert.equal((await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: 'incident:INC-B', updatedAt: 'bad' }))).status, 400)
  notificationEvents.clear()
  notificationReads.clear()
  incidentActivity.clear()
})

test('通知按登录身份及免登录配置隔离接收人', async (t) => {
  const { notificationEvents, notificationReads, ctx, start, close, invoke, readNotifications } = createOverviewFixture(t)
  let identity = { id: 'analyst-a' }
  const runtime = { currentIdentity: () => identity, requiresAuthentication: () => true }
  ctx.get = name => name === 'businessRuntime' ? runtime : undefined
  await start()
  notificationEvents.set('private-a', { eventKey: 'private-a', topic: 'notify.ws.incident', type: 'INCIDENT',
    userNames: ['analyst-a'], receivedAt: Date.now(), payload: { type: 'INCIDENT', incident_id: 'INC-PRIVATE-A' } })
  notificationEvents.set('owner-only', { eventKey: 'owner-only', topic: 'notify.ws.incident', type: 'INCIDENT',
    userNames: ['admin'], receivedAt: Date.now(), payload: { type: 'INCIDENT', incident_id: 'INC-OWNER' } })
  assert.deepEqual((await readNotifications()).items.map(row => row.eventKey), ['incident:INC-PRIVATE-A'])
  assert.equal((await invoke('/api/security-operations/notifications/read', 'POST', '{"eventKey":"incident:INC-OWNER"}')).status, 404)
  identity = { id: 'analyst-b' }
  assert.deepEqual((await readNotifications()).items, [])
  for (const unknown of [undefined, { id: 'admin', shared: true }, { id: 'admin', identitySource: 'gateway-shared' }]) {
    identity = unknown
    assert.deepEqual((await readNotifications()).items, [])
    assert.equal((await invoke('/api/security-operations/notifications/read', 'POST', '{"eventKey":"incident:INC-OWNER"}')).status, 404)
    assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', '{"incidentIds":["INC-OWNER"]}')).status, 404)
  }

  runtime.requiresAuthentication = () => false
  for (const shared of [undefined, { id: 'shared-instance', shared: true, identitySource: 'gateway-shared' }]) {
    identity = shared
    assert.deepEqual((await readNotifications()).items.map(row => row.eventKey), ['incident:INC-OWNER'],
      '明确免登录的托管实例使用配置接收人，不读取其他用户的消息')
  }
  let ownerFeed = await readNotifications()
  assert.equal(ownerFeed.unreadCount, 1)
  const acknowledged = await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({
    eventKey: 'incident:INC-OWNER', updatedAt: ownerFeed.items[0].updatedAt,
  }))
  assert.equal(acknowledged.status, 200)
  assert.equal(acknowledged.body.unreadCount, 0)
  assert.equal(notificationReads.get('admin:incident:INC-OWNER').userKey, 'admin')
  assert.equal((await invoke('/api/security-operations/notifications/read', 'POST', '{"eventKey":"incident:INC-PRIVATE-A"}')).status, 404)
  assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', '{"incidentIds":["INC-PRIVATE-A"]}')).status, 404)
  assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', '{"incidentIds":["INC-OWNER"]}')).status, 503,
    '免登录接收人的可见事件通过归属校验，缺少真实 MCP 传输单独报告不可用')

  for (const check of [undefined, () => undefined, () => 'false', () => { throw new Error('runtime unavailable') }, () => true]) {
    runtime.requiresAuthentication = check
    assert.deepEqual((await readNotifications()).items, [], '未明确免登录或运行时异常不能继承通知接收人')
    assert.equal((await invoke('/api/security-operations/notifications/read', 'POST', '{"eventKey":"incident:INC-OWNER"}')).status, 404)
    assert.equal((await invoke('/api/security-operations/incidents/state', 'POST', '{"incidentIds":["INC-OWNER"]}')).status, 404)
  }
  identity = { id: 'analyst-a' }
  assert.deepEqual((await readNotifications()).items.map(row => row.eventKey), ['incident:INC-PRIVATE-A'])
  assert.equal((await readNotifications()).unreadCount, 1, '共享接收人的已读状态不影响登录用户')
  await close()

  runtime.requiresAuthentication = () => false
  await start('analyst-a')
  identity = { id: 'shared-instance', shared: true, identitySource: 'gateway-shared' }
  assert.deepEqual((await readNotifications()).items.map(row => row.eventKey), ['incident:INC-PRIVATE-A'],
    '免登录接收人来自配置，不硬编码 admin')
  await close()
})

test('现行取证和提交只使相关卡片缓存失效，下次仍按权威资源读取', async t => {
  const { notificationEvents, ctx, handlers, start, invoke, readNotifications } = createOverviewFixture(t)
  const idA = 'INC-20261121-000001', idB = 'INC-20261121-000002', idHidden = 'INC-20261121-000003'
  const prepareBound = 'mcp__verified_threat_binding__prepare_threat_evidence'
  const submitBound = 'mcp__verified_threat_binding__submit_threat_judgement'
  const bindings = new Map([['prepare_threat_evidence', prepareBound],
    ['submit_threat_judgement', submitBound]])
  const time = Date.now()
  const version = new Map([[idA, 1], [idB, 1]])
  const reads = []
  const target = 'http://fixture.invalid/mcp/groups/threat-compositions/v2'
  const fixtureTransport = () => assert.fail('定向测试不得访问网络')
  ctx.mcpSessionManager = {
    resolveTool(group, raw) { assert.equal(group, 'threat-compositions'); return bindings.get(raw) },
    groupUrl(group) { assert.equal(group, 'threat-compositions'); return target },
    groupFetch(group) { assert.equal(group, 'threat-compositions'); return fixtureTransport },
  }
  await start('admin', { async createIncidentResourceReader(options) {
    assert.equal(options.groupUrl, target)
    assert.equal(options.fetch, fixtureTransport)
    return { async read(id) {
      assert.ok(version.has(id), '不可见或不存在的事件不触达资源')
      reads.push(id)
      return { code: 200, data: { incidentId: id, judgeStatus: version.get(id) === 1 ? 'PENDING' : 'DONE', judgeStateVersion: version.get(id) } }
    }, async close() {} }
  } })
  for (const id of [idA, idB, idHidden]) notificationEvents.set(id, { eventKey: id, topic: 'notify.ws.incident', type: 'INCIDENT',
    userNames: [id === idHidden ? 'other-user' : 'admin'], receivedAt: time, payload: { type: 'INCIDENT', incident_id: id } })
  const readStates = async () => {
    const response = await invoke('/api/security-operations/incidents/state', 'POST', JSON.stringify({ incidentIds: [idA, idB] }))
    assert.equal(response.status, 200)
    return response.body.items.map(item => item.state)
  }
  const toolResult = (name, args, results) => handlers.get('tools/result')({ name, arguments: args,
    callId: `fixture-${reads.length}`, agent: { session: { id: 'offline' } } },
  { isError: false, value: { structuredContent: { ok: true, result: { status: 'completed', results } } } })
  assert.deepEqual(await readStates(), ['pending', 'pending'])
  assert.deepEqual(reads.splice(0).sort(), [idA, idB])
  await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: `incident:${idA}`, updatedAt: time }))
  await invoke('/api/security-operations/notifications/read', 'POST', JSON.stringify({ eventKey: `incident:${idB}`, updatedAt: time }))

  toolResult('mcp__threat-compositions__prepare_threat_evidence', { incident_id: idA })
  toolResult('mcp__threat-compositions__get_threat_judgement_report', { incident_id: idA })
  assert.deepEqual(await readStates(), ['pending', 'pending'])
  assert.deepEqual(reads, [], '猜测名称和报告查询不会使缓存失效')

  await handlers.get('tools/execute')({ name: prepareBound, arguments: { incident_id: idA } }, async () => {})
  assert.deepEqual(await readStates(), ['pending', 'pending'])
  assert.deepEqual(reads.splice(0), [idA], '受信手工入口开始时刷新选中事件，保留其他事件缓存')
  version.set(idA, 2)
  toolResult(submitBound, {}, [{ incident_id: idA }])
  assert.deepEqual(reads, [], '工具活动只失效状态缓存')
  assert.equal((await readNotifications()).items.find(item => item.incidentId === idA).isRead, true)
  assert.deepEqual(await readStates(), ['completed', 'pending'])
  assert.deepEqual(reads.splice(0), [idA])
  assert.equal((await readNotifications()).items.find(item => item.incidentId === idB).isRead, true)
  const refreshed = (await readNotifications()).items.find(item => item.incidentId === idA)
  assert.equal(refreshed.isRead, false, '只有权威版本变化才让已有卡片变为未读')
})

test('展开通知使用当前 MCP 资源读取研判状态', async t => {
  const { notificationEvents, ctx, start, invoke } = createOverviewFixture(t)
  const incidentId = 'INC-20261121-000001'
  const uri = 'mcp-group:/threat-compositions/ai-soc-correlate/t/incident'
  const targetKey = 'io.deepseek.dsh/mcp-group-target'
  const digest = 'a'.repeat(64)
  const target = 'http://fixture.invalid/mcp/groups/threat-compositions/v2'
  ctx.mcpSessionManager = {
    groupUrl: () => target,
    groupFetch: () => async (url, options) => {
      assert.equal(String(url), target)
      if (options?.method === 'GET') return new Response(null, { status: 405 })
      const { id, method, params } = JSON.parse(options.body)
      if (method === 'notifications/initialized') return new Response(null, { status: 202 })
      if (method === 'server/discover') return Response.json({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } })
      const results = {
        initialize: { protocolVersion: params?.protocolVersion, capabilities: { resources: {} }, serverInfo: { name: 'fixture', version: '1.0.0' } },
        'resources/templates/list': { resourceTemplates: [{ name: 'get_correlate_incident_by_incident_id', uriTemplate: `${uri}{?incidentId}` }],
          _meta: { [targetKey]: { version: 2, digest } } },
      }
      if (method === 'resources/read') {
        assert.equal(params.uri, `${uri}?incidentId=${incidentId}`)
        assert.deepEqual(params._meta[targetKey], { digest })
        results[method] = { contents: [{ uri: params.uri, text: JSON.stringify({ code: 200,
          data: { incidentId, judgeStatus: 'DONE', judgeStateVersion: 2 } }) }] }
      }
      assert.ok(results[method], method)
      return Response.json({ jsonrpc: '2.0', id, result: results[method] })
    },
  }
  await start()
  notificationEvents.set(incidentId, { eventKey: incidentId, topic: 'notify.ws.incident', type: 'INCIDENT',
    userNames: ['admin'], receivedAt: Date.now(), payload: { type: 'INCIDENT', incident_id: incidentId } })

  const response = await invoke('/api/security-operations/incidents/state', 'POST', JSON.stringify({ incidentIds: [incidentId], refresh: true }))
  assert.equal(response.status, 200)
  assert.deepEqual(response.body.items.map(({ state, fresh }) => ({ state, fresh })), [{ state: 'completed', fresh: true }])
})
