import assert from 'node:assert/strict'
import test from 'node:test'
import * as resolution from '../dsh-home/profiles/web/harness-bundle/plugins/input-target-resolution.mjs'

const asset = (assetId, hostname, ip) => ({ assetId, hostname, ip, assetType: 'endpoint' })
const issue = (rows, total = rows.length) => ({ rows, total })

test('a read-only qualifier preserves both literal IPs in an access request', () => {
  const request = '只读排查 172.16.138.197 访问 172.16.138.210 的 TCP/36000 为什么不通'
  assert.equal(resolution.namedAccessEndpoints(request), undefined)
  assert.deepEqual(resolution.accessRequestDirection(request), {
    source: '172.16.138.197', target: '172.16.138.210', parameters: { protocol: 'TCP', port: 36000 },
  })
  assert.deepEqual(resolution.literalAccessParameters(request), {
    source: { ip: '172.16.138.197' }, target: { ip: '172.16.138.210' }, protocol: 'tcp', port: 36000,
  })
  assert.equal(resolution.literalAccessParameters(request + '，回看最近 3 小时'), undefined)
})

test('literal connection variants start with the same frozen endpoints despite an unrelated inventory miss', () => {
  const args = { source: { ip: '172.16.138.197' }, target: { ip: '172.16.138.210' }, protocol: 'tcp', port: 36000 }
  for (const prompt of [
    '排查 172.16.138.197 访问 172.16.138.210 的 TCP/36000 为什么不通',
    '排查172.16.138.197为什么不能访问172.16.138.210的TCP/36000服务',
    '请排查源地址 172.16.138.197 访问目的地址 172.16.138.210 的 TCP/36000 为什么不通，并交付本次排故报告。',
    '排查 172.16.138.197 访问 172.16.138.210 的 TCP/36000 为什么不通，不要主动探测',
    '排查 172.16.138.197 访问 172.16.138.210 的 TCP/36000 为什么不通，只查记录',
  ]) {
    assert.deepEqual(resolution.literalAccessParameters(prompt), args)
    const targets = { target: { state: 'not_found', query: args.target.ip } }
    assert.equal(resolution.targetBindingProblem(prompt, args, targets, false), undefined)
    assert.match(resolution.targetBindingProblem(prompt, { ...args, port: 8080 }, targets, false), /端口/u)
  }
  assert.equal(resolution.literalAccessParameters('排查 172.16.138.197 访问 172.16.138.210 的 TCP/36000 为什么不通，取消排故'), undefined)
})

test('已确认设备名可以访问没有资产记录的用户明确指定 IP', () => {
  const prompt = '只读排查服务器甲为什么不能访问192.0.2.20的TCP/36000服务，请交付排故报告。'
  const selected = asset(10, '服务器甲', '192.0.2.10')
  const targets = { source: { state: 'confirmed', query: selected.hostname, selected },
    target: { state: 'not_found', query: '192.0.2.20' } }
  const args = { source: { ip: selected.ip, assetId: selected.assetId }, target: { ip: '192.0.2.20' }, protocol: 'tcp', port: 36000 }
  assert.equal(resolution.targetBindingProblem(prompt, args, targets, false), undefined)
  assert.match(resolution.targetBindingProblem(prompt, { ...args, target: { ...args.target, assetId: 99 } }, targets, false), /目的/u)
  assert.match(resolution.targetBindingProblem(prompt, { ...args, port: 443 }, targets, false), /端口/u)
  assert.match(resolution.targetBindingProblem(prompt, args, { ...targets, target: { ...targets.target, state: 'denied' } }, false), /目的/u)
})

test('uses complete exact SOC identity and dynamically checks a single fuzzy match', async () => {
  const target = asset(17, '运维席位-17', '192.0.2.17')
  const queries = []
  const read = args => {
    queries.push(args)
    return issue([target])
  }
  const exact = await resolution.findAssetTarget('运维席位-17', read)
  assert.equal(exact.state, 'confirmed')
  assert.deepEqual(exact.selected, target)
  assert.deepEqual(queries, [{ hostname: target.hostname, pageNum: 1, pageSize: 50 }])

  queries.length = 0
  const fuzzy = await resolution.findAssetTarget('运维席位', read)
  assert.equal(fuzzy.state, 'needs_selection')
  assert.deepEqual(fuzzy.candidates, [target])
  assert.equal(queries[1].keyword, '运维席位')
})

test('缺少 IP 时使用台账提供的有效主 IPv4 地址', async () => {
  const row = { assetId: 17, hostname: '运维席位', primary_ip: '192.0.2.17' }
  const lookup = record => resolution.findAssetTarget(row.hostname, () => issue([record]))
  assert.deepEqual(await lookup(row), {
    state: 'confirmed', selected: { assetId: row.assetId, hostname: row.hostname, ip: row.primary_ip, primaryIp: row.primary_ip },
  })
  assert.equal((await lookup({ ...row, ip: '2001:db8::17' })).selected.ip, '2001:db8::17')
  assert.equal((await lookup({ ...row, primary_ip: '192.0.2.999' })).state, 'incomplete')
})

test('why-can’t-access accepts device names and preserves the requested endpoint and transport', () => {
  for (const [source, prompt] of [
    ['Linux-主机-138-197', '排查Linux-主机-138-197为什么不能访问172.16.138.210的TCP/36000服务'],
    ['值班终端', '请排查值班终端为何无法连接到172.16.138.210的TCP/36000服务？'],
  ]) {
    const expected = { source, target: '172.16.138.210', parameters: { protocol: 'TCP', port: 36000 } }
    assert.deepEqual(resolution.namedAccessEndpoints(prompt), expected)
    assert.deepEqual(resolution.accessRequestDirection(prompt), expected)
    assert.equal(resolution.literalAccessParameters(prompt), undefined)
    assert.equal(resolution.namedAccessEndpoints('取消' + prompt), undefined)
  }
})

test('scoped device and region inquiries retain the given name', () => {
  assert.deepEqual(resolution.inspectionLookup('帮我查看 Linux-主机-138-197 的状态'), { role: 'device', query: 'Linux-主机-138-197' })
  assert.deepEqual(resolution.inspectionLookup('查看汇聚区域的设备'), { role: 'region', query: '汇聚区域' })
  assert.equal(resolution.inspectionLookup('不要查看汇聚区域的设备'), undefined)
  assert.equal(resolution.inspectionLookup('查看刚才的巡检报告'), undefined)
})

test('fuzzy device and region queries wait for selection and only display the chosen scope', async () => {
  const north = { ...asset(91, '北区终端一', '192.0.2.91'), layerId: 3, online: 'online' }
  const south = { ...asset(92, '北区终端二', '192.0.2.92'), layerId: 4, online: 'offline' }
  for (const [prompt, role, query] of [
    ['查看北区终端的状态', 'device', '北区终端'],
    ['查看北区域的设备', 'region', '北区域'],
    ['排查北区终端为什么不能访问198.51.100.12的TCP/36000服务', 'source', '北区终端'],
  ]) {
    const events = [{ type: 'user/message', data: { id: 'current', source: { kind: 'user' }, content: [{ type: 'text', text: prompt }] } }]
    const agent = { session: { id: 'scoped-query', snapshotEvents: () => events } }
    const tools = {
      list_soc_asset: { parameters: { properties: { hostname: {}, keyword: {}, ip: {}, pageNum: {}, pageSize: {} } } },
      list_soc_layer: { parameters: { properties: {} } },
    }
    const calls = []
    let resolver, questionCount = 0, accept = false
    const provider = { ask: ({questions}) => {
      questionCount++
      assert.equal(calls.filter(args => args.ip === north.ip || args.pageSize === 100).length, 0)
      assert.equal(questions[0].options.length, 3)
      return accept ? { answers: [{ id: questions[0].id, selected: [questions[0].options[0].label] }] } : undefined
    } }
    const ctx = {
      tools: { register: value => { resolver = value }, get: name => tools[name] },
      get: name => name === 'mcpSessionManager' ? { resolveTool: (_group, operation) => operation } : provider,
    }
    resolution.registerInputTargetResolution(ctx, (name, args) => {
      calls.push(args)
      if (name === 'list_soc_layer') return { value: [{ id: 3, name: '北区一' }, { id: 4, name: '北区二' }] }
      return { value: issue(args.hostname ? [] : args.ip ? [north] : [north, south]) }
    })
    const pending = await resolver.execute({ [role]: query }, { agent, callId: 'pending' })
    assert.equal(pending.targets[role].state, 'needs_selection')
    assert.equal(pending.deviceStatus, undefined)
    assert.deepEqual(resolver.output.presentationMeta({}, pending), {})
    if (role === 'source') assert.equal(pending.access.state, 'needs_source')
    accept = true
    events[0].data.id = 'confirmed'
    const picked = await resolver.execute({ [role]: query }, { agent, callId: 'confirmed' })
    assert.equal(questionCount, 2)
    if (role === 'source') {
      assert.equal(picked.access.state, 'ready')
      assert.deepEqual(picked.access.args.source, { ip: north.ip, assetId: north.assetId })
      assert.deepEqual(JSON.parse(JSON.stringify(picked)), picked)
      assert.deepEqual(resolver.output.presentationMeta({}, picked), {})
    } else {
      assert.equal(picked.deviceStatus.status, 'completed')
      assert.deepEqual(picked.deviceStatus.rows.map(row => row.ip), [north.ip])
    }
  }
})

test('does not confuse several exact matches, unrelated keyword matches, and an incomplete page with a unique asset', async () => {
  const first = asset(11, '巡管台', '192.0.2.11')
  const second = asset(12, '巡管台', '192.0.2.12')
  const foreign = { ...asset(13, '其它设备', '192.0.2.13'), vendor: '巡管台' }
  const matches = await resolution.findAssetTarget('巡管台', () => issue([first, second]))
  assert.equal(matches.state, 'needs_selection')
  assert.equal(matches.candidates.length, 2)
  assert.equal((await resolution.findAssetTarget('巡管台', () => issue([foreign]))).state, 'not_found')
  assert.equal((await resolution.findAssetTarget('巡管台', () => issue([first], 51))).state, 'incomplete')
  assert.equal((await resolution.findAssetTarget('巡管台', () => { throw Error('timeout') })).state, 'failed')
  assert.equal((await resolution.findAssetTarget('999.0.0.1', () => issue([first]))).state, 'invalid')
})

test('returns exact bound choices only for the current ambiguity and keeps the confirmed side', async () => {
  const first = asset(31, '备勤台一', '198.51.100.31')
  const second = asset(32, '备勤台二', '198.51.100.32')
  const output = {
    source: { state: 'needs_selection', candidates: [first, second] },
    target: { state: 'confirmed', selected: first },
  }
  const questions = resolution.targetQuestions('request-a', output)
  assert.equal(questions.length, 1)
  assert.match(questions[0].options[1].label, /备勤台二.*198.51.100.32/u)
  assert.notEqual(questions[0].id, resolution.targetQuestions('request-b', output)[0].id)
  const reply = { answers: [{ id: questions[0].id, selected: [questions[0].options[1].label] }] }
  const selected = resolution.acceptTargetChoices(output, questions, reply)
  assert.deepEqual(selected.source.selected, second)
  assert.deepEqual(selected.target.selected, first)
  const stale = resolution.acceptTargetChoices(output, questions, { answers: [{ id: 'old', selected: [questions[0].options[0].label] }] })
  assert.equal(stale.source.state, 'needs_selection')
})

test('uses current business name and code and only accepts a registered transport endpoint', async () => {
  const current = { bizId: 81, bizName: '报表中心', bizCode: 'REPORTS', runtimeEnv: 'test', status: 'active' }
  const exact = query => resolution.findServiceTarget('报表中心', args =>
    issue(args.filter.bizName ? [{ ...current, externalEndpoint: query }] : []))
  assert.deepEqual((await exact('udp://198.51.100.81:12345')).selected.endpoint,
    { ip: '198.51.100.81', protocol: 'UDP', port: 12345 })
  for (const missing of [null, '198.51.100.81', 'https://report.example.test']) {
    assert.equal((await exact(missing)).selected.endpoint, undefined)
  }
  const two = await resolution.findServiceTarget('报表', args =>
    issue(args.filter.bizName ? [current, { ...current, bizId: 82, bizName: '报表平台', runtimeEnv: 'prod' }] : []))
  assert.equal(two.state, 'needs_selection')
  assert.equal(two.candidates.length, 2)
})

test('reads actual named layers and freezes filter kind instead of treating every layer as a network', async () => {
  const rows = [
    { id: 3, name: '汇聚层', category: 'network_tier' },
    { id: 4, name: '实验网', category: 'ip_range', cidr: '198.51.100.0/24' },
    { id: 5, name: '运维部门', category: 'dept', deptId: 9 },
  ]
  const hint = name => resolution.findRegionTarget(name, () => rows)
  assert.deepEqual((await hint('汇聚层')).selected.scope, { layerIds: ['3'] })
  assert.deepEqual((await hint('实验网')).selected.scope, { cidrs: ['198.51.100.0/24'] })
  assert.deepEqual((await hint('运维部门')).selected.scope, { deptIds: [9] })
  assert.equal((await hint('汇聚区')).state, 'needs_selection')
  assert.equal((await hint('其他范围')).state, 'not_found')
})

test('binds current named access to the actual selected source and explicit registered endpoint', () => {
  const request = '监控桌面到报表中心不通'
  const source = asset(17, '监控桌面', '192.0.2.17')
  const target = '198.51.100.81'
  const args = { source, target: { ip: target }, protocol: 'udp', port: 12345 }
  const targets = {
    source: { state: 'confirmed', query: '监控桌面', selected: source },
    service: { state: 'confirmed', query: '报表中心', selected: { endpoint: { ip: target, protocol: 'UDP', port: 12345 } } },
  }
  assert.deepEqual(resolution.namedAccessEndpoints(request), { source: '监控桌面', target: '报表中心' })
  assert.match(resolution.targetBindingProblem(request, args, undefined), /源端/u)
  assert.match(resolution.targetBindingProblem(request, args, { source: targets.source }), /业务目录/u)
  assert.match(resolution.targetBindingProblem(request, { ...args, port: 443 }, targets), /端口/u)
  assert.equal(resolution.targetBindingProblem(request, args, targets), undefined)
})

test('keeps the direction of a named access request with a separate query window', () => {
  const source = asset(17, '业务终端', '192.0.2.17')
  const target = asset(18, '服务主机', '198.51.100.81')
  const request = '帮我查一下 业务终端访问 服务主机 的 TCP/8080 为什么不通，回看 2026-11-26 02:01:24 到 02:06:28 UTC。'
  const endpoints = resolution.accessRequestDirection(request)
  assert.deepEqual(endpoints, { source: '业务终端', target: '服务主机', parameters: { protocol: 'TCP', port: 8080 } })
  const picked = {
    source: { state: 'confirmed', query: '业务终端', selected: source },
    target: { state: 'confirmed', query: '服务主机', selected: target },
  }
  const input = { source, target, protocol: 'tcp', port: 8080 }
  assert.equal(resolution.targetBindingProblem(request, input, picked), undefined)
  assert.match(resolution.targetBindingProblem(request, { ...input, source: target, target: source }, picked), /源端/u)
  assert.match(resolution.targetBindingProblem(request, input, { source: picked.target, target: picked.source }), /源端/u)
  assert.match(resolution.targetBindingProblem(request, { ...input, port: 80 }, picked), /端口/u)
  assert.equal(resolution.accessRequestDirection('帮我不要排查 业务终端访问 服务主机 为什么不通'), undefined)
})

test('resolver groups candidates, then asks for missing parameters and retains the confirmed source', async () => {
  const tools = []
  const events = []
  const user = (id, text) => events.push({ type: 'user/message', data: { id, source: { kind: 'user' }, content: [{ type: 'text', text }] } })
  const catalog = [
    ['list_soc_asset', ['hostname', 'keyword', 'ip', 'pageNum', 'pageSize']],
    ['list_soc_biz_system', ['filter', 'pageNum', 'pageSize']],
  ].map(([name, fields]) => ({ name, inputSchema: { properties: Object.fromEntries(fields.map(key => [key, {}])) },
    _meta: { 'io.deepseek.dsh/mcp-group-tool': { kind: 'tool', serverId: 'ai-soc-master', sourceName: name } } }))
  const manager = {
    currentGroup: () => ({ targetDigest: 'actual-catalog' }),
    listGroupTools: () => ({ tools: catalog, _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: 'actual-catalog' } } }),
  }
  const questions = []
  const ctx = { tools: { register: tool => tools.push(tool), get: () => true }, get: name => name === 'mcpSessionManager' ? manager : {
    ask: async ({ questions: items }) => {
      questions.push(items)
      return { answers: items.filter(question => question.options.length > 0)
        .map(question => ({ id: question.id, selected: [question.options[0].label] })) }
    },
  } }
  const actualSource = asset(53, '影像终端-53', '192.0.2.53')
  const service = { bizId: 8, bizName: '收费台', status: 'active', externalEndpoint: null }
  const calls = []
  resolution.registerInputTargetResolution(ctx, (name, args) => {
    calls.push([name, args])
    return { value: name.includes('biz_system') ? issue(args.filter.bizName ? [service] : [])
      : issue(args.keyword ? [actualSource] : []) }
  })
  const agent = { session: { id: 'exact-session', snapshotEvents: () => events } }
  user('original', '影像终端到收费台不通')
  const { targets } = await tools[0].execute({ source: '影像终端', service: '收费台' }, { agent, callId: 'read-only' })
  assert.equal(questions.length, 2)
  assert.equal(questions[0].length, 1)
  assert.equal(questions[1].length, 1)
  assert.match(questions[1][0].question, /访问地址、协议和端口/u)
  assert.deepEqual(questions[1][0].options, [])
  assert.deepEqual(targets.source.selected, actualSource)
  assert.equal(targets.service.selected.endpoint, undefined)
  assert.equal(calls.length, 4)
  const args = { source: actualSource, target: { ip: '198.51.100.15' }, protocol: 'tcp', port: 8081 }
  assert.match(resolution.targetBindingProblem('影像终端到收费台不通', args, targets), /入口|访问地址/u)
  user('supplement', '访问地址是198.51.100.15，TCP/8081')
  assert.equal(resolution.targetBindingProblem('访问地址是198.51.100.15，TCP/8081', args, resolution.selectedAssetTargets(agent)), undefined)
  assert.match(resolution.targetBindingProblem('访问地址是198.51.100.15，TCP/8081',
    { ...args, source: { ip: '192.0.2.54', assetId: 54 } }, resolution.selectedAssetTargets(agent)), /源端/u)
  user('unrelated', '现在有多少设备')
  assert.equal(resolution.selectedAssetTargets(agent), undefined)
})

test('only the current read-only SOC layer resource can resolve an inspection region', async () => {
  let resolver
  const tool = {
    name: 'list_soc_layer', inputSchema: { properties: {} }, annotations: { readOnlyHint: true },
    _meta: { 'io.deepseek.dsh/mcp-group-tool': {
      kind: 'resource', serverId: 'ai-soc-master', sourceName: 'list_soc_layer', sourceUri: '/soc/layer/list',
    } },
  }
  const context = {
    tools: { get: () => true, register: definition => { resolver = definition } },
    get: () => ({
      currentGroup: () => ({ targetDigest: 'realm' }),
      listGroupTools: () => ({ tools: [tool], _meta: { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: 'realm' } } }),
    }),
  }
  const data = [{ id: 23, name: '值班接入区', category: 'network_tier' }]
  const io = []
  resolution.registerInputTargetResolution(context, (name, args) => {
    io.push([name, args])
    return { value: { structuredContent: { contents: [{ text: JSON.stringify({ code: 200, data }) }] } } }
  })
  const run = () => resolver.execute({ region: data[0].name }, { callId: 'resolve-region', agent: {
    session: { id: 'inspection-session', snapshotEvents: () => [{ type: 'user/message', data: {
      id: 'turn-region', source: { kind: 'user' }, content: [{ type: 'text', text: '巡检一下值班接入区' }],
    } }] },
  } })
  const result = await run()
  assert.deepEqual(result.targets.region.selected?.scope, { layerIds: ['23'] })
  assert.deepEqual(result, JSON.parse(JSON.stringify(result)), 'runtime tool output must be lossless JSON')
  assert.deepEqual(io, [['mcp__soc-readonly__list_soc_layer', {}]])
  tool.annotations.readOnlyHint = false
  assert.equal((await run()).targets.region.state, 'unavailable')
  assert.equal(io.length, 1)
})

test('uses a natively admitted read-only definition when the first step has no V2 catalog target', async () => {
  let userId = 'unadmitted-device'
  const agent = { session: { id: 'native-step', snapshotEvents: () => [{
    type: 'user/message', data: { id: userId, source: { kind: 'user' },
      content: [{ type: 'text', text: '收银终端纳管了吗' }] },
  }] } }
  const mcpName = 'mcp__soc-readonly__list_soc_asset'
  const definition = { parameters: { properties: { hostname: {}, pageNum: {}, pageSize: {} } } }
  const toolStep = { declares: tool => tool === definition }
  let resolver
  const ctx = {
    get: () => ({ resolveTool: (group, raw) => group === 'soc-readonly' && raw === 'list_soc_asset' ? mcpName : undefined }),
    tools: {
      register: definition => { resolver = definition },
      get: (name, scope) => name === mcpName && scope === agent ? definition : undefined,
    },
  }
  const result = asset(44, '收银终端', '192.0.2.44')
  const calls = []
  resolution.registerInputTargetResolution(ctx, (name, args) => { calls.push([name, args]); return { value: issue([result]) } })
  assert.equal((await resolver.execute({ device: '收银终端' }, { agent, callId: 'not-admitted', toolStep: { declares: () => false } })).targets.device.state, 'unavailable')
  assert.equal(calls.length, 0)
  userId = 'admitted-device'
  assert.equal((await resolver.execute({ device: '收银终端' }, { agent, callId: 'native', toolStep })).targets.device.state, 'confirmed')
  assert.equal(calls.length, 1)
})

function accessFixture(initial, nativeResponse, source = asset(51, '前台终端', '192.0.2.51'), target) {
  let resolver
  const events = []
  const user = (id, text) => events.push({ type: 'user/message', data: { id, source: { kind: 'user' }, content: [{ type: 'text', text }] } })
  user('original', initial)
  const queries = []
  const definition = { parameters: { properties: { hostname: {}, pageNum: {}, pageSize: {} } } }
  const tool = 'mcp__soc-readonly__list_soc_asset'
  const agent = { session: { id: 'continued-fault', snapshotEvents: () => events } }
  const ctx = {
    tools: { register: value => { resolver = value }, get: name => name === tool ? definition : undefined },
    get: name => name === 'mcpSessionManager' ? {
      resolveTool: (group, raw) => group === 'soc-readonly' && raw === 'list_soc_asset' ? tool : undefined,
    } : nativeResponse && { async ask({ questions }) {
      queries.push(questions)
      return { answers: [{ id: questions[0].id, selected: [], custom: nativeResponse }] }
    } },
  }
  resolution.registerInputTargetResolution(ctx, (_name, args) => ({ value: issue([source, target].filter(row => row?.hostname === args.hostname)) }), { bindPolicyTargets: true })
  const targets = { source: source.hostname, ...(target && { target: target.hostname }) }
  return { agent, source, queries, user, resolve: (args = targets) => resolver.execute(args, { agent, callId: 'opening-tool' }) }
}

test('ACL candidate flow binds original endpoint names to the current SOC asset resolution', async () => {
  const source = { ...asset(51, '研发终端-东 区', '192.0.2.51'), primary_ip: '192.0.2.151' }
  const target = asset(52, '财务应用-主 机', '192.0.2.52')
  const request = '我想新增一条防火墙访问规则，允许 研发终端-东 区 到 财务应用-主 机的 TCP 443。先看看候选。'
  const flow = { sourceAddresses: [source.primary_ip], destinationAddresses: [target.ip], protocol: 'tcp', port: 443 }
  const f = accessFixture(request, undefined, source, target)
  const problem = input => resolution.policyTargetBindingProblem(f.agent, input)
  assert.match(problem(flow), /核对源端/u)
  assert.equal((await f.resolve({ source: target.hostname, target: source.hostname })).state, 'invalid')
  assert.equal((await f.resolve()).targets.source.selected.primaryIp, source.primary_ip)
  assert.equal(problem(flow), undefined)
  assert.match(problem({ ...flow, sourceAddresses: [source.ip] }), /源端设备地址/u)
  assert.match(problem({ ...flow, port: 8443 }), /协议或端口/u)
  assert.match(problem({ catalogOnly: true }), /源端设备地址/u)

  f.user('new-turn', request.replace(source.hostname, '198.51.100.12/32'))
  const result = await f.resolve({ source: '198.51.100.12/32', target: target.hostname })
  assert.equal(result.targets.source, undefined)
  assert.equal(problem({ ...flow, sourceAddresses: ['198.51.100.12/32'] }), undefined)
  f.user('same-text-new-turn', request)
  assert.match(problem(flow), /核对源端/u)
})

test('compact TCP service text resolves both device names before starting the same connection', async () => {
  const request = 'Linux-主机-138-197 为什么不能访问Web-服务器-138-167 的TCP80服务'
  const source = asset(3617655, 'Linux-主机-138-197', '172.16.138.197')
  const target = asset(3617633, 'Web-服务器-138-167', '172.16.138.167')
  assert.deepEqual(resolution.namedAccessEndpoints(request), {
    source: source.hostname, target: target.hostname, parameters: { protocol: 'TCP', port: 80 },
  })
  const f = accessFixture(request, undefined, source, target)
  const result = await f.resolve()
  assert.equal(result.targets.source.state, 'confirmed')
  assert.equal(result.targets.target.state, 'confirmed')
  const args = { source: { ip: source.ip, assetId: source.assetId }, target: { ip: target.ip, assetId: target.assetId }, protocol: 'TCP', port: 80 }
  assert.equal(result.access.state, 'ready')
  assert.deepEqual(result.access.args, args)
  assert.equal(resolution.targetBindingProblem(request, args, resolution.selectedAssetTargets(f.agent), false), undefined)
  assert.match(resolution.targetBindingProblem(request, { ...args, port: 8080 }, resolution.selectedAssetTargets(f.agent), false), /访问参数不一致/u)
})

test('compact ports work with literal addresses and keep port-like device names intact', () => {
  const request = '只读排查192.0.2.51访问192.0.2.52的UDP53服务为什么不通'
  assert.deepEqual(resolution.literalAccessParameters(request), {
    source: { ip: '192.0.2.51' }, target: { ip: '192.0.2.52' }, protocol: 'udp', port: 53,
  })
  assert.equal(resolution.literalAccessParameters(request + '，并给出本次排故报告 TCP80'), undefined)
  assert.equal(resolution.literalAccessParameters(request.replace('UDP53', 'UDP65536')), undefined)
  assert.deepEqual(resolution.namedAccessEndpoints('值班终端访问服务点-TCP80为什么不通'), {
    source: '值班终端', target: '服务点-TCP80',
  })
})

test('free-text native supplement requests only missing fields and preserves the original diagnostic', async () => {
  const f = accessFixture('前台终端到192.0.2.52不通', 'TCP8080')
  await f.resolve()
  assert.equal(f.queries.length, 1)
  const [question] = f.queries[0]
  assert.match(question.question, /协议和端口/u)
  assert.doesNotMatch(question.question, /443|8080|时间|访问地址/u)
  assert.equal(question.options?.length ?? 0, 0)
  const access = resolution.namedAccessProgress(f.agent)
  assert.deepEqual(access.args, { source: { ip: f.source.ip, assetId: f.source.assetId }, target: { ip: '192.0.2.52' }, protocol: 'TCP', port: 8080 })
  assert.equal(access.originId, 'original')
  assert.equal(resolution.targetBindingProblem('前台终端到192.0.2.52不通', access.args, resolution.selectedAssetTargets(f.agent), false), undefined)
})

test('separate chat supplements retain confirmed data and conflicting or cancelled requests cannot submit', async () => {
  const f = accessFixture('前台终端到工单系统不通')
  await f.resolve()
  f.user('address', '目的地址是192.0.2.52')
  assert.deepEqual(resolution.namedAccessProgress(f.agent).missing, ['协议', '端口'])
  f.user('transport', 'UDP/5353')
  assert.equal(resolution.namedAccessProgress(f.agent).args.port, 5353)
  assert.equal(resolution.namedAccessProgress(f.agent).args.protocol, 'UDP')
  f.user('contradiction', 'TCP/8080 或 UDP/53')
  assert.equal(resolution.namedAccessProgress(f.agent).state, 'conflict')
  f.user('cancel', '取消排故')
  assert.equal(resolution.namedAccessProgress(f.agent).state, 'cancelled')
  f.user('old', 'TCP/8080')
  assert.equal(resolution.namedAccessProgress(f.agent).state, 'cancelled')
})

test('a named fault with an explicit transport still requires verified endpoints', () => {
  const request = '前台终端到工单系统的 TCP/8443 不通'
  const args = { source: { ip: '192.0.2.51' }, target: { ip: '192.0.2.52' }, protocol: 'tcp', port: 8443 }
  assert.equal(resolution.namedAccessEndpoints(request)?.target, '工单系统')
  assert.match(resolution.targetBindingProblem(request, args, undefined, false), /核对源端/u)
})

test('rejecting inventory candidates stays unresolved and a supplied address becomes a lookup', async () => {
  const original = '前台纳管了吗'
  const candidates = [asset(51, '前台终端', '192.0.2.51')]
  const questions = resolution.targetQuestions('inventory', { device: { state: 'needs_selection', candidates } })
  const result = resolution.acceptTargetChoices({ device: { state: 'needs_selection', candidates } }, questions,
    { answers: [{ id: questions[0].id, selected: ['以上都不是'] }] })
  assert.match(resolution.inventoryResolutionText(result.device), /还不能确认.*准确.*IP/u)
  assert.doesNotMatch(resolution.inventoryResolutionText(result.device), /未纳管/u)
  assert.match(resolution.inventoryResolutionText({ state: 'not_found' }), /没有匹配.*核对/u)
  assert.match(resolution.inventoryResolutionText({ state: 'denied' }), /权限/u)
  assert.match(resolution.inventoryResolutionText({ state: 'incomplete' }), /读全/u)
  assert.equal(resolution.namedInventoryTarget(original), '前台')
  assert.equal(resolution.namedInventoryTarget('192.0.2.51 纳管了吗'), '192.0.2.51')
})

test('two confirmed devices and a quoted TCP service keep their original identities and port', () => {
  const prompt = '只读排查从「接入终端甲」访问「应用节点乙」的 TCP 端口 8081 为什么不通，不主动探测'
  const expected = { source: '接入终端甲', target: '应用节点乙', parameters: { protocol: 'TCP', port: 8081 } }
  assert.deepEqual(resolution.namedAccessEndpoints(prompt), expected)
  const source = asset(9204, expected.source, '192.0.2.13')
  const target = asset(9202, expected.target, '192.0.2.12')
  const targets = { source: { state: 'confirmed', query: source.hostname, selected: source },
    target: { state: 'confirmed', query: target.hostname, selected: target } }
  const args = { source, target, protocol: 'tcp', port: 8081 }
  assert.equal(resolution.targetBindingProblem(prompt, args, targets, false), undefined)
  assert.match(resolution.targetBindingProblem(prompt, { ...args, port: 8082 }, targets, false), /端口/u)
  assert.equal(resolution.namedAccessEndpoints(prompt + '，取消排故'), undefined)
})
