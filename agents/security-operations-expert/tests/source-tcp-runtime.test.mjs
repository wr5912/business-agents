import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, comparisonSummary, observeOriginalTcp, render, requestBody, receipt } from '../dsh-home/profiles/web/harness-bundle/plugins/source-tcp-runtime.mjs'

const body = {
  actionKey: 'diagnose-source-tcp',
  params: { sourceIp: '172.16.138.223', targetIp: '172.16.138.228', port: 18120 },
  target: { mode: 'device', value: 'device-223' },
}
const state = {
  user: { data: { id: 'message-1' } },
  candidates: [{ mode: 'device', value: 'device-223', ip: '172.16.138.223', label: '探测设备 · device-223' }],
  pairs: [{ targetIp: '172.16.138.228', port: 18120 }],
}

test('source TCP request is bound to a real selected candidate and current user parameters', () => {
  const request = requestBody(body, state)
  assert.match(request.requestId, /^tcp-[a-f0-9]{40}$/)
  assert.equal(request.params.sourceIp, '172.16.138.223')
  assert.throws(() => requestBody({ ...body, target: { mode: 'device', value: 'other' } }, state), /真实候选/)
})

test('排故接续只使用原冻结的源、目的和端口', () => {
  const followup = { ...state, originalPair: body.params, pairs: [] }
  assert.deepEqual(requestBody(body, followup).params, body.params)
  assert.throws(() => requestBody({ ...body, params: { ...body.params, port: 443 } }, followup), /原排故连接/)
})

test('原客户端首轮使用现有 SOC 候选和同一请求的终态', async () => {
  const seen = []
  const verification = { source: { ip: body.params.sourceIp, status: 'AUTHORIZATION_REQUIRED',
    provider: 'SOC', action: 'diagnose-source-tcp' } }
  const observation = await observeOriginalTcp(body.params, verification, state.user, async (operation, params) => {
    seen.push([operation, params])
    if (operation === 'get_resp_actions_target_candidates') return state.candidates
    if (operation === 'execute_resp_agent_actions') {
      assert.deepEqual(params.body.params, body.params)
      return { data: { actionKey: body.actionKey, requestId: params.body.requestId, executionId: 'execution-1', finished: false } }
    }
    assert.deepEqual(params, { requestId: seen[1][1].body.requestId })
    return { result: { actionKey: body.actionKey, requestId: params.requestId, executionId: 'execution-1', finished: true,
      resultJson: JSON.stringify({ transcript: 'SOC_TCP_RESULT ' + JSON.stringify({ ...body.params, scope: 'SOURCE_TO_TARGET',
        status: 'EXECUTED', reason: 'OPEN', observedAt: new Date().toISOString() }) }),
    } }
  })
  assert.equal(observation.observation.outcome, 'connected')
  assert.equal(seen.length, 3)
  const missing = await observeOriginalTcp(body.params, verification, state.user, async operation => {
    assert.equal(operation, 'get_resp_actions_target_candidates')
    return { data: [{ ...state.candidates[0], ip: '192.0.2.1' }] }
  })
  assert.equal(missing.check, 'endpoint-provider')
})

test('明确要求原连接实测时先查同轮候选，再发一次同范围动作', async () => {
  const hooks = {}, events = []
  const add = (type, data) => events.push({ seq: events.length + 1, type, data })
  const user = (id, text) => add('user/message', { id, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text }] })
  const call = (callId, name, args, turn, step) => add('tool/call', { callId, name, arguments: JSON.stringify(args), turn, step })
  const result = (callId, value, turn, step) => add('tool/result', { turn, step, message: {
    role: 'tool', toolCallId: callId, source: { kind: 'tool', callId }, content: [{ type: 'text', text: JSON.stringify(value) }],
  } })
  const available = ['get_resp_actions_target_candidates', 'execute_resp_agent_actions', 'get_resp_agent_actions_executions']
  let executeAttached = true
  apply({ mcpSessionManager: { resolveTool: (_group, operation) => operation === available[1] && !executeAttached ? undefined : operation },
    on: (name, handler) => { hooks[name] = handler } })
  const agent = { session: { id: 'test-fault-followup', snapshotEvents: () => events } }
  await hooks['agent/pre-step']({ agent }, () => {})
  const response = async () => {
    const blocks = []
    for await (const chunk of hooks['llm/stream']({ sessionId: agent.session.id, tools: available.map(name => ({ name })) },
      () => assert.fail('原排故连接由受管运行时接续'))) if (chunk.type === 'block-end') blocks.push(chunk.block)
    return blocks
  }
  add('turn/start', { turn: 1 })
  user('fault-request', '排查已有连接')
  call('diagnose', 'diagnose_business_access', {
    source: { ip: body.params.sourceIp }, target: { ip: body.params.targetIp }, protocol: 'tcp', port: body.params.port,
  }, 1, 1)
  result('diagnose', { run_id: 'run-fault-fixture', composition_id: 'troubleshooting-business-access', status: 'completed' }, 1, 1)
  add('turn/start', { turn: 2 })
  user('verify-request', '请从原客户端复测这条连接。')
  const [lookup] = await response()
  assert.equal(lookup.name, available[0])
  call('lookup', lookup.name, JSON.parse(lookup.arguments), 2, 1)
  result('lookup', { data: state.candidates }, 2, 1)
  const [execute] = await response()
  assert.equal(execute.name, available[1])
  const arguments_ = JSON.parse(execute.arguments)
  assert.deepEqual(arguments_.body.params, body.params)
  call('execute', execute.name, arguments_, 2, 2)
  result('execute', { data: { actionKey: body.actionKey, requestId: arguments_.body.requestId, executionId: 'ok-1', finished: true,
    resultJson: JSON.stringify({ transcript: 'SOC_TCP_RESULT ' + JSON.stringify({ ...body.params, scope: 'SOURCE_TO_TARGET', status: 'EXECUTED', reason: 'OPEN' }) }),
  } }, 2, 2)
  const [verdict] = await response()
  assert.equal(verdict.type, 'text')
  assert.match(verdict.text, /本次未复现 TCP 建连失败/)

  add('turn/start', { turn: 3 })
  const neighbor = { ...state.candidates[0], value: 'neighbor', ip: '192.0.2.5' }
  user('compare-request', `从 ${neighbor.ip} 再测一下刚才的连接。`)
  const [compareLookup] = await response()
  assert.equal(compareLookup.name, available[0])
  call('compare-lookup', compareLookup.name, JSON.parse(compareLookup.arguments), 3, 1)
  result('compare-lookup', { data: [neighbor] }, 3, 1)
  const [compareExecute] = await response()
  const compareArgs = JSON.parse(compareExecute.arguments)
  assert.equal(compareExecute.name, available[1])
  assert.deepEqual(compareArgs.body.params, { ...body.params, sourceIp: neighbor.ip })
  assert.equal(compareArgs.body.target.value, neighbor.value)
  call('compare-execute', compareExecute.name, compareArgs, 3, 2)
  const pending = { actionKey: body.actionKey, requestId: compareArgs.body.requestId, executionId: 'pending-exec', finished: false, status: 'RUNNING' }
  result('compare-execute', { data: pending }, 3, 2)
  const [poll] = await response()
  assert.equal(poll.name, available[2])
  call('compare-poll', poll.name, JSON.parse(poll.arguments), 3, 3)
  result('compare-poll', { data: pending }, 3, 3)
  const [retryPoll] = await response()
  assert.equal(retryPoll.name, available[2])
  assert.deepEqual(JSON.parse(retryPoll.arguments), { requestId: compareArgs.body.requestId })
  call('compare-poll-2', retryPoll.name, JSON.parse(retryPoll.arguments), 3, 4)
  result('compare-poll-2', { data: { ...pending, finished: true, status: 'SUCCESS', resultJson: JSON.stringify({ transcript: 'SOC_TCP_RESULT '
    + JSON.stringify({ ...compareArgs.body.params, scope: 'SOURCE_TO_TARGET', status: 'EXECUTED', reason: 'OPEN' }) }) } }, 3, 4)
  const [comparison] = await response()
  assert.match(comparison.text, /旁路 TCP 建连成功/u)

  executeAttached = false
  add('turn/start', { turn: 4 })
  user('missing-action', '按刚才的连接做源端 TCP 探测')
  const [stillLookup] = await response()
  assert.equal(stillLookup.name, available[0])
  call('blocked-lookup', stillLookup.name, JSON.parse(stillLookup.arguments), 4, 1)
  result('blocked-lookup', { data: state.candidates }, 4, 1)
  const [unavailable] = await response()
  assert.equal(unavailable.type, 'text')
  assert.match(unavailable.text, /未授权使用 SOC 探测动作/)
  executeAttached = true
  add('turn/start', { turn: 5 })
  user('read-comparison', '查询刚才的旁路探测结果。')
  const [readOnly] = await response()
  assert.equal(readOnly.type, 'text')
  assert.match(readOnly.text, /连接成功（OPEN）/u)
  assert.match(readOnly.text, new RegExp(neighbor.ip.replaceAll('.', '\\.'), 'u'))
})

test('only a matching real execution receipt renders a successful result', () => {
  const request = requestBody(body, state)
  const call = { arguments: JSON.stringify({ body: request }) }
  const result = { data: {
    actionKey: 'diagnose-source-tcp', requestId: request.requestId, finished: true, executionId: 'exec-1',
    resultJson: JSON.stringify({ transcript: 'SOC_TCP_RESULT ' + JSON.stringify({ ...body.params,
      scope: 'SOURCE_TO_TARGET', status: 'EXECUTED', reason: 'OPEN', observedAt: '2026-11-30T11:37:29.096400+08:00',
    }) }),
  } }
  const observed = receipt(call, result)
  assert.equal(observed.observation.reason, 'OPEN')
  const rendered = render([observed], state.candidates)
  assert.match(rendered, /✅ 连接成功（OPEN）/)
  assert.match(rendered, /\*\*探测结果\*\*/)
  assert.match(rendered, /\*\*探测时间\*\* \| 2026-11-30 11:37:29 \|/u)
  assert.match(rendered, /本次结果仅反映该源端在探测时刻到目标端口的 TCP 连通性。/)
  assert.doesNotMatch(rendered, /回执/)
})

test('旁路建连结果区分原客户端未取得结果和已直接复测', () => {
  const comparison = { reason: 'OPEN' }
  assert.match(comparisonSummary(undefined, comparison), /原客户端尚无直接建连结果/u)
  assert.doesNotMatch(comparisonSummary(undefined, comparison), /报障尚未复现/u)
  assert.match(comparisonSummary({ reason: 'TIMEOUT', observedAt: '2026-11-30T11:35:01.112+08:00' }, comparison),
    /原客户端此前实测建连失败（2026-11-30 11:35:01）/u)
})

test('设备终端控制字符不遮蔽同源同目的的实际结果行', () => {
  const request = requestBody(body, state)
  const call = { arguments: JSON.stringify({ body: request }) }
  const evidence = { ...body.params, scope: 'SOURCE_TO_TARGET', status: 'EXECUTED', reason: 'OPEN' }
  const transcript = '\x1b[?2004l\rSOC_TCP_RESULT ' + JSON.stringify(evidence) + '\r\nSOC_TCP_DONE'
  const data = { actionKey: body.actionKey, requestId: request.requestId, finished: true, executionId: 'exec-1' }
  assert.equal(receipt(call, { data: { ...data, resultJson: JSON.stringify({ transcript }) } })?.observation?.reason, 'OPEN')
  assert.equal(receipt(call, { data: { ...data, resultJson: JSON.stringify({ rendered_command: transcript }) } })?.observation, undefined)
})

test('首次调用超时后展示原请求回查的有效终态', async () => {
  const request = requestBody(body, state)
  const execute = { turn: 1, callId: 'dispatch', name: 'execute_resp_agent_actions', arguments: JSON.stringify({ body: request }) }
  const query = { turn: 1, callId: 'read-back', name: 'get_resp_agent_actions_executions', arguments: JSON.stringify({ requestId: request.requestId }) }
  const evidence = { ...body.params, scope: 'SOURCE_TO_TARGET', status: 'EXECUTED', reason: 'OPEN' }
  const result = { data: { actionKey: body.actionKey, requestId: request.requestId, executionId: 'exec-1', finished: true,
    resultJson: JSON.stringify({ transcript: 'SOC_TCP_RESULT ' + JSON.stringify(evidence) }) } }
  const events = [
    { type: 'turn/start', data: { turn: 1 } },
    { type: 'tool/call', data: execute },
    { type: 'tool/result', data: { message: { toolCallId: execute.callId, isError: true, content: [{ type: 'text', text: 'timeout' }] } } },
    { type: 'tool/call', data: query },
    { type: 'tool/result', data: { message: { toolCallId: query.callId, content: [{ type: 'text', text: JSON.stringify(result) }] } } },
  ].map((event, index) => ({ ...event, seq: index + 1 }))
  const hooks = {}
  apply({ mcpSessionManager: { resolveTool: (_group, operation) => operation }, on: (name, handler) => { hooks[name] = handler } })
  const agent = { session: { id: 'read-backed-source-probe', snapshotEvents: () => events } }
  await hooks['agent/pre-step']({ agent }, () => {})
  const stream = hooks['llm/stream']({ sessionId: agent.session.id, tools: [] }, () => assert.fail('同一请求的有效终态应直接交付'))
  const blocks = []
  for await (const chunk of stream) if (chunk.type === 'block-end') blocks.push(chunk.block)
  assert.deepEqual(blocks.map(block => block.type), ['text'])
  assert.match(blocks[0].text, /连接成功（OPEN）/)
})

test('a confirmed SSH failure reports the stop and tracking information without querying other candidates', async () => {
  const request = requestBody(body, state)
  const call = { turn: 1, callId: 'call-1', name: 'execute_resp_agent_actions', arguments: JSON.stringify({ body: request }) }
  const result = { data: {
    actionKey: 'diagnose-source-tcp', requestId: request.requestId, executionId: 'exec-1', finished: true,
    resultJson: JSON.stringify({ error: 'connection_or_authentication_failed' }),
  } }
  const events = [
    { type: 'turn/start', data: { turn: 1 } },
    { type: 'tool/call', data: call },
    { type: 'tool/result', data: { message: { toolCallId: call.callId, content: [{ type: 'text', text: JSON.stringify(result) }] } } },
  ]
  const hooks = {}
  apply({
    mcpSessionManager: { resolveTool: (_group, operation) => operation },
    on: (name, handler) => { hooks[name] = handler },
  })
  const agent = { session: { id: 'session-1', snapshotEvents: () => events } }
  await hooks['agent/pre-step']({ agent }, () => {})
  const stream = hooks['llm/stream']({
    sessionId: agent.session.id,
    tools: [{ name: 'get_resp_actions_target_candidates' }, { name: 'ask_user_question' }],
  }, () => assert.fail('the failure should end the turn without another model call'))
  const blocks = []
  for await (const chunk of stream) if (chunk.type === 'block-end') blocks.push(chunk.block)
  assert.deepEqual(blocks.map(block => block.type), ['text'])
  assert.match(blocks[0].text, /^设备侧问题 · 执行点连接或认证失败/)
  assert.match(blocks[0].text, /目的端口状态未知/)
  assert.match(blocks[0].text, /追踪信息.*executionId exec-1/)
  assert.doesNotMatch(blocks[0].text, /是否换一台|重试/)
})
