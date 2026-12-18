import { markAgentLoopRequest } from '@deepseek-ai/dsh-llm'
import assert from 'node:assert/strict'
import { generateKeyPairSync, verify } from 'node:crypto'
import test from 'node:test'
import * as delivery from '../dsh-home/profiles/web/harness-bundle/plugins/operation-result-delivery.mjs'
import * as emergency from '../dsh-home/profiles/web/harness-bundle/plugins/emergency-confirmation-runtime.mjs'

const operationId = `op_${'1'.repeat(32)}`
const digest = `sha256:${'a'.repeat(64)}`
const future = () => new Date(Date.now() + 600_000).toISOString()
const emergencyDraft = () => ({ operationId, snapshotDigest: digest, version: 2, expiresAt: future() })
const answer = (question, label, custom) => ({ answers: [{ id: question.id, selected: [label], ...(custom ? { custom } : {}) }] })

function eventsFor(name, data) {
  return [
    { type: 'tool/call', seq: 1, data: { callId: 'basic-call', name, arguments: JSON.stringify({ operationId }) } },
    { type: 'tool/result', seq: 2, data: { turn: 1, step: 1, message: { source: { kind: 'tool', callId: 'basic-call' }, content: [{ type: 'text', text: JSON.stringify({ code: '200', data }) }] } } },
  ]
}

test('应急冻结草案核对防火墙与主机动作及规则标识', () => {
  const draft = (intent, action_key, params = {}) => ({ snapshot: { content: { intent, action_key, params } } })
  const ruleId = '12345678-1234-4123-8123-123456789abc'
  assert.match(delivery.emergencyDraftConflict(draft('在防火墙上封禁源 IP', 'host-block-ip')), /防火墙动作/)
  assert.match(delivery.emergencyDraftConflict(draft('在主机上封禁源 IP', 'block-ip', { rule_name: 'block-test' })), /主机动作/)
  assert.match(delivery.emergencyDraftConflict(draft('在防火墙上封禁源 IP', 'block-ip')), /规则名称/)
  assert.match(delivery.emergencyDraftConflict(draft('在防火墙上解除封禁', 'unblock-ip', { rule_name: 'block-test' })), /规则 UUID/)
  assert.equal(delivery.emergencyDraftConflict(draft('在防火墙上封禁源 IP', 'block-ip', { rule_name: 'block-test' })), null)
  assert.equal(delivery.emergencyDraftConflict(draft('在防火墙上解除封禁', 'unblock-ip', { rule_name: ruleId })), null)
  assert.match(delivery.emergencyDraftMarkdown({ operation_id: operationId, ...draft('在防火墙上解除封禁', 'unblock-ip', { rule_name: ruleId }) }), /规则标识/)
})

test('应急原生明确确认只调用受信回调一次，补充和取消不走确认', async () => {
  const exec = { agent: { id: 'basic-emergency-confirm-session' } }
  const draft = emergencyDraft()
  const panel = emergency.nativeEmergencyQuestion(draft).questions[0]
  let calls = 0
  const confirm = async (agent, actual) => {
    assert.strictEqual(agent, exec.agent)
    assert.strictEqual(actual, draft)
    calls++
    return { message: '基础模拟应急请求已受理，执行结果待核实' }
  }
  const result = await emergency.handleNativeEmergencyDecision(exec, draft, answer(panel, '确认执行'), confirm)
  assert.match(result.markdown, /待核实/)
  await emergency.handleNativeEmergencyDecision(exec, draft, answer(panel, '取消执行'), confirm)
  await emergency.handleNativeEmergencyDecision(exec, draft, answer(panel, '确认执行', '请调整基础目标'), confirm)
  assert.equal(calls, 1)
})

test('应急固定交付按来源解析实际工具名，在正文后接续原生问题；未知来源不接管模型', async () => {
  const raw = 'get_emergency_action_result'
  const registered = 'mcp__应急服务改名__get_emergency_action_result'
  const data = { operation_id: operationId, phase: 'READY', execution_status: 'NOT_SUBMITTED', version: 2,
    snapshot_digest: digest, expires_at: future(), snapshot: { action_name: '基础模拟动作', target_name: '基础主机' } }
  const events = eventsFor(registered, data)
  const original = { provider: 'fixture-provider', model: 'basic-model' }
  const chunks = []
  const signal = new AbortController().signal
  let asked = 0

  const hooks = new Map()
  const agent = { id: 'emergency-delivery-fixture', session: { header: { delegationDepth: 0 }, snapshotEvents: () => events } }
  const ctx = {
    on: (name, hook) => hooks.set(name, hook),
    llm: { registerAdapter() {} },
    mcpSessionManager: { resolveTool: (source, name) => source === 'emergency-action' && name === raw ? registered : undefined },
    userQuestions: { async ask({ questions, signal: actualSignal }) {
      asked++
      assert.strictEqual(actualSignal, signal)
      assert.ok(chunks.some(chunk => chunk.type === 'text-delta' && chunk.text.includes('应急指令草案')))
      return answer(questions[0], '取消执行')
    } },
  }
  delivery.apply(ctx)
  emergency.apply(ctx)
  const request = { agent, turn: 1, signal }
  const stream = markAgentLoopRequest({ sessionId: agent.id, signal })
  try {
    const accepted = { kind: 'accept' }
    assert.strictEqual(await hooks.get('tools/post-execute')({ name: registered, agent, arguments: { operationId } },
      { value: { code: '200', data } }, async () => accepted), accepted)
    assert.strictEqual(await hooks.get('agent/request')(request, async () => original), original)
    for await (const chunk of hooks.get('llm/stream')(stream, () => assert.fail('固定回执不能访问模型'))) chunks.push(chunk)
    assert.equal(asked, 1)
    assert.match(chunks.find(chunk => chunk.type === 'block-end')?.block.text ?? '', /已取消执行当前应急指令草案/)

    ctx.mcpSessionManager.resolveTool = () => undefined
    assert.strictEqual(await hooks.get('agent/request')(request, async () => original), original)
    assert.equal(hooks.get('llm/stream')(stream, () => 'model-fallback'), 'model-fallback')
  } finally {
    hooks.get('agent/disposed')({ agent })
  }
})

test('应急确认恢复只接受最新有效草案，已过期或已修改时不沿用', () => {
  const data = { operation_id: operationId, phase: 'READY', execution_status: 'NOT_SUBMITTED', version: 2,
    snapshot_digest: digest, expires_at: future(), snapshot: { action_name: '基础模拟动作', target_name: '基础主机' } }
  const tool = 'mcp__emergency-action__get_emergency_action'
  const events = eventsFor(tool, data)
  assert.equal(emergency.latestDraft(events, 'not-yet-visible').version, 2)
  assert.equal(emergency.latestDraft(eventsFor(tool, { ...data, expires_at: '2000-01-01T00:00:00Z' }), 'not-yet-visible'), null)
  assert.equal(emergency.latestDraft([...events,
    { type: 'tool/call', seq: 3, data: { name: 'mcp__emergency-action__revise_emergency_action' } },
  ], 'not-yet-visible'), null)
})

test('应急签名绑定当前草案版本和摘要，只使用临时密钥', t => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const mockEnvironment = {
    PLATFORM_CONFIRMATION_ISSUER: 'basic-test-issuer',
    EMERGENCY_CONFIRMATION_PRIVATE_KEY_B64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64'),
    EMERGENCY_CONFIRMATION_ACTOR_ID: 'basic-test-user',
    AI_WORKBENCH_EMERGENCY_TENANT_ID: 'basic-test-tenant',
    AI_WORKBENCH_EMERGENCY_WORKSPACE_ID: 'basic-test-workspace',
  }
  const previous = Object.fromEntries(Object.keys(mockEnvironment).map(key => [key, process.env[key]]))
  t.after(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  })
  Object.assign(process.env, mockEnvironment)
  const request = emergency.confirmationRequest('basic-session', emergencyDraft(), Date.now())
  const [encoded, signature] = request.proof.split('.')
  assert.equal(verify('sha256', Buffer.from(encoded, 'ascii'), publicKey, Buffer.from(signature, 'base64url')), true)
  assert.equal(request.expected_version, 2)
  assert.equal(JSON.parse(Buffer.from(encoded, 'base64url')).snapshot_digest, digest)
})

test('辅助、伪造、错信号和已取消的请求不能领走主轮固定回复', async () => {
  const hooks = new Map()
  const runtime = await import('../dsh-home/profiles/web/harness-bundle/plugins/operation-result-delivery.mjs')
  runtime.apply({ on: (name, fn) => hooks.set(name, fn), llm: { registerAdapter() {} } })
  const agent = { id: 'test-delivery', session: { id: 'test-delivery', snapshotEvents: () => [] } }
  const { signal } = new AbortController()
  runtime.queueControlledOutput(agent.id, '已核对原回执')
  await hooks.get('agent/request')({ agent, turn: 1, step: 1, signal }, async () => ({ provider: 'test' }))
  const request = { sessionId: agent.id, signal }
  const stream = value => hooks.get('llm/stream')(value, () => 'next')
  assert.equal(stream(request), 'next')
  for (const change of [{ purpose: 'session-title' }, { purpose: 'compaction' }, { signal: AbortSignal.abort() },
    { signal: new AbortController().signal }]) assert.equal(stream(markAgentLoopRequest({ ...request, ...change })), 'next')
  const chunks = await Array.fromAsync(stream(markAgentLoopRequest(request)))
  assert.equal(chunks.find(row => row.type === 'text-delta').text, '已核对原回执')
  assert.equal(stream(request), 'next')
})
