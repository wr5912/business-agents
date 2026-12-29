import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import test from 'node:test'
import { runtimeRequire } from '../dsh-home/profiles/web/harness-bundle/plugins/runtime-require.mjs'
import { policyDispatchRules } from '../dsh-home/profiles/web/harness-bundle/plugins/policy-dispatch-approval.mjs'

const require = runtimeRequire()
const { Context } = require('@deepseek-ai/cordis')
const { SystemPrompt } = require('@deepseek-ai/dsh-system-prompt')
const { ToolRuntime } = require('@deepseek-ai/dsh-tools')
const { apply: nativeRegistry } = require('@deepseek-ai/dsh-tool-registry-native')
const { MemorySessionDataService, createLiveSession } = require('@deepseek-ai/dsh-agent-loop-testkit')
const { createScope } = require('@deepseek-ai/dsh-scope')
const { default: ApprovalService } = createRequire(require.resolve('@deepseek-ai/dsh-tools'))('@deepseek-ai/dsh-user-approval')

const tool = 'mcp__policy-response-acceptance__policy_change'
const previewRun = 'run-6d83638a-f61e-4656-b180-d515599bb122'
const draft = { items: [{ change: { deviceId: 'fixture-device', configKind: 'ACL', payload: { action: 'permit', enabled: '1' } },
  precheck: { status: 'READY' } }], requiresRiskAcceptance: false }

async function fixture(t, { user = '准备上述例行变更并请我确认后执行。', answer = 'allowed-once',
  replacePreview = false, noApproval = false, expiresAt = Date.now() + 60_000, queuedUser = false } = {}) {
  const ctx = new Context(), calls = [], questions = []
  t.after(() => ctx.fiber.dispose())
  await ctx.plugin(MemorySessionDataService)
  await ctx.plugin(require('@deepseek-ai/dsh-session-store').default)
  await ctx.plugin(require('@deepseek-ai/dsh-session-projection').default)
  await ctx.plugin({ name: 'reviewed-policy-fixture', apply(inner) {
    new SystemPrompt(inner, SystemPrompt.Config({}))
    new ToolRuntime(inner)
    nativeRegistry(inner)
    inner.provide('mcpSessionManager', { resolveTool: () => tool })
  } })
  if (!noApproval) await ctx.plugin(ApprovalService, { policy: 'ask' })
  const session = await createLiveSession(ctx, { id: 'test-policy-native-approval' })
  const inbox = { nextTurn: [], nextStep: [] }
  const agent = { id: session.id, session, inbox }
  agent.ctx = createScope(ctx, agent).ctx
  const rules = policyDispatchRules(ctx, name => name)
  ctx.on('tools/pre-execute', (exec, next) => rules.beforeExecute(exec, next))
  ctx.tools.guard(exec => rules.denies(exec) ? '原草案已不可用' : undefined)
  ctx.on('approval/request', (request, next) => {
    questions.push(request)
    if (queuedUser) inbox.nextStep.push({ source: { kind: 'user' } })
    return answer === 'unavailable' ? next() : Promise.resolve(answer)
  })
  ctx.tools.register({
    name: tool, description: '离线策略回执，不访问外部服务', parameters: { type: 'object' },
    output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] },
    execute(args) {
      calls.push(args)
      if (args.stop === 'preview') return { ok: true, result: { stop: 'preview', proceed: false, run_id: previewRun,
        approvalExpiresAt: expiresAt, ...(replacePreview ? {} : { approvalPreview: draft }) } }
      return { ok: true }
    },
  })
  session.append('turn/start', { turn: 1 })
  session.append('user/message', { role: 'user', id: 'test-user-message', source: { kind: 'user' },
    content: [{ type: 'text', text: user }] }, { surfaceOp: 'append' })
  let step = 0
  const run = async args => {
    step++
    session.append('step/start', { turn: 1, step })
    const batch = await ctx.tools.execute({ agent, signal: AbortSignal.timeout(4000), log: { turn: 1, step },
      calls: [{ id: `fixture-step-${step}`, name: tool, arguments: JSON.stringify(args) }] })
    return batch.results[0].result
  }
  return { calls, questions, run }
}

const prepare = { stop: 'preview', changes: [{ deviceId: 'fixture-device' }] }
const apply = { stop: 'apply', run_id: previewRun }

test('原生批准后派发同一个工具调用，不接受同一草案再次申请审批', async t => {
  const f = await fixture(t)
  assert.equal((await f.run(prepare)).isError, false)
  assert.equal((await f.run(apply)).isError, false)
  assert.equal(f.questions.length, 1)
  assert.equal(f.questions[0].callId, 'fixture-step-2')
  assert.match(f.questions[0].displayReason.zh, /fixture-device/u)
  assert.match(f.questions[0].displayReason.zh, /审批通过后执行/u)
  assert.equal((await f.run(apply)).isError, true)
  assert.deepEqual(f.calls, [prepare, apply])
})

for (const [label, options, prompts] of [
  ['拒绝', { answer: 'rejected' }, 1],
  ['取消', { answer: 'cancelled' }, 1],
  ['无人应答', { answer: 'unavailable' }, 1],
  ['原生审批服务缺失', { noApproval: true }, 0],
  ['预览过期', { expiresAt: 1 }, 0],
  ['没有可核实的草案', { replacePreview: true }, 0],
  ['仅预览', { user: '请只预览，先不下发。' }, 0],
  ['审批期间有新用户请求', { queuedUser: true }, 1],
]) {
  test(`${label}时不调用编排执行分支`, async t => {
    const f = await fixture(t, options)
    await f.run(prepare)
    assert.equal((await f.run(apply)).isError, true)
    assert.deepEqual(f.calls, [prepare])
    assert.equal(f.questions.length, prompts)
  })
}
