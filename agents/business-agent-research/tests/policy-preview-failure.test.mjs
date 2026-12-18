import { markAgentLoopRequest } from '@deepseek-ai/dsh-llm'
import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, policyFailure } from '../dsh-home/profiles/web/harness-bundle/plugins/policy-preview-failure.mjs'

const toolName = 'mcp__policy-response-acceptance__policy_change'
const positionRules = 'mcp__policy-response__get_admin_dispatch_task_position_rules'
const taskDetail = 'mcp__policy-response__get_admin_dispatch_task_by_id'
const deviceId = 'dev-test-acl'
const aclBusinessInput = { deviceId, sourceIp: '192.0.2.1', destinationIp: '192.0.2.2', protocol: 'tcp', destinationPort: 443,
  action: 'permit', enabled: '1', bindingScope: 'global', ruleName: '示例规则', positionMode: 'LAST' }
const error = '601 ACL 快照不完整：最新采集尚未完成整批校验，当前保留上次成功快照；配置与运行规则不是同源同批次的完整快照，配置与运行规则摘要不一致，请重新完整采集 ... traceId=test-trace'

const previewFailure = (events, turn, step, composition) => policyFailure(events, turn, step, { composition })

function eventsWith(overrides = {}, request = {}) {
  const change = { deviceId, configKind: 'ACL', operation: 'ADD' }
  const args = { stop: 'preview', changes: [change], ...request }
  const result = { stop: args.stop, stage: 'preview', proceed: false, error, items: [{ status: 'blocked', change }], run_id: 'run-test', ...overrides }
  return [
    { type: 'tool/call', data: { turn: 1, step: 8, name: toolName, callId: 'policy-call', arguments: JSON.stringify(args) } },
    { type: 'tool/result', data: { turn: 1, step: 8, message: { role: 'tool', source: { kind: 'tool', callId: 'policy-call' }, isError: false,
      content: [{ type: 'text', text: JSON.stringify({ ok: true, result }) }] } } },
  ]
}

function toolEvents(name, args, receipt, isError = false) {
  const [call, result] = eventsWith()
  Object.assign(call.data, { name, arguments: JSON.stringify(args) })
  Object.assign(result.data.message, {
    isError, content: [{ type: 'text', text: `${isError ? 'Error: ' : ''}${JSON.stringify(receipt)}` }],
  })
  return [call, result]
}

function blockedItem(outcome) {
  return { items: [{ status: 'blocked', change: { deviceId, configKind: 'ACL', operation: 'ADD' }, ...outcome }], error: undefined }
}

test('SOC 只在文本中报告 ACL 快照不完整时，交付设备侧归因和追踪信息', async () => {
  const hooks = new Map()
  apply({ on: (name, hook) => hooks.set(name, hook), mcpSessionManager: { resolveTool: (source, operation) => `mcp__${source}__${operation}` } })
  const agent = { session: { id: 'test-session', snapshotEvents: eventsWith } }
  const signal = new AbortController().signal
  const step = { agent, turn: 1, step: 9, signal }
  const request = markAgentLoopRequest({ sessionId: agent.session.id, signal })
  await hooks.get('agent/pre-step')(step, async () => ({ kind: 'enter', messages: [] }))
  const output = []
  for await (const block of hooks.get('llm/stream')(request, () => assert.fail('快照阻断摘要由回执直接生成'))) output.push(block)
  assert.deepEqual(output.map(block => block.type), ['block-start', 'text-delta', 'block-end', 'finish'])
  const { text } = output[1]
  assert.match(text, /^\*\*设备侧问题 · ACL 快照尚不可用\*\*/)
  assert.match(text, /未保存任务、未下发/)
  assert.match(text, /最新采集尚未完成整批校验.*当前保留上次成功快照.*不是同源同批次/)
  assert.match(text, /追踪信息：traceId `test-trace`，run_id `run-test`$/)
  assert.doesNotMatch(text, /请重新|下一步|选设备/)

  await hooks.get('agent/pre-step')(step, async () => ({ kind: 'enter', messages: [{ source: { kind: 'user' } }] }))
  assert.equal(hooks.get('llm/stream')(request, () => 'model'), 'model')

  await hooks.get('agent/pre-step')(step, async () => ({ kind: 'enter', messages: [] }))
  const available = { ...request, tools: [{ name: 'mcp__policy-response__get_acl_snapshot_status' }] }
  assert.equal(hooks.get('llm/stream')(available, () => 'model'), 'model')
})

test('输入合同、风险确认、未知来源和异轮结果不贴快照问题标题', () => {
  for (const overrides of [
    { error: '601 未知或缺少枚举值' }, { error: '601 ACL 快照不完整' }, { error: '500 系统繁忙' },
    { error: '601 可写规则集已有规则，请选择现有规则之前' },
    { items: [{ ...blockedItem({}).items[0], preview: { submissionDecision: { status: 'REVIEW_REQUIRED', blocked: false } } }] },
    blockedItem({ preview: { success: true, submissionDecision: { status: 'REVIEW_REQUIRED', blocked: false } } }),
    { proceed: true }, { stage: 'execute' }, { taskId: 'existing-task' },
  ]) {
    assert.equal(previewFailure(eventsWith(overrides), 1, 9, toolName), undefined)
  }
  assert.equal(previewFailure(eventsWith(), 2, 9, toolName), undefined)
  assert.equal(previewFailure(eventsWith(), 1, 10, toolName), undefined)
  assert.equal(previewFailure(eventsWith(), 1, 9, 'mcp__other__policy_change'), undefined)
})

test('依据回执区分 ACL 档案、适配器和归一阶段的阻断', () => {
  const cases = [
    [blockedItem({ error: '601 首条规则缺少受支持的档案声明或当前完整配置与运行快照 traceId=test-trace' }), 'ACL 档案或快照缺失'],
    [blockedItem({ error: '601 当前分析和下发适配器尚未支持该 ACL 的完整结构化条件，仅支持采集和查看' }), 'ACL 适配器能力不足'],
    [blockedItem({ preview: { success: true, submissionDecision: { status: 'INCOMPLETE', blocked: true } } }), 'ACL 规则归一或语义数据不完整'],
  ]
  for (const [outcome, title] of cases) {
    const text = previewFailure(eventsWith(outcome), 1, 9, toolName)
    assert.ok(text.startsWith(`**设备侧问题 · ${title}**`))
    assert.match(text, /未保存任务、未下发/)
  }
})

test('草稿或下发请求实际停在 INCOMPLETE 预览时，报告设备侧阻断与未解析项', () => {
  const unresolved = '运行规则 @57 未完整分析：端口名称尚未解析：ddm-rdb'
  const outcome = blockedItem({ preview: {
    success: true,
    submissionDecision: { status: 'INCOMPLETE', blocked: true },
    precheck: { unanalyzed: [unresolved], baseline: { snapshotAt: '2026-11-18T19:46:09.650862825' } },
  } })
  for (const stop of ['apply', 'draft']) {
    const text = previewFailure(eventsWith(outcome, { stop }), 1, 9, toolName)
    assert.match(text, /^\*\*设备侧问题 · ACL 规则归一或语义数据不完整\*\*/)
    assert.ok(text.includes(unresolved))
    assert.match(text, /未保存任务、未下发/)
    assert.match(text, /snapshotAt `2026-11-18T19:46:09\.650862825`$/)
    assert.doesNotMatch(text, /重新预检|下一步/)
  }
  assert.equal(previewFailure(eventsWith(outcome, { stop: 'apply', taskId: '42' }), 1, 9, toolName), undefined)
  assert.equal(previewFailure(eventsWith({ ...outcome, taskId: '42' }, { stop: 'apply' }), 1, 9, toolName), undefined)
  assert.equal(previewFailure(eventsWith({ ...outcome, stop: 'preview' }, { stop: 'apply' }), 1, 9, toolName), undefined)
})

test('旧 aclAdd 与 changes 业务对象按同一 ACL/ADD 设备和实际停点归因', () => {
  const outcome = blockedItem({ preview: { success: true, submissionDecision: { status: 'INCOMPLETE', blocked: true } } })
  for (const stop of ['preview', 'draft', 'apply']) {
    const old = previewFailure(eventsWith(outcome, { stop, changes: undefined, aclAdd: { deviceId } }), 1, 9, toolName)
    const current = previewFailure(eventsWith(outcome, { stop, changes: aclBusinessInput }), 1, 9, toolName)
    const full = previewFailure(eventsWith(outcome, { stop }), 1, 9, toolName)
    assert.match(old, /^\*\*设备侧问题 · ACL 规则归一或语义数据不完整\*\*/)
    assert.match(old, /SOC 预览阶段停止，未保存任务、未下发/)
    assert.equal(current, full)
    assert.equal(current, old)
  }
  const snapshot = previewFailure(eventsWith(), 1, 9, toolName)
  assert.match(snapshot, /SOC 预览的快照校验环节停止[\s\S]+traceId `test-trace`，run_id `run-test`$/)
  assert.equal(previewFailure(eventsWith({}, { changes: aclBusinessInput }), 1, 9, toolName), snapshot)
})

test('形态混传、设备或操作不一致、停在参数准备时不归因为设备预览失败', () => {
  const preview = { success: true, submissionDecision: { status: 'INCOMPLETE', blocked: true } }
  const outcome = blockedItem({ preview })
  const legacy = { changes: undefined, aclAdd: { deviceId } }
  const simple = { changes: aclBusinessInput }
  for (const invalid of [
    { aclAdd: { deviceId } }, { ...legacy, taskId: '42' }, { ...legacy, aclAdd: { deviceId: 'dev-other' } },
    { ...simple, aclAdd: { deviceId } }, { ...simple, taskId: '42' },
    { changes: { ...aclBusinessInput, deviceId: 'dev-other' } },
    { changes: JSON.stringify(aclBusinessInput) }, { changes: [aclBusinessInput] },
  ]) {
    assert.equal(previewFailure(eventsWith(outcome, invalid), 1, 9, toolName), undefined)
  }
  for (const change of [{ deviceId, configKind: 'ACL', operation: 'MODIFY' }, { deviceId, configKind: 'ROUTE', operation: 'ADD' }]) {
    assert.equal(previewFailure(eventsWith(blockedItem({ preview, change }), simple), 1, 9, toolName), undefined)
  }
  assert.equal(previewFailure(eventsWith({ ...outcome, stage: 'resolve' }, simple), 1, 9, toolName), undefined)
  const args = { stop: 'preview', ...simple }
  const receipt = { ok: false, error: { code: 'workflow_failed', message: '策略参数不在当前枚举中：position_mode' } }
  assert.equal(previewFailure(toolEvents(toolName, args, receipt, true), 1, 9, toolName), undefined)
})

test('本地单条入口保留组合的设备侧失败原因，不把校验拒绝说成 SOC 故障', () => {
  const local = 'preview_single_acl_change'
  const blocked = { ok: true, result: { stop: 'preview', stage: 'preview', proceed: false, run_id: 'run-test',
    ...blockedItem({ error }) } }
  const report = policyFailure(toolEvents(local, aclBusinessInput, blocked), 1, 9, {})
  assert.match(report, /ACL 快照尚不可用/)
  assert.match(report, /未保存任务、未下发/)
  const other = { ...aclBusinessInput, deviceId: 'dev-other' }
  assert.equal(policyFailure(toolEvents(local, other, blocked), 1, 9, {}), undefined)
  assert.equal(policyFailure(toolEvents(local, aclBusinessInput, { ok: false, error: { message: '字段有误' } }, true), 1, 9, {}), undefined)
})

test('程序化 apply 保留写前复核的设备归因，不把取消或未知说成设备失败', () => {
  const name = 'confirm_single_acl_dispatch'
  const requestedChanges = [{ deviceId, configKind: 'ACL', operation: 'ADD' }]
  const blocked = { ok: true, result: { stop: 'apply', stage: 'preview', proceed: false, run_id: 'run-apply',
    requestedChanges, ...blockedItem({ error }) } }
  const summary = policyFailure(toolEvents(name, {}, blocked), 1, 9, {})
  assert.match(summary, /ACL 快照尚不可用[\s\S]+未保存任务、未下发[\s\S]+run_id `run-apply`/u)
  for (const receipt of [{ status: 'cancelled' }, { status: 'dispatch-unknown' },
    { ...blocked, result: { ...blocked.result, requestedChanges: undefined } }]) {
    assert.equal(policyFailure(toolEvents(name, {}, receipt), 1, 9, {}), undefined)
  }
})

test('参考规则查询按采集证据归因，记录实际停点', () => {
  const receipt = { code: 601, success: false, traceId: 'test-trace',
    msg: '参考规则加载失败：归一策略快照未就绪：策略没有当前验证成功的完整批次：本批采集范围未完整成功；运行规则快照未完整发布' }
  const evaluate = (name, value) => policyFailure(toolEvents(name, { deviceId }, value), 1, 9, { positionRules })
  const text = evaluate(positionRules, receipt)
  assert.match(text, /^\*\*设备侧问题 · ACL 采集不完整\*\*/)
  assert.match(text, /插入位置的参考规则查询失败.*这次查询未提交策略或下发设备/)
  assert.match(text, /本批采集范围未完整成功.*运行规则快照未完整发布/)
  assert.match(text, /traceId `test-trace`$/)
  assert.equal(evaluate('untrusted', receipt), undefined)
  assert.equal(evaluate(positionRules, { ...receipt, msg: '参考规则加载失败：参数错误' }), undefined)
  const entityData = 'mcp__policy-response__get_admin_entity_data'
  const entities = toolEvents(entityData, { deviceId }, { code: 200 })
  entities[0].data.callId = 'entity-call'
  entities[1].data.message.source.callId = 'entity-call'
  const position = toolEvents(positionRules, { deviceId }, receipt)
  assert.equal(policyFailure([...entities, ...position], 1, 9, { positionRules, entityData }), text)
  entities[0].data.arguments = JSON.stringify({ deviceId: 'dev-different' })
  assert.equal(policyFailure([...entities, ...position], 1, 9, { positionRules, entityData }), undefined)
})

test('仅将可信设备目录读取失败报为设备侧依赖问题', () => {
  const full = { stop: 'preview', changes: [{ deviceId, configKind: 'ACL' }] }
  const message = '依赖工具发现失败；连接=ai-soc-ingest；阶段=discovery；操作=get_ingest_dispatch_dispatchable_devices；MCP调度状态=400；上游原因=fetch failed'
  const evaluate = (args, message) => previewFailure(toolEvents(toolName, args, { ok: false, error: { code: 'workflow_failed', message } }, true), 1, 9, toolName)
  const text = evaluate(full, message)
  assert.match(text, /^\*\*设备侧问题 · SOC 可下发设备目录查询失败\*\*/)
  assert.match(text, /停在可下发设备目录查询，未进入预览或下发/)
  for (const args of [full, { stop: 'preview', changes: aclBusinessInput }]) {
    assert.equal(evaluate(args, message), text)
    assert.equal(evaluate(args, '执行设备不唯一或不支持下发：待选择'), undefined)
  }
})

test('原任务失败按设备执行记录归因，轮询中与异任务记录不报失败', () => {
  const task = { id: 42, taskNo: 'task-42', status: 'FAILED' }
  const change = { deviceId, configKind: 'ACL', status: 'RENDERED' }
  const data = { task, changes: [change], deviceRuns: [] }
  const detailResponse = (data, id = '42') => policyFailure(toolEvents(taskDetail, { id }, { code: 200, success: true, data }), 1, 9, { taskDetail })
  const text = detailResponse(data)
  assert.match(text, /^\*\*设备侧问题 · SOC 执行结果缺失\*\*/)
  assert.match(text, /ACL 原任务已失败，设备写入结果待确认/)
  assert.match(text, /变更记录显示已渲染/)
  assert.match(text, /taskId `42`，taskNo `task-42`$/)
  const run = { taskId: 42, status: 'FAILED', deviceId, sshTranscript: 'addRule HTTP 200\n回读 HTTP 502' }
  for (const [entry, label] of [['addRule', '写入规则'], ['apply', '应用配置'], ['回读', '规则回读']]) {
    const rendered = detailResponse({ ...data, deviceRuns: [{ ...run, sshTranscript: `${entry} HTTP 502` }] })
    assert.match(rendered, new RegExp(`设备执行失败[\\s\\S]+${label}失败`))
    assert.doesNotMatch(rendered, /addRule|apply|HTTP 502/)
  }
  assert.match(detailResponse({ ...data, deviceRuns: [run] }), /设备执行失败[\s\S]+规则回读失败/)
  assert.equal(detailResponse({ ...data, deviceRuns: [{ ...run, taskId: 43 }] }), undefined)
  assert.equal(detailResponse({ ...data, task: { ...task, status: 'EXECUTING' } }), undefined)
  assert.equal(detailResponse({ ...data, changes: [{ ...change, configKind: 'SCAN' }] }), undefined)
  assert.equal(detailResponse(data, '43'), undefined)
  const result = { stop: 'apply', stage: 'observed', taskId: 42, detail: data, run_id: 'run-test' }
  const observed = request => previewFailure(eventsWith(result, { stop: 'apply', ...request }), 1, 9, toolName)
  const summary = observed()
  assert.match(summary, /SOC 执行结果缺失[\s\S]+run_id `run-test`/)
  assert.equal(observed({ changes: aclBusinessInput }), summary)
  assert.equal(observed({ changes: undefined, taskId: '42' }), summary)
  assert.equal(observed({ changes: aclBusinessInput, taskId: '42' }), undefined)
  assert.equal(observed({ changes: { ...aclBusinessInput, deviceId: 'dev-other' } }), undefined)
})
