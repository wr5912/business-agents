import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, classifyRecommendations, dispositionReport, prepareDisposition, responseTool } from '../dsh-home/profiles/web/harness-bundle/plugins/incident-response-runtime.mjs'
import { renderIncidentResponse } from '../dsh-home/profiles/web/harness-bundle/plugins/incident-response-presentation.mjs'

const incidentId = 'INC-20261208-000097'
const judgementId = 'JDG-1'
const host = '192.0.2.10'
const target = { host_name: '示例终端', ip: host }
const recommendations = [{ action: '核验示例终端上的样本文件哈希，并隔离该文件；核查目的端口服务用途。', target }]
const wire = data => ({ code: 200, data })
const detail = fields => wire({ incidentId, judgeStatus: 'DONE', latestJudgementId: judgementId, judgeValidationStatus: 'passed',
  judgeEvidenceVersion: 3, judgeBasedEvidenceVersion: 3, ...fields })
const history = (actions = recommendations, fields = {}, originalFields = {}) => wire([{
  incidentId, status: 'DONE', judgementId, validationStatus: 'passed', verdict: 'SUSPICIOUS', ...fields,
  resultJson: JSON.stringify({ incident_id: incidentId, judgement_id: judgementId, status: 'completed', validation: { status: 'passed' },
    result: { verdict: '可疑', unified_event_id: incidentId, recommended_actions: actions }, ...originalFields }),
}])
const emergency = 'mcp__acceptance_verified__emergency_action'
const candidates = 'mcp__policy_verified__get_resp_actions_target_candidates'
const agentList = 'mcp__policy_verified__get_resp_actions_device_agents'
const prepareThreat = 'mcp__threat-compositions__prepare_threat_evidence'
const submitThreat = 'mcp__threat-compositions__submit_threat_judgement'
const render = text => [{ type: 'text', text }]

function harness(request = `研判${incidentId}并处置它`, sourceDetail = detail(), sourceHistory = history()) {
  const hooks = new Map(), counters = { detail: 0, history: 0 }, signal = new AbortController().signal
  let seq = 0, tool, guard
  const events = []
  const append = (type, data) => events.push({ type, data, seq: ++seq })
  append('turn/start', { turn: 1 })
  append('user/message', { id: 'human-1', source: { kind: 'user' }, content: render(request) })
  const agent = { session: { id: 'session-fixture', header: { delegationDepth: 0 }, snapshotEvents: () => events } }
  apply({ tools: { register: definition => tool = definition, guard: fn => guard = fn },
    on: (name, fn) => hooks.set(name, fn), mcpSessionManager: {
      groupUrl: () => 'https://svc.invalid/mcp/groups/threat-compositions/v2', groupFetch: () => () => assert.fail('不接入现场'),
      resolveTool(group, raw) {
        if (group === 'policy-response-acceptance' && raw === 'emergency_action') return emergency
        if (group === 'policy-response' && raw === 'get_resp_actions_target_candidates') return candidates
        if (group === 'policy-response' && raw === 'get_resp_actions_device_agents') return agentList
        if (group === 'threat-compositions' && raw === 'prepare_threat_evidence') return prepareThreat
        if (group === 'threat-compositions' && raw === 'submit_threat_judgement') return submitThreat
      },
    } }, {}, { openReader: async () => ({ read: async id => { assert.equal(id, incidentId); counters.detail++; return sourceDetail },
    readJudgements: async id => { assert.equal(id, incidentId); counters.history++; return sourceHistory }, close: async () => {} }) })
  function record(name, args, result, error = false) {
    const id = `call-${seq}`
    append('tool/call', { name, callId: id, turn: 1, step: 1, arguments: JSON.stringify(args) })
    append('tool/result', { turn: 1, step: 1, message: { role: 'tool', toolCallId: id, source: { kind: 'tool', callId: id },
      content: render((error ? 'Error: ' : '') + (typeof result === 'string' ? result : JSON.stringify(result))), isError: error } })
  }
  return { counters, events, record, guard: (name, args = {}) => guard({ name, arguments: args, agent }),
    setDetail(value) { sourceDetail = value },
    async prepare(args = { mode: 'prepare', incidentId }) {
      const result = await tool.execute(args, { agent, signal })
      record(responseTool, args, result)
      return result
    },
    async stream(tools = [{ name: responseTool }]) {
      await hooks.get('agent/pre-step')({ agent, turn: 1, signal }, () => {})
      const chunks = []
      for await (const chunk of hooks.get('llm/stream')({ sessionId: agent.session.id, signal, tools }, async function* () { yield { type: 'fallback' } })) chunks.push(chunk)
      return chunks
    },
  }
}

test('明确事件先只读核对；文件项固定输出，不走设备或确认', async () => {
  const f = harness()
  const first = (await f.stream()).find(chunk => chunk.type === 'block-end')?.block
  assert.equal(first.name, responseTool)
  assert.deepEqual(JSON.parse(first.arguments), { mode: 'prepare', incidentId })
  const result = await f.prepare()
  assert.equal(result.plan.status, 'ready')
  assert.deepEqual(result.plan.immediate, [])
  assert.deepEqual(f.counters, { detail: 1, history: 1 })
  for (const name of [emergency, candidates, 'ask_user_question', 'mcp__soc-readonly__list_soc_asset', 'mcp__other__execute_resp_agent_actions', 'mcp__host-management__sendHmCmdUsingPOST']) {
    assert.ok(f.guard(name), name)
  }
  const shown = (await f.stream()).find(chunk => chunk.type === 'text-delta')?.text
  assert.equal(shown, result.summary)
  assert.match(shown, /📌.*可疑[\s\S]*处置状态[\s\S]*有 2 项待人工核验，无可直接下发的动作[\s\S]*🔎.*人工核验[\s\S]*隔离该文件/u)
  assert.doesNotMatch(shown, /立即处置/u)
  assert.doesNotMatch(shown, /自封网络|追踪信息|下发通道/u)
})

test('文件核查和文件隔离保持关联，并与流量核查区分', () => {
  const action = '核查 C:\\Temp\\sample.exe 文件哈希、数字签名与用户来源，并隔离该文件；同时核查 192.0.2.20 的流量内容与目的主机身份'
  const reason = '发现可疑文件及异常通信，需要核实关联'
  const result = classifyRecommendations([{ action, reason, target, priority: 'P1' }])
  assert.deepEqual(result.immediate, [])
  assert.deepEqual(result.alternatives, [])
  assert.deepEqual(result.manual.map(item => item.quote), [
    '核查 C:\\Temp\\sample.exe 文件哈希、数字签名与用户来源，并隔离该文件',
    '核查 192.0.2.20 的流量内容与目的主机身份',
  ])
  for (const item of result.manual) {
    assert.equal(item.originalAction, action)
    assert.equal(item.originalReason, reason)
    assert.equal(item.priority, 'P1')
  }
  for (const conditional of [
    { action: `若确认恶意，${action}`, reason },
    { action, reason: '仅在确认恶意后执行' },
  ]) {
    const guarded = classifyRecommendations([{ ...conditional, target }])
    assert.deepEqual(guarded.immediate, [])
    assert.deepEqual(guarded.alternatives, [])
    assert.equal(guarded.manual.length, 1)
    assert.equal(guarded.manual[0].quote, conditional.action)
    assert.equal(guarded.manual[0].originalReason, conditional.reason)
  }
})

test('独立主机网络项与文件项分开，边界不自动升级', () => {
  const classify = action => classifyRecommendations([{ action, target }])
  assert.equal(classify('隔离主机上的文件。').immediate.length, 0)
  assert.equal(classify('如有必要，执行主机自封网络。').immediate.length, 0)
  assert.equal(classify('隔离主机。').immediate.length, 0)
  assert.equal(classify(`不应封禁源 IP ${host}。`).immediate.length, 0)
  const result = classify('核验样本；执行主机自封网络。')
  assert.equal(result.manual.length, 1)
  assert.equal(result.immediate[0].actionKey, 'host-selfblock-net')
})

test('明确源地址阻断绑定受影响主机，不将普通隔离等同于立即自封', () => {
  const source = '192.0.2.20'
  const block = classifyRecommendations([{ action: `封禁源 IP ${source}`, target }])
  assert.equal(block.immediate.length, 1)
  assert.equal(block.immediate[0].actionKey, 'host-block-ip')
  assert.equal(block.immediate[0].ip, host)
  assert.equal(block.immediate[0].srcIp, source)
  const isolation = classifyRecommendations([{ action: '隔离主机', target }])
  assert.deepEqual(isolation.immediate, [])
  assert.equal(isolation.alternatives[0]?.actionKey, 'host-selfblock-net')
})

test('评估网络隔离与取证清理逐项保留原范围，不查询设备或进入编排', async () => {
  const scope = '核查并处置示例终端上的两个样本';
  const action = `${scope}：提取样本、终止进程、清除计划任务并评估网络隔离`
  const reason = '样本行为和关联记录需要核对'
  const f = harness(`处置 ${incidentId}，只核对候选，不预览、不执行、不下发`, detail(), history([{ action, reason, target, priority: 'P1' }]))
  const { plan, summary } = await f.prepare()
  assert.equal(plan.adviceStatus, 'present')
  assert.deepEqual(plan.manual.map(item => item.quote), ['提取样本', '终止进程', '清除计划任务', '评估网络隔离'])
  assert.ok(plan.manual.every(item => item.scope === scope && item.originalAction === action
    && item.originalReason === reason && item.priority === 'P1' && !item.actionKey && !item.confirmLabel))
  assert.deepEqual(plan.alternatives, [])
  assert.deepEqual(plan.immediate, [])
  assert.match(summary, /处置状态[\s\S]*有 4 项待人工核验/u)
  assert.match(summary, /人工核验[\s\S]*原建议范围[^\n]*原建议理由[^\n]*\n\n- 提取样本[^\n]*\n- 终止进程[^\n]*\n- 清除计划任务[^\n]*\n- 评估网络隔离/u)
  for (const label of ['原建议范围', '原建议理由']) assert.equal(summary.split(label).length - 1, 1)
  assert.doesNotMatch(summary, /原研判未给出处置建议|立即处置|^- .*原建议/mu)
  for (const name of [candidates, agentList, emergency, 'ask_user_question']) assert.ok(f.guard(name), name)
})

test('评估复合建议保留跨项条件、否定、备选和对象，不拆出无条件动作', () => {
  const action = '核查并处置示例终端上的两个样本：提取样本、终止进程、清除计划任务并评估网络隔离'
  for (const [text, reason] of [[`若确认恶意，${action}`, ''], [action, '只有完成证据保全后才执行'],
    [action.replace('终止进程', '不要终止进程'), ''], [action.replace('清除计划任务', '清除或保留计划任务'), ''],
    [action.replace('、终止进程', '（应先保全），必要时终止进程'), ''], [action.replace('评估网络隔离', '评估网络隔离后再封禁源 IP 192.0.2.20'), '']]) {
    const { manual, immediate, alternatives } = classifyRecommendations([{ action: text, reason, target }])
    assert.deepEqual(manual.map(item => item.quote), [text], text)
    assert.deepEqual(immediate, [], text)
    assert.deepEqual(alternatives, [], text)
  }
})

test('仅把可核对的空建议表述为空；缺失、读失败及快速研判另行说明', async () => {
  const empty = await harness(undefined, detail(), history([])).prepare()
  assert.equal(empty.plan.adviceStatus, 'empty')
  assert.match(empty.summary, /处置状态[\s\S]*原研判未给出处置建议，未下发[\s\S]*后续跟进[\s\S]*人工评估/u)
  assert.doesNotMatch(empty.summary, /立即处置|人工核验|^- 无。$/mu)
  assert.deepEqual([empty.plan.immediate, empty.plan.alternatives, empty.plan.manual], [[], [], []])
  const missing = await harness(undefined, detail(), history(undefined, {}, { result: { verdict: '可疑' } })).prepare()
  const failed = await harness(undefined, detail(), { code: 503 }).prepare()
  for (const value of [missing, failed]) {
    assert.equal(value.plan.status, 'unavailable')
    assert.doesNotMatch(value.message, /原研判未给出/u)
  }
  const status = 'not_applicable_fast_classification'
  const fast = await harness(undefined, detail({ judgeValidationStatus: status }), history(undefined, { validationStatus: status },
    { validation: { status }, result: { verdict: '可疑' } })).prepare()
  assert.equal(fast.plan.adviceStatus, 'not_applicable')
  assert.match(fast.summary, /本次快速研判未提供处置建议/u)
})

test('条件、备选、对象冲突及通信方向不明均不能成为立即执行项', () => {
  const rows = [
    { action: '若确认恶意，封禁源 IP 192.0.2.20', target },
    { action: '封禁源 IP 192.0.2.20 或隔离主机', target },
    { action: '封禁源 IP 192.0.2.20', reason: '确认恶意后再执行', target },
    { action: '主机自封网络', reason: '视情况执行', target },
    { action: '主机自封网络 192.0.2.99', target },
    { action: '封禁源 IP 192.0.2.10', target },
    { action: '阻断 IP 192.0.2.20', target },
    { action: '阻断与 192.0.2.20 的通信', target },
    { action: '封禁目的 IP 192.0.2.20', target },
    { action: '封禁源 IP 192.0.2.20', target: { host_name: '示例终端' } },
  ]
  for (const row of rows) {
    const result = classifyRecommendations([row])
    assert.deepEqual(result.immediate, [], `${row.action} ${row.reason ?? ''}`)
    assert.ok(result.manual.length || result.alternatives.length, `建议不能丢失：${row.action}`)
  }
})

test('主机相关端口通信阻断保留建议语义，但不能直接执行', () => {
  for (const action of [
    '阻断主机 192.0.2.10 与 192.0.2.20 的 443 端口通信',
    '限制主机 192.0.2.10 访问 192.0.2.20 的 8080 端口',
  ]) {
    const result = classifyRecommendations([{ action, target, priority: 'P1' }])
    assert.deepEqual(result.immediate, [], action)
    assert.deepEqual(result.alternatives, [], action)
    assert.equal(result.manual.length, 1, action)
    assert.equal(result.manual[0].quote, action)
    assert.equal(result.manual[0].priority, 'P1')
    const description = result.manual[0].descriptions?.find(item => item.kind === 'host-communication-block')
    assert.ok(description, action)
    assert.equal(description.originalAction, action)
    assert.equal(description.executable, false)
  }
})

test('条件阻断和主机对象冲突保留原建议，不解锁通信处置', () => {
  for (const action of [
    '若异常持续，阻断主机 192.0.2.10 与 192.0.2.20 的通信',
    '阻断主机 192.0.2.99 与 192.0.2.20 的通信',
    '阻断主机 192.0.2.10 与 192.0.2.20 的通信或隔离主机',
  ]) {
    const result = classifyRecommendations([{ action, target, priority: 'P1' }])
    assert.deepEqual(result.immediate, [], action)
    assert.deepEqual(result.alternatives, [], action)
    const manual = result.manual.find(item => item.quote === action)
    assert.ok(manual, `须保留建议原文：${action}`)
    const description = manual.descriptions?.find(item => item.kind === 'host-communication-block')
    assert.ok(description, action)
    assert.equal(description.originalAction, action)
    assert.equal(description.executable, false)
    if (action.startsWith('若') || action.includes('或')) assert.equal(description.qualified, true)
  }
})

test('研判来源过期、身份不符或缺少原建议时不生成处置事项', async () => {
  for (const [a, b] of [[detail({ judgeEvidenceVersion: 4 }), history()], [detail(), history([], { incidentId: 'INC-20261208-000099' })],
    [detail(), history([], {}, { judgement_id: 'JDG-other' })], [detail(), history(undefined, {}, { result: { verdict: '可疑' } })]]) {
    assert.notEqual(prepareDisposition(incidentId, undefined, a, b).status, 'ready')
  }
  const f = harness(`处置 ${incidentId}`, detail({ judgeStatus: null, latestJudgementId: null }))
  const result = await f.prepare()
  assert.equal(result.plan.status, 'unjudged')
  assert.deepEqual(f.counters, { detail: 1, history: 0 })
  assert.ok(f.guard('mcp__threat-compositions__prepare_threat_evidence', { incident_id: incidentId }))
  assert.match((await f.stream()).find(chunk => chunk.type === 'text-delta')?.text, /尚无有效研判/u)
  const both = harness(undefined, detail({ judgeStatus: null, latestJudgementId: null }))
  await both.prepare()
  assert.equal(both.guard('mcp__threat-compositions__prepare_threat_evidence', { incident_id: incidentId }), undefined)
  assert.ok(both.guard('mcp__threat-compositions__prepare_threat_evidence', { incident_id: 'INC-20261208-000099' }))
})

test('明确要求先研判再处置：仅对指定未研判事件启动一次正式研判', async () => {
  const tools = [{ name: responseTool }, { name: 'skill' }, { name: prepareThreat }, { name: emergency }]
  const callFrom = async f => (await f.stream(tools)).find(chunk => chunk.type === 'block-end')?.block
  for (const request of [
    `${incidentId}把他研判了并且处置`,
    `请先研判 ${incidentId}，再处置`,
    `研判 ${incidentId} 并处置`,
  ]) {
    const f = harness(request, detail({ judgeStatus: 'NONE', latestJudgementId: null }))
    assert.equal((await callFrom(f)).name, responseTool)
    const initial = await f.prepare()
    assert.equal(initial.plan.status, 'unjudged')
    assert.match(initial.message, /先办理同一事件的研判/u)
    const skill = await callFrom(f)
    assert.equal(skill.name, 'skill')
    const skillArgs = JSON.parse(skill.arguments)
    assert.deepEqual(skillArgs, { name: 'threat-analysis' })
    f.record(skill.name, skillArgs, '研判规则')
    const prepare = await callFrom(f)
    assert.equal(prepare.name, prepareThreat)
    const args = JSON.parse(prepare.arguments)
    assert.deepEqual(args, { incident_id: incidentId })
    assert.equal(f.guard(prepareThreat, args), undefined)
    assert.ok(f.guard(prepareThreat, { incident_id: 'INC-20261208-000099' }))
    assert.ok(f.guard(prepareThreat, { ...args, next_pending: true }))
    assert.ok(f.guard('mcp__other__prepare_threat_evidence', args))
    assert.ok(f.guard(emergency, { actionKey: 'host-selfblock-net', stop: 'execute' }))
    const evidenceRun = 'run-11111111-1111-4111-8111-111111111111'
    f.record(prepareThreat, args, { ok: true, result: { incident_id: incidentId, status: 'full',
      claim_status: 'claimed', run_id: evidenceRun, judgement_id: judgementId } })
    assert.deepEqual(await f.stream(tools), [{ type: 'fallback' }])
    assert.ok(f.guard(prepareThreat, args))
    f.record(submitThreat, { run_id: evidenceRun }, { ok: true, result: { status: 'validation_failed' } })
    assert.deepEqual(await f.stream(tools), [{ type: 'fallback' }])
    assert.deepEqual(f.counters, { detail: 1, history: 0 })
    f.record(submitThreat, { run_id: evidenceRun }, `本次威胁研判\n\n**事件 ID：** ${incidentId}\n\n**研判结论：** 可疑\n\n**推理摘要：** 示例`)
    f.setDetail(detail())
    const handoff = await callFrom(f)
    assert.equal(handoff.name, responseTool)
    assert.deepEqual(JSON.parse(handoff.arguments), { mode: 'prepare', incidentId })
    const result = await f.prepare()
    assert.equal(result.plan.status, 'ready')
    assert.equal(result.plan.judgementId, judgementId)
    assert.deepEqual(f.counters, { detail: 2, history: 1 })
    assert.ok(f.guard(emergency, { actionKey: 'host-selfblock-net', stop: 'execute' }))
  }
})

test('只处置、禁止重新研判、只读或咨询不启动正式研判', async () => {
  const tools = [{ name: responseTool }, { name: 'skill' }, { name: prepareThreat }]
  for (const request of [
    `只处置 ${incidentId}`,
    `${incidentId}按已有研判处置，不要再重新研判`,
    `不要研判 ${incidentId}，研判了并且处置只是举例`,
    `研判 ${incidentId} 并处置，只核对候选`,
    `如何对 ${incidentId} 研判并且处置？`,
  ]) {
    const f = harness(request, detail({ judgeStatus: 'NONE', latestJudgementId: null }))
    await f.prepare()
    assert.ok(f.guard(prepareThreat, { incident_id: incidentId }))
    const chunks = await f.stream(tools)
    assert.match(chunks.find(chunk => chunk.type === 'text-delta')?.text, /尚无有效研判/u)
    assert.ok(!chunks.some(chunk => chunk.block?.type === 'tool-call'))
  }
})

test('研判回执不放行另一复核记录，缺入口不冒称研判已启动', async () => {
  const request = `${incidentId}把他研判了并且处置`
  const pending = detail({ judgeStatus: 'NONE', latestJudgementId: null })
  const g = harness(request, pending)
  await g.prepare()
  assert.match((await g.stream()).find(chunk => chunk.type === 'text-delta')?.text, /缺少研判入口.*未启动/u)

  const f = harness(request, pending)
  await f.prepare()
  const evidenceRun = 'run-11111111-1111-4111-8111-111111111111'
  f.record(prepareThreat, { incident_id: incidentId }, { ok: true, result: { incident_id: incidentId, status: 'full',
    claim_status: 'claimed', run_id: evidenceRun, judgement_id: judgementId } })
  f.record(submitThreat, { run_id: evidenceRun }, `本次威胁研判\n\n**事件 ID：** ${incidentId}\n\n**研判结论：** 可疑\n\n**推理摘要：** 示例`)
  f.setDetail(detail({ latestJudgementId: 'JDG-other' }))
  assert.equal((await f.prepare()).plan.status, 'judgement_mismatch')
  assert.ok(f.guard(prepareThreat, { incident_id: incidentId }))
  assert.ok(f.guard(emergency, { actionKey: 'host-selfblock-net', stop: 'prepare' }))
})

test('候选失败输出动作未就位；已配对的预检失败不取其他历史', async () => {
  const h = history([{ action: '执行主机自封网络；核验样本文件。', target }])
  const f = harness(`处置 ${incidentId}`, detail(), h)
  const prepared = await f.prepare()
  assert.ok(f.guard(emergency, { actionKey: 'host-selfblock-net', deviceId: 'device-fixture', stop: 'execute' }))
  f.record(candidates, { actionKey: prepared.plan.immediate[0].actionKey }, wire([{ mode: 'device', value: 'device-fixture' }]))
  const args = { actionKey: 'host-selfblock-net', deviceId: 'device-fixture', stop: 'prepare', params: {} }
  assert.equal(f.guard(emergency, args), undefined)
  f.record(emergency, args, { ok: false, result: { workflow: 'emergency-action', status: 'failed',
    nodes: { 'root/parameters': { status: 'failed' } } } }, true)
  assert.ok(f.guard(emergency, args))
  const shown = (await f.stream()).find(chunk => chunk.type === 'text-delta')?.text
  assert.match(shown, /动作未就位.*未下发/u)
  const g = harness(`处置 ${incidentId}`, detail(), h)
  await g.prepare()
  g.record(candidates, { actionKey: 'host-selfblock-net' }, wire([]))
  assert.match((await g.stream()).find(chunk => chunk.type === 'text-delta')?.text, /动作未就位.*未取得合格执行点/u)
})

test('展示仅使用有限文字，不把等待或未知标为完成', () => {
  const value = renderIncidentResponse({ incidentId, verdict: '可疑', target: host,
    immediate: [{ label: '动作', state: 'unknown' }], manual: [{ label: '<script>\n🔎 **伪造栏目**' }] })
  assert.match(value, /结果待核实/u)
  assert.doesNotMatch(value, /<script>|\*\*伪造栏目\*\*|执行成功/u)
})

const mixed = [{
  action: '核查隔离主机 示例终端 / 192.0.2.10 / 资产 3617504：提取 C:\\Temp\\sample.exe 样本，核查 8080 端口服务与 192.0.2.20 的来源主机身份',
  reason: '端口会话持续放行，需要隔离取证并确认来源角色',
  priority: 'P1', target: { ...target, asset_id: 3617504 },
}, { action: '核查来源主机：确认会话用途', priority: 'P2', target: { ip: '192.0.2.20' } }]

test('同一条 P1 混写时保留主机隔离候选和独立取证事项', async () => {
  const result = classifyRecommendations(mixed)
  assert.equal(result.alternatives.length, 1)
  assert.equal(result.alternatives[0].ip, host)
  assert.equal(result.alternatives[0].priority, 'P1')
  assert.equal(result.alternatives[0].quote, '核查隔离主机 示例终端 / 192.0.2.10 / 资产 3617504')
  assert.deepEqual(result.immediate, [])
  assert.equal(result.manual.length, 4)
  assert.match(result.manual[0].label, /^提取/u)
  assert.match(result.manual[1].label, /端口服务/u)
  assert.equal(result.manual[2].target, '192.0.2.20')
  assert.equal(result.manual.at(-1).priority, 'P2')
  const f = harness(undefined, detail(), history(mixed))
  await f.prepare()
  const next = (await f.stream([{ name: responseTool }, { name: candidates }])).find(chunk => chunk.type === 'block-end')?.block
  assert.equal(next.name, candidates)
  const query = { actionKey: 'host-selfblock-net' }
  assert.deepEqual(JSON.parse(next.arguments), query)
  assert.equal(f.guard(candidates, query), undefined)
  assert.ok(f.guard('mcp__foreign__get_resp_actions_target_candidates', query))
  f.record(candidates, query, wire([{ mode: 'device', value: 'device-fixture' }]))
  const terminalQuery = { deviceId: 'device-fixture' }
  assert.equal(f.guard(agentList, terminalQuery), undefined)
  assert.ok(f.guard(agentList, { deviceId: 'unrelated' }))
  f.record(agentList, terminalQuery, wire([{ ip: host, managedAssetId: '3617504', agentId: '006' }]))
  for (const stop of ['prepare', 'preview', 'execute']) assert.ok(f.guard(emergency, { actionKey: 'host-selfblock-net', deviceId: 'device-fixture', stop }))
  assert.ok(f.guard('ask_user_question'))
  const shown = (await f.stream()).find(chunk => chunk.type === 'text-delta')?.text
  assert.match(shown, /自封网络候选.*目录匹配.*本机限网，非摘网/u)
  assert.match(shown, /人工核验[\s\S]*提取[\s\S]*核查/u)
  assert.doesNotMatch(shown, /已下发|执行成功/u)
})

test('仅限同案明确主机对象，前置、否定、状态核查、文件和摘网不生成自封候选', () => {
  for (const action of ['检查主机是否已经隔离', '核查隔离主机：提取样本', '核查隔离主机 192.0.2.90：提取样本', '不要隔离主机；提取样本',
    '确认异常后再隔离主机', '隔离主机上的文件', '隔离主机并在交换机摘网', '隔离主机并提取样本（此前曾隔离）']) {
    const reason = action === '核查隔离主机：提取样本' ? '核查样本来源' : '需要隔离取证'
    const result = classifyRecommendations([{ action, reason, target }])
    assert.equal(result.alternatives.length, 0, action)
    assert.equal(result.immediate.length, 0, action)
  }
  const result = classifyRecommendations([{ action: '隔离主机并提取样本；核验登录记录', target, priority: 'P2' }, { action: '隔离主机', target, priority: 'P1' }])
  assert.equal(result.alternatives.length, 1)
  assert.equal(result.alternatives[0].priority, 'P1')
  assert.equal(result.manual.length, 2)
})

test('不丢弃条件，人工简报展示原建议理由', () => {
  for (const action of ['仅在确认恶意时，封禁源 IP 192.0.2.20', '封禁源 IP 192.0.2.20；未经审批不执行', '除非确认恶意；封禁源 IP 192.0.2.20']) {
    const result = classifyRecommendations([{ action, target }])
    assert.deepEqual(result.immediate, [], action)
    assert.deepEqual(result.alternatives, [], action)
    assert.equal(result.manual[0].label, action)
  }
  const result = classifyRecommendations([{ action: '封禁源 IP 192.0.2.20', reason: '确认恶意后再执行', target }])
  const shown = renderIncidentResponse({ incidentId, verdict: '可疑', ...result })
  assert.match(shown, /确认恶意后再执行/u)
})

test('多个主机的同类动作不能互相继承回执', () => {
  const items = classifyRecommendations([{ action: '执行主机自封网络', target },
    { action: '执行主机自封网络', target: { host_name: '另一终端', ip: '192.0.2.11' } }])
  const turn = { events: [] }
  const report = dispositionReport(turn, { plan: { ...items }, seq: 0 }, emergency, candidates)
  assert.deepEqual(report.immediate.map(item => item.state), ['unknown', 'unknown'])
})

const ambiguous = [{ action: '提取样本以及核查来源，并对会话用途进行复核', reason: '需要核对同一端点', target, priority: 'P2' }]
const spans = (...quotes) => quotes.map(quote => ({ recommendation: 0, quote }))

test('语义补拆只接受可逐字回指的完整顺序片段，且不解锁下发', async () => {
  const f = harness(undefined, detail(), history(ambiguous))
  const initial = await f.prepare()
  assert.equal(initial.plan.pending.length, 1)
  assert.deepEqual(await f.stream(), [{ type: 'fallback' }])
  const invalid = await f.prepare({ mode: 'refine', incidentId, spans: spans('隔离主机', '核查来源') })
  assert.deepEqual(invalid.plan.manual, initial.plan.manual)
  assert.deepEqual(invalid.plan.immediate, [])
  assert.deepEqual(invalid.plan.alternatives, [])
  assert.ok(f.guard(emergency, { actionKey: 'host-selfblock-net', deviceId: 'device-fixture', stop: 'execute' }))
  const g = harness(undefined, detail(), history([{ ...ambiguous[0], action: '提取样本以及核查来源，并确认会话用途' }]))
  const unresolved = await g.prepare()
  assert.equal(unresolved.plan.pending, undefined)
  const h = harness(undefined, detail(), history([{ ...ambiguous[0], action: '提取样本以及核查来源，并对会话复核' }]))
  await h.prepare()
  const result = await h.prepare({ mode: 'refine', incidentId, spans: spans('提取样本', '核查来源', '对会话复核') })
  assert.deepEqual(result.plan.manual.map(item => item.label), ['提取样本', '核查来源', '对会话复核'])
  assert.equal(result.plan.pending, undefined)
  assert.deepEqual(result.plan.immediate, [])
})

const namedTarget = { host_name: 'web PC', ip: '192.0.2.99', asset_id: '3617504' }
const namedIsolation = '立即隔离 web PC（192.0.2.99）'
const isolationAdvice = (action, scope = namedTarget) => ({ action, target: scope, priority: 'P1', reason: '需防止进一步影响扩散' })

test('按同案主机名和地址匹配，不要求在名称前加「主机」', () => {
  for (const action of [namedIsolation, '立即隔离主机 web PC / 192.0.2.99', '立即隔离 web PC(192.0.2.99)',
    '立即隔离主机 web PC（192.0.2.99） / 资产 3617504', '立即隔离 web PC', '立即隔离 192.0.2.99']) {
    const { alternatives, immediate, manual } = classifyRecommendations([isolationAdvice(action)])
    assert.deepEqual(alternatives.map(({ ip, actionKey, quote }) => ({ ip, actionKey, quote })), [
      { ip: namedTarget.ip, actionKey: 'host-selfblock-net', quote: action },
    ])
    assert.deepEqual(immediate, [], action)
    assert.deepEqual(manual, [], action)
  }
})

test('隔离对象不明、同案地址冲突或文件隔离不生成主机候选', () => {
  for (const action of ['立即隔离', '立即隔离 web PC（192.0.2.98）', '立即隔离 other PC（192.0.2.99）',
    '立即隔离主机 web PC / 192.0.2.99 / 192.0.2.98', '立即隔离主机 web PC（192.0.2.99） / 资产 3617505',
    '立即隔离 web PC（192.0.2.99）上的文件', '立即隔离 web PC 的样本文件', '评估隔离 web PC（192.0.2.99）',
    '不要隔离 web PC（192.0.2.99）', '确认异常后再隔离 web PC（192.0.2.99）']) {
    const result = classifyRecommendations([isolationAdvice(action)])
    assert.deepEqual(result.alternatives, [], action)
    assert.deepEqual(result.immediate, [], action)
  }
  const result = classifyRecommendations([isolationAdvice(namedIsolation, { host_name: namedTarget.host_name })])
  assert.deepEqual(result.alternatives, [])
})

test('复合建议分开两项主机候选，逐项只读查目录，保留人工清理和取证', async () => {
  const action = '立即隔离主机并查杀：确认示例程序均为恶意程序，应断网隔离、清除临时目录载荷、封禁 192.0.2.20 到该主机 8080 端口的通信并全面取证'
  const f = harness(`按已有研判梳理 ${incidentId} 的处置事项，只核对候选，不预览、不执行、不下发。`, detail(),
    history([{ action, reason: '发现异常活动', target: namedTarget, priority: 'P1' }]))
  const { plan } = await f.prepare()
  assert.deepEqual(plan.immediate, [])
  const [isolate, block] = plan.alternatives
  assert.equal(plan.alternatives.length, 2)
  assert.equal(isolate.actionKey, 'host-selfblock-net')
  assert.deepEqual([block.actionKey, block.srcIp, block.ip, block.port, block.assetId],
    ['host-block-ip-port', '192.0.2.20', namedTarget.ip, 8080, namedTarget.asset_id])
  assert.deepEqual(plan.manual.map(item => item.quote), ['查杀：确认示例程序均为恶意程序', '清除临时目录载荷', '全面取证'])
  assert.ok([...plan.manual, ...plan.alternatives].every(item => item.originalAction === action && !item.confirmLabel))
  const tools = [responseTool, candidates, agentList, emergency].map(name => ({ name }))
  for (const item of plan.alternatives) {
    const call = (await f.stream(tools)).find(chunk => chunk.type === 'block-end')?.block
    const args = { actionKey: item.actionKey }
    assert.equal(call.name, candidates)
    assert.deepEqual(JSON.parse(call.arguments), args)
    assert.equal(f.guard(candidates, args), undefined)
    const deviceId = item === isolate ? 'manager-isolate' : 'manager-block'
    f.record(candidates, args, wire([{ mode: 'device', value: deviceId }]))
    const terminalCall = (await f.stream(tools)).find(chunk => chunk.type === 'block-end')?.block
    assert.equal(terminalCall.name, agentList)
    assert.deepEqual(JSON.parse(terminalCall.arguments), { deviceId })
    assert.equal(f.guard(agentList, { deviceId }), undefined)
    assert.ok(f.guard('mcp__foreign__get_resp_actions_device_agents', { deviceId }))
    f.record(agentList, { deviceId }, wire([{ ip: namedTarget.ip, agentId: '006', managedAssetId: item === isolate ? namedTarget.asset_id : 'other-asset' }]))
    for (const stop of ['prepare', 'preview', 'execute']) assert.ok(f.guard(emergency, { actionKey: item.actionKey, deviceId, stop }))
  }
  const shown = (await f.stream(tools)).find(chunk => chunk.type === 'text-delta')?.text
  assert.match(shown, /本机自封网络候选.*目录匹配.*非摘网/u)
  assert.match(shown, /通信阻断候选.*8080.*动作未就位/u)
  assert.match(shown, /人工核验[\s\S]*查杀[\s\S]*清除[\s\S]*取证/u)
  assert.ok(f.guard('ask_user_question'))
})

test('同地址异名只能报告身份有歧义，并注明只读核对的研判', async () => {
  const f = harness(undefined, detail(), history([isolationAdvice(namedIsolation)]))
  const { plan } = await f.prepare()
  const { actionKey } = plan.alternatives[0]
  const deviceId = 'test-directory'
  f.record(candidates, { actionKey }, wire([{ mode: 'device', value: deviceId }]))
  f.record(agentList, { deviceId }, wire([{ ip: namedTarget.ip, hostname: 'other-host', agentId: '005' }]))
  const shown = (await f.stream()).find(chunk => chunk.type === 'text-delta')?.text
  assert.match(shown, /当前有效研判：JDG-1/u)
  assert.match(shown, /主机名不一致.*歧义.*未下发.*other-host/u)
  assert.doesNotMatch(shown, /目录匹配/u)
  assert.ok(f.guard(emergency, { actionKey, deviceId, stop: 'prepare' }))
})

test('按原 P1 的混合写法拆出命名终端，只读查候选而不解锁应急编排', async () => {
  const advice = isolationAdvice(`${namedIsolation}并核查两个文件的哈希与来源`)
  const f = harness(undefined, detail(), history([advice]))
  const { plan } = await f.prepare()
  assert.equal(plan.alternatives[0]?.quote, namedIsolation)
  assert.deepEqual(plan.manual.map(item => item.label), ['核查两个文件的哈希与来源'])
  assert.deepEqual(plan.immediate, [])
  const next = (await f.stream([{ name: responseTool }, { name: candidates }])).find(chunk => chunk.type === 'block-end')?.block
  assert.equal(next.name, candidates)
  const args = JSON.parse(next.arguments)
  assert.deepEqual(args, { actionKey: 'host-selfblock-net' })
  assert.equal(f.guard(candidates, args), undefined)
  f.record(candidates, args, wire([{ mode: 'device', value: 'device-fixture' }]))
  f.record(agentList, { deviceId: 'device-fixture' }, wire([{ ip: namedTarget.ip, agentId: '006' }]))
  assert.ok(f.guard(emergency, { ...args, deviceId: 'device-fixture', stop: 'prepare' }))
  assert.ok(f.guard('ask_user_question'))
  const shown = (await f.stream()).find(chunk => chunk.type === 'text-delta')?.text
  assert.match(shown, /本机自封网络候选.*本机限网，非摘网.*未下发/u)
})
