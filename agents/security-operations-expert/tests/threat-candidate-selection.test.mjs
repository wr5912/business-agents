import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { pendingListStep, resolveThreatCandidateSelection as resolve } from '../dsh-home/profiles/web/harness-bundle/plugins/threat-candidate-selection.mjs'

const QUERY = 'mcp__threat-compositions__get_correlate_incident_judge_pending'
const A = 'INC-20990101-000101', B = 'INC-20990101-000102', C = 'INC-20990101-000103'
const D = 'INC-20990101-000104'
const heading = '待研判候选（按显示顺序）'
const summary = '正式待研判队列共 3 条，第 1 页，每页 5 条，本次展示 3 条。'
const listed = [summary, '', heading, '', '| 序号 | 事件 ID | 研判状态 | 事件类型 | 严重级别 | 创建时间 |',
  '|---:|---|---|---|---|---|', `| 1 | ${B} | NONE | — | — | — |`, `| 2 | ${A} | — | — | — | — |`,
  `| 3 | ${C} | PENDING（租约恢复） | — | — | — |`].join('\n')
const rows = [{ incidentId: B, judgeStatus: 'NONE' }, { incidentId: A, judgeStatus: null },
  { incidentId: C, judgeStatus: 'PENDING', queueReason: 'LEASE_RECOVERY' }]
  .map(row => ({ ...row, queueMode: 'ENFORCE', queueState: 'ELIGIBLE' }))
const pageResult = (rows, total, pageNum) => JSON.stringify({ code: 200, data: { rows, total, pageNum, pageSize: 5 } })
const toolCall = { type: 'tool-call', id: 'fake-query-call', name: QUERY, arguments: '{"pageNum":1,"pageSize":5,"previewPriority":false}' }
const text = text => ({ type: 'text', text })
function fixture(userText = '研判前两条', options = {}) {
  const events = []
  const emit = (type, data, extra) => {
    const event = { type, seq: events.length + 1, data, ...extra }
    events.push(event)
    return event
  }
  const userEvent = (id, value, kind = 'user') => emit('user/message', { role: 'user', source: { kind }, id, content: [text(value)] }, { surfaceOp: 'append' })
  const assistant = (turn, step, content, stream) => emit('assistant/message', { turn, step, message: {
    role: 'assistant', source: { kind: 'model' }, content,
  }, ...(stream ? { stream } : {}) }, { surfaceOp: 'append' })
  const tool = (turn, step, block, output, isError = false) => {
    const call = emit('tool/call', { turn, step, name: block.name, callId: block.id, arguments: block.arguments })
    const receipt = emit('tool/result', { turn, step, message: { role: 'tool', toolCallId: block.id,
      source: { kind: 'tool', callId: block.id }, content: [text(output)], isError } },
    { surfaceOp: 'append', sourceEventSeqs: [call.seq] })
    return { call, receipt }
  }
  const start = emit('turn/start', { turn: 1 })
  const owner = userEvent('old-user', options.ownerText ?? '有哪些待研判事件？', options.ownerKind)
  userEvent('context', '上下文不是用户指令。', 'agent-instructions')
  const queryBlock = { ...toolCall, ...options.queryBlock }
  const declaration = assistant(1, 1, [ ...(options.preface ? [text(options.preface)] : []), queryBlock ])
  const { call, receipt } = tool(1, 1, queryBlock, options.output ?? pageResult(options.rows ?? rows, 3, 1), options.error)
  let finalStep = 2
  if (options.secondQuery || options.secondPage) {
    const second = { ...toolCall, id: 'fake-query-second', ...options.secondQuery }
    if (options.secondPage) second.arguments = '{"pageNum":2,"pageSize":5,"previewPriority":false}'
    assistant(1, 2, [second]); tool(1, 2, second, options.secondPage ?? '{}', !options.secondPage)
    finalStep = 3
  }
  const finalText = options.secondPage ? pendingListStep({ events, boundary: start, user: owner }, QUERY, options.ownerText, finalStep)?.text : listed
  const shown = assistant(1, finalStep, options.finalContent ?? [{ type: 'reasoning', text: '不是可见正文。' }, text(options.finalText ?? finalText)],
    [{ type: 'chunk', chunk: { type: 'finish', reason: { kind: 'stop' } } }])
  const end = emit('turn/end', { turn: 1, reason: { kind: options.endKind ?? 'completed' } })
  if (options.intervening) {
    emit('turn/start', { turn: 2 }); userEvent('other-user', '中间问题')
    assistant(2, 1, [text(summary)]); emit('turn/end', { turn: 2, reason: { kind: 'completed' } })
  }
  const boundary = emit('turn/start', { turn: options.intervening ? 3 : 2 })
  const user = userEvent('current-user', userText, options.currentKind)
  const turn = { events, boundary, user }
  return { turn, owner, declaration, call, receipt, shown, end, emit, userEvent, assistant, tool }
}

const ids = (...ids) => ({ ids })

test('序号绑定与正式队列回执一致的最终可见顺序', () => {
  for (const [request, expected] of [
    ['研判前两条', [B, A]], ['请研判第2条', [A]], ['研判第一条和第三条', [B, C]],
    ['研判第三条、第一条', [C, B]], ['研判刚才第一个事件。', [B]], ['研判前三个事件。', [B, A, C]],
    ['请研判列表中的第２条。', [A]], ['依次研判第3、1条', [C, B]], ['研判第1和第3条', [B, C]],
  ]) assert.deepEqual(resolve(fixture(request).turn, QUERY), ids(...expected), request)
  const reorderedArgs = fixture('请研判第2条')
  reorderedArgs.call.data.arguments = '{"pageSize":5,"previewPriority":false,"pageNum":1}'
  assert.deepEqual(resolve(reorderedArgs.turn, QUERY), ids(A))
  const alias = 'mcp__threat-compositions__registered-alias__get_correlate_incident_judge_pending'
  assert.deepEqual(resolve(fixture('研判前两条', { queryBlock: { name: alias } }).turn, alias), ids(B, A))
})

test('明确事件 ID、固定队列和无序号请求不走本解析', () => {
  for (const request of [`研判事件${A}`, `请研判 ${A} 和 ${B}`, '按待研判队列顺序办理一件威胁事件',
    '查前两条威胁事件', '怎么查询历史研判记录', '研判前两天发生的威胁事件', '看看前一条的研判结果']) {
    const expected = request === '看看前一条的研判结果' ? ids() : undefined
    assert.deepEqual(resolve(fixture(request).turn, QUERY), expected, request)
  }
  assert.equal(resolve(fixture('研判前两条', { currentKind: 'schedule' }).turn, QUERY), undefined)
})

test('序号越界、歧义、混写、否定或附加动作不产生可执行的 ID', () => {
  for (const request of ['研判后两条', '研判最后一条', '研判前几条', '研判那两条', '研判第1条或第3条',
    '研判第1到第3条', '研判第2条和第2条', '研判第0条', '研判第4条', '研判前11条',
    `研判事件${A}和第二条`, '不要研判前两条', '暂不研判第1条', '研判前两条，先别提交',
    '把前两条先办了，暂时不要研判', '研判前两条并处置', '如何研判第2条', '能否研判第2条', '研判#2']) {
    assert.deepEqual(resolve(fixture(request).turn, QUERY), ids(), request)
  }
})

test('工具回显、思考、助手中间消息及更早用户轮不等于本批最终展示', () => {
  for (const options of [
    { finalText: summary }, { finalContent: [{ type: 'reasoning', text: listed }, text(summary)] },
    { preface: listed, finalText: summary }, { output: listed, finalText: summary },
    { intervening: true }, { endKind: 'aborted' }, { ownerKind: 'schedule' },
  ]) assert.deepEqual(resolve(fixture('研判前两条', options).turn, QUERY), ids())
  const completedThenUnrelated = fixture()
  const { turn, emit, userEvent, assistant } = completedThenUnrelated
  assistant(2, 1, [text(summary)])
  emit('turn/end', { turn: 2, reason: { kind: 'completed' } })
  turn.boundary = emit('turn/start', { turn: 3 })
  turn.user = userEvent('new-request', '研判前两条')
  assert.deepEqual(resolve(turn, QUERY), ids())
})

test('非连续、重复、混批、代码或不完整的可见格式拒绝绑定', () => {
  for (const finalText of [
    listed.replace('| 2 |', '| 3 |'), listed.replace(A, B), listed.replace(C, D), listed.replace('| 3 |', '| - |'),
    listed.replace('| 3 |', '| ３ |'), listed.replace('| 3 |', '\n| 3 |'), listed.replace('| 1 |', '| 0 |'),
    listed.replace(heading, '待研判候选'), `\`\`\`\n${listed}\n\`\`\``, `<!--\n${listed}\n-->`,
    listed.replace(B, `${B} — ${C}`), `${listed}\n\n${heading}\n1. ${B}`,
    `> ${listed.replaceAll('\n', '\n> ')}`, `${listed}\n…`, listed.replace(B, D).replace(A, B).replace(D, A),
  ]) assert.deepEqual(resolve(fixture('研判前两条', { finalText }).turn, QUERY), ids(), finalText)
})

test('只能绑定实际查询名称和唯一同轮声明、调用、回执', () => {
  assert.deepEqual(resolve(fixture().turn, undefined), ids())
  for (const options of [{ queryBlock: { name: 'mcp__ai-soc-correlate__get_correlate_incident' } },
    { secondQuery: {} }, { secondQuery: { name: 'mcp__policy-response__get_correlate_incident' } }]) {
    assert.deepEqual(resolve(fixture('研判前两条', options).turn, QUERY), ids())
  }
  for (const change of [
    ({ call }) => { call.data.turn += 1 }, ({ declaration }) => { declaration.data.step += 1 },
    ({ call }) => { call.data.arguments = '{}' }, ({ receipt }) => { receipt.data.step += 1 },
    ({ receipt }) => { receipt.sourceEventSeqs = [999] }, ({ receipt }) => { receipt.data.message.source.callId = 'unrelated' },
    ({ receipt }) => { receipt.data.message.toolCallId = 'unrelated' }, ({ receipt }) => { receipt.data.message.role = 'assistant' },
    ({ shown }) => { shown.data.message.interrupted = true }, ({ shown }) => { shown.data.message.source.kind = 'plugin' },
    ({ shown }) => { shown.data.stream[0].chunk.reason.kind = 'length' },
    ({ shown }) => { shown.data.message.content.push(toolCall) }, ({ shown }) => { shown.surfaceOp = 'replace' },
    ({ turn }) => { turn.events.splice(3, 1) },
    ({ userEvent }) => { userEvent('another-human-request', '取消') },
  ]) {
    const subject = fixture()
    change(subject)
    assert.deepEqual(resolve(subject.turn, QUERY), ids(), String(change))
  }
})

test('非完整成功或显示了没有研判资格的事件时，整份候选不绑定', () => {
  const json = pageResult(rows, 3, 1)
  for (const options of [
    { output: json.slice(0, -1) }, { output: `${json}\n[tool output truncated]` }, { error: true },
    { output: JSON.stringify({ body: { code: 200, data: { rows } } }) },
    { output: JSON.stringify({ code: '200', data: { rows } }) },
    { output: JSON.stringify({ code: 500, data: { rows } }) },
    { output: json.replace('"total":3', '"total":3,"truncated":true') },
    { queryBlock: { arguments: '{"judgeStatus":"DONE"}' } },
    { rows: [...rows, { incidentId: B, judgeStatus: 'NONE' }] },
    { rows: rows.map(r => r.incidentId === C ? { incidentId: C } : r) },
    { rows: rows.map(r => r.incidentId === C ? { ...r, queueState: 'LEASED' } : r) },
    { rows: rows.map(r => r.incidentId === C ? { ...r, queueMode: 'SHADOW' } : r) },
  ]) assert.deepEqual(resolve(fixture('研判前两条', options).turn, QUERY), ids(), JSON.stringify(options))
})

test('连续汇集正式分页，后续翻页与跨页序号以实际展示为准', () => {
  const extra = [D, 'INC-20990101-000105', 'INC-20990101-000106', 'INC-20990101-000107']
    .map(incidentId => ({ ...rows[0], incidentId }))
  const options = { ownerText: '列出正式待研判队列前6条', output: pageResult([...rows, ...extra.slice(0, 2)], 7, 1),
    secondPage: pageResult(extra.slice(2), 7, 2) }
  const { turn, shown } = fixture('研判第6条', options)
  assert.match(shown.data.message.content[1].text, /共 7 条，第 1 至 2 页，每页 5 条，本次展示 6 条/u)
  assert.deepEqual(resolve(turn, QUERY), ids(extra[2].incidentId))
  assert.deepEqual(resolve(fixture('研判第7条', options).turn, QUERY), ids())
  const next = fixture('下一页', options).turn
  assert.deepEqual(pendingListStep(next, QUERY, '下一页', 1), { args: { pageNum: 3, pageSize: 5, previewPriority: false } })
  assert.deepEqual(resolve(fixture('研判第6条', { ...options, secondPage: pageResult(extra.slice(2), 8, 2) }).turn, QUERY), ids())
})

test('输入保持只读', () => {
  const subject = fixture()
  const freeze = value => { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value) } }
  freeze(subject.turn)
  assert.deepEqual(resolve(subject.turn, QUERY), ids(B, A))
})
