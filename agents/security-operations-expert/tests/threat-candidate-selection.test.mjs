import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { resolveThreatCandidateSelection as resolve } from '../dsh-home/profiles/web/harness-bundle/plugins/threat-candidate-selection.mjs'

const QUERY = 'mcp__threat-compositions__get_correlate_incident'
const A = 'INC-20990101-000101', B = 'INC-20990101-000102', C = 'INC-20990101-000103'
const D = 'INC-20990101-000104'
const heading = '待研判候选（按显示顺序）'
const listed = [heading, '', `1. ${B} — 2099-01-01 00:00:00`, `2. \`${A}\`（来源时间待核对）`, `3. ${C}`].join('\n')
const summary = '查到 3 条待研判事件，当前为第 1 页。'
const rows = [ { incidentId: A, judgeStatus: null }, { incidentId: B, judgeStatus: 'NONE' },
  { incidentId: C, judgeStatus: 'PENDING' }, { incidentId: D, judgeStatus: 'DONE' } ]
const toolCall = { type: 'tool-call', id: 'fake-query-call', name: QUERY, arguments: '{"pageNum":1,"pageSize":10}' }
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
  emit('turn/start', { turn: 1 })
  const owner = userEvent('old-user', '有哪些待研判事件？', options.ownerKind)
  userEvent('context', '上下文不是用户指令。', 'agent-instructions')
  const skill = { type: 'tool-call', id: 'fake-skill-call', name: 'skill', arguments: '{"name":"threat-analysis"}' }
  assistant(1, 1, [skill]); tool(1, 1, skill, 'Skill 内容')
  const queryBlock = { ...toolCall, ...options.queryBlock }
  const declaration = assistant(1, 2, [ ...(options.preface ? [text(options.preface)] : []), queryBlock ])
  const { call, receipt } = tool(1, 2, queryBlock, options.output ?? JSON.stringify({ code: 200, data: { rows: options.rows ?? rows, total: 20 } }), options.error)
  if (options.secondQuery) {
    const second = { ...toolCall, id: 'fake-query-second', ...options.secondQuery }
    assistant(1, 3, [second]); tool(1, 3, second, '{}', true)
  }
  const shown = assistant(1, 4, options.finalContent ?? [{ type: 'reasoning', text: '不是可见正文。' }, text(options.finalText ?? listed)],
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

test('使用最终助手的显示顺序，不用工具结果的数组顺序', () => {
  for (const [request, expected] of [
    ['研判前两条', [B, A]], ['请研判第2条', [A]], ['研判第一条和第三条', [B, C]],
    ['研判第三条、第一条', [C, B]], ['研判刚才第一个事件。', [B]], ['研判前三个事件。', [B, A, C]],
    ['请研判列表中的第２条。', [A]], ['依次研判第3、1条', []], ['研判第1和第3条', [B, C]],
  ]) assert.deepEqual(resolve(fixture(request).turn, QUERY), ids(...expected), request)
  const reorderedArgs = fixture('请研判第2条')
  reorderedArgs.call.data.arguments = '{"pageSize":10,"pageNum":1}'
  assert.deepEqual(resolve(reorderedArgs.turn, QUERY), ids(A))
  const alias = 'mcp__threat-compositions__registered-alias__get_correlate_incident'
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
    listed.replace('2. ', '3. '), listed.replace(A, B), listed.replace(C, D), listed.replace('3. ', '- '),
    listed.replace('3. ', '3．'), listed.replace('3. ', '\n3. '), listed.replace('1. ', '0. '),
    listed.replace(heading, '待研判候选'), `\`\`\`\n${listed}\n\`\`\``, `<!--\n${listed}\n-->`,
    listed.replace(`1. ${B}`, `1. ${B} — ${C}`), `${listed}\n\n${heading}\n1. ${B}`,
    `> ${listed.replaceAll('\n', '\n> ')}`, `${listed}\n…`,
  ]) assert.deepEqual(resolve(fixture('研判前两条', { finalText }).turn, QUERY), ids(), finalText)
  assert.deepEqual(resolve(fixture('研判前两条', { finalText: `当前页有 3 项。\n\n## **${listed.replace(heading, `${heading}**`)}\n\n这是第 1 页。` }).turn, QUERY), ids(B, A))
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
  const json = JSON.stringify({ code: 200, data: { rows } })
  for (const options of [
    { output: json.slice(0, -1) }, { output: `${json}\n[tool output truncated]` }, { error: true },
    { output: JSON.stringify({ body: { code: 200, data: { rows } } }) },
    { output: JSON.stringify({ code: '200', data: { rows } }) },
    { output: JSON.stringify({ code: 500, data: { rows } }) },
    { output: JSON.stringify({ code: 200, data: { rows, truncated: true } }) },
    { queryBlock: { arguments: '{"judgeStatus":"DONE"}' } },
    { rows: [...rows, { incidentId: B, judgeStatus: 'NONE' }] },
    { rows: rows.map(r => r.incidentId === C ? { incidentId: C } : r) },
    { rows: rows.map(r => r.incidentId === C ? { ...r, judgeLeaseUntil: '2099-01-01T00:05:00Z' } : r) },
    { rows: rows.map(r => r.incidentId === C ? { ...r, latestJudgementId: 'FAKE-1' } : r) },
  ]) assert.deepEqual(resolve(fixture('研判前两条', options).turn, QUERY), ids(), JSON.stringify(options))
})

test('输入保持只读', () => {
  const subject = fixture()
  const freeze = value => { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value) } }
  freeze(subject.turn)
  assert.deepEqual(resolve(subject.turn, QUERY), ids(B, A))
})
