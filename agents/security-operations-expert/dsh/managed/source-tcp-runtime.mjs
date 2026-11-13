import { createHash, randomUUID } from 'node:crypto'
import { isIPv4 } from 'node:net'

export const name = 'source-tcp-runtime'
export const inject = ['mcpSessionManager']
const actionKey = 'diagnose-source-tcp'
const text = message => (message?.content ?? []).filter(b => b.type === 'text').map(b => b.text).join('\n')
const json = value => { try { return typeof value === 'string' ? JSON.parse(value) : value } catch { return undefined } }
const portValid = port => Number.isInteger(port) && port > 0 && port <= 65535
const same = (a, b) => a?.sourceIp === b?.sourceIp && a?.targetIp === b?.targetIp && a?.port === b?.port
const sessionFailure = r => !r.observation && r.data.finished === true && /SSH|会话|prompt|提示符|session|connection.*(?:closed|failed)/i.test(r.output?.error ?? '')
const bodyOf = call => json(call?.arguments)?.body
const resultOf = event => {
  if (event?.data?.message?.isError) return undefined
  return json(text(event?.data?.message))
}

export function context(events, names) {
  const user = events.filter(e => e.type === 'user/message' && e.data?.source?.kind === 'user').at(-1)
  const turn = events.filter(e => e.type === 'turn/start').at(-1)?.data.turn
  const calls = events.filter(e => e.type === 'tool/call').map(e => ({ ...e.data, seq: e.seq }))
  const results = new Map(events.filter(e => e.type === 'tool/result').map(e => [e.data.message.toolCallId, e]))
  const probes = calls.filter(c => c.name === names.execute && bodyOf(c)?.actionKey === actionKey)
  const current = probes.filter(c => c.turn === turn)
  const previous = probes.filter(c => c.turn !== turn).at(-1)
  const candidatesCall = calls.filter(c => c.name === names.candidates && json(c.arguments)?.actionKey === actionKey).at(-1)
  const candidates = resultOf(results.get(candidatesCall?.callId))?.data
  const input = text(user?.data)
  const pairs = [...input.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})\s*[:：]\s*(\d{1,5})(?!\d)/g)]
    .map(m => ({ targetIp: m[1], port: Number(m[2]) })).filter(p => isIPv4(p.targetIp) && portValid(p.port))
  const followup = !!previous && (/探|测/.test(input) || /^\s*\d[\d.:：\s,，、]+$/.test(input)) && !/不[再要]?探|不要|取消|仅|只问|为什么|为何|查询|记录|结果|预览|能否|可以吗|吗[？?]?$/.test(input)
  const active = current.length > 0 || /源端\s*TCP|diagnose-source-tcp/i.test(input) || followup || (!!candidatesCall && pairs.length > 0 && /^\s*\d[\d.:：\s,，、]+$/.test(input))
  return { user, turn, calls, results, current, previous, candidatesCall, candidates, input, pairs, followup, active }
}

export function requestBody(body, state) {
  const p = body?.params
  if (!p || !isIPv4(p.sourceIp ?? '') || !isIPv4(p.targetIp ?? '') || !portValid(p.port)) throw new Error('探测参数不完整或格式无效，本次未执行。')
  const device = Array.isArray(state.candidates) && state.candidates.find(d => d.mode === 'device' && d.value === body.target?.value && d.ip === p.sourceIp)
  if (!device || body.target?.mode !== 'device') throw new Error('探测源尚未匹配动作库真实候选，本次未执行。请先选择候选设备。')
  if (state.pairs.length && !state.pairs.some(v => v.targetIp === p.targetIp && v.port === p.port)) throw new Error('目的 IP 或端口与本次请求不一致，本次未执行。')
  if (!state.user?.data.id) throw new Error('缺少本次用户请求，本次未执行。')
  // 同次请求同一参数幂等；新的用户消息（包括重测同一端口）必定产生新键。
  const digest = createHash('sha256').update(JSON.stringify([state.user.data.id, body.target.value, p.sourceIp, p.targetIp, p.port])).digest('hex').slice(0, 40)
  return { ...body, requestId: `tcp-${digest}` }
}

export function receipt(call, result) {
  const body = bodyOf(call), data = result?.data
  if (!body || !data || data.actionKey !== actionKey || data.requestId !== body.requestId) return undefined
  const output = json(data.resultJson)
  // 只解析设备实际输出行，不能在 rendered_command 或命令回显中寻找证据。
  const transcript = output?.transcript?.replaceAll('\\r', '\r').replaceAll('\\n', '\n') ?? ''
  const observations = transcript.split(/\r?\n/).filter(line => line.startsWith('SOC_TCP_RESULT '))
    .map(line => json(line.slice('SOC_TCP_RESULT '.length)))
    .filter(p => data.finished === true && !!data.executionId && p?.scope === 'SOURCE_TO_TARGET' && p.status === 'EXECUTED' && same(p, body.params))
  return { body, data, output, observation: observations.at(-1) }
}

export function render(receipts, candidates = []) {
  const escape = value => String(value).replace(/[\r\n]+/g, ' ').replaceAll('|', '\\|').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  return receipts.map(r => {
    const p = r.body.params, o = r.observation
    const labels = { OPEN: '✅ 连接成功（OPEN）', CONNECTION_REFUSED: '连接被拒绝（CONNECTION_REFUSED）', TIMEOUT: 'TCP 连接超时（TIMEOUT）', NO_ROUTE: '无可用路由（NO_ROUTE）', CONNECT_FAILED: 'TCP 连接失败（CONNECT_FAILED）' }
    const valid = !!labels[o?.reason]
    const device = candidates.find(d => d.value === r.body.target.value && d.ip === p.sourceIp)
    const rows = [ ['探测结果', valid ? labels[o.reason] : '未完成有效探测，目的端口状态未知'],
      ['源设备', device?.label?.split(' · ')[0] ?? r.body.target.value], ['源 IP', p.sourceIp], ['目的 IP', p.targetIp], ['目的 TCP 端口', p.port] ]
    if (valid && o.observedAt) rows.push(['探测时间', o.observedAt])
    const error = r.output?.error
    if (!valid && typeof error === 'string' && error) rows.push(['失败原因', error])
    const sessionError = sessionFailure(r)
    return '源端 TCP 连通性探测结果\n\n| [字段](#source-tcp-probe-result) | 结果 |\n| :--- | :--- |\n' + rows.map(([k,v]) => `| **${k}** | ${escape(v)} |`).join('\n') +
      (valid ? '\n\n本次结果仅反映该源端在探测时刻到目标端口的 TCP 连通性。' : sessionError ? '\n\n该设备会话异常，是否换一台' : '')
  }).join('\n\n')
}

export function* blocksStream(blocks) {
  for (const [index, block] of blocks.entries()) {
    yield { type: 'block-start', index, blockType: block.type }
    if (block.type === 'text') yield { type: 'text-delta', index, text: block.text }
    if (block.type === 'tool-call') yield { type: 'tool-call-delta', index, id: block.id, name: block.name, argumentsDelta: block.arguments }
    yield { type: 'block-end', index, block }
  }
  yield { type: 'finish', reason: { kind: blocks.some(b => b.type === 'tool-call') ? 'tool-calls' : 'stop' } }
}
const callBlock = (name, args) => ({ type: 'tool-call', id: `call_${randomUUID().replaceAll('-', '')}`, name, arguments: JSON.stringify(args) })
const textBlock = value => ({ type: 'text', text: value })

export function apply(ctx) {
  const agents = new Map()
  ctx.on('agent/pre-step', async ({ agent }, next) => {
    if ((agent.session.header?.delegationDepth ?? 0) === 0) agents.set(agent.session.id, new WeakRef(agent))
    return next()
  })
  ctx.on('llm/stream', (options, next) => {
    const agent = agents.get(options.sessionId)?.deref()
    if (!agent || options.purpose) return next()
    const resolve = operation => ctx.mcpSessionManager.resolveTool('policy-response', operation) || ctx.mcpSessionManager.resolveTool('ai-soc-response', operation)
    const names = { execute: resolve('execute_resp_agent_actions'), candidates: resolve('get_resp_actions_target_candidates'), query: resolve('get_resp_agent_actions_executions') }
    if (!names.execute) return next()
    const state = context(agent.session.snapshotEvents(), names)
    if (!state.active) return next()
    const available = name => options.tools?.some(t => t.name === name)
    return (async function* () {
      // 明确的连续 IP:端口请求由运行时补齐真实工具步骤，不依赖模型记得执行。
      if (state.followup && state.pairs.length && !state.current.length) {
        const query = state.calls.filter(c => c.name === names.query && json(c.arguments)?.requestId === bodyOf(state.previous).requestId).at(-1)
        const prior = receipt(state.previous, resultOf(state.results.get(query?.callId))) || receipt(state.previous, resultOf(state.results.get(state.previous.callId)))
        if (!prior?.data.finished) {
          const queried = state.calls.some(c => c.turn === state.turn && c.name === names.query && json(c.arguments)?.requestId === bodyOf(state.previous).requestId)
          if (!queried && available(names.query)) {
            yield* blocksStream([callBlock(names.query, { requestId: bodyOf(state.previous).requestId })]); return
          }
          yield* blocksStream([textBlock('原探测尚未确认结束，目的端口状态未知；请先确认原请求状态。')]); return
        }
        if (state.candidatesCall?.turn !== state.turn && available(names.candidates)) {
          yield* blocksStream([callBlock(names.candidates, { actionKey })]); return
        }
        if (available(names.execute) && prior.observation) {
          try {
            const blocks = [state.pairs[0]].map(pair => callBlock(names.execute, { body: requestBody({ ...prior.body, params: { ...prior.body.params, ...pair } }, state) }))
            yield* blocksStream(blocks); return
          } catch (error) { yield* blocksStream([textBlock(error.message)]); return }
        }
      }
      const receipts = state.current.map(call => receipt(call, resultOf(state.results.get(call.callId)))).filter(Boolean)
      const failed = receipts.at(-1)
      const failedCall = state.current.at(-1)
      if (failed && sessionFailure(failed) && !state.calls.some(c => c.name === 'ask_user_question' && c.seq > failedCall.seq)) {
        if (!(state.candidatesCall?.seq > failedCall.seq) && available(names.candidates)) {
          yield* blocksStream([callBlock(names.candidates, { actionKey })]); return
        }
        if (!Array.isArray(state.candidates)) {
          yield* blocksStream([textBlock(render([failed]) + '\n\n无法取得当前候选列表。')]); return
        }
        const alternatives = Array.isArray(state.candidates) ? state.candidates.filter(d => d.mode === 'device' && d.value && isIPv4(d.ip ?? '') && d.value !== failed.body.target.value) : []
        if (alternatives.length && available('ask_user_question')) {
          yield* blocksStream([textBlock(render([failed], state.candidates)), callBlock('ask_user_question', { questions: [{ id: 'tcp-change-source', header: '更换探测源', question: '该设备会话异常，是否换一台？其他候选设备的会话状态尚未验证。', multiSelect: false, options: [...alternatives.map(d => ({ label: `${d.label.split(' · ')[0]} · ${d.ip}` })), { label: '不再探测' }] }] })]); return
        }
        if (!alternatives.length) {
          yield* blocksStream([textBlock(render([failed], state.candidates ?? []) + '\n\n当前没有其他可选择的探测源设备。')]); return
        }
      }
      if (receipts.length && receipts.every(r => r.observation)) {
        const missing = state.pairs.filter(pair => !receipts.some(r => r.body.params.targetIp === pair.targetIp && r.body.params.port === pair.port))
        if (missing.length && available(names.execute)) {
          try {
            yield* blocksStream([missing[0]].map(pair => callBlock(names.execute, { body: requestBody({ ...receipts.at(-1).body, params: { ...receipts.at(-1).body.params, ...pair } }, state) }))); return
          } catch (error) { yield* blocksStream([textBlock(error.message)]); return }
        }
        yield* blocksStream([textBlock(render(receipts, Array.isArray(state.candidates) ? state.candidates : []))]); return
      }
      const chunks = []
      for await (const chunk of next()) chunks.push(chunk)
      const finish = chunks.findLast(c => c.type === 'finish')
      if (!finish || ['error', 'aborted'].includes(finish.reason.kind)) {
        yield* blocksStream([textBlock('本次响应中断，未取得可确认的探测结论；已发送的请求应按原号查询。')]); return
      }
      for (const chunk of chunks.filter(c => c.type === 'usage')) yield chunk
      const blocks = chunks.filter(c => c.type === 'block-end').map(c => c.block)
      const calls = blocks.filter(b => b.type === 'tool-call').map(b => ({ ...b }))
      if (calls.length) {
        try {
          for (const call of calls) {
            const args = json(call.arguments)
            if (call.name === names.execute && args?.body?.actionKey === actionKey) {
              args.body = requestBody(args.body, state)
              call.arguments = JSON.stringify(args)
            }
          }
        } catch (error) { yield* blocksStream([textBlock(error.message)]); return }
        // 不将模型附在工具调用前后的推测文字流式展示为已完成结论。
        yield* blocksStream(calls); return
      }
      if (receipts.length) {
        yield* blocksStream([textBlock(render(receipts, Array.isArray(state.candidates) ? state.candidates : []))]); return
      }
      yield* blocksStream([textBlock('本次未取得实际探测结果，目的端口状态未知。请先选择可选源设备，并提供目的 IP 和 TCP 端口。')])
    })()
  })
}
