const tool = 'analyze_threat_incident'
const delegate = 'delegate_threat_analysis'
const text = content => typeof content === 'string' ? content : (content ?? []).filter(part => part.type === 'text').map(part => part.text).join('')
const quote = value => String(value ?? '').replace(/[&<>`*_[\]\\|]/g, char => `&#${char.charCodeAt(0)};`).replace(/\r?\n/g, '<br>')
export const incidentIds = value => [...new Set(String(value ?? '').match(/\bINC-\d{8}-\d{6}\b/g) ?? [])]
// 原生委派把原提示作为第一个文本块；随后附加的上下文不能扩大事件范围。
const promptText = content => typeof content === 'string' ? content
  : Array.isArray(content) && content[0]?.type === 'text' ? content[0].text : undefined
const ownEvents = events => events.slice(events.findLastIndex(event => event.type === 'session/end-seed' && event.data.inherited === true) + 1)

function pairs(events, name) {
  return events.filter(event => event.type === 'tool/call' && event.data.name === name).flatMap(call => {
    const calls = events.filter(event => event.type === 'tool/call' && event.data.callId === call.data.callId)
    const results = events.filter(event => event.type === 'tool/result' && event.data.message?.toolCallId === call.data.callId)
    if (calls.length !== 1 || results.length !== 1) return []
    const receipt = results[0], message = receipt.data.message
    if (receipt.seq <= call.seq || receipt.data.turn !== call.data.turn || receipt.data.step !== call.data.step
      || message.role !== 'tool' || message.source?.kind !== 'tool' || message.source.callId !== call.data.callId
      || receipt.sourceEventSeqs && !receipt.sourceEventSeqs.includes(call.seq)) return []
    try {
      const args = JSON.parse(call.data.arguments)
      return args && typeof args === 'object' && !Array.isArray(args) ? [{ call, receipt, args }] : []
    } catch { return [] }
  })
}

export function threatTaskGroups(input) {
  const events = ownEvents(input), groups = new Map()
  for (const pair of pairs(events, delegate)) {
    const { call, receipt, args } = pair
    if (receipt.data.message.isError || receipt.data.error || typeof args.prompt !== 'string') continue
    const content = receipt.data.message.content
    if (!Array.isArray(content) || content.length !== 1 || content[0].type !== 'text') continue
    const started = /^started subagent (\S+)$/.exec(content[0].text)?.[1]
    if (!started) continue
    const activation = receipt.data.meta
    // 新版工具回执是受信的 activation/name；历史目录记录仍按 childId 匹配。
    const catalogs = events.filter(event => {
      if (event.type !== 'subagent/catalog' || !(call.seq < event.seq && event.seq < receipt.seq)) return false
      const { version, name, childId } = event.data
      return version === 3 ? activation?.kind === 'activation' && activation.name === started && name === activation.name
        : (version === 0 || version === 1) && childId === started
    })
    const catalog = catalogs[0]
    const childId = catalog?.data.childId
    if (catalogs.length !== 1 || typeof childId !== 'string' || !childId || catalog.data.mode !== 'continuable'
      || !Number.isSafeInteger(catalog.data.childCreatedAt) || catalog.data.childCreatedAt < 0) continue
    // 父级目录中的名称和会话 ID 都应唯一；不能用时序邻近来猜子会话。
    if (events.some(event => event !== catalog && event.type === 'subagent/catalog'
      && (event.data.childId === childId || catalog.data.version === 3 && event.data.version === 3 && event.data.name === started))) continue
    const source = events.findLast(event => event.seq < call.seq && event.type === 'user/message'
      && event.data.role === 'user' && event.data.source?.kind === 'user')
    const request = text(source?.data.content), ids = incidentIds(args.prompt)
    if (!source?.data.id || !request.trim() || !ids.length) continue
    const group = groups.get(source.seq) ?? { source, request, children: [] }
    group.children.push({ ...pair, childId, createdAt: catalog.data.childCreatedAt, ids })
    groups.set(source.seq, group)
  }
  return [...groups.values()].map((group, index) => ({ ...group, label: `研判任务 #${index + 1}` }))
}

export function isThreatNotice(message, groups) {
  return message.role === 'user' && message.source?.kind === 'subagent-settled'
    && message.source.form === 'notice' && typeof message.source.summary === 'string'
    && groups.some(group => group.children.some(child => child.childId === message.source.senderSessionId))
}

function resultsFor(events, ids, turn) {
  const attempts = pairs(events, tool).filter(pair => turn === undefined || pair.call.data.turn === turn)
  return ids.map(id => {
    const matches = attempts.filter(pair => pair.args.incident_id === id)
    if (matches.length !== 1) return { id, status: matches.length ? '结果待核验' : '未完成' }
    const { receipt } = matches[0], value = receipt.data.meta?.threat_analysis
    if (receipt.data.message.isError || receipt.data.error) return { id, status: '执行失败' }
    if (value?.incident_id !== id || !/^run-[a-f0-9-]{36}$/i.test(value.run_id ?? '')
      || typeof value.status !== 'string' || typeof value.delivery?.markdown !== 'string') return { id, status: '结果待核验' }
    if (value.result?.unified_event_id !== undefined && value.result.unified_event_id !== id) return { id, status: '结果待核验' }
    const completed = value.status === 'completed'
    const skipped = value.status === 'claim_failed' && Number(value.error_code) === 409
    return { id, status: completed ? '完成' : skipped ? '已跳过（认领冲突）' : '执行失败', value }
  })
}

export function threatReportAction(value) {
  const report = value?.delivery?.storage?.report
  if (value?.status !== 'completed' || report?.download_ready !== true || report.id !== value.run_id
    || !/^INC-\d{8}-\d{6}$/.test(value.incident_id ?? '')
    || !/^run-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value.run_id ?? '')) return undefined
  return ['```soc-threat-report', `${value.incident_id} ${value.run_id}`, '```'].join('\n')
}

function renderResults(rows) {
  const completed = rows.filter(row => row.status === '完成').length
  const skipped = rows.filter(row => row.status.startsWith('已跳过')).length
  const failed = rows.filter(row => row.status === '执行失败').length
  const unknown = rows.length - completed - skipped - failed
  const counts = `共 ${rows.length} 个事件：完成 ${completed}，失败 ${failed}，跳过 ${skipped}${unknown ? `，未完成或待核验 ${unknown}` : ''}。`
  if (rows.length === 1) {
    const row = rows[0]
    return `${counts}\n\n事件：${row.id} · ${row.status}\n\n${row.value?.delivery.markdown ?? '未取得可核验的研判结果，请查看任务详情；不据此判断事件性质。'}`
  }
  const table = ['| 事件 ID | 执行状态 | 研判结论 | 置信度 | 报告 |', '| --- | --- | --- | --- | --- |']
  const actions = []
  for (const row of rows) {
    const result = row.status === '完成' ? row.value?.result : undefined
    const confidence = result?.confidence_score
    const action = threatReportAction(row.value)
    if (action) actions.push(action)
    table.push(`| ${row.id} | ${row.status} | ${quote(result?.verdict ?? '—')} | ${Number.isFinite(confidence) && confidence >= 0 && confidence <= 1 ? confidence : '—'} | ${action ? '可下载' : '暂无可用报告'} |`)
  }
  const failures = rows.filter(row => row.status !== '完成').map(row => `**${row.id} · ${row.status}**\n\n${row.value?.delivery.markdown ?? '未取得可核验的研判结果，请查看任务详情。'}`)
  return `${counts}\n\n${table.join('\n')}${actions.length ? `\n\n报告下载：\n\n${actions.join('\n\n')}` : ''}\n\n置信度表示结论可信程度，非恶意概率。逐事件证据、推理与运行信息见各自报告；无报告的事件请查看任务详情。${failures.length ? `\n\n${failures.join('\n\n')}` : ''}`
}

export function startedThreatMarkdown(events, turn) {
  const groups = threatTaskGroups(events).filter(group => group.children.some(child => child.receipt.data.turn === turn))
  if (!groups.length) return undefined
  return groups.map(group => {
    const ids = [...new Set(group.children.flatMap(child => child.ids))]
    return `**${group.label} · 已开始**\n\n原始请求：${quote(group.request)}\n\n本次范围：${ids.length} 个事件（${ids.join('、')}）。结果将在本任务结束后统一返回，可继续其他问答。`
  }).join('\n\n')
}

// 多事件沿用单事件工具，每个 ID 只尝试一次；失败不阻塞其余事件，也不扩大子角色权限。
export function manualThreatDelivery(events, turn, header) {
  if (header?.origin !== 'subagent' || header.agentPreset !== 'security-operations-threat-analysis') return undefined
  const last = events.findLast(event => ['tool/result', 'assistant/message', 'user/message'].includes(event.type))
  if (last?.type !== 'tool/result' || last.data.turn !== turn) return undefined
  const start = events.findLast(event => event.type === 'turn/start' && event.data.turn === turn)
  const request = events.findLast(event => event.type === 'user/message' && event.seq > (start?.seq ?? -1) && event.data.source?.kind === 'user')
  const ids = incidentIds(promptText(request?.data.content))
  const attempts = pairs(events, tool).filter(pair => pair.call.data.turn === turn)
  if (!ids.length || !attempts.some(pair => pair.receipt === last)) return undefined
  const nextId = ids.find(id => !attempts.some(pair => pair.args.incident_id === id))
  if (nextId) return { incident_id: nextId }
  return renderResults(resultsFor(events, ids, turn))
}

export async function settledThreatMarkdown(parentId, input, messages, readSession) {
  const events = ownEvents(input), groups = threatTaskGroups(events)
  const notices = messages.filter(message => isThreatNotice(message, groups))
  if (!notices.length || messages.some(message => ['user', 'schedule'].includes(message.source?.kind)
    || message.source?.kind === 'subagent-settled' && !notices.includes(message))) return undefined
  const output = []
  for (const group of groups.filter(group => group.children.some(child => notices.some(message => message.source.senderSessionId === child.childId)))) {
    const marker = `**${group.label} · 已结束**`
    if (events.some(event => event.type === 'assistant/message' && text(event.data.message?.content).includes(marker))) continue
    const rows = []
    let running = false
    for (const child of group.children) {
      try {
        const snapshot = await readSession(child.childId), header = snapshot?.session
        if (header?.id !== child.childId || header.createdAt !== child.createdAt || header.parentSession !== parentId
          || header.origin !== 'subagent' || header.isSeeded !== false || header.delegationDepth !== 1
          || header.agentPreset !== 'security-operations-threat-analysis' || snapshot.inheritedEventCount !== 0) throw new Error('unbound child')
        const childEvents = snapshot.events
        const start = childEvents.find(event => event.type === 'turn/start')
        if (!start) throw new Error('unbound request')
        const end = childEvents.findLast(event => event.type === 'turn/end' && event.data.turn === start.data.turn)
        const prompt = childEvents.find(event => event.seq > start.seq && (!end || event.seq < end.seq)
          && event.type === 'user/message' && event.data.role === 'user' && event.data.source?.kind === 'user')
        if (promptText(prompt?.data.content) !== child.args.prompt) throw new Error('unbound request')
        if (!end) {
          if (notices.some(notice => notice.source.senderSessionId === child.childId)) {
            rows.push(...child.ids.map(id => ({ id, status: '结果待核验' })))
          } else running = true
          continue
        }
        rows.push(...resultsFor(childEvents, child.ids, start.data.turn))
      } catch {
        rows.push(...child.ids.map(id => ({ id, status: '结果待核验' })))
      }
    }
    if (running) continue
    output.push(`${marker}\n\n原始请求：${quote(group.request)}\n\n${renderResults(rows)}`)
  }
  return output.join('\n\n')
}
