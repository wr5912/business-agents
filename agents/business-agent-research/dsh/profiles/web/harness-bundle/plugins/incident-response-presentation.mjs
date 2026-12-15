const states = Object.freeze({
  candidate: '待核对', listed: '目录匹配', selection: '待选择', confirm: '待确认', prepared: '已准备，未下发',
  previewed: '已预览，未下发', blocked: '动作未就位', cancelled: '已取消，未下发',
  accepted: '已受理，效果待核实', unknown: '结果待核实', failed: '执行失败', succeeded: '执行成功',
})

function plain(value, limit) {
  const text = typeof value === 'string' ? value.replace(/[\p{Cc}\p{Cf}\s]+/gu, ' ').trim() : ''
  const points = Array.from(text)
  const bounded = points.length > limit ? `${points.slice(0, limit - 1).join('')}…` : text
  return bounded.replace(/[&<>`*_\[\]\\|]/gu, ch => `&#${ch.codePointAt(0)};`)
}

function noImmediate(report, hasAlternatives) {
  if (report.adviceStatus === 'empty') return '- 原研判未给出处置建议，未下发。'
  if (report.adviceStatus === 'not_applicable') return '- 本次快速研判未提供处置建议，未下发。'
  if (hasAlternatives) return '- 有能力候选，仅供核对，未下发。'
  if (report.manual.length) return `- 有 ${report.manual.length} 项待人工核验，无可直接下发的动作；本次未下发。`
  return '- 没有可下发的动作，未下发。'
}

function manualLine(item) {
  const descriptions = item.descriptions ?? []
  const note = descriptions.some(value => value.kind === 'host-communication-block')
    ? '；主机通信限制待核对方向、范围及能力，未下发'
    : descriptions.some(value => value.kind === 'host-isolation') ? '；隔离方式及建议条件待核对，未下发' : ''
  return `- ${plain(item.label, 1600)}${item.target ? `（${plain(item.target, 100)}）` : ''}${note}`
}

function manualGroups(items) {
  const groups = new Map()
  for (const [index, item] of items.entries()) {
    const key = JSON.stringify([item.recommendation ?? `row:${index}`, item.scope, item.originalReason])
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(item)
  }
  return [...groups.values()]
}

function manualSection(report) {
  if (report.adviceStatus === 'empty' || report.adviceStatus === 'not_applicable') {
    return ['', '🔎 **后续跟进**', '- 请结合原研判人工评估，决定是否另行制定处置方案。']
  }
  if (!report.manual.length) return []
  return ['', '🔎 **人工核验**', ...manualGroups(report.manual).flatMap(items => {
    const { scope, originalReason } = items[0]
    const context = [scope && `原建议范围：${plain(scope, 280)}`,
      originalReason && `原建议理由：${plain(originalReason, 800)}`].filter(Boolean).join('；')
    return context ? ['', context, '', ...items.map(manualLine)] : items.map(manualLine)
  })]
}

export function renderIncidentResponse(report) {
  const immediate = report.immediate.map(item => {
    const reason = plain(item.reason, 32)
    return `- ${plain(item.label, 54)} — ${states[item.state] ?? states.unknown}${reason ? `：${reason}` : ''}`
  })
  const alternatives = (report.alternatives ?? []).map(item => {
    const limit = item.actionKey === 'host-selfblock-net' ? '本机限网不等于摘网' : '仅核对原建议的源地址和目的端口，不扩大为整源封禁'
    const reason = item.state === 'candidate' ? `${item.reason ?? '目录目标待核对'}；${limit}` : item.reason
    return `- ${plain(item.label, 140)} — ${states[item.state] ?? states.unknown}：${plain(reason, 160)}`
  })
  return [
    `📌 **${plain(report.incidentId, 32)}｜${plain(report.verdict, 14)}${report.target ? `｜${plain(report.target, 48)}` : ''}**`,
    ...(report.status === 'ready' && report.judgementId && alternatives.length
      ? [`已只读核对事件详情与同案研判原文，当前有效研判：${plain(report.judgementId, 84)}。`] : []),
    '', immediate.length ? '⚡ **立即处置**' : '**处置状态**',
    ...(immediate.length ? immediate : [noImmediate(report, alternatives.length > 0)]),
    ...(alternatives.length ? ['', '🔍 **处置能力候选（仅核对，未下发）**', ...alternatives] : []),
    ...manualSection(report),
  ].join('\n')
}
