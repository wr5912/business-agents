import { buildInspectionCard } from './inspection-report-card/model.mjs'

const scopeCount = run => Number.isSafeInteger(run.scope?.count) && run.scope.count >= 0
  ? `本次选定范围 ${run.scope.count} 台。` : ''
const inspectionChecks = {
  status: '设备状态', baseline: '设备基线', reachability: '业务互联', vulnerabilities: '漏洞记录',
}
const checkFamilies = {
  routine: ['status', 'baseline', 'reachability'],
  deep: ['status', 'baseline', 'reachability', 'vulnerabilities'],
}
const failed = new Map([['failed', '失败'], ['interrupted', '中断'], ['canceled', '取消'], ['cancelled', '取消']])
const count = value => Number.isSafeInteger(value) && value >= 0
const rows = value => Array.isArray(value) ? value.filter(item => item && typeof item === 'object') : []
const factText = value => typeof value === 'string' && !/^(?:null|undefined|unknown|no_record)$/iu.test(value.trim())
  ? value.trim().replace(/[<>\[\]`\r\n]/gu, ' ').replace(/\s+/gu, ' ').slice(0, 260) : ''

export function securityRunState(kind, run) {
  const noun = kind === 'inspection' ? '巡检' : '排故'
  if (run.status === 'completed') return
  if (['accepted', 'pending', 'queued', 'running', 'in_progress'].includes(run.status)) {
    return `原${noun}还在执行，现有进度不能作为最终结果。${kind === 'inspection' ? scopeCount(run) : ''}完整报告尚未交付。`
  }
  const state = failed.get(run.status)
  if (!state) return `原${noun}的执行状态待核实，当前无法确认报告是否就绪。`
  if (kind !== 'inspection') return `原排故执行${state}，目前没有可交付的完整结论和报告。`
  const planned = checkFamilies[run.composition_id?.replace(/^inspection-/u, '')]
    ?? [run.composition_id?.replace(/^inspection-/u, '')].filter(key => inspectionChecks[key])
  const available = planned.filter(key => Array.isArray(run.detail_nodes?.[key]) && run.detail_nodes[key].length > 0)
  const missing = planned.filter(key => !available.includes(key))
  return [
    `原巡检执行${state}，未交付完整报告。`,
    scopeCount(run),
    available.length ? `已保存明细的检查项：${available.map(key => inspectionChecks[key]).join('、')}。结论仍需核对。`
      : '未取得可核对的检查明细。',
    missing.length ? `尚未查清：${missing.map(key => inspectionChecks[key]).join('、')}。` : '',
  ].filter(Boolean).join('')
}

export function inspectionRunSummary(run, detail, intent) {
  const model = buildInspectionCard(detail)
  const time = factText(run.finished_at)
  const header = [time && `本次结果时间 ${time}。`, scopeCount(run)].filter(Boolean).join('')
  const gaps = model.realGaps.slice(0, 6).map(item => {
    const label = factText(item.label), reason = factText(item.reason)
    return label ? `- ${label}${reason ? `（${reason}）` : ''}` : ''
  }).filter(Boolean)
  const hasGaps = model.realGaps.length > 0 || !model.execution.complete
  const gapSummary = model.realGaps.length ? `有 ${model.realGaps.length} 项检查缺口，完整清单见同次报告。`
    : hasGaps ? '本次检查结果不完整，已查范围和具体缺口见同次报告。' : '本次原明细没有列出执行缺口。'
  if (intent === 'gaps') return [header, gapSummary, gaps.join('\n')].filter(Boolean).join('\n\n')
  const order = ['interconnect', 'offline', 'vulnerabilities', 'soc_unknown', 'no_template', 'no_data']
  const groups = order.map(key => model.groups.find(group => group.key === key)).filter(group => group?.count > 0)
  const findings = groups.map(group => {
    const examples = group.items.slice(0, 3).map(item => factText(item.label)).filter(Boolean)
    return `- ${group.title} ${group.count} 项${examples.length ? `（${examples.join('、')}）` : ''}`
  })
  const baseline = rows(detail.checks?.baseline?.items).filter(item => item.status === 'abnormal')
  if (baseline.length) findings.push(`- 基线不达标 ${baseline.length} 项，具体对象见同次报告。`)
  const result = findings.length ? findings.join('\n') : '已取得的明细中未列出异常。'
  const first = groups.find(group => ['interconnect', 'offline', 'vulnerabilities'].includes(group.key))
  const advice = first && factText(first.advice).replace(/\bA[1-4][：:]?\s*/gu, '')
  const priority = intent === 'priorities' && advice
    ? `优先核查${first.title}。${advice.replace(/^按\s*/u, '')}` : ''
  return [header, priority, result, gapSummary].filter(Boolean).join('\n\n')
}

export function faultRunSummary(run, detail, intent) {
  const saved = detail.unified_conclusion
  if (!saved?.rootCause || saved.runId !== run.run_id) throw new Error('原明细缺少同次结构化结论')
  const root = saved.rootCause
  const facts = rows(detail.items).filter(item => item.run_id === run.run_id && item.execution_status === 'completed')
  const causes = rows(detail.causes)
  const confirmed = causes.find(cause => cause.status === 'confirmed' && cause.title === root.title)
  const rootRefs = [...(Array.isArray(root.supportingFacts) ? root.supportingFacts : []),
    ...(Array.isArray(confirmed?.confirmation?.evidence_ids) ? confirmed.confirmation.evidence_ids : [])]
  const rootEvidence = facts.some(item => rootRefs.includes(item.id) || rows(item.atoms).some(atom =>
    rootRefs.includes(atom.id) && atom.result === 'observed' && atom.applicability === 'applicable' && atom.provenance_verified === true))
  const title = factText(root.title)
  const judgement = root.statusCode === 'CONFIRMED'
    ? rootEvidence && title ? `已确认根因：${title}。` : '根因结论待核对，未取得可核对的同次依据。'
    : root.statusCode === 'CONFLICT' ? '原排查证据存在冲突，根因待核对。'
    : root.statusCode === 'SUPPORTED' && title ? `已发现异常线索：${title}，根因仍待确认。` : '根因尚未确认。'
  const primary = saved.primaryRecommendation
  const primaryTitle = factText(primary?.title)
  const recommendation = primaryTitle ? `先核查：${primaryTitle}。当前仅为原报告建议，尚未执行。` : '原报告未保存可核实的首要建议。'
  const summary = factText(saved.incidentSummary)
  if (intent === 'next') return [summary, judgement, recommendation].filter(Boolean).join('\n\n')
  return [summary, judgement, faultEvidenceSummary(facts, detail, causes), recommendation].filter(Boolean).join('\n\n')
}

function faultEvidenceSummary(facts, detail, causes) {
  const flow = facts.find(item => item.check === 'policyEvidence')?.flow_summary
  const path = facts.find(item => item.business_path)?.business_path ?? detail.business_path
  const completePath = path?.complete === true && rows(path.nodes).filter(node => node.name || node.id || node.ip).length > 1
  const traffic = count(flow?.passed_count) && count(flow?.failed_count)
    ? `同次已读取的流量记录中，放行 ${flow.passed_count} 条、阻断 ${flow.failed_count} 条。${completePath ? '' : '实际经过的路径仍待核实。'}` : ''
  const policy = causes.find(cause => cause.id === 'policy-block')
  const hasPassOnly = policy?.status === 'unknown' && count(flow?.count) && flow.count > 0
    && flow.passed_count === flow.count && flow.failed_count === 0
  const policyText = hasPassOnly
    ? `SOC 返回的 ${flow.count} 条记录均为放行，已查记录中未发现策略阻断。`
      + (completePath ? '仍需关联故障时的实际连接。' : '原客户端这次访问的实际路径尚未核实，策略影响仍待核查。')
    : traffic + (policy && ['unknown', 'supported', 'insufficient_capability', 'conflict'].includes(policy.status)
      ? '缺少将策略记录关联到故障连接的证据。' : '')
  const service = causes.find(cause => cause.id === 'service-not-listening')
  const serviceText = service && ['unknown', 'insufficient_capability'].includes(service.status)
    ? '目标端口的监听进程和服务状态仍待核实。' : ''
  return policyText + serviceText
}
