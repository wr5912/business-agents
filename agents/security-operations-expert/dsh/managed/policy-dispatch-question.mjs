import { createHash } from 'node:crypto'
import { policyAddresses } from './policy-addresses.mjs'

export const policyDispatchRiskReason = '系统记录：用户确认接受本次展示的预检风险，并授权 SOC 服务身份办理本次审批及审批通过后执行一次。'
const fingerprint = /^dispatch:[a-f0-9]{64}$/u

/** 短面板只收决策；规则和风险已在同一份正文中展示。ID 只用于配对，不授予执行权。 */
export function policyDispatchQuestion({ sessionId, previewRun, previewFingerprint, risky }) {
  if (typeof sessionId !== 'string' || !sessionId || typeof previewRun !== 'string' || !previewRun
    || !fingerprint.test(previewFingerprint ?? '') || typeof risky !== 'boolean') return
  const id = 'policy-dispatch-' + createHash('sha256')
    .update(JSON.stringify([sessionId, previewRun, previewFingerprint])).digest('hex').slice(0, 32)
  const positive = risky ? '接受上述风险并执行下发' : '执行下发'
  return {
    request: { questions: [{ id, question: '是否下发？', options: [{ label: positive }, { label: '取消' }], multiSelect: false }] },
    decision(answer) {
      if (!Array.isArray(answer?.answers) || answer.answers.length !== 1) return 'skip'
      const [item] = answer.answers
      if (item?.id !== id || Object.hasOwn(item, 'custom') || !Array.isArray(item.selected) || item.selected.length !== 1) return 'skip'
      return item.selected[0] === positive ? 'confirm' : item.selected[0] === '取消' ? 'cancel' : 'skip'
    },
  }
}

const actionLabel = { permit: '放行', deny: '阻断', reject: '拒绝' }
const directionLabel = { inbound: '入站', outbound: '出站', both: '双向' }
const riskTypes = new Map([
  ['PARTIAL_OVERLAP', '与现有规则部分重叠'], ['FULL_OVERLAP', '与现有规则完全重叠'],
  ['SHADOW', '涉及规则遮蔽'], ['REDUNDANT', '涉及冗余规则'],
])
// 设备标签和 SOC 风险文字是数据，不允许它们构造额外标题、链接、卡片或按钮。
function literal(value) {
  return typeof value === 'string' && value.trim() && value.length <= 400
    && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)
    ? value.trim().replace(/[\\`*_{}\[\]()<>#!|&~$]/gu, '\\$&') : undefined
}

// SecPath IPv4 预览的原生计划：beforeId 是规则锚点，不从预检提示文字或序号猜位置。
function secPathPosition(preview, deviceId, ruleName, requested) {
  if (typeof preview.renderedCommand !== 'string' || !ruleName) return
  let plan
  try { plan = JSON.parse(preview.renderedCommand) } catch { return }
  if (plan?.type !== 'secpath-ipv4-global-policy-v1' || plan.deviceId !== deviceId
    || plan.addition?.name !== ruleName || !Array.isArray(plan.before)) return
  if (plan.addition.beforeId === null) return !plan.before.length && requested === 'FIRST' ? 'FIRST' : 'LAST'
  const anchor = plan.addition.beforeId
  if (!Number.isSafeInteger(anchor) || anchor <= 0) return
  const index = plan.before.findIndex(rule => rule?.id === anchor)
  if (index >= 0) return index === 0 ? 'FIRST' : 'BEFORE'
}

export function policyDraftMarkdown(request, item, target, { risky, confirmable }) {
  const c = request.changes, payload = item.change?.payload, preview = item.preview
  const { sourceAddresses, destinationAddresses } = policyAddresses(c)
  const precheck = preview?.precheck, decision = preview?.submissionDecision
  if (preview?.success !== true || !precheck || !decision) return
  const conflicts = Array.isArray(precheck.conflicts) ? precheck.conflicts : []
  if (preview.analysisComplete === false || preview.online === false || decision.blocked === true || precheck.changeIntroducesHard === true
    || [decision.status, precheck.status].some(status => ['INCOMPLETE', 'CONFLICT'].includes(status))
    || conflicts.some(row => row?.blocksSubmission === true) || !risky && (decision.status === 'REVIEW_REQUIRED' || decision.reviewRequired === true)) return
  const impact = []
  if (conflicts.length) {
    const categories = [...new Set(conflicts.map(row => riskTypes.get(row?.type)).filter(Boolean))]
    impact.push(`预检发现 ${conflicts.length} 项规则冲突或重叠${categories.length ? `（${categories.join('、')}）` : ''}。`)
    const rules = [...new Set(conflicts.map(row => row?.earlierSeq).filter(Number.isSafeInteger))].slice(0, 6)
    if (rules.length) impact.push(`涉及的现有规则序号：${rules.join('、')}。`)
  }
  if (Array.isArray(precheck.positionHints) && precheck.positionHints.some(row => row?.reorder === true)) {
    impact.push('预检提示可能影响现有规则的顺序。')
  }
  if (risky) {
    const reason = literal(decision.reason)
    if (reason) impact.push(`须确认的预检风险：${reason}`)
    if (!impact.length) return // 可确认风险必须有能展示的事实，不仅是风险指纹。
  }
  if (!impact.length) impact.push(Array.isArray(precheck.conflicts) && !conflicts.length
    ? '本次预检未报告规则冲突。' : '回执没有可核实的冲突清单，影响范围以实际预检结果为准。')
  const id = literal(c.deviceId)
  const device = literal(target?.name) ?? id
  if (!device) return
  const address = literal(target?.ip)
  const dir = payload?.direction ?? c.direction
  const ruleName = payload?.rule_name ?? c.ruleName
  const declared = ['FIRST', 'LAST'].includes(payload?.position_mode) ? payload.position_mode : undefined
  const requested = c.positionMode
  const planned = secPathPosition(preview, c.deviceId, ruleName, requested ?? declared)
  const positions = new Set([requested, declared, planned].filter(Boolean))
  if (positions.size > 1) throw new Error('SOC 预览位置与本次策略位置不一致，未生成可确认草案。')
  const [position] = positions
  const rule = literal(ruleName)
  return [
    '## 策略草案', '', '**配置参数**',
    `- 源：${sourceAddresses.join('、')}；目的：${destinationAddresses.join('、')}`,
    `- 协议：${c.protocol.toUpperCase()}；源端口：任意；目的端口：${c.destinationPort}；动作：${actionLabel[c.action]}`,
    ...(rule ? [`- 规则名称：${rule}`] : []), '', '**下发设备与规则位置**',
    `- 设备：${device}${address ? `（${address}）` : ''}；作用域：全局；状态：${c.enabled === '1' ? '启用' : '停用'}`,
    ...(Object.hasOwn(directionLabel, dir ?? '') ? [`- 方向：${directionLabel[dir]}`] : []),
    `- 插入位置：${position === 'FIRST' ? '1' : position === 'LAST' ? '末尾' : '回执未明确'}`,
    '', '**影响范围**', ...impact.map(line => `- ${line}`),
    ...(confirmable ? ['', '确认后将由 SOC 服务账号办理审批，审批通过后下发一次。'] : []),
  ].join('\n')
}
