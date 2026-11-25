import { createHash } from 'node:crypto'
import { nativeOperationDecision, nativeOperationQuestion } from './native-operation-question.mjs'

export const policyDispatchRiskReason = '系统记录：用户确认接受本次展示的预检风险，并授权 SOC 服务身份办理本次审批及审批通过后执行一次。'
const fingerprint = /^(?:dispatch|draft):[a-f0-9]{64}$/
const plain = value => typeof value === 'string' && value.trim().length > 0 && !/[\u0000-\u001f\u007f]/u.test(value)

/** 只接受受管运行时从同次真实预览整理的展示事实；本模块不签发权限或调用 SOC。 */
export function policyDispatchQuestion({ sessionId, previewFingerprint, summary, risks }) {
  if (!plain(sessionId) || sessionId.length > 160 || !fingerprint.test(previewFingerprint ?? '')
      || !plain(summary) || summary.length > 600 || !Array.isArray(risks) || risks.length > 12
      || risks.some(risk => !plain(risk) || risk.length > 600)) return
  const id = 'policy-dispatch-' + createHash('sha256').update(JSON.stringify([sessionId, previewFingerprint, summary, risks])).digest('hex').slice(0, 32)
  const confirmLabel = risks.length ? '接受上述风险并执行下发' : '执行下发'
  const spec = { id, domain: 'policy-dispatch', header: '策略审批与下发',
    question: `${summary}${risks.length ? `\n预检风险：\n${risks.map(risk => `• ${risk}`).join('\n')}` : ''}\n点击「${confirmLabel}」即授权 SOC 指定服务账号审批本次变更，并在审批通过后下发一次。`,
    confirmLabel, confirmDescription: '授权服务账号办理本次审批，审批通过后下发一次。',
    cancelLabel: '取消', cancelDescription: '不建单、不审批、不下发。' }
  return { request: nativeOperationQuestion(spec), confirmed(answer) {
    if (answer?.answers?.length !== 1 || Object.hasOwn(answer.answers[0] ?? {}, 'custom')) return false
    return nativeOperationDecision(answer, spec).kind === 'confirm'
  } }
}
