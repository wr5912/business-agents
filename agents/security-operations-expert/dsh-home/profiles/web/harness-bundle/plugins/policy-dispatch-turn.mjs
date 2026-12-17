import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'

export const previewTool = 'preview_single_acl_change'
export const confirmTool = 'confirm_single_acl_dispatch'
export const candidateTool = 'discover_policy_firewalls'
export const firewallChoiceId = 'policy-firewall-choice'
export const dispatchFingerprint = /^dispatch:[a-f0-9]{64}$/u
const parse = text => { try { return JSON.parse(text) } catch { return undefined } }
const userText = data => data?.content?.filter(block => block.type === 'text').map(block => block.text).join('\n') ?? ''
export function isFirewallChoice({ type, data }) {
  if (type !== 'tool/call' || data.name !== 'ask_user_question') return false
  const questions = parse(data.arguments)?.questions
  return Array.isArray(questions) && questions.some(q => q?.id === firewallChoiceId)
}
export const steeredUser = ({ type, data }) => type === 'agent/inbox/spliced' && data.target === 'next-step'
  && data.inserted.some(message => message.source.kind === 'user')
export const draftDigest = text => createHash('sha256').update(text.trim()).digest('hex')
// 只记明显的限制语句；用户授权仍必须来自本次原生单选，而不是对自然语言的判断。
export function previewOnly(text) {
  if (/(?:只(?:要|需|想|做|用)?|仅(?:需|做)?)\s*(?:预览|看看|看(?:一下)?草案|出(?:一份)?草[案稿]|生成草[案稿])|(?:不想|不要|不用|不得|暂(?:时)?不|先别|先不|无需|不需要)\s*(?:执行|下发|审批|提交|写入|建单|改动|修改)|(?:只|仅)\s*(?:保存|存为)\s*(?:SOC\s*)?草稿|preview[- ]only|\b(?:do not|don't)\s+(?:apply|dispatch|execute)\b/iu.test(text)) return true
  return /先\s*(?:(?:给我|帮我)\s*)?(?:预览|看看?草案|看一下草案|(?:出|生成)(?:一份)?草[案稿])(?:[。！!\s]*)$/u.test(text)
}

const draftOnly = text => /(?:只|仅|先)\s*(?:保存(?:为)?|存为)\s*(?:SOC\s*)?草稿|(?:保存为|存为)\s*(?:SOC\s*)?草稿[。！!\s]*$|\bsave (?:as )?(?:a )?draft only\b/iu.test(text)
const userState = (data, seq) => {
  const text = userText(data)
  const saveDraft = draftOnly(text)
  return { seq, id: data.id, readOnly: saveDraft || previewOnly(text), saveDraft }
}

// 只对齐聊天中实际记录的本地预览回执；投影永不授予下发权。
export function previewIdentity(value) {
  if (value?.ok !== true || value.result?.items?.length !== 1 || value.result.items[0]?.status !== 'ready'
    || value.previewInput?.stop !== 'preview') return undefined
  return createHash('sha256').update(JSON.stringify([
    value.previewInput, value.result.run_id, value.result.dispatchPreviewFingerprint,
    value.result.riskReview?.fingerprint, value.confirmationAvailable, value.draftMarkdown,
  ])).digest('hex')
}

function declaration(event) {
  const message = event.data.message
  const content = message?.content ?? []
  if (message?.interrupted === true) return null
  // 不把思考算成展示，也不允许用别的工具或追加可见内容改变待确认草案。
  const visible = content.filter(block => block.type !== 'reasoning')
  const call = visible.at(-1)
  if (visible.length !== 2 || visible[0].type !== 'text' || call?.type !== 'tool-call' || call.name !== confirmTool) return null
  return { seq: event.seq, step: event.data.step, callId: call.id, digest: draftDigest(visible[0].text) }
}

function pairedPreview(turn, event) {
  const call = turn.previewCall, message = event.data.message
  if (!call || event.data.step !== call.step || !event.sourceEventSeqs?.includes(call.seq)
    || message?.role !== 'tool' || message.toolCallId !== call.callId
    || message.source?.kind !== 'tool' || message.source.callId !== call.callId
    || message.isError !== false || message.content?.length !== 1 || message.content[0].type !== 'text') return
  return parse(message.content[0].text)
}

function observePreviewCall(turn, observed, argsText) {
  // 同参请求仍由预览工具去重。只保留已配对的回执，不沿用之前的展示或确认调用。
  const args = parse(argsText)
  const saved = turn.receipt
  const receipt = args && saved && isDeepStrictEqual(args, parse(saved.arguments)) ? saved : null
  return { ...turn, managed: true, previewCall: { ...observed, arguments: argsText }, receipt, declaration: null, confirmCall: null }
}

function observePreviewResult(state, turn, event) {
  const value = pairedPreview(turn, event)
  const identity = previewIdentity(value)
  if (!identity) return state
  const fingerprint = value.result.dispatchPreviewFingerprint
  const fingerprints = dispatchFingerprint.test(fingerprint ?? '')
    ? [...state.fingerprints.filter(item => item !== fingerprint).slice(-63), fingerprint] : state.fingerprints
  const { callId, arguments: args } = turn.previewCall
  return { ...state, fingerprints, turn: { ...turn, receipt: { seq: event.seq, callId, identity, arguments: args } } }
}

function observeAssistantMessage(state, turn, event) {
  const managed = turn.managed || event.data.message?.content?.some(block => block.type === 'tool-call'
    && (block.name === previewTool || block.name === candidateTool && !turn.user?.saveDraft)) === true
  const shown = managed && turn.receipt ? declaration(event) : null
  if (managed === turn.managed && shown === turn.declaration) return state
  return { ...state, turn: { ...turn, managed, declaration: shown } }
}

function observeToolCall(state, turn, event) {
  const { seq, data } = event
  if (data.name === candidateTool || isFirewallChoice(event)) {
    return { ...state, turn: { ...turn, selectionSeq: seq, receipt: null, declaration: null, confirmCall: null,
      managed: turn.managed || data.name === candidateTool && !turn.user?.saveDraft } }
  }
  const observed = { seq, step: data.step, callId: data.callId }
  if (data.name === previewTool) return { ...state, turn: observePreviewCall(turn, observed, data.arguments) }
  if (data.name === confirmTool) return { ...state, turn: { ...turn, confirmCall: observed } }
  return state
}

export function policyDispatchTurn(z) {
  const call = z.object({ seq: z.number(), step: z.number(), callId: z.string() })
  return {
    key: 'security-operations.single-acl-dispatch', stateVersion: 3,
    stateSchema: z.object({ lastSteer: z.number(), fingerprints: z.array(z.string()), turn: z.object({
      seq: z.number(), number: z.number(), user: z.object({ seq: z.number(), id: z.string(), readOnly: z.boolean(), saveDraft: z.boolean() }).nullable(),
      managed: z.boolean(), selectionSeq: z.number(), previewCall: call.extend({ arguments: z.string() }).nullable(),
      receipt: z.object({ seq: z.number(), callId: z.string(), identity: z.string(), arguments: z.string() }).nullable(),
      declaration: call.extend({ digest: z.string() }).nullable(), confirmCall: call.nullable(),
    }).nullable() }),
    init: () => ({ lastSteer: -1, fingerprints: [], turn: null }),
    apply(state, event) {
      const { type, seq, data } = event
      if (steeredUser(event)) return { ...state, lastSteer: seq }
      if (type === 'turn/start') return { ...state, turn: { seq, number: data.turn, user: null, managed: false,
        selectionSeq: -1, previewCall: null, receipt: null, declaration: null, confirmCall: null } }
      const { turn } = state
      if (!turn) return state
      if (type === 'turn/end') return { ...state, turn: null }
      if (type === 'user/message' && data.source?.kind === 'user') {
        return { ...state, turn: { ...turn, user: userState(data, seq), declaration: null, confirmCall: null } }
      }
      if (data?.turn !== turn.number) return state
      if (type === 'assistant/message') return observeAssistantMessage(state, turn, event)
      if (type === 'tool/call') return observeToolCall(state, turn, event)
      if (type === 'tool/result') return observePreviewResult(state, turn, event)
      return state
    },
  }
}
