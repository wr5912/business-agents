import { createRequire } from 'node:module'
import { existsSync } from 'node:fs'
import { isDeepStrictEqual } from 'node:util'
import { runtimeRequire } from './runtime-require.mjs'
import { addressFields, addressKeys, isSingleIpPair, policyAddresses, previewMatchesAddresses } from './policy-addresses.mjs'
import { policyCandidateInput, verifyPolicyFirewall } from './policy-candidate-runtime.mjs'
import { policyDispatchQuestion, policyDispatchRiskReason, policyDraftMarkdown } from './policy-dispatch-question.mjs'
import { candidateTool, confirmTool, dispatchFingerprint, draftDigest, firewallChoiceId, isFirewallChoice, policyDispatchTurn,
  previewIdentity, previewTool, steeredUser } from './policy-dispatch-turn.mjs'

export const name = 'policy-preview-runtime'
export const inject = ['tools', 'mcpSessionManager', 'sessionProjections']
export { previewTool, confirmTool }
const group = 'policy-response-acceptance'
const operation = 'policy_change'
const field = (description, values) => ({ type: 'string', description, ...(values && { enum: values }) })
const aclFields = {
  deviceId: field('本次选定且已核实的防火墙 deviceId，不是资产 ID 或流量端点。'),
  ...addressFields,
  sourceIp: field('旧形态兼容：单个源 IPv4，须与 destinationIp 配对，不传地址数组。'),
  destinationIp: field('旧形态兼容：单个目的 IPv4，须与 sourceIp 配对，不传地址数组。'),
  protocol: field('用户要求的协议。', ['tcp', 'udp']),
  destinationPort: { type: 'integer', description: '目的端口为 1–65535 的整数，不加引号。' },
  action: field('规则动作。', ['permit', 'deny', 'reject']),
  enabled: field('启用或停用。', ['1', '0']),
  bindingScope: field('仅限全局规则。', ['global']),
  ruleName: field('规则名称，以实时字段合同为准；不是任务标题。'),
  direction: field('仅填用户已明确且实时合同支持的方向。'),
  positionMode: field('按明确的插入位置及设备合同填写，不猜默认值。', ['FIRST', 'LAST']),
  policyConfigKey: field('配置不唯一时填已选配置的真实键。'),
}
const topFields = { name: field('任务标题，未提供时省略。'), changeReason: field('变更说明，未提供时省略。') }
const required = ['deviceId', 'protocol', 'destinationPort', 'action', 'enabled', 'bindingScope']
const legacyFields = ['sourceIp', 'destinationIp']
const parameters = { type: 'object', required, additionalProperties: false, properties: { ...aclFields, ...topFields } }
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const parse = text => { try { return JSON.parse(text) } catch { return undefined } }
const validText = value => typeof value === 'string' && value.trim() && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)
const runIdPattern = /^run-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u

function previewInput(args) {
  if (!object(args)) throw new Error('单条 ACL 预览须逐项提供业务字段，不接受 JSON 字符串。')
  if (Object.keys(args).some(key => !Object.hasOwn(parameters.properties, key))) {
    throw new Error('单条 ACL 预览只接受已声明的业务字段，不接受 changes、payload、其他匹配条件或执行参数。')
  }
  const addresses = policyAddresses(args)
  const changes = {}, request = { stop: 'preview', changes }
  for (const [key, schema] of Object.entries(parameters.properties)) {
    if (!Object.hasOwn(args, key)) {
      if (required.includes(key)) throw new Error(`缺少业务字段：${key}`)
      continue
    }
    if (addressKeys.includes(key) || legacyFields.includes(key)) {
      changes[key] = Object.hasOwn(addresses, key) ? addresses[key] : args[key]
      continue
    }
    const value = args[key]
    const valid = schema.type === 'integer' ? Number.isInteger(value) && value >= 1 && value <= 65535
      : key === 'changeReason' ? typeof value === 'string'
        : validText(value) && (!schema.enum || schema.enum.includes(value))
    if (!valid) throw new Error(`业务字段类型或取值不正确：${key}。${schema.description}`)
    const target = Object.hasOwn(topFields, key) ? request : changes
    target[key] = value
  }
  return { request, addresses }
}

function activeTurn(agent) {
  const events = agent.session.snapshotEvents()
  const boundary = events.findLast(e => e.type === 'turn/start' || e.type === 'turn/end')
  const user = events.findLast(e => e.type === 'user/message' && e.data?.source?.kind === 'user')
  if (boundary?.type !== 'turn/start' || !(user?.seq > boundary.seq)) throw new Error('没有本轮真实用户请求，未预览。')
  const previousEnd = events.findLast(e => e.type === 'turn/end' && e.seq < boundary.seq)
  return { events: events.filter(e => e.seq > user.seq && e.data?.turn === boundary.data.turn), user: user.data,
    previousReply: previousEnd?.data.reason.kind === 'completed' ? events.filter(e => e.type === 'assistant/message'
      && e.data?.turn === previousEnd.data.turn && e.seq < previousEnd.seq && e.data.message?.interrupted !== true)
      .map(e => messageText(e.data.message)).join('\n') : undefined }
}

const messageText = data => data?.content?.filter(block => block.type === 'text').map(block => block.text).join('\n') ?? ''

function namesFirewall(text, target, addresses) {
  const isEndpoint = target.ip && Object.values(addresses).some(values => values.some(value => value.split('/')[0] === target.ip))
  return [target.name, target.deviceId, isEndpoint ? undefined : target.ip].some(value => value
    && new RegExp(`(?<![A-Za-z0-9_.-])${RegExp.escape(value)}(?![A-Za-z0-9_./-])`, 'u').test(text))
}

function selectedExplicitly(user, previousReply, target, addresses) {
  const text = messageText(user)
  if (namesFirewall(text, target, addresses)) return true
  // 保留上轮清单的明确编号指代；没有可唯一对照的清单项时，不采信模型猜出的设备。
  const ordinals = [...text.matchAll(/(?:刚才|上一轮)(?:列出|的)?第([1-9][0-9]*|[一二三四五六七八九十])台/gu)]
  if (ordinals.length !== 1 || !previousReply) return false
  const token = ordinals[0][1]
  const number = /^[0-9]/u.test(token) ? token : String('一二三四五六七八九十'.indexOf(token) + 1)
  const entries = previousReply.split('\n').filter(line => line.trimStart().startsWith(`${number}. `))
  return entries.length === 1 && namesFirewall(entries[0], target, addresses)
}

function receiptFor(events, call) {
  if (!call) return
  const { callId, step, turn } = call.data
  const matches = events.filter(e => e.type === 'tool/result' && e.data.message?.toolCallId === callId)
  const found = matches[0], message = found?.data.message
  if (matches.length !== 1 || found.seq <= call.seq || found.data.step !== step || found.data.turn !== turn
    || !found.sourceEventSeqs?.includes(call.seq) || message.role !== 'tool'
    || message.source?.kind !== 'tool' || message.source.callId !== callId || typeof message.isError !== 'boolean') return
  if (message.isError) return
  if (message.content?.length !== 1 || message.content[0]?.type !== 'text') return
  return { seq: found.seq, value: parse(message.content[0].text) }
}

async function verifyTarget(manager, changes, addresses, exec, { events, user, previousReply }) {
  const discovery = events.findLast(e => e.type === 'tool/call' && e.data.name === candidateTool)
  const question = events.findLast(isFirewallChoice)
  if (!discovery && !question) {
    // 无候选回执不等于已指定：只读取该设备，再与当轮用户明确指定的身份对齐。
    const target = await verifyPolicyFirewall(manager, changes.deviceId, exec)
    if (!target) throw new Error('没有核实到选定设备在线且支持 ACL 新增，未预览。')
    if (!selectedExplicitly(user, previousReply, target, addresses)) {
      throw new Error('本轮未明确指定这台设备，也没有有效候选选择，未预览。')
    }
    return target
  }
  const found = receiptFor(events, discovery)
  const value = found?.value
  if (value?.schema_version !== 'policy-firewall-candidates/v1' || !Array.isArray(value.candidates)) {
    throw new Error('本轮没有可核实的防火墙候选回执，未预览。')
  }
  const args = policyCandidateInput(parse(discovery.data.arguments))
  if (!isDeepStrictEqual(args, { ...addresses, protocol: changes.protocol, port: changes.destinationPort })) {
    throw new Error('本轮候选回执与预览条件不一致，请先核对同一条流量规则的执行设备。')
  }
  const candidates = value.candidates
  const eligible = candidates.filter(c => c?.deviceId === changes.deviceId && c.assetType === 'firewall'
    && c.online === 'online' && c.supportedOperation?.configKind === 'ACL' && c.supportedOperation.operation === 'ADD')
  const pointToPoint = isSingleIpPair(addresses)
  if (eligible.length === 1 && pointToPoint && value.status === 'recommended_unique'
    && candidates.length === 1 && !question) return eligible[0]
  const canChoose = value.status === 'fallback_manual' || pointToPoint && ['recommended_unique', 'recommended_multiple'].includes(value.status)
  if (eligible.length === 1 && canChoose && question?.seq > found.seq) {
    const baseLabel = c => c?.name && c.ip ? `${c.name}（${c.ip}）` : c?.name || c?.ip || c?.deviceId
    const label = c => {
      const base = baseLabel(c)
      return candidates.filter(row => baseLabel(row) === base).length > 1 ? `${base}（设备标识：${c.deviceId}）` : base
    }
    const expected = label(eligible[0]), allowed = new Set(candidates.map(label))
    const choices = parse(question.data.arguments)?.questions?.filter(q => q?.id === firewallChoiceId)
    const answers = receiptFor(events, question)?.value?.answers
    const q = choices?.[0], a = Array.isArray(answers) && answers.find(answer => answer?.id === firewallChoiceId)
    const labels = Array.isArray(q?.options) ? q.options.map(o => o?.label) : []
    if (choices?.length === 1 && a && answers.filter(answer => answer?.id === firewallChoiceId).length === 1
      && q.multi_select !== true && labels.includes(expected) && new Set(labels).size === labels.length && labels.every(option => allowed.has(option))
      && Array.isArray(a.selected) && a.selected.length === 1 && a.selected[0] === expected && !Object.hasOwn(a, 'custom')) return eligible[0]
  }
  throw new Error('该设备未在本轮候选中核实并选定，未预览。')
}

function requestShapes(schema, request) {
  const properties = schema?.properties
  const forms = properties?.changes?.oneOf
  if (schema?.type !== 'object' || properties?.stop?.type !== 'string' || !properties.stop.enum?.includes('preview')
    || !Array.isArray(forms) || forms.length !== 2 || !forms.some(form => form?.type === 'array')) return
  const acl = forms.find(form => form?.type === 'object')
  const acceptsFields = shape => shape?.type === 'object' && shape.additionalProperties === false
    && object(shape.properties) && Array.isArray(shape.required) && shape.required.every(key => Object.hasOwn(request.changes, key))
    && Object.entries(request.changes).every(([key, value]) => {
      const rule = shape.properties[key]
      return rule?.type === aclFields[key].type && (!rule.enum || rule.enum.includes(value))
        && (rule.type !== 'array' || (rule.items?.type === 'string' && value.length >= (rule.minItems ?? 1)
          && value.length <= (rule.maxItems ?? Infinity)))
    })
  if (!acceptsFields(acl) || !Object.keys(request).every(key => Object.hasOwn(properties, key))) return
  if (acl.oneOf === undefined) return [acl]
  const variants = Array.isArray(acl.oneOf) && acl.oneOf.filter(acceptsFields)
  if (variants?.length === 1) return [acl, variants[0]]
}

const issueText = (value, max) => typeof value === 'string' && value.length <= max && value.trim() && !/[\p{C}\p{Zl}\p{Zp}]/u.test(value)
const scalarIssueValue = value => issueText(value, 128) || typeof value === 'boolean' || Number.isFinite(value)

function singleAclParameterIssue(issue, { changes }, shapes, validateValue) {
  if (!object(issue)) return
  const { schemaVersion, deviceId, configKind, operation, policyConfigKey, itemIndex, inputPath, kind, field } = issue
  const scope = { deviceId, configKind, operation, policyConfigKey }
  if (schemaVersion !== 1 || itemIndex !== 0 || deviceId !== changes.deviceId || configKind !== 'ACL' || operation !== 'ADD'
    || !issueText(policyConfigKey, 128) || (Object.hasOwn(changes, 'policyConfigKey') && policyConfigKey !== changes.policyConfigKey)
    || !['required', 'enum', 'format'].includes(kind) || !issueText(field, 128)) return
  // 省略配置键时，可信的同请求 resolve 给出唯一解析键；省略输入路径则没有可补的业务字段。
  if (!Array.isArray(inputPath) || inputPath.length !== 2 || inputPath[0] !== 'changes') return
  const key = inputPath[1]
  if (typeof key !== 'string' || !Object.hasOwn(aclFields, key) || Object.hasOwn(scope, key)) return
  const schema = aclFields[key]
  if (!shapes.every(shape => Object.hasOwn(shape.properties, key) && shape.properties[key]?.type === schema.type)) return
  const present = Object.hasOwn(changes, key)
  if (kind === 'required' ? present : !present) return

  let allowedValues, pattern
  if (Object.hasOwn(issue, 'pattern')) {
    if (schema.type !== 'string' || !issueText(issue.pattern, 256)) return
    // 只核对表示是否合法，不在消费端执行设备返回的正则。
    try { new RegExp(issue.pattern) } catch { return }
    pattern = issue.pattern
  }
  if (Object.hasOwn(issue, 'allowedValues')) {
    const values = issue.allowedValues
    if (!Array.isArray(values) || !values.length || values.length > 32 || !Array.from(values).every(scalarIssueValue)
      || (present && values.includes(changes[key]))) return
    // 编排已在实时枚举与格式之间取交集；这里只保留两侧公开入口可表达的值，不替用户选择。
    allowedValues = [...new Set(values)].filter(value => {
      try {
        previewInput({ ...changes, [key]: value })
        return shapes.every(shape => validateValue(shape.properties[key], value).length === 0)
      } catch { return false }
    })
    if (!allowedValues.length) return
  }
  if ((kind === 'enum' && !allowedValues) || (kind === 'format' && !pattern)) return
  return { schemaVersion, ...scope, itemIndex, inputPath: ['changes', key], kind, field,
    ...(allowedValues && { allowedValues }), ...(pattern && { pattern }) }
}

function originalReceipt(value) {
  if (object(value?.structuredContent)) return value.structuredContent
  if (value?.content?.length === 1 && value.content[0]?.type === 'text') return parse(value.content[0].text)
}

// 确认时复用当次预览请求与指纹，不重填业务参数；写前规则复核仍由组合负责。
function dispatchInput(tool, request, receipt) {
  const outcome = receipt.result, properties = tool.parameters?.properties
  const fingerprint = outcome.dispatchPreviewFingerprint
  if (!runIdPattern.test(outcome.run_id ?? '')
    || !dispatchFingerprint.test(fingerprint ?? '') || !properties?.stop?.enum?.includes('apply')
    || properties.dispatchPreviewFingerprint?.type !== 'string') return
  const input = { ...structuredClone(request), stop: 'apply', dispatchPreviewFingerprint: fingerprint }
  if (outcome.stage === 'risk-confirmation-required') {
    const risk = outcome.riskReview, fields = properties.riskAck?.properties
    if (risk?.required !== true || risk.acknowledged !== false || !/^preview:[a-f0-9]{64}$/u.test(risk.fingerprint ?? '')
      || fields?.fingerprint?.type !== 'string' || fields?.reason?.type !== 'string') return
    input.riskAck = { fingerprint: risk.fingerprint, reason: policyDispatchRiskReason }
  } else if (outcome.riskReview != null) return
  return input
}

const output = { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] }
const root = exec => exec.agent?.session?.id && (exec.agent.session.header?.delegationDepth ?? 0) === 0
  && !exec.parent && exec.callId && exec.rootCallId === exec.callId && exec.token && exec.signal

export async function apply(ctx) {
  const require = runtimeRequire()
  const { ToolExecutionPipeline } = require('@deepseek-ai/dsh-tools/pipeline')
  const { validateJsonSchemaValue } = require('@deepseek-ai/dsh-tools')
  const manifest = '/opt/dsh/packages/session/session-projection/package.json'
  const { z } = createRequire(!process.env.DSH_MCP_CLIENT_ANCHOR && existsSync(manifest)
    ? manifest : require.resolve('@deepseek-ai/dsh-session-projection'))('zod')
  const projection = await ctx.sessionProjections.register(policyDispatchTurn(z))
  const manager = ctx.mcpSessionManager
  const findTool = (name, { agent, toolStep }) => {
    const tool = ctx.tools.get(name, agent)
    return tool && (!toolStep || toolStep.declares(tool)) ? tool : undefined
  }
  const boundPipeline = (target, beforeCall) => {
    const tool = { ...target.tool, execute(args, child) {
      beforeCall(args, child)
      return target.tool.execute(args, child)
    } }
    return new ToolExecutionPipeline(ctx, { get: (name, agent, toolStep) =>
      name === target.name && findTool(name, { agent, toolStep }) === target.tool ? tool : undefined })
  }
  const live = new WeakMap(), pendingQuestions = new Map(), permits = new Map()
  let loaded = true
  ctx.effect(() => () => {
    loaded = false
    permits.clear()
    for (const controller of pendingQuestions.values()) controller.abort()
    pendingQuestions.clear()
  })
  ctx.on('session/event', (session, event) => {
    if (steeredUser(event) || event.type === 'turn/end') pendingQuestions.get(session)?.abort()
  })
  const read = agent => projection.stateOf(agent.session)
  const questioner = () => ctx.get('userQuestions')
  const binding = () => [manager.groupUrl?.(group), manager.currentGroup?.(group, 2)?.targetDigest]
  const currentTarget = (exec, target) => manager.resolveTool(group, operation) === target.name
    && findTool(target.name, exec) === target.tool
    && isDeepStrictEqual(binding(), target.binding)
  const currentDraft = (exec, saved) => {
    const state = read(exec.agent), turn = state.turn
    if (loaded && !exec.signal.aborted && saved.agent === exec.agent
      && live.get(exec.agent.session) === saved && turn?.seq === saved.turn
      && turn.user?.id === saved.user.id && turn.user.seq === saved.user.seq && !turn.user.readOnly
      && state.lastSteer < saved.user.seq && turn.selectionSeq === saved.selectionSeq
      && turn.receipt?.callId === saved.previewCallId && turn.receipt.identity === saved.identity
      && turn.confirmCall?.callId === exec.callId && turn.receipt.seq < turn.confirmCall.seq
      && currentTarget(exec, saved.target)) return turn
  }
  const shownDraft = (turn, saved) => turn.declaration?.callId === turn.confirmCall.callId
    && turn.declaration.digest === saved.draftDigest && turn.declaration.step === turn.confirmCall.step
    && turn.receipt.seq < turn.declaration.seq && turn.declaration.seq < turn.confirmCall.seq
  const validDraft = (exec, saved) => {
    const turn = currentDraft(exec, saved)
    return Boolean(turn && shownDraft(turn, saved))
  }
  ctx.provide('policyDispatchAdmission', {
    // 此处仅为业务 Guard 提供拒绝条件，不替代任何原生允许/拒绝决定。
    denies(exec) {
      const { turn, fingerprints } = read(exec.agent)
      const { stop, changes, dispatchPreviewFingerprint } = exec.arguments ?? {}
      if (stop === 'preview') {
        if (exec.parent && exec.rootCallId === turn?.previewCall?.callId && exec.callId === `${exec.rootCallId}:policy-preview`) return false
        return turn?.managed === true || (object(changes) && turn?.user?.saveDraft !== true)
      }
      if (stop === 'apply' && permits.get(exec.parent?.token)?.accept(exec)) return false
      if (turn?.managed || fingerprints.includes(dispatchPreviewFingerprint)) return true
      if (stop === 'apply') return object(changes) || turn?.user?.readOnly === true
      return stop === 'draft' && (object(changes) || turn?.user?.readOnly === true) && turn?.user?.saveDraft !== true
    },
  })

  ctx.tools.register({
    name: previewTool,
    description: '从平铺业务字段构造结构化策略请求并生成真实预览，保留当次请求供确认后原样提交。当前受管入口办理单条全局 ACL 新增；仅在字段能完整表达规则时使用，不保存或下发。',
    parameters, timeoutMs: 150_000,
    output,
    async execute(args, exec) {
      const { request, addresses } = previewInput(args)
      const { agent, signal, toolStep } = exec
      if (!root(exec)) throw new Error('仅业务主会话可以发起单条 ACL 预览。')
      signal.throwIfAborted()
      const turnEvidence = activeTurn(agent)
      const { turn } = read(agent)
      if (!turn?.user || turn.previewCall?.callId !== exec.callId) throw new Error('无法核实本轮预览调用。')
      const selectionCurrent = () => {
        const state = read(agent)
        return state.turn?.user?.seq === turn.user.seq && state.lastSteer < turn.user.seq
          && state.turn.previewCall?.callId === exec.callId && state.turn.selectionSeq === turn.selectionSeq && turn.selectionSeq < turn.previewCall.seq
      }
      if (!selectionCurrent()) throw new Error('本轮流量条件或设备选择已变化，未预览。')
      const { sourceIp, destinationIp, ...rule } = request.changes
      const changes = { ...rule, ...addresses }
      const previous = live.get(agent.session)
      if (previous?.state === 'running') throw new Error('单条 ACL 正在预览，不重复发起。')
      if (previous?.turn === turn.seq) {
        if (previous.draftDigest) throw new Error('本轮已有单条 ACL 草案，不重复预览。')
        if (previous.state !== 'retry') throw new Error('本轮预览回执未能核实或不支持续办，不重复预览。')
        const newSelection = !previous.sent && turn.selectionSeq > previous.selectionSeq
        if (changes.deviceId !== previous.changes.deviceId || !newSelection && isDeepStrictEqual(changes, previous.changes)) {
          throw new Error('本轮没有可用于续办的规则补正或同设备核验，不重复预览。')
        }
      }
      const actual = manager.resolveTool(group, operation)
      const tool = actual && findTool(actual, exec)
      const shapes = tool && requestShapes(tool.parameters, request)
      if (!shapes) throw new Error('当前策略编排未公布适用的单条 ACL 业务对象合同，未预览。')
      const target = { name: actual, tool, binding: binding() }
      const attempt = { turn: turn.seq, selectionSeq: turn.selectionSeq, changes, state: 'running', sent: false }
      live.set(agent.session, attempt)
      try {
        const firewall = await verifyTarget(manager, request.changes, addresses, exec, { ...turnEvidence,
          events: turnEvidence.events.filter(e => e.seq < turn.previewCall.seq) })
        signal.throwIfAborted()
        if (!selectionCurrent()) throw new Error('本轮流量条件或设备选择已变化，未预览。')
        if (!currentTarget(exec, target)) throw new Error('策略编排入口在准备期间已变化，未预览。')
        const pipeline = boundPipeline(target, (input, child) => {
          if (!isDeepStrictEqual(input, request) || !selectionCurrent() || !currentTarget(child, target)) throw new Error('策略预览入口或参数已变化，未预览。')
          attempt.sent = true
        })
        const prepared = await pipeline.prepare({ name: actual, arguments: request, callId: `${exec.callId}:policy-preview`,
          rootCallId: exec.rootCallId, parent: { token: exec.token, host: exec.host }, agent, toolStep, signal })
        const result = await pipeline.complete(prepared.exec, prepared.kind === 'dispatch' ? await pipeline.dispatch(prepared.exec) : prepared)
        const receipt = result.isError ? parse(result.error.message) : originalReceipt(result.value)
        const outcome = receipt?.result, resolve = outcome?.nodes?.['root/resolve']
        // 只识别与原请求对齐的 resolve 终态，不以通用错误码或错误文案判定缺参。
        if (attempt.sent && receipt?.ok === false && outcome?.composition_id === 'policy-change' && outcome.status === 'failed'
          && resolve?.status === 'failed' && isDeepStrictEqual(outcome.input, request)) {
          attempt.state = 'retry'
          const runId = outcome.run_id
          if (result.isError && typeof runId === 'string' && runIdPattern.test(runId) && !signal.aborted
            && selectionCurrent() && currentTarget(exec, target)) {
            const parameterIssue = singleAclParameterIssue(resolve.parameterIssue, request, shapes, validateJsonSchemaValue)
            if (parameterIssue) throw new Error(JSON.stringify({ ok: false, run_id: runId, parameterIssue }))
          }
        }
        if (result.isError) throw new Error(result.error.message)
        if (!object(receipt) || typeof receipt.ok !== 'boolean') throw new Error('策略预览回执无法核实；不建单或下发。')
        if (!receipt.ok) return receipt
        const item = outcome?.items?.[0]
        if (outcome?.stop !== 'preview' || outcome.proceed !== false || outcome.task != null || outcome.taskId != null || outcome.taskNo != null
          || !['preview', 'risk-confirmation-required'].includes(outcome.stage) || !Array.isArray(outcome.items) || outcome.items.length !== 1
          || !['ready', 'blocked'].includes(item?.status) || item.change?.deviceId !== request.changes.deviceId
          || item.change?.configKind !== 'ACL' || item.change?.operation !== 'ADD') {
          throw new Error('收到的不是可核实的同设备 ACL 预览回执；停止后续操作。')
        }
        if (item.status !== 'ready') {
          const decision = item.preview?.submissionDecision
          if (decision?.status === 'BLOCKED' && decision.blocked === true) attempt.state = 'retry'
          return receipt
        }
        if (!previewMatchesAddresses(addresses, item.change.payload?.match)) {
          throw new Error('预览回执的完整地址范围或掩码与本轮请求不一致，未生成可确认草案。')
        }
        // 下发只复用本次提交的原生对象，不以组合展开的 requestedChanges 或对话内容重建规则。
        const risky = outcome.stage === 'risk-confirmation-required'
        const eligible = !turn.user.readOnly && selectionCurrent() && typeof questioner()?.ask === 'function' && dispatchInput(tool, request, receipt)
        const markdown = policyDraftMarkdown(request, item, firewall, { risky, confirmable: Boolean(eligible) })
        const value = { ...receipt, previewInput: request, confirmationAvailable: Boolean(eligible && markdown),
          ...(markdown ? { draftMarkdown: markdown } : {}) }
        if (markdown) live.set(agent.session, { agent, turn: turn.seq, user: turn.user, selectionSeq: turn.selectionSeq, previewCallId: exec.callId,
          identity: previewIdentity(value), draftDigest: draftDigest(markdown), input: eligible || undefined, risky,
          previewRun: outcome.run_id, target, claimed: false })
        return value
      } finally {
        if (attempt.state === 'running') attempt.state = attempt.sent ? 'stopped' : 'retry'
      }
    },
  })

  ctx.tools.register({
    name: confirmTool,
    description: '在聊天正文原样展示本轮可确认的单条 ACL 草案后调用。不传参数。工具通过原生单选取得确认，随后提交该草案一次。',
    parameters: { type: 'object', properties: {}, additionalProperties: false }, timeoutMs: 360_000,
    output,
    async execute(args, exec) {
      if (!object(args) || Object.keys(args).length || !root(exec)) throw new Error('单条 ACL 确认只接受主会话调用，不接收参数。')
      const { agent, toolStep, signal } = exec
      const saved = live.get(agent.session)
      const stopped = (message, status = 'not-dispatched') => ({ status, message,
        ...(saved?.previewRun ? { previewRunId: saved.previewRun } : {}) })
      if (saved?.claimed && read(agent).turn?.seq === saved.turn) {
        return stopped('本轮草案的确认已经办理，未重新提交。')
      }
      const turn = saved?.input && currentDraft(exec, saved)
      if (!turn) return stopped('本轮没有仍可确认的单条 ACL 草案，未提交。')
      if (!shownDraft(turn, saved)) {
        return { ...stopped('草案未按要求展示，确认框未打开。请原样展示同一份草案，再调用确认；不要重新预览。'), reason: 'draft-not-shown' }
      }
      // 在任何等待前原子认领；拒绝、超时、换绑、取消和未知都不恢复这个机会。
      saved.claimed = true
      const panel = policyDispatchQuestion({ sessionId: agent.session.id, previewRun: saved.previewRun,
        previewFingerprint: saved.input.dispatchPreviewFingerprint, risky: saved.risky })
      const ask = questioner()
      if (!panel || !ask) return stopped('原生确认不可用，未下发。')
      const controller = new AbortController()
      const questionSignal = AbortSignal.any([signal, controller.signal, AbortSignal.timeout(120_000)])
      pendingQuestions.set(agent.session, controller)
      let answer
      try {
        answer = await ask.ask({ ...panel.request, agent, signal: questionSignal })
      } catch (error) {
        return error?.code === 'ASK_CANCELLED' ? stopped('已取消，未下发。', 'cancelled') : stopped('未取得有效确认，未下发。')
      } finally {
        pendingQuestions.delete(agent.session)
      }
      const decision = panel.decision(answer)
      if (decision === 'cancel') return stopped('已取消，未下发。', 'cancelled')
      if (questionSignal.aborted || decision !== 'confirm' || !validDraft(exec, saved)) {
        return stopped('未取得本轮有效确认，或原草案已失效，未下发。')
      }

      const callId = `${exec.callId}:policy-apply`, input = saved.input, target = saved.target
      let admitted, sent = false
      const matches = child => child.name === target.name && child.agent === agent && child.toolStep === toolStep
        && child.parent?.token === exec.token && child.rootCallId === exec.callId && child.callId === callId
        && !child.signal.aborted && isDeepStrictEqual(child.arguments, input) && validDraft(exec, saved)
      const pipeline = boundPipeline(target, (args, child) => {
        if (sent || admitted !== child || !matches(child) || !isDeepStrictEqual(args, input)) {
          throw new Error('策略下发调用未通过本次确认的准入核对。')
        }
        sent = true
      })
      permits.set(exec.token, { accept(child) {
        if (admitted || !matches(child)) return false
        admitted = child
        return true
      } })
      try {
        const prepared = await pipeline.prepare({ name: target.name, arguments: input, callId,
          rootCallId: exec.rootCallId, parent: { token: exec.token, host: exec.host }, agent, toolStep, signal })
        const result = await pipeline.complete(prepared.exec, prepared.kind === 'dispatch' ? await pipeline.dispatch(prepared.exec) : prepared)
        if (!sent) return stopped('策略下发未通过准入或已取消，未提交。')
        // 原 MCP 适配器会把 isError 回执转成 Error 文本；保留可解析的真实组合信封和 Run，不将其当作成功。
        const receipt = result.isError ? parse(result.error.message) : originalReceipt(result.value)
        if (receipt?.ok === true && receipt.result?.stop === 'apply') return receipt
        if (receipt?.ok === false && receipt.error?.code === 'workflow_failed'
          && typeof receipt.error.message === 'string') return receipt
        return stopped('未取得可核实的下发回执；请只核对原任务，不重复提交。', 'dispatch-unknown')
      } finally {
        permits.delete(exec.token)
      }
    },
  })
}
