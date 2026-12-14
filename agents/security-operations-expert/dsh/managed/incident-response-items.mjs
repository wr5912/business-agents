import { isIP } from 'node:net'

// Only the original text may establish a target or a scope. Similar actions are never executable items.
export const restrictions = /(?:如果|若|假如|倘若|除非|未经|仅在|只有|(?<!立即)当.{0,80}(?:时|后)|(?:确认|核查|核实|审批|批准|授权|满足|验证|判定|发现|证明|识别).{0,40}(?:时|后|才|方可)|待|之后|后再|先核查|核查后|确认后|一旦|仅当|视情况|视.*情况|如有必要|必要时|适时|酌情|考虑|评估|研判|判断|核实后|视为|或|备选|替代|选择|不要|不应|无需|不建议|不得|禁止|避免|暂不|先别|不必|不需要|不允许|不宜|不能|不执行|不隔离|未隔离|是否|已隔离|曾隔离|摘网|交换机|二层|物理断网|断开网线)/u
const isolationCommand = /^(?:(?:建议|立即|执行)\s*)*隔离\s*(.*)$/u
const hostFirstIsolation = /^(?:(?:建议|立即)\s*)*(?:对|将)\s*(.+?)\s*(?:进行|予以|实施)?\s*隔离$/u
const hostNoun = /^(?:该|这台|受影响)?主机(?=$|[\s（(:：])/u
const parenthesizedAddress = /^(.*?)\s*(?:（([^（）]+)）|\(([^()]+)\))$/u
const mixedIsolation = /^(核查隔离(?:该|这台|受影响)?主机\s*[^：:]*)(?:[：:])\s*((?:提取|采集|保全|收集)[\s\S]+)$/u
const manualVerb = /^(?:核查|核验|检查|确认|提取|采集|保全|收集|保留|隔离|监控|调查|分析|追踪|审查|(?:对|针对).{1,80}(?:复核|核验|核查|调查))/u
const scopePrefix = /^([：:]\s*)/u
const observation = /^(?:核查|核验|检查|确认).*(?:隔离状态|隔离结果|是否|已隔离)/u
const isolationReason = /(?:需要|需先|应先|建议先|应当先)\s*(?:对(?:该|这台)?主机(?:进行)?)?\s*隔离\s*(?:并\s*)?(?:取证|采集|提取|保全)/u
const following = /[；;。\n]|(?:，|,|、|并|同时)\s*(?:并|同时)?(?!(?:隔离\s*(?:该|此|上述|相关|相应)?(?:文件|样本|脚本)))(?=(?:核查|核验|确认|封禁|隔离|提取|采集|保全|收集|删除|保留|调查|监控|自封网络))/u
const recognisedPriority = new Set(['P1', 'P2', 'P3'])
const lineOf = (source, index, quote) => ({ recommendation: index, quote, originalAction: source.action,
  ...(typeof source.reason === 'string' ? { originalReason: source.reason } : {}),
  ...(recognisedPriority.has(source.priority) ? { priority: source.priority } : {}) })

function matchesHostDescription(suffix, source, ip) {
  const name = typeof source.target?.host_name === 'string' ? source.target.host_name.trim() : ''
  const asset = source.target?.asset_id == null ? undefined : `资产 ${source.target.asset_id}`
  const allowed = [name, ip, asset].filter(Boolean)
  return suffix.trim().split(/\s*[/／]\s*/u).every(part => {
    if (allowed.includes(part)) return true
    const pair = parenthesizedAddress.exec(part)
    if (!pair) return false
    const label = pair[1].trim()
    const value = (pair[2] ?? pair[3]).trim()
    return label ? label === name && value === ip : allowed.includes(value)
  })
}

function isolationTarget(part, source, ip) {
  const description = (isolationCommand.exec(part)?.[1] ?? hostFirstIsolation.exec(part)?.[1])?.trim()
  if (!description) return
  if (matchesHostDescription(description, source, ip)) return description
  if (!hostNoun.test(description)) return
  return description.replace(hostNoun, '').trim().replace(scopePrefix, '')
}

function alternative(quote, source, index, ip, target, suffix) {
  if (!ip || (suffix.trim() && !matchesHostDescription(suffix, source, ip))) return
  return { actionKey: 'host-selfblock-net', ip, ...lineOf(source, index, quote), target,
    originalAction: source.action, ...(typeof source.reason === 'string' ? { originalReason: source.reason } : {}),
    label: `主机隔离｜本机自封网络候选：${target}`, state: 'candidate', reason: '本机限网，不等于摘网；未下发' }
}

function takeIsolation(part, source, index, ip, target) {
  const mixed = mixedIsolation.exec(part)
  if (mixed && isolationReason.test(source.reason ?? '') && !restrictions.test(source.reason ?? '')) {
    const suffix = mixed[1].replace(/^核查隔离(?:该|这台|受影响)?主机\s*/u, '')
    const candidate = alternative(mixed[1], source, index, ip, target, suffix)
    if (candidate) return { candidate, manual: mixed[2] }
  }
  const suffix = isolationTarget(part, source, ip)
  const candidate = suffix === undefined ? undefined : alternative(part, source, index, ip, target, suffix)
  return candidate ? { candidate } : undefined
}

// This is a descriptive interface only: it never authorizes an action or assigns traffic direction.
// Keep the complete original recommendation alongside the exact matched phrase and its qualifiers.
export function describeRecommendation(source, index = 0) {
  if (typeof source?.action !== 'string' || !source.action.trim()) return []
  const action = source.action
  const ip = validTargetIp(source)
  const target = [source.target?.host_name, ip].filter(value => typeof value === 'string' && value).join(' / ')
  const context = `${action} ${source.reason ?? ''}`
  const qualified = restrictions.test(context)
  const modality = /(?:不要|不应|无需|不建议|不得|禁止|避免|暂不|不能|不隔离)/u.test(context) ? 'prohibited'
    : /(?:或|备选|替代|选择)/u.test(context) ? 'alternative'
      : /(?:考虑|评估|研判|判断|是否)/u.test(context) ? 'assessment'
        : qualified ? 'conditional' : 'explicit'
  return splitAdvice(action).flatMap(quote => {
    const isolation = isolationTarget(quote, source, ip)
    const hostIsolation = isolation !== undefined && !!ip && (!isolation.trim() || matchesHostDescription(isolation, source, ip))
    // A host reference and a communication-blocking verb are both required; do not derive source/destination.
    const communication = /(?:阻断|封禁|拦截|限制|禁止|切断|收敛)/u.test(quote)
      && /(?:通信|通讯|连接|流量|访问|外联|联网|网络|会话|端口|入站|出站|路径)/u.test(quote)
      && (/(?:主机|终端|设备|本机)/u.test(quote)
        || (ip && quote.includes(ip))
        || (typeof source.target?.host_name === 'string' && !!source.target.host_name.trim() && quote.includes(source.target.host_name.trim())))
    if (!hostIsolation && !communication) return []
    return [{ kind: hostIsolation ? 'host-isolation' : 'host-communication-block', recommendation: index,
      quote, originalAction: action, ...(typeof source.reason === 'string' ? { reason: source.reason } : {}),
      ...(recognisedPriority.has(source.priority) ? { priority: source.priority } : {}), target,
      qualified, modality, executable: false }]
  })
}

// Candidate extraction is independent of the manual split. A forensic or cleanup
// clause can follow a host action, but cannot supply its target, direction or port.
const conditionalCompound = /(?:如果|若|假如|倘若|除非|未经|仅在|只有|一旦|仅当|前提|取决于|视[^，,。；;]{0,30}情况|如有必要|必要时|酌情|考虑|评估|待(?:确认|核查|核实|验证|审批|批准|授权|判定)|(?:以后|之后|完成后|确认后|核查后|核实后|审批后|批准后|授权后|后再|方可|才可)|(?:先|然后|随后|再)\s*(?:应(?:当)?\s*)?(?:隔离|断网|封禁|阻断)|(?:需要|必须|需|须|等待)\s*(?:获得\s*|通过\s*)?(?:审批|批准|授权)|(?:当|确认|核查|核实|验证|发现|审批|授权)[^，,。；;]{0,60}(?:后|时)(?=[，,\s]|应|立即|隔离|封禁|阻断)|(?<![A-Za-z])(?:if|unless|and\/or)(?![A-Za-z]))/iu
const alternativeOrNegative = /(?:或|备选|替代|任选|可选|择一|二选一|不要|不应|无需|不建议|不得|禁止|避免|暂不|先别|不必|不需要|不允许|不宜|不能|不执行|不隔离|不封禁|不阻断|不用|否决|取消|撤销|解封|解除(?:隔离|封禁|阻断)|是否|已(?:经)?(?:隔离|断网|封禁|阻断)|曾(?:经)?(?:隔离|断网|封禁|阻断)|摘网|交换机|二层|物理断网|断开网线)/u
const actionLead = /^(?:(?:建议|立即|应当|应|务必|执行|进行|实施)\s*)*/u
const isolateVerb = /^(?:断网隔离|网络隔离|隔离)\s*(.*)$/u
const hostThenIsolate = /^(?:(?:对|将)\s*)?(.+?)\s*(?:(?:进行|予以|实施|执行)\s*)?(?:断网隔离|网络隔离|隔离)$/u
const portBlock = /^(?:封禁|阻断|切断|拦截)\s*(?:从\s*|来自\s*)?(?:(?:恶意|攻击)?(?:源|来源)\s*(?:IPv4|IP)?\s*[:：]?\s*|IPv4\s*|IP\s*)?(?<srcIp>(?:\d{1,3}\.){3}\d{1,3})\s*(?:到|至|访问|连向|连接)\s*(?<host>.{1,160}?)\s*(?:[:：]\s*(?<endpointPort>\d{1,5})|(?:\s*的\s*|\s+|(?<=[\p{Script=Han}）)]))(?:(?<numberedPort>\d{1,5})\s*(?:目的)?端口|目的端口\s*(?<destinationPort>\d{1,5})))(?:\s*(?:的\s*)?(?:(?:C2|命令与控制)\s*)?(?:通信|通讯|连接|会话|流量|访问))?$/iu
const hostRecall = /^(?:(?:该|此|这台|受影响(?:的)?|本案(?:的)?)?主机|(?:该|此|这台|受影响(?:的)?|本案(?:的)?)终端)$/u
const hostLead = /^(?:(?:该|此|这台|受影响(?:的)?|本案(?:的)?)?主机|(?:该|此|这台|受影响(?:的)?|本案(?:的)?)终端)(?:\s*[:：]\s*|\s+|(?=[（(]))/u
const fileObject = /(?:文件|样本|脚本|哈希|签名|[\\]|[A-Za-z]:\/|\.(?:exe|vbs|dll|ps1|bat|cmd|js|msi|lnk|sh|py|jar|scr|com|tmp|log|zip|pdf|docx?|xlsx?)(?![\w.]))/iu
const companionAction = '(?:全面|深度|深入)?(?:查杀|取证)|(?:开展|进行|启动|完成)(?:全面|深度|深入)?(?:查杀|取证)|保全|提取|采集|收集|清除|删除|保留|留存|提交|核查|核验|确认|调查|分析|监控|断网隔离|网络隔离|隔离|封禁|阻断|切断|拦截'
const followUpLead = '(?:(?:同时|随后|再|立即|应当|应|对|针对)\\s*)*'
const compoundJunction = new RegExp(`(?:并且|并|同时|以及)\\s*(?=${followUpLead}(?:${companionAction}))`, 'uy')
const followUp = new RegExp(`^${followUpLead}(?:${companionAction})`, 'u')
const openingMark = new Map([['(', ')'], ['（', '）'], ['[', ']'], ['【', '】'], ['“', '”'], ['‘', '’'], ['「', '」'], ['"', '"']])

function compoundPhrases(action) {
  const phrases = []
  const closingMarks = []
  let start = 0
  for (let pos = 0; pos < action.length; pos++) {
    const letter = action[pos]
    if (letter === closingMarks.at(-1)) { closingMarks.pop(); continue }
    if (openingMark.has(letter)) { closingMarks.push(openingMark.get(letter)); continue }
    if (closingMarks.length) continue
    compoundJunction.lastIndex = pos
    const separator = /[。；;，,、\r\n]/u.test(letter) ? letter : compoundJunction.exec(action)?.[0]
    if (!separator) continue
    phrases.push(action.slice(start, pos).trim())
    start = pos + separator.length
    pos = start - 1
  }
  return closingMarks.length ? [] : [...phrases, action.slice(start).trim()].filter(Boolean)
}

function compoundHost(description, source, ip, assetId) {
  if (hostRecall.test(description)) return true
  if (fileObject.test(description)) return false
  const name = typeof source.target?.host_name === 'string' ? source.target.host_name.trim() : ''
  const identified = new Set()
  function identify(value) {
    const asset = /^资产(?:\s*(?:ID|编号))?\s*[:：]?\s*(\S+)$/iu.exec(value)
    const type = isIP(value) ? value === ip && 'ip'
      : asset ? asset[1] === assetId && 'asset'
        : name && value === name && 'name'
    if (!type || identified.has(type)) return false
    identified.add(type)
    return true
  }
  return description.replace(hostLead, '').split(/\s*[/／]\s*/u).every(part => {
    const pair = parenthesizedAddress.exec(part)
    if (!pair) return identify(part.trim())
    const label = pair[1].trim()
    return (!label || identify(label)) && (pair[2] ?? pair[3]).split(/[，,、]/u).every(value => identify(value.trim()))
  })
}

const communicationKind = 'host-communication-block'
const isolationKind = 'host-isolation'

// A string marks an unresolved scope of that kind; undefined leaves it unchanged.
function compoundCommunication(clause, scopeEnds, source, base) {
  const { ip, assetId, target } = base
  const scope = scopeEnds && portBlock.exec(clause)?.groups
  if (!scope || isIP(scope.srcIp) !== 4 || scope.srcIp === ip) return communicationKind
  const port = Number(scope.endpointPort ?? scope.numberedPort ?? scope.destinationPort)
  if (port <= 0 || port > 65535 || (scope.endpointPort && isIP(ip) === 6 && scope.host.includes(':'))) return communicationKind
  if (!compoundHost(scope.host.trim(), source, ip, assetId)) return communicationKind
  return { ...base, actionKey: 'host-block-ip-port', kind: communicationKind, srcIp: scope.srcIp, port,
    label: `指定来源与目的端口通信阻断候选：${scope.srcIp} → ${target}（端口 ${port}）`,
    reason: '仅匹配原文的来源 IPv4、同案主机及单一目的端口；未下发' }
}

function compoundIsolation(clause, scopeEnds, source, base, items) {
  const description = isolateVerb.exec(clause)?.[1] ?? hostThenIsolate.exec(clause)?.[1]
  if (description === undefined) return
  if (!description.trim()) {
    // “应断网隔离” can reiterate an explicit host action but cannot bind a target.
    if (/^应(?:当)?\s*断网隔离$/u.test(base.quote) && items.some(item => item.kind === isolationKind)) return
    return isolationKind
  }
  const host = description.trim().replace(/\s*的?网络$/u, '').trim()
  if (scopeEnds && compoundHost(host, source, base.ip, base.assetId)) {
    return { ...base, actionKey: 'host-selfblock-net', kind: isolationKind,
      label: `主机隔离｜本机自封网络候选：${base.target}`, reason: '本机限网，不等于摘网；未下发' }
  }
  if (!fileObject.test(host)) return isolationKind
}

// Read-only suggestions: a capability match never confers authorization, nor is
// host-local filtering equivalent to network isolation. Unknown scope stays manual.
export function compoundCapabilityCandidates(source, index, ip, target) {
  const action = source?.action
  const reason = typeof source?.reason === 'string' ? source.reason : ''
  if (typeof action !== 'string' || !action.trim() || action.length > 1600 || !ip || ip !== validTargetIp(source)) return []
  if ([action, reason].some(text => conditionalCompound.test(text) || alternativeOrNegative.test(text))) return []
  const assetId = source.target?.asset_id == null ? undefined : String(source.target.asset_id)
  const phrases = compoundPhrases(action)
  if (phrases.some(quote => /^放行/u.test(quote.replace(actionLead, '')))) return []
  const items = []
  const unclear = new Set()
  for (const [pos, quote] of phrases.entries()) {
    const clause = quote.replace(actionLead, '')
    const next = phrases[pos + 1]?.replace(actionLead, '')
    const scopeEnds = !next || followUp.test(next)
    const base = { ip, target, assetId, ...lineOf(source, index, quote), state: 'candidate' }
    const result = /^(?:封禁|阻断|切断|拦截)/u.test(clause)
      ? compoundCommunication(clause, scopeEnds, source, base)
      : compoundIsolation(clause, scopeEnds, source, base, items)
    if (typeof result === 'string') unclear.add(result)
    else if (result) items.push(result)
  }
  // Do not choose one of several differing port scopes from the same recommendation.
  const ports = items.filter(item => item.kind === communicationKind)
  if (new Set(ports.map(item => `${item.srcIp}:${item.port}`)).size > 1) unclear.add(communicationKind)
  return items.filter((item, index) => !unclear.has(item.kind) && items.findIndex(other => other.kind === item.kind) === index)
}

// Remove only exact, positively matched host clauses. Keep any independent
// manual clauses and their qualifiers; do not re-interpret the leftover text.
export function compoundManualParts(part, candidates) {
  if (typeof part !== 'string' || !Array.isArray(candidates)) return [part]
  const matched = candidates.filter(item => item?.state === 'candidate' && item.quote
    && typeof item.originalAction === 'string' && item.originalAction.includes(part))
  const phrases = compoundPhrases(part)
  const exact = matched.filter(item => phrases.filter(quote => quote === item.quote).length === 1)
  if (!exact.length) return [part]
  const toRemove = new Set(exact.map(item => item.quote))
  const isolationAt = phrases.findIndex(quote => exact.some(item => item.kind === 'host-isolation' && item.quote === quote))
  return phrases.filter((quote, index) => !toRemove.has(quote)
    && !(isolationAt >= 0 && index > isolationAt && /^应(?:当)?\s*断网隔离$/u.test(quote)))
}

export function splitAdvice(action) {
  return action.split(following).map(phrase => phrase.trim()).filter(Boolean)
}

function manualItems(part, source, index, target) {
  const match = /^(核查\s*\d{1,5}\s*端口服务)与\s*((?:\d{1,3}\.){3}\d{1,3})\s*(的来源主机身份)$/u.exec(part)
  if (!match || restrictions.test(source.action) || restrictions.test(source.reason ?? '') || !isIP(match[2])) {
    return [{ label: part, target, ...lineOf(source, index, part) }]
  }
  return [
    { label: match[1], target, ...lineOf(source, index, match[1]) },
    { label: `核查 ${match[2]} ${match[3]}`, target: match[2], ...lineOf(source, index, match[2] + match[3]) },
  ]
}

// Only split the explicit, manual-only task list under its existing scope.
// A condition or ambiguous join anywhere else keeps the original recommendation together.
const assessmentTail = /(?:并且|并|以及|[、，,；;])\s*(?<assessment>评估(?:是否(?:对该主机)?(?:实施|进行)?)?\s*网络隔离)[。；;]?$/u
const manualTaskLead = /^(?:(?:提取|采集|收集|保全)\s*\S|终止(?:相关|指定)?进程(?:$|\s)|清(?:除|理)(?:相关|指定)?计划任务(?:$|\s))/u

function assessmentManualItems(part, source, index, target) {
  if (part !== source.action.trim() || restrictions.test(source.reason ?? '')) return
  const tail = assessmentTail.exec(part)
  if (!tail) return
  const preceding = part.slice(0, tail.index)
  if (restrictions.test(preceding) || conditionalCompound.test(preceding) || alternativeOrNegative.test(preceding)) return
  const header = /^(核[查验]并处置[^：:\r\n]+)[：:]\s*(.+)$/u.exec(preceding)
  if (!header) return
  const tasks = compoundPhrases(header[2])
  if (tasks.length < 2 || tasks.length > 6 || !tasks.every(quote => manualTaskLead.test(quote))) return
  return [...tasks, tail.groups.assessment].map(quote => ({ label: quote, target, scope: header[1], ...lineOf(source, index, quote) }))
}

export function extractManualItems(part, source, index, ip, target) {
  const isolation = !restrictions.test(source.action) && !restrictions.test(source.reason ?? '') && takeIsolation(part, source, index, ip, target)
  if (!isolation) return assessmentManualItems(part, source, index, target) ?? manualItems(part, source, index, target)
  const { candidate, manual } = isolation
  return [candidate, ...(manual ? manualItems(manual, source, index, target) : [])]
}

// For unresolved compounds the main assistant proposes only verbatim spans. These can only change the manual list.
export function unresolvedRecommendation(source, index) {
  if (typeof source.action !== 'string' || typeof source.reason !== 'string' || observation.test(source.action)) return
  if (!/(?:核查隔离|隔离取证|处置取证|阻断并核验|并(?:对|针对)|并作|同时对)/u.test(source.action)) return
  if (restrictions.test(source.action) || restrictions.test(source.reason)) return
  return { recommendation: index, action: source.action, reason: source.reason.slice(0, 800), priority: source.priority }
}

function verifiedSpans(source, values) {
  const slices = values.filter(value => value.recommendation === source.recommendation).map(value => value.quote)
  if (slices.length < 2 || slices.length > 8) return []
  let cursor = 0
  for (const quote of slices) {
    if (typeof quote !== 'string' || !manualVerb.test(quote) || quote.trim() !== quote) return []
    const start = source.action.indexOf(quote, cursor)
    if (start < 0 || !/^[\s、，,；;。:：]*(?:(?:并且|随后|同时|以及|并|再)[\s、，,；;。:：]*)?$/u.test(source.action.slice(cursor, start))) return []
    cursor = start + quote.length
  }
  return /^[\s；;。]*$/u.test(source.action.slice(cursor)) ? slices : []
}

export function settleManualItems(plan, spans) {
  const proposed = Array.isArray(spans) && spans.length <= 16 ? spans : []
  let manual = plan.manual
  for (const source of plan.pending ?? []) {
    const slices = verifiedSpans(source, proposed)
    if (!slices.length) continue
    const base = manual.find(item => item.recommendation === source.recommendation)
    if (base) manual = [...manual.filter(item => item.recommendation !== source.recommendation), ...slices.map(quote => ({ ...base, quote, label: quote }))]
  }
  const { pending: _pending, ...resolved } = plan
  return { ...resolved, manual: manual.length <= 16 ? manual : plan.manual }
}

export function validTargetIp(source) {
  const ip = source.target?.ip
  return typeof ip === 'string' && isIP(ip) ? ip : ''
}
