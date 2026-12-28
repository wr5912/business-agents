import { createHash, randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { assetMarkdownTableIndex, collectAssetFileAttachments, parseAssetMarkdown, readAssetWorkbook, readAssetWorkbooks, requireAssetRootAgent } from './asset-workbook.mjs'
import { assetPreviewDigest as previewHash, inventoryGapHandoff, threatInventoryPlan } from './cross-module-evidence.mjs'
import { assetPreviewData, renderAssetPreview } from './asset-onboarding-presentation.mjs'
import { displayBusinessTime } from './business-html.mjs'
import { ownsLoopRequest, resultReader, runtimeRequire } from './runtime-require.mjs'

type Value = Record<string, any>
export const name = 'asset-onboarding-runtime'
export const inject = ['tools', 'mcpSessionManager']
export const TOOL_NAME = 'asset_onboarding'
/** 仅记录真实UI批次确认（服务端receipt+ui_event confirm），用于替代重复Markdown展示证据。 */
const uiConfirmations = new Map<string, any>()
export const GROUP_ID = 'asset-management'
const STATE_ROOT = '/var/lib/dsh/asset-onboarding'
const MAX_ASSETS = 200
const MAX_HOSTS = 4096
const MAX_OUTPUT = 128 * 1024
const EVIDENCE_PAGE_CHARS = MAX_OUTPUT / 16
const durationMs = (started: number) => Math.max(0, Math.round(performance.now() - started))
const SOC_ACTIONS = {
  probe: 'create_soc_asset_probe',
  identify: 'create_soc_discovery_identify',
  prepare: 'create_soc_discovery_tasks',
  start: 'start_soc_discovery_tasks',
  adopt: 'create_soc_discovery_tasks_adopt',
  create: 'create_soc_asset',
} as const
const operations: string[] = Object.values(SOC_ACTIONS)
const ASSET_LIST = 'list_soc_asset'
const ASSET_DETAIL = 'get_soc_asset_by_asset_id'
const hash = (value: any) => createHash('sha256').update(JSON.stringify(value)).digest('hex')
const jsonBytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value), 'utf8')
const text = (value: any) => typeof value?.content === 'string' ? value.content : (value?.content ?? []).filter((part: any) => part.type === 'text').map((part: any) => part.text).join('')
const object = (value: any) => value !== null && typeof value === 'object' && !Array.isArray(value)
const positive = (value: any) => Number.isSafeInteger(value) && value > 0
export const validSocId = (value: any) => positive(value) || typeof value === 'string' && /^[1-9]\d{0,18}$/u.test(value)
const sameSocId = (left: any, right: any) => validSocId(left) && validSocId(right) && String(left) === String(right)
const taskIdPattern = '^[1-9][0-9]*$'
const decimalTaskId = new RegExp(taskIdPattern, 'u')
export const normalizeTaskId = (value: unknown): string | null =>
  typeof value === 'string' && decimalTaskId.test(value) ? value : positive(value) ? String(value) : null
const sameTaskId = (left: any, right: any) => {
  const id = normalizeTaskId(left)
  return id !== null && id === normalizeTaskId(right)
}
const preparedTaskId = (value: any) => normalizeTaskId(value?.taskId ?? value?.id ?? value?.task?.taskId ?? value?.task?.id)
const taskArgumentSchema = (property: any) => property?.oneOf?.find((item: any) => item.type === 'string') ?? property

function taskArgument(value: any, property: any) {
  const taskId = normalizeTaskId(value)
  if (!taskId) throw bindingError('ASSET_TASK_ID_INVALID')
  const schema = taskArgumentSchema(property)
  if (!schema) return taskId
  if (schema.type === 'string' && !(taskId.length < schema.minLength || taskId.length > schema.maxLength)
    && (schema.pattern === undefined || new RegExp(schema.pattern, 'u').test(taskId))) return taskId
  if (['integer', 'number'].includes(schema.type) && taskId.length <= String(Number.MAX_SAFE_INTEGER).length) {
    const number = Number(taskId)
    if (positive(number) && String(number) === taskId) return number
  }
  throw Object.assign(bindingError('ASSET_TASK_ID_CONTRACT_MISMATCH'), { notSent: true })
}

/** 校验SOC真实start回执的preview→execution关联；不接受模型指定换号。 */
export function executionLink(record: any) {
  const started = record?.facts?.started, task = started?.task
  if (!task) return null
  let coverage = task.coverageJson
  if (typeof coverage === 'string') { try { coverage = JSON.parse(coverage) } catch { return null } }
  const previewId = normalizeTaskId(record.previewTaskId) ?? preparedTaskId(record.facts?.prepared)
  const executionId = normalizeTaskId(started.taskId)
  const ranges = coverage?.includedRanges ?? coverage?.ranges
  try {
    if (!executionId || !previewId || !sameTaskId(task.taskId ?? task.id, executionId) || !sameTaskId(coverage?.previewTaskId, previewId)
      || coverage.autoAdopt !== false || normalizeRange(ranges).ranges !== normalizeRange(record.ranges).ranges
      || (coverage.excludedRanges ? normalizeRange(coverage.excludedRanges).ranges : '') !== (record.excluded_ranges ?? '')) return null
  } catch { return null }
  return { taskId: executionId, previewTaskId: previewId, coverage }
}

function findingsByAddress(facts: any) {
  const groups = new Map<string, any[]>()
  for (const finding of Array.isArray(facts?.findings) ? facts.findings : []) {
    if (!canonicalIpv4(finding?.ip)) continue
    const rows = groups.get(finding.ip) ?? []
    rows.push(finding)
    groups.set(finding.ip, rows)
  }
  return groups
}

function discoveryConflicts(facts: any) {
  return [...findingsByAddress(facts)].flatMap(([ip, rows]) => {
    if (rows.length === 1 && !rows[0].identityConflict && !rows[0].conflict) return []
    return [{
      ip, candidate: { name: rows[0].suggestName, assetType: rows[0].suggestAssetType },
      existing: rows.map(row => ({ hostname: row.suggestName, assetType: row.suggestAssetType, assetId: row.adoptedAssetId })),
      finding_ids: rows.map(row => String(row.findingId ?? row.id)),
      reason: '同一地址的发现证据重复或存在身份冲突，须核实原记录',
    }]
  })
}

function receiptFindingsMatch(findings: any[], ids: unknown[], taskId: unknown) {
  return ids.every(validSocId) && new Set(ids.map(String)).size === ids.length
    && findings.every(row => isIP(row?.ip) === 4 && (row.taskId === undefined || sameTaskId(row.taskId, taskId)))
}

function findingCanBeRegistered(row: any) {
  return row.identifyStatus === 'done' && row.alive === 1 && row.reachable !== false
    && !row.adoptedAssetId && !row.identityConflict && !row.conflict
    && (row.id === undefined || row.findingId === undefined || String(row.id) === String(row.findingId))
}

const verifiedTaskStates = new Map([['done', 'completed'], ['failed', 'failed'], ['running', 'pending']])

/** 只映射已核实的 SOC 终态，缺失的统计保留为 null。 */
export function discoveryCompletion(facts: any, taskId: any) {
  const task = facts?.task ?? facts
  const identity = sameTaskId(task?.taskId ?? task?.id, taskId)
  const status = task?.status
  const counts = Object.fromEntries(['total', 'doneCount', 'adoptedCount', 'pendingCount', 'unreachableCount'].map(key => [key, Number.isSafeInteger(task?.[key]) && task[key] >= 0 ? task[key] : null]))
  const reported = Array.isArray(facts?.findings)
  const findings: any[] = reported ? facts.findings : []
  const ids = findings.map(row => row?.findingId ?? row?.id)
  const state = identity ? verifiedTaskStates.get(status) ?? 'unknown' : 'unknown'
  const complete = state === 'completed' && Object.values(counts).every(value => value !== null)
    && counts.doneCount === counts.total && reported && receiptFindingsMatch(findings, ids, taskId)
  const finding_conflicts = complete ? discoveryConflicts(facts) : []
  const contested = new Set(finding_conflicts.map(row => row.ip))
  const eligible = complete ? findings.filter(row => !contested.has(row.ip) && findingCanBeRegistered(row)) : []
  const eligibleRows = new Set(eligible)
  return { eligible_findings: eligible, finding_conflicts, excluded_findings: findings.filter(row => !eligibleRows.has(row)),
    candidate_selection_gap: findings.some(row => row?.adoptedAssetId) ? '已纳管记录的C(e)重登记条件尚未核实，不自动选取' : null,
    state, task_status: status ?? null, task_identity_verified: identity,
    completion_contract_verified: state !== 'unknown', counts,
    candidate_complete: Boolean(complete), evidence_complete: Boolean(complete), registration_ready: Boolean(complete && eligible.length && !finding_conflicts.length),
    result_shape_valid: Boolean(complete), collection_completeness: 'unknown', displayed_findings: ids.length,
    completeness_gap: '仅对本回执已核实选定子集授权预览，不宣称候选集合全量' }
}
export function candidateEvidenceSummary(evidence: any) {
  let parsed = evidence
  if (typeof evidence === 'string') { try { parsed = JSON.parse(evidence) } catch { /* 原文亦只提取实际匹配片段。 */ } }
  const excerpts: string[] = []
  const visit = (value: any, path = '', depth = 0) => {
    if (depth > 8 || excerpts.join('；').length >= 220) return
    if (value && typeof value === 'object') {
      if (/PING|OPEN[_ -]?PORTS|BANNER|NETBIOS/iu.test(`${path} ${value.type ?? ''} ${value.source ?? ''} ${value.method ?? ''}`)) { excerpts.push(`${path}:${JSON.stringify(value).slice(0, 160)}`); return }
      for (const [key, child] of Object.entries(value)) visit(child, path ? `${path}.${key}` : key, depth + 1)
    } else if (value !== undefined && value !== null) {
      const actual = `${path}:${String(value)}`
      const match = /PING|OPEN[_ -]?PORTS|BANNER|NETBIOS/iu.exec(actual)
      if (match) excerpts.push(actual.slice(Math.max(0, match.index - 16), match.index + 160))
    }
  }
  visit(parsed)
  const combined = excerpts.join('；')
  return { summary: combined ? combined.slice(0, 120) : '未提取到PING/OPEN_PORTS/BANNER/NETBIOS片段；详见原始证据', truncated: combined.length > 120 || excerpts.some(part => part.length >= 160), raw_preserved: true }
}
export function compactDiscovery(facts: any) {
  const findings = Array.isArray(facts?.findings) ? facts.findings : []
  const alive = findings.filter((row: any) => row.alive === 1)
  const task = facts?.task ?? facts
  let coverage = task?.coverageJson
  if (typeof coverage === 'string') { try { coverage = JSON.parse(coverage) } catch { coverage = null } }
  return { candidate_summary: alive.map((row: any) => ({ findingId: row.findingId ?? row.id, ip: row.ip,
      suggestName: row.suggestName ?? null, suggestAssetType: row.suggestAssetType ?? '未知', nameSourceLabel: row.nameSourceLabel ?? row.nameSource ?? null,
      identityConflict: row.identityConflict ?? null, conflict: row.conflict ?? null, adoptedAssetId: row.adoptedAssetId ?? null,
      evidence_summary: candidateEvidenceSummary(row.evidenceJson) })),
    candidate_summary_note: '全部本回执alive候选；证据为有界摘要，不替代原字段。完整事实仅保存在会话受管cache，预览仍回读同execution原始证据核对findingId/IP。',
    facts: { task: Object.fromEntries(['id', 'taskId', 'status', 'stage', 'executionStage', 'total', 'doneCount', 'discoveredCount', 'adoptedCount', 'pendingCount', 'respondedCount', 'unreachableCount'].filter(key => task?.[key] !== undefined).map(key => [key, ['id', 'taskId'].includes(key) ? normalizeTaskId(task[key]) : task[key]])) },
    discovery_summary: { raw_findings: findings.length, alive: alive.length, not_alive: findings.filter((row: any) => row.alive === 0).length,
      type_suggested: alive.filter((row: any) => typeof row.suggestAssetType === 'string' && row.suggestAssetType).length,
      type_unknown: alive.filter((row: any) => !row.suggestAssetType).length, scanTargetCount: coverage?.scanTargetCount ?? null, managedSkipped: coverage?.managedSkipped ?? null },
    candidate_projection: 'all_returned_alive', collection_completeness: 'unknown' }
}
const cell = (value: any) => value === undefined || value === null ? '未提供' : String(value).replace(/\|/g, '\\|').replace(/[\r\n]/g, ' ')

export function mainIdentity(exec: any) {
  const agent = requireAssetRootAgent(exec), header = agent.session.header
  const events = agent.session.snapshotEvents()
  if (!Array.isArray(events)) throw new Error('无法核对当前会话记录')
  const boundary = [...events].reverse().find((event: any) => event.type === 'turn/start' || event.type === 'turn/end')
  if (boundary?.type !== 'turn/start') throw new Error('没有正在办理的真实用户轮次')
  const users = events.slice(events.indexOf(boundary) + 1).filter((event: any) => event.type === 'user/message' && event.data?.source?.kind === 'user')
  const current = users.at(-1)
  if (!current?.data?.id) throw new Error('本轮缺少真实用户消息，历史确认、工具结果、附件正文、内部续办和定时消息均不构成授权')
  if ([...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some((message: any) => message?.source?.kind === 'user')) throw new Error('有新的用户消息正在等待，先处理改参或取消，不继续提交原请求')
  if (exec.signal?.aborted) throw new Error('本次操作已取消')
  return { agent, events, current, sessionId: header.id, messageId: current.data.id, request: text(current.data).trim() }
}

const IPV4_TEXT = String.raw`\d{1,3}(?:\.\d{1,3}){3}`
const RANGE_TOKEN = String.raw`(?<![\w.:/\-])${IPV4_TEXT}(?:-${IPV4_TEXT}|/\d{1,2})?(?![\w.:/\-])`
const canonicalIpv4 = (value: string) => isIP(value) === 4 && value.split('.').every(part => String(Number(part)) === part)

/** 只改完整合法端点间的连接符；不拼接散落IP、不换算CIDR或补齐端点。 */
function normalizeRangeText(raw: string) {
  return raw.replace(new RegExp(String.raw`(?<![\w.:/\-])(${IPV4_TEXT})\s*(?:到|至|-)\s*(${IPV4_TEXT})(?![\w.:/\-])`, 'gu'),
    (original, start: string, end: string) => canonicalIpv4(start) && canonicalIpv4(end) ? `${start}-${end}` : original)
}

export function validateDiscoveryIntent(request: string) {
  // 只消除明确的失败后停机约束，不消除当前取消、否定或咨询。
  const intent = request
    .replace(/(?:如果|若|如|当)(?:发现|任务|请求|执行|返回|结果|调用|状态|为|出现|发生|未受理|失败|未知|不明|异常|超时|或|和|、|\s)*(?:未受理|失败|未知|不明|异常|超时)(?:时|则)?[，,\s]*(?:请)?\s*(?:立即)?停止(?:[，,、\s]*(?:且)?(?:不要|不|禁止)重试)?/gu, '')
    .replace(/(?:暂不|不|不要|无需)(?:导入|纳管)/gu, '')
  const denied = /取消|停止|撤销|如何|怎么|能否|是否|会影响|有什么影响|[?？]|(?:不|别|暂不|无需|禁止|勿)\s*(?:要\s*)?(?:再\s*)?(?:探测|发现|扫描|识别|执行|做任何动作)|(?:只|仅|先)(?:做|生成)?(?:整理|说明|解释|咨询|预览|清单|方案)|(?:只|仅)(?:查询|查看|读取)已有资产|Excel|excel|\.xls[x]?|\.csv|Markdown|markdown|表格|附件|导入/u.test(intent)
  let rangeOnly = false
  try { normalizeRange(intent); rangeOnly = true } catch { /* 不能从混合正文推导纯范围意图。 */ }
  const normalized = normalizeRangeText(intent.trim())
  const onboarding = matchExplicitAssetDiscovery(normalized) !== null
    || new RegExp(String.raw`^(?:请\s*)?(?:帮我\s*)?纳管\s*${RANGE_TOKEN}\s*(?:的?(?:资产|设备))?[。！!]*$`, 'u').test(normalized)
  if (denied || !(rangeOnly || onboarding || /探测|发现|识别|扫描/u.test(intent) || /把[^。！？?\n]+范围的设备纳管/u.test(intent))) throw new Error('没有本轮明确探测授权，咨询和Excel导入不启动扫描')
}

function parseRange(raw: string) {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > 4096) throw new Error('请提供明确的IPv4、CIDR或起止IPv4范围')
  const number = (ip: string) => ip.split('.').reduce((result, part) => result * 256 + Number(part), 0)
  const ip = canonicalIpv4
  const ranges = [...new Set(normalizeRangeText(raw).trim().split(/[\s,，;；]+/).filter(Boolean))]
  const spans: [number, number][] = []
  for (const range of ranges) {
    if (ip(range)) { const address = number(range); spans.push([address, address]); continue }
    const cidr = /^([^/]+)\/(\d{1,2})$/.exec(range)
    if (cidr && ip(cidr[1])) {
      const bits = Number(cidr[2]), size = 2 ** (32 - bits)
      if (bits > 32 || number(cidr[1]) % size !== 0) throw new Error('CIDR必须是网络地址对齐的IPv4范围')
      const first = number(cidr[1]); spans.push([first, first + size - 1]); continue
    }
    const bounds = range.split('-')
    if (bounds.length !== 2 || !bounds.every(ip) || number(bounds[1]) < number(bounds[0])) throw new Error('IP范围格式无效，不推导或扩大用户网段')
    spans.push([number(bounds[0]), number(bounds[1])])
  }
  const intervals: [number, number][] = []
  for (const [first, end] of spans.sort((left, right) => left[0] - right[0])) {
    const last = intervals.at(-1)
    if (last && first <= last[1] + 1) last[1] = Math.max(last[1], end)
    else intervals.push([first, end])
  }
  const count = intervals.reduce((total, [first, end]) => total + end - first + 1, 0)
  if (!count || count > MAX_HOSTS) throw new Error(`单次范围最多${MAX_HOSTS}个地址，请明确拆分范围`)
  return { ranges: ranges.join(','), count, intervals }
}

export function normalizeRange(raw: string) {
  const { ranges, count } = parseRange(raw)
  return { ranges, count }
}

function discoveryScopeKey(ranges: string, excluded?: string) {
  try { return hash([parseRange(ranges).intervals, excluded ? parseRange(excluded).intervals : []]) }
  catch { return undefined }
}

/** 仅比较当前用户显式范围片段；意图、真实轮次及取消仍由调用方核对。 */
export function validateDiscoveryRanges(request: string, ranges: string, excludedRanges?: string) {
  const range = normalizeRange(ranges)
  const excluded = excludedRanges ? normalizeRange(excludedRanges).ranges : ''
  const source = normalizeRangeText(request)
  const tokens = [...source.matchAll(new RegExp(RANGE_TOKEN, 'gu'))].map(match => {
    const start = match.index!, end = start + match[0].length
    if (/(?:到|至|-|\/)\s*$/u.test(source.slice(0, start)) || /^\s*(?:到|至|-|\/)/u.test(source.slice(end))) {
      throw new Error('用户范围缺少完整端点，不能借参数补齐或推导范围')
    }
    return { start, end, value: normalizeRange(match[0]).ranges }
  })
  // 只识别紧邻显式列表的排除标记，不解释不明确的自然语言排除条件。
  const list = String.raw`${RANGE_TOKEN}(?:[\s,，、;；和及与]+${RANGE_TOKEN})*`
  const postfixList = list
  const exclusions = [
    ...source.matchAll(new RegExp(String.raw`(?:排除|不含|跳过|除了)\s*(?:(?:IP|地址|范围|网段)\s*[:：]?\s*)?${list}`, 'gu')),
    ...source.matchAll(new RegExp(String.raw`${postfixList}\s*除外`, 'gu')),
  ].map(match => ({ start: match.index!, end: match.index! + match[0].length }))
  for (const marker of source.matchAll(/排除|除外|跳过|不含|除了/gu)) {
    if (!exclusions.some(span => span.start <= marker.index! && span.end >= marker.index! + marker[0].length)) {
      throw new Error('用户含不能准确映射的排除约束，请先澄清，不启动扫描')
    }
  }
  for (const span of exclusions) {
    const next = tokens.find(token => token.start >= span.end)
    if (next && !exclusions.some(other => other.start <= next.start && other.end >= next.end)
      && !/^[,，;；。]\s*(?:仅|只)?(?:对|发现|探测|扫描|识别|包含|包括)\s*$/u.test(source.slice(span.end, next.start))) {
      throw new Error('排除列表后仍有不能明确归属的IP，请先澄清，不静默漏排除')
    }
    if (source.slice(span.start, span.end).endsWith('除外')) {
      const previous = tokens.filter(token => token.end <= span.start).at(-1)
      if (previous && !/[,，;；。!?！？]/u.test(source.slice(previous.end, span.start))) {
        throw new Error('除外列表前仍有不能明确归属的IP，请先澄清，不将排除项当包含项')
      }
    }
  }
  const includedSource = new Set<string>(), excludedSource = new Set<string>()
  for (const token of tokens) {
    const excludedToken = exclusions.some(span => span.start <= token.start && span.end >= token.end)
    ;(excludedToken ? excludedSource : includedSource).add(token.value)
  }
  if (range.ranges.split(',').some(part => !includedSource.has(part))) {
    throw new Error('包含范围必须与当前用户的完整显式范围同值，不拼接、推导或扩大目标')
  }
  const excludedParts = excluded.split(',').filter(Boolean)
  if (excludedParts.length !== excludedSource.size || excludedParts.some(part => !excludedSource.has(part))) {
    throw new Error('排除范围必须完整对应当前用户的排除项，不能缺失、错配或冒充包含范围')
  }
  return { range, excluded }
}

const assetFormFields = ['ip', 'hostname', 'assetType', 'os', 'modelId', 'deployForm', 'hostAssetId'] as const
function socAssetForm(asset: Value) {
  return Object.fromEntries(assetFormFields.filter(key => asset[key] !== undefined).map(key => [key, asset[key]]))
}

export function normalizeAssets(rows: any[], limit = MAX_ASSETS) {
  if (!Array.isArray(rows) || !rows.length || rows.length > limit) throw new Error(`每批待纳管设备应为1至${limit}条，不接受空清单或静默截断`)
  const allowed = new Set<string>([...assetFormFields, 'findingId'])
  const seen = new Set()
  return rows.map((row, index) => {
    if (!object(row) || Object.keys(row).some(key => !allowed.has(key))) throw new Error(`第${index + 1}条含不支持字段；软件资产不能冒用设备新增入口`)
    if (isIP(row.ip) !== 4 || row.ip.split('.').some((part: string) => String(Number(part)) !== part)) throw new Error(`第${index + 1}条缺少规范IPv4，Excel导入不将范围展开为设备`)
    if (seen.has(row.ip)) throw new Error(`IP ${row.ip}重复，请先合并或澄清冲突字段`)
    seen.add(row.ip)
    const value: Value = { ip: row.ip }
    // 可编辑字段保持真实空白：空串/null不写入，也不写“未提供”占位。
    for (const field of ['hostname', 'assetType', 'os']) if (row[field] !== undefined && row[field] !== null && String(row[field]).trim() !== '') {
      const text = String(row[field]).trim()
      // 仅“未知/未识别”是明确的类型缺失占位，不能当作有效SOC assetType；不泛化其它值。
      if (field === 'assetType' && (text === '未知' || text === '未识别')) continue
      if (text.length > 255 || /[\u0000-\u001f]/u.test(text)) throw new Error(`第${index + 1}条${field}无效`)
      value[field] = text
    }
    let deployForm
    try { deployForm = normalizeDeployForm(row.deployForm) } catch { throw new Error(`第${index + 1}条部署形态无效`) }
    if (deployForm !== undefined) value.deployForm = deployForm
    for (const field of ['modelId', 'hostAssetId', 'findingId']) if (row[field] !== undefined) {
      if (!(field === 'findingId' ? validSocId(row[field]) : positive(row[field]))) throw new Error(`第${index + 1}条${field}必须来自真实资料且为无损正整数标识`)
      value[field] = row[field]
    }
    return value
  })
}

class SocFailure extends Error {
  businessFailure: boolean
  constructor(readonly code: any, message: string) {
    super(message)
    // 超时、冲突或流控不能单凭业务码证明写请求从未生效。
    this.businessFailure = /^4\d\d$/u.test(String(code)) && ![408, 409, 425, 429].includes(Number(code))
  }
}
const validAssetId = (value: any) => positive(value) || typeof value === 'string' && /^[1-9]\d*$/.test(value)

export const DEPLOY_FORM_OPTIONS = [
  { value: 'physical', label: '物理设备' },
  { value: 'vm', label: '虚拟机' },
  { value: 'container', label: '容器' },
] as const
const DEPLOY_FORM_LABELS: Record<string, string> = { physical: '物理设备', vm: '虚拟机', container: '容器' }
/** 仅做SOC枚举映射：接受中文标签或枚举值；其余非空文本按用户自定义原样保留，不猜类型。 */
export function normalizeDeployForm(value: any) {
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'string') throw new Error('部署形态必须是文本')
  const text = value.trim()
  if (!text) return undefined
  if (text.length > 64 || /[\u0000-\u001f]/u.test(text)) throw new Error('部署形态无效')
  const matched = DEPLOY_FORM_OPTIONS.find(option => option.value === text || option.label === text)
  return matched ? matched.value : text
}
export const deployFormLabel = (value: any) => !value ? '' : DEPLOY_FORM_LABELS[value] ?? String(value)
/** 用户可见文案优先中文；SOC原值保留英文时附中文说明，不改机器字段。 */
const ASSET_TYPE_LABELS: Record<string, string> = { host: '主机', server: '服务器', switch: '交换机', router: '路由器', firewall: '防火墙', database: '数据库', middlebox: '中间件设备' }
export const assetTypeLabel = (value: any) => {
  if (!value) return '未知'
  const text = String(value)
  return ASSET_TYPE_LABELS[text] ? `${text}（${ASSET_TYPE_LABELS[text]}）` : text
}
export const sourceKindLabel = (value: any) => value === 'discovery' ? '网络发现（discovery）' : value === 'excel' ? '附件导入（excel）' : String(value ?? '未知')
/** 状态由本地校验或SOC回执决定，不接受用户编辑。 */
export const STATUS_STYLE: Record<string, { text: string; color: string }> = {
  submittable: { text: '可提交', color: 'green' },
  incomplete: { text: '待补全', color: 'yellow' },
  validating: { text: '校验中', color: 'blue' },
  failed: { text: '提交失败', color: 'red' },
  review: { text: '待核对', color: 'gray' },
  skipped: { text: '已跳过', color: 'gray' },
  submitted: { text: '已提交', color: 'green' },
}
export const TABLE_COLUMNS = ['序号', 'IP', '名称', '设备类型', '操作系统', '部署形态', '状态']
const tableValue = (value: any) => value == null ? '' : String(value).replace(/[\r\n]/g, ' ')
const tableCell = (value: string) => value.replace(/\\/g, '\\\\').replace(/\|/g, '\\|')

/** 资源工具assetId仍为integer：仅当可精确还原为同一十进制数时才转number，超安全整数保持null不发送。 */
export function readAssetIdParam(value: any) {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0 ? value : null
  if (typeof value !== 'string' || !/^[1-9]\d*$/u.test(value)) return null
  const number = Number(value)
  return Number.isSafeInteger(number) && String(number) === value ? number : null
}

/** 原始批量回执中同finding只有明确error且无有效assetId时返回该error；其余一律null，保持未知防重放。 */
export function rejectedInRaw(raw: any, findingId: any, expectedIP?: string) {
  const rows = Array.isArray(raw?.results) ? raw.results : Array.isArray(raw?.items) ? raw.items : []
  const matches = validSocId(findingId) ? rows.filter((row: any) => sameSocId(row?.findingId, findingId)) : []
  if (matches.length !== 1) return null
  const row = matches[0]
  if (expectedIP && [row?.ip, row?.data?.ip].some(ip => ip !== undefined && ip !== expectedIP)) return null
  // 即使返回的ID不合约，有任一非空标识也不能证明该目标未登记。
  if ([row?.assetId, row?.data?.assetId].some(id => id != null && id !== '')) return null
  const error = [row?.error, row?.data?.error].find(value => typeof value === 'string' && value.trim())
  return error ? safeDiagnostic(error.trim()).slice(0, 300) : null
}
/** 旧回执仅按原raw派生明确失败，不回写历史文件、不改变聊天与raw原文；真实旧journal无kind字段。 */
export function derivedReceipt(value: any) {
  if (!Array.isArray(value?.results) || value?.raw_adopt_result === undefined) return value
  let changed = false
  const results = value.results.map((row: any) => {
    if (row?.status !== 'unknown') return row
    const error = rejectedInRaw(value.raw_adopt_result, row.findingId, row.ip)
    if (!error) return row
    changed = true
    return { ...row, status: 'failed', reason: error, derived_from_raw: true }
  })
  return changed ? { ...value, results } : value
}
async function priorRejection(directory: string, previous: any) {
  // 旧settleTarget只存{ip,state,preview_digest,result}，findingId在result内；须与journal同IP、同finding、同预览绑定。
  const findingId = previous?.result?.findingId ?? previous?.findingId
  const ip = previous?.ip ?? previous?.result?.ip
  if (!previous?.preview_digest || !validSocId(findingId) || isIP(ip) !== 4) return null
  let journal
  try { journal = JSON.parse(await readFile(join(directory, `${previous.preview_digest}.json`), 'utf8')) } catch (error: any) { if (error.code === 'ENOENT') return null; throw error }
  if (journal?.preview_digest !== previous.preview_digest) return null
  const rows = Array.isArray(journal?.results) ? journal.results : []
  const matches = rows.filter((row: any) => row?.ip === ip && sameSocId(row?.findingId, findingId) && row?.status === 'unknown')
  if (matches.length !== 1) return null
  return rejectedInRaw(journal.raw_adopt_result, findingId, ip)
}

async function readJournal(path: string) {
  try { return JSON.parse(await readFile(path, 'utf8')) }
  catch (error: any) { if (error.code !== 'ENOENT') throw error; return undefined }
}

async function saveLocalJournal(path: string, journal: Value) {
  const temporary = `${path}.${randomUUID()}.tmp`
  try {
    await writeFile(temporary, JSON.stringify(journal), { flag: 'wx', mode: 0o600, flush: true })
    await rename(temporary, path)
  } catch (error) {
    await unlink(temporary).catch(() => {})
    throw error
  }
}

const targetJournal = (directory: string, ip: string) => join(directory, `target-${hash(ip)}.json`)

function evidencePages(body: string) {
  const pages: string[] = []
  for (let start = 0; start < body.length;) {
    let end = Math.min(start + EVIDENCE_PAGE_CHARS, body.length)
    const last = body.charCodeAt(end - 1)
    if (end < body.length && last >= 0xd800 && last <= 0xdbff) end--
    pages.push(body.slice(start, end))
    start = end
  }
  return pages
}

const requestedInventoryEvidence = (request: string) => /^(?:请\s*)?(?:查看|读取)\s*(?:台账)?证据\s*([a-f0-9]{12}(?:[a-f0-9]{52})?)(?:\s*第\s*([1-9]\d{0,8})\s*(?:段|页))?[。！!]*$/u.exec(request)

function findInventoryEvidence(identity: any, reference: string) {
  const refs = new Map<string, Value>()
  for (const { value } of history(identity.events)) {
    const evidence = value.inventory_evidence
    if (value.session_id === identity.sessionId && value.group_id === GROUP_ID && ['preview', 'preview_not_ready'].includes(value.kind)
      && /^[a-f0-9]{64}$/u.test(evidence?.id ?? '') && evidence.id.startsWith(reference)) refs.set(evidence.id, evidence)
  }
  return refs.size === 1 ? [...refs.values()][0] : undefined
}

function definiteFailure(directory: string, previous: any, asset: Value, digest: string) {
  if (previous?.preview_digest !== digest || previous?.result?.ip !== asset.ip
    || (asset.findingId !== undefined && !sameSocId(asset.findingId, previous.result.findingId))) return false
  return previous.state === 'failed' && previous.result.status === 'failed' && !validAssetId(previous.result.assetId)
    || previous.state === 'unknown' && priorRejection(directory, previous)
}

/** 同一Session按IP跨清单、跨手工/发现路线拦住未核写入；仅原raw明确拒绝且未产出资产ID的目标允许按新确认重试。 */
async function reserveTarget(directory: string, asset: any, preview: any) {
  const path = targetJournal(directory, asset.ip), previous = await readJournal(path)
  if (preview.source?.retry_of && !(await definiteFailure(directory, previous, asset, preview.source.retry_of))) {
    return { path, previous: previous ?? { state: 'unknown', preview_digest: preview.source.retry_of } }
  }
  if (previous && !['failed', 'not_submitted'].includes(previous.state)) {
    if (previous.state !== 'unknown' || !(await priorRejection(directory, previous))) return { path, previous }
  }
  const value = { ip: asset.ip, state: 'pending', preview_digest: preview.preview_digest, route: preview.route, taskId: preview.taskId, findingId: asset.findingId ?? null }
  await writeFile(path, JSON.stringify(value), { ...(previous ? {} : { flag: 'wx' }), mode: 0o600, flush: true })
  return { path, previous: null }
}
async function settleTarget(path: string, result: any, preview: any) {
  await writeFile(path, JSON.stringify({ ip: result.ip, state: result.status, preview_digest: preview.preview_digest, result }), { mode: 0o600, flush: true })
}
// 仅投影错误诊断字段，不输出请求头、凭据或完整传输对象。
export function safeDiagnostic(value: any): string {
  return String(value ?? '').replace(/(?:Bearer|Basic)\s+[A-Za-z0-9+\/_.=-]+/giu, '[已隐藏]')
    .replace(/(https?:\/\/)[^/\s@]+@/giu, '$1[已隐藏]@')
    .replace(/(["']?(?:x-api[-_](?:key|token)|authorization|apiKey|access_token|password|credential|secret)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)/giu, '$1[已隐藏]').slice(0, 1200)
}
export function toolFailure(result: any): Error {
  const blocks = Array.isArray(result?.content) ? result.content.flatMap((part: any) => part.type === 'tool-result' ? part.content ?? [] : [part]) : []
  const raw = blocks.filter((part: any) => part.type === 'text').map((part: any) => part.text).join('\n')
  let parsed: any
  try { parsed = JSON.parse(raw) } catch { parsed = undefined }
  const detail = result?.error ?? result?.structuredContent?.error ?? parsed?.error ?? parsed ?? result?.structuredContent ?? {}
  const field = (key: string) => detail?.[key] ?? detail?.details?.[key] ?? result?.[key]
  const diagnostic = {
    layer: 'tool', code: safeDiagnostic(field('code')) || null,
    http_status: field('httpStatus') ?? field('status') ?? null,
    message: safeDiagnostic(field('message') ?? field('msg') ?? raw) || '未取得原始错误正文',
    not_sent: field('notSent') === true,
    request_id: safeDiagnostic(field('requestId') ?? field('correlationId') ?? field('traceId')) || null,
  }
  return Object.assign(new Error(`SOC工具返回错误：${diagnostic.message}`), {
    diagnostic, notSent: diagnostic.not_sent, businessFailure: false,
  })
}
export function unpack(result: any): any {
  if (result?.isError) throw toolFailure(result)
  let value = result?.value ?? result?.structuredContent
  if (value === undefined && object(result) && result.code !== undefined) value = result
  if (value === undefined) {
    const blocks = (result?.content ?? []).flatMap((part: any) => part.type === 'tool-result' ? part.content ?? [] : [part])
    const raw = blocks.filter((part: any) => part.type === 'text').map((part: any) => part.text).join('')
    try { value = JSON.parse(raw) } catch { throw new Error('SOC回执不是可核验JSON，不能视为成功') }
  }
  if (object(value) && value.structuredContent !== undefined) value = value.structuredContent
  if (object(value) && Array.isArray(value.content) && value.code === undefined) return unpack(value)
  if (!object(value) || value.code === undefined) throw new Error('SOC回执缺少业务状态')
  if (!['200', '0'].includes(String(value.code))) throw new SocFailure(value.code, `SOC返回非成功状态：${safeDiagnostic(value.msg ?? value.message ?? value.code).slice(0, 300)}`)
  if (Array.isArray(value.rows) && Number.isSafeInteger(value.total) && value.total >= 0) return value
  return value.data ?? null
}

const isDirectDiscoveryCall = (call: any) => typeof call?.name === 'string' && call.name.startsWith('mcp__')
  && /^asset-discovery-[\da-f-]{36}$/u.test(call.callId)

export function history(events: any[]) {
  const calls = new Map(), records: any[] = []
  for (let index = 0; index < events.length; index++) {
    const event = events[index]
    if (event.type === 'tool/call' && (event.data?.name === TOOL_NAME || isDirectDiscoveryCall(event.data))) calls.set(event.data.callId, event.data)
    const message = event.data?.message
    if (event.type !== 'tool/result' || message?.source?.kind !== 'tool' || !calls.has(message.source.callId)) continue
    const call = calls.get(message.source.callId)
    const direct = isDirectDiscoveryCall(call)
    const block = message.content?.find((part: any) => part.type === 'tool-result' && part.toolCallId === message.source.callId)
    const failed = message.isError || block?.isError
    if (failed && !direct) continue
    const raw = (block?.content ?? message.content ?? []).find((part: any) => part.type === 'text')?.text
    try {
      const value = JSON.parse(raw)
      if (value.schema_version !== 'asset-onboarding/v1') continue
      if (direct && (!['discovery', 'discovery-result'].includes(value.kind) || value.native_start_call_id !== call.callId
        || failed && (value.replayed !== true || !nativeRunId(value.native_run_id)))) continue
      records.push({ value: derivedReceipt(value), index })
    } catch { /* 非本工具的可重建JSON不作授权依据。 */ }
  }
  return records
}

const discoveryRecords = (events: any[], sessionId: string) => history(events).filter(({ value }) =>
  value.session_id === sessionId && value.group_id === GROUP_ID && ['discovery', 'discovery-result'].includes(value.kind))

function originalTask(value: any) {
  if (value.kind === 'discovery-result') return normalizeTaskId(value.taskId)
  const link = executionLink(value)
  if (value.facts?.started?.task && !link) return null
  return link?.taskId ?? normalizeTaskId(value.taskId) ?? preparedTaskId(value.facts?.prepared)
}

function selectOriginalTask(records: ReturnType<typeof history>, args: any) {
  if ((args.task_id !== undefined) === (args.source !== undefined)) throw new Error('查询请提供原发现证据或本会话原任务号，二选一')
  const evidenceId = args.source?.evidence_id
  if (args.source && (args.source.kind !== 'discovery' || typeof evidenceId !== 'string' || !evidenceId)) throw new Error('查询需要本会话的发现证据')
  const selected = args.source
    ? records.filter(({ value }) => value.evidence_id === evidenceId).at(-1)
    : records.filter(({ value }) => sameTaskId(originalTask(value), args.task_id)).at(-1)
  const taskId = selected && originalTask(selected.value)
  if (!taskId) throw new Error('只能查询本会话已受理的发现任务')
  const originals = records.filter(({ value }) => value.kind === 'discovery' && sameTaskId(originalTask(value), taskId))
  const origin = selected.value.kind === 'discovery' ? selected.value
    : originals.filter(({ value }) => value.evidence_id === selected.value.source?.evidence_id).at(-1)?.value ?? originals.at(-1)?.value
  return { taskId, origin, selected: selected.value }
}

const deadlineError = () => Object.assign(new Error('读取原任务超过时间预算'), { code: 'ASSET_QUERY_TIMEOUT' })

async function withinSignal<T>(work: () => Promise<T>, signal: AbortSignal): Promise<T> {
  signal.throwIfAborted()
  let onAbort: () => void = () => {}
  const cancelled = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try { return await Promise.race([cancelled, work()]) }
  finally { signal.removeEventListener('abort', onAbort) }
}

function matchesDiscoveryScope(scope: any, taskId: string, ranges: string, excluded: string) {
  return sameTaskId(scope?.taskId, taskId) && scope.autoAdopt === false && typeof ranges === 'string'
    && normalizeRange(scope.includedRanges).ranges === normalizeRange(ranges).ranges
    && (scope.excludedRanges ? normalizeRange(scope.excludedRanges).ranges : '') === excluded
}

function retryableQuery(error: any) {
  const status = String(error.diagnostic?.http_status ?? error.code ?? '')
  const code = error.diagnostic?.code ?? error.code
  return [408, 429, 500, 502, 503, 504].includes(Number(status))
    || ['ASSET_QUERY_TIMEOUT', 'ETIMEDOUT', 'ECONNRESET', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_SOCKET'].includes(code)
    || error.name === 'TimeoutError'
}

/** 仅读取本会话该批次的取消标记；其他批次与重新预览不受影响。 */
export async function cancelledBatch(sessionId: string, digest: string) {
  try { await readFile(join(STATE_ROOT, hash([GROUP_ID, sessionId]), `cancelled-${digest}.json`), 'utf8'); return true }
  catch (error: any) { if (error.code === 'ENOENT') return false; throw error }
}
/** 统一取消：仅未提交批次可失效；已提交/提交中/结果未知一律拒绝，不冒充撤回。 */
export async function cancelPreviewBatch(identity: any, preview: any) {
  const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
  let journal
  try { journal = JSON.parse(await readFile(join(directory, `${preview.preview_digest}.json`), 'utf8')) } catch (error: any) { if (error.code !== 'ENOENT') throw error }
  if (journal) throw new Error('本批次已提交或提交结果未知，不能取消；请核对SOC原记录后再处理')
  await mkdir(directory, { recursive: true, mode: 0o700 })
  await writeFile(join(directory, `cancelled-${preview.preview_digest}.json`),
    JSON.stringify({ session_id: identity.sessionId, preview_digest: preview.preview_digest, cancelled_at: new Date().toISOString() }), { mode: 0o600, flush: true })
  return preview.preview_digest
}
/** 读取当前真实用户消息上的插件回执，并在服务端注册表中核验一次性授权。 */
export function uiReceiptFor(identity: any, expected: string, uiId: string, eventName = 'asset-table:confirm', currentUser?: any) {
  const registry = (globalThis as any)[Symbol.for('dsh.ui-html.receipts')]
  if (!(registry instanceof Map)) return null
  const event = identity.events.find((item: any) => item.type === 'user/message' && item.data?.id === identity.messageId)
  const user = event?.data ?? (currentUser?.id === identity.messageId && currentUser?.source?.kind === 'user' ? currentUser : null)
  const token = user?.source?.dshUiReceipt
  if (typeof token !== 'string') return null
  const record = registry.get(token)
  if (!record || record.consumed === true || record.sessionId !== identity.sessionId || record.digest !== expected
    || record.eventName !== eventName || record.uiId !== uiId) return null
  return { token, record }
}

// 只接受单独操作句；不能把附件、分段指令、引用、条件或按指示转述拼成文字确认。
const markdownPreviewNotice = '当前表格交互通道不可用，以下为完整清单。'
const confirmation = /^(?:确认\s*(?:导入|纳管)(?:\s*(?:刚才|当前|本次)的清单)?|确认[，,]\s*按(?:更新后|当前)的清单(?:导入|纳管))[。！!]?$/u
const cancellation = /^(?:(?:请|先)\s*)?取消(?:导入|(?:(?:本次|本批|这次)\s*)?(?:资产)?纳管(?:预览)?|预览)(?:[，,]\s*(?:不要|不再)(?:登记|导入|纳管))?[。！!]*$/u
function typedBatchAction(message: any, pattern: RegExp) {
  if (message?.source?.kind !== 'user' || Object.hasOwn(message.source, 'dshUiReceipt')) return false
  const content = message.content
  const body = typeof content === 'string' ? content : Array.isArray(content) && content.length === 1
    && content[0]?.type === 'text' ? content[0].text : undefined
  return typeof body === 'string' && pattern.test(body.trim())
}

function cancellationReceipt(identity: any, preview: { index: number; value: Value }) {
  const eventIndex = identity.events.findIndex((item: any) => item.type === 'user/message' && item.data?.id === identity.messageId)
  const current = identity.events[eventIndex]?.data
  if (eventIndex <= preview.index || current?.source?.kind !== 'user') throw new Error('取消需要最新清单之后的真实用户操作')
  if (typedBatchAction(current, cancellation)) return undefined
  const card = nativePreviewCard(identity.events, preview.index)
  const receipt = card && uiReceiptFor(identity, preview.value.preview_digest, card.callId, 'asset-table:cancel')
  if (!receipt) throw new Error('取消回执与当前清单不匹配，请核对最新清单后再操作')
  return receipt.record
}
/** 取当前会话最近一次 show_ui 的调用与其回执 HTML（用于真实表单展示证据） */
export function latestShowUi(identity: any) {
  const events = identity.events
  const calls = new Map<string, string>()
  for (const event of events) {
    if (event.type === 'tool/call' && ['show_ui', TOOL_NAME].includes(event.data?.name) && typeof event.data?.callId === 'string') calls.set(event.data.callId, event.data.name)
  }
  for (let index = events.length - 1; index >= 0; index--) {
    const event = events[index]
    const message = event.data?.message
    const callId = message?.source?.callId
    if (event.type !== 'tool/result' || !calls.has(callId)) continue
    const meta = message?.meta ?? event.data?.meta
    if (calls.get(callId) === TOOL_NAME && meta?.presentation?.schema !== 'asset-preview/v1') continue
    if (typeof meta?.html === 'string' && meta.html) return { callId, html: meta.html }
  }
  return null
}

/** 原生卡片必须来自生成本批冻结清单的同一次工具调用。 */
function nativePreviewCard(events: any[], previewIndex: number) {
  const result = events[previewIndex]
  const message = result?.data?.message
  const meta = message?.meta ?? result?.data?.meta
  const callId = message?.source?.callId
  if (typeof callId !== 'string' || !callId || meta?.status !== 'presented' || meta.ui_id !== callId
    || meta.presentation?.schema !== 'asset-preview/v1' || typeof meta.html !== 'string') return null
  const call = events.slice(0, previewIndex).reverse().find(event => event.type === 'tool/call' && event.data?.callId === callId)
  if (call?.data?.name !== TOOL_NAME) return null
  return { callId, html: meta.html, call, result }
}

/** 仅安全读取模板内嵌 JSON（不执行 HTML），返回展示过的数据 */
export function htmlPreviewData(html: string) {
  const matched = /<script[^>]*id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/i.exec(html)
  if (matched) {
    const text = matched[1].trim()
    if (text && text !== '__ASSET_PREVIEW_DATA__') {
      try { return JSON.parse(text) } catch { /* 回退到 window 注入格式 */ }
    }
  }
  // 真实业务注入：window.__ASSET_PREVIEW__ = { ... }；仅做安全 JSON 括号扫描，不执行任何脚本。
  const marker = html.indexOf('__ASSET_PREVIEW__')
  if (marker < 0) return null
  const start = html.indexOf('{', marker)
  if (start < 0) return null
  let depth = 0, inString = false, escaped = false
  for (let index = start; index < html.length; index++) {
    const ch = html[index]
    if (inString) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === '"') inString = false
      continue
    }
    if (ch === '"') inString = true
    else if (ch === '{') depth++
    else if (ch === '}') {
      depth--
      if (depth === 0) {
        try { return JSON.parse(html.slice(start, index + 1)) } catch { return null }
      }
    }
  }
  return null
}

const DEPLOY_EQUIV: Record<string, string> = { '物理设备': 'physical', '虚拟机': 'vm', '容器': 'container' }
const TYPE_EQUIV: Record<string, string> = { '主机': 'host', '服务器': 'server', '交换机': 'switch', '路由器': 'router', '防火墙': 'firewall' }
/** 仅部署形态/设备类型允许既有规范化等价；其它单元格必须逐字一致。 */
export function displayCell(column: any, value: any) {
  const text = String(value ?? '').trim()
  if (column === '部署形态') return DEPLOY_EQUIV[text] ?? text
  if (column === '设备类型') {
    const code = /^([A-Za-z][\w-]*)（[^）]+）$/u.exec(text)
    return code ? code[1] : (TYPE_EQUIV[text] ?? text)
  }
  return text
}
export function sameDisplayCell(column: any, left: any, right: any) {
  return left === right || displayCell(column, left) === displayCell(column, right)
}
const canonicalAssetTypes = new Set(Object.values(TYPE_EQUIV))
function sameAssetType(left: unknown, right: unknown) {
  if (left === right) return true
  const canonical = displayCell('设备类型', left)
  return canonicalAssetTypes.has(canonical) && canonical === displayCell('设备类型', right)
}
/** 归一化后的展示行（仅部署/类型等价），用于跨格式哈希比对。 */
export function displayRows(columns: any[], rows: any[]) {
  return (rows ?? []).map((row: any[]) => (row ?? []).map((cell: any, index: number) => displayCell(columns[index], cell)))
}

/** 同一次程序卡片的会话、范围、纳管概况、明细与冻结清单一致才是展示证据。 */
export function htmlMatchesPreview(data: any, preview: any) {
  if (!data || !preview?.table) return false
  const projected = assetPreviewData(preview, scanOverviewRows(preview))
  if (['preview_digest', 'session_id', 'source_file', 'blocked', 'requires_deploy_form'].some(key => data[key] !== projected[key])
    || ['summary', 'overview', 'managed', 'review'].some(key => JSON.stringify(data[key]) !== JSON.stringify(projected[key]))) return false
  const columns = preview.table.columns
  if (JSON.stringify(data.table?.columns) !== JSON.stringify(columns)) return false
  const expected = preview.table.rows
  const shown = data.table?.rows
  if (!Array.isArray(shown) || shown.length !== expected.length) return false
  return expected.every((row: any[], rowIndex: number) => {
    const actual = shown[rowIndex]
    if (!Array.isArray(actual) || actual.length !== row.length) return false
    return row.every((cell: any, cellIndex: number) => sameDisplayCell(columns[cellIndex], cell, actual[cellIndex]))
  })
}

function selectedPreview(identity: any, eventName: 'asset-table:confirm' | 'asset-table:cancel', currentUser?: any) {
  const records = history(identity.events).filter(({ value }) => value.session_id === identity.sessionId && value.group_id === GROUP_ID)
  const latest = new Map<string, (typeof records)[number]>()
  const settled = new Set<string>()
  for (const record of records) {
    const { kind, preview_digest: digest, source } = record.value
    if (kind === 'preview') {
      const key = JSON.stringify([source?.kind, source?.attachment_id ?? source?.evidence_id ?? digest, source?.batch_list_id ?? null, source?.batch_index ?? null, source?.retry_of ?? null])
      latest.delete(key)
      latest.set(key, record)
    } else if (kind === 'receipt' || kind === 'cancelled') {
      if (typeof digest === 'string') settled.add(digest)
    }
  }
  const previews = [...latest.values()]
  const user = currentUser ?? identity.events.find((event: any) => event.type === 'user/message' && event.data?.id === identity.messageId)?.data
  if (user?.source && Object.hasOwn(user.source, 'dshUiReceipt')) {
    const matched = previews.filter(record => {
      const card = nativePreviewCard(identity.events, record.index)
      return card && uiReceiptFor(identity, record.value.preview_digest, card.callId, eventName, user)
    })
    return { record: matched.length === 1 ? matched[0] : undefined, ambiguous: matched.length > 1 }
  }
  const pending = previews.filter(({ value }) => !settled.has(value.preview_digest)
    && (eventName === 'asset-table:cancel' || value.blocked || (Array.isArray(value.assets) && value.assets.length > 0)))
  const newest = previews.at(-1)
  // 旧的独立清单不能借确认刚展示的零项或已取消清单而获得授权。
  return { record: newest, ambiguous: pending.length > 1 || pending.length === 1 && pending[0] !== newest }
}

const ambiguousPreviewMessage = '当前有多份待办理清单，请在所选清单中点击对应按钮。'
function confirmedPreview(identity: any, expected: string) {
  const records = history(identity.events)
  const { record, ambiguous } = selectedPreview(identity, 'asset-table:confirm')
  if (ambiguous) throw new Error(ambiguousPreviewMessage)
  if (!record && Object.hasOwn(identity.current?.data?.source ?? {}, 'dshUiReceipt')) throw new Error('确认回执与当前清单不匹配，请核对最新清单后再操作')
  if (!record || record.value.session_id !== identity.sessionId || record.value.group_id !== GROUP_ID || record.value.preview_digest !== expected || !/^[a-f0-9]{64}$/.test(expected)) throw new Error('没有匹配的本会话最新待导入清单，请先重新预览')
  if (previewHash(identity.sessionId, record.value) !== expected) throw new Error('清单摘要与当前会话或冻结字段不符，不能确认继承或改写的清单')
  if (records.some(item => item.index > record.index && item.value.kind === 'cancelled'
    && item.value.session_id === identity.sessionId && item.value.preview_digest === expected)) throw new Error('本批次已取消，旧确认失效')
  const after = identity.events.slice(record.index + 1).filter((event: any) => event.type === 'user/message' && event.data?.source?.kind === 'user')
  const card = nativePreviewCard(identity.events, record.index)
  const cardData = card ? htmlPreviewData(card.html) : null
  const htmlVisible = Boolean(card && htmlMatchesPreview(cardData, record.value))
  const uiReceipt = htmlVisible && card ? uiReceiptFor(identity, expected, card.callId) : undefined
  const uiRecord = uiReceipt ? uiConfirmations.get(`${identity.sessionId}:${expected}`) : undefined
  const uiConfirmed = Boolean(uiReceipt && uiRecord
    && uiRecord.ui_call_id === card?.callId && uiRecord.html_hash === hash(cardData)
    && uiRecord.rows_hash === hash(displayRows(record.value.table?.columns ?? [], record.value.table?.rows ?? []))
    && uiRecord.columns_hash === hash(record.value.table?.columns ?? [])
    && uiRecord.rows_count === (record.value.table?.rows?.length ?? -1))
  const typedConfirmation = (event: any) => typedBatchAction(event?.data, confirmation)
  const buttonConfirmed = Boolean(uiReceipt && (confirmation.test(identity.request) || uiConfirmed))
  if (!after.length || after.at(-1)?.data.id !== identity.messageId
    || (!buttonConfirmed && !after.slice(0, -1).every(typedConfirmation))
    || (!typedConfirmation(after.at(-1)) && !buttonConfirmed)) throw new Error('查看完整清单后请单独回复“确认导入/确认纳管”，或在界面中点击确认；其他新消息使旧确认失效')
  const confirmedIndex = identity.events.indexOf(after.at(-1))
  // 明文只接受程序生成的完整正文；不从散落批次号、表格行或引用中拼出授权证据。
  const normalizeMarkdown = (value: string) => value.replace(/\r\n?/gu, '\n').split('\n').map(line => line.trimEnd()).filter(line => line.trim().length > 0).join('\n')
  const expectedMarkdown = typeof record.value.markdown === 'string' ? normalizeMarkdown(record.value.markdown) : ''
  const visible = expectedMarkdown.length > 0 && identity.events.slice(record.index + 1, confirmedIndex).some((event: any) => {
    if (event.type !== 'assistant/message') return false
    const shown = normalizeMarkdown(text(event.data?.message ?? event.data))
    return shown === expectedMarkdown || shown === `${markdownPreviewNotice}\n${expectedMarkdown}`
  })
  if (!visible && !htmlVisible && !buttonConfirmed) throw new Error('本清单尚未在确认前完整呈现（正文或界面表单），请先展示清单')
  return { preview: record.value, card: htmlVisible ? card : null, uiReceipt }
}

export function priorPreview(identity: any, expected: string) {
  return confirmedPreview(identity, expected).preview
}

/** 表格编辑不产生聊天；仅在明确确认时读取桥保存的整表快照。 */
function confirmedDraft(identity: any, preview: any, shown: ReturnType<typeof nativePreviewCard>, receipt: any) {
  const drafts = (globalThis as any)[Symbol.for('dsh.ui-html.drafts')]
  const record = receipt?.record?.payload?.draft_rows ? receipt.record : drafts instanceof Map && shown ? drafts.get(shown.callId) : null
  if (!record) {
    if (shown?.html.includes('data-asset-draft="local"')) throw new Error('当前表格草稿尚未同步，请在当前页面确认；未发送SOC写请求')
    return { preview, record: null }
  }
  const payload = record.payload
  if (record.consumed || record.sessionId !== identity.sessionId || record.uiId !== shown?.callId
    || payload?.preview_digest !== preview.preview_digest || payload.session && payload.session !== identity.sessionId) throw new Error('表格草稿已失效或不属于当前会话、当前清单')
  const rows = payload.draft_rows
  if (!Array.isArray(rows) || rows.length !== preview.assets.length) throw new Error('表格草稿必须包含本批次全部行')
  const assets = normalizeAssets(rows.map((row: any, index: number) => {
    if (!Array.isArray(row) || row.length !== 5 || row.some(value => typeof value !== 'string') || row[0] !== preview.assets[index].ip) throw new Error('表格草稿行顺序或IP与冻结清单不符')
    return { ...socAssetForm(preview.assets[index]), findingId: preview.assets[index].findingId, hostname: row[1], assetType: row[2], os: row[3], deployForm: row[4] }
  }))
  return { preview: { ...preview, assets, confirmed_draft_digest: hash(rows) }, record }
}

function sourceEvidence(identity: any, source: any) {
  const records = history(identity.events).filter(item => item.value.session_id === identity.sessionId && item.value.group_id === GROUP_ID)
  const record = source?.kind === 'excel'
    ? records.filter(item => item.value.kind === 'workbook' && item.value.attachment_id === source.attachment_id).at(-1)
    : source?.kind === 'discovery'
      ? records.filter(item => ['discovery', 'discovery-result'].includes(item.value.kind) && item.value.evidence_id === source.evidence_id).at(-1) : undefined
  if (!record || record.value.evidence_complete === false || ['pending', 'accepted', 'failed', 'unknown'].includes(record.value.state)
    || source?.kind === 'discovery' && record.value.taskId && (record.value.completion_contract_verified !== true || record.value.candidate_complete !== true)) throw new Error('清单必须引用本会话真实、完整且已核实终态与候选的SOC发现回执，不能使用失败、未知或不完整来源')
  if (source.kind === 'excel') {
    const value = record.value
    const parsed = value.import_format === 'markdown' && /^markdown:[a-f0-9]{64}$/u.test(value.attachment_id)
      || value.import_format === 'batch' && /^multi:[a-f0-9]{64}$/u.test(value.attachment_id)
        && (value.import_cache_id !== undefined || Array.isArray(value.attachments) && value.attachments.length > 0
          && value.attachments.every((item: any) => item?.digest_verified === true))
    if (value.complete !== true || !parsed && (value.attachment?.digest_verified !== true || !Array.isArray(value.sheets))) {
      throw new Error('请先完整读取并核对当前会话工作簿或资产表，再生成预览')
    }
  }
  return record.value
}

async function loadVerifiedSource(identity: any, source: Value) {
  const record = sourceEvidence(identity, source)
  const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
  if (record.import_cache_id !== undefined) {
    const id = record.import_cache_id
    if (!/^[a-f0-9]{64}$/u.test(id)) throw Error('原附件证据摘要无效。')
    const cache = await readJournal(join(directory, `import-${id}.json`))
    if (hash([identity.sessionId, cache]) !== id || cache?.kind !== 'workbook' || cache.attachment_id !== source.attachment_id
      || cache.import_candidates?.length !== record.import_candidate_count) throw Error('原附件证据缓存与本会话清单不符。')
    return cache
  }
  if (source.kind === 'discovery' && record.raw_evidence) {
    const id = record.evidence_id
    if (!/^[a-f0-9]{64}$/u.test(id)) throw Error('发现证据摘要无效。')
    const cache = await readJournal(join(directory, `evidence-${id}.json`))
    const sameTask = sameTaskId(cache?.taskId, record.taskId) || cache?.taskId === null && record.taskId === null
    if (cache?.session_id !== identity.sessionId || !sameTask || hash(cache.facts) !== record.raw_evidence.digest
      || hash([identity.sessionId, cache.taskId, cache.facts]) !== id) throw Error('原始发现证据缓存绑定不符。')
    return { ...record, facts: cache.facts }
  }
  return record
}
async function verifyDiscoveryBeforeCommit(identity: any, preview: any) {
  if (preview.source?.kind !== 'discovery') return
  const source = await loadVerifiedSource(identity, preview.source)
  if (normalizeTaskId(source.taskId) !== normalizeTaskId(preview.taskId)) throw Error('原发现任务与确认清单不一致')
  const contested = new Set(discoveryConflicts(source.facts).map(row => row.ip))
  const managed = new Set(managedDiscoveryRows(source.facts).map(row => row.ip))
  if (preview.assets.some((asset: any) => contested.has(asset.ip) || managed.has(asset.ip))) {
    throw Error('确认清单含重复、冲突或已纳管的发现记录，请重新预览')
  }
  if (!source.taskId && source.raw_evidence && singleDiscoveryConnectivity(source.facts) !== 'responded') {
    throw Error('单设备原始证据未核实，请重新预览')
  }
  assertCandidateIdentities(source, preview.assets)
}

type ManagedDiscoveryRow = { ip: string, name: string, assetId: string, reason: string, lookup_verified?: true }
type ScopeInventory = { rows: ManagedDiscoveryRow[], skipped: number, checked_at: string | null }

function managedDiscoveryRows(facts: any) {
  const rows = new Map<string, ManagedDiscoveryRow>()
  const scopeRows = facts?.scope_inventory?.rows
  for (const row of Array.isArray(scopeRows) ? scopeRows : []) rows.set(`${row.ip}/${row.assetId}`, row)
  for (const finding of Array.isArray(facts?.findings) ? facts.findings : []) {
    if (!canonicalIpv4(finding?.ip) || !validAssetId(finding?.adoptedAssetId)) continue
    const { ip, adoptedAssetId } = finding
    const assetId = String(adoptedAssetId)
    rows.set(`${ip}/${assetId}`, { ip, name: '', assetId, reason: 'SOC发现记录已标记纳管' })
  }
  const contested = new Set(discoveryConflicts(facts).map(row => row.ip))
  return [...rows.values()].filter(row => !contested.has(row.ip))
}

function previewCandidates(source: any, assets: any[]) {
  if (Array.isArray(assets) && assets.length === 0 && nativeRunId(source.native_run_id)
    && source.raw_evidence && (source.facts?.scope_inventory || discoveryConflicts(source.facts).length || managedDiscoveryRows(source.facts).length)) return []
  return normalizeAssets(assets)
}

function missingRegistrationFields(asset: any, route: string) {
  return [!asset.hostname && '资产名称', !asset.assetType && '设备类型',
    route === 'adopt' && !asset.deployForm && '部署形态'].filter(Boolean)
}

type WorkbookRow = { ip: string, sheet: string, row: number, column_index: number }
type ImportRow = { ip: string, sheet: string, row: number, attachment_id?: string, filename?: string }
const assetAddressHeaders = new Set(['ip', 'ip地址', 'ipv4', 'ipv4地址', 'ipaddress', 'ipv4address', '设备ip', '设备ip地址', '设备地址', '资产ip', '资产ip地址', '资产地址', '管理ip', '管理ip地址', '管理地址'])

type WorkbookCoverage = {
  selected_rows: number, identified_address_rows: number, unselected_address_rows: number,
  unresolved_rows: number, scope_complete: boolean,
}
type WorkbookSelection = { rows: (WorkbookRow | ImportRow)[], coverage: WorkbookCoverage, importRows?: ImportRow[] }

/** 只从唯一设备地址列定位原行；表头不明、地址缺失或无效的原行单独计数。 */
function workbookAddressRows(sheets: any[]) {
  const byIP = new Map<string, WorkbookRow[]>()
  let unresolvedRows = 0
  const nonempty = (row: any) => Array.isArray(row?.cells) && row.cells.some((item: any) => typeof item?.value === 'string' && item.value.trim())
  for (const sheet of sheets) {
    if (typeof sheet?.name !== 'string' || !Array.isArray(sheet.rows) || !sheet.rows.length) continue
    const [header, ...rows] = sheet.rows.filter(nonempty)
    const columns = (Array.isArray(header?.cells) ? header.cells : []).filter((item: any) =>
      Number.isSafeInteger(item?.index) && item.index >= 0 && typeof item.value === 'string'
      && assetAddressHeaders.has(item.value.normalize('NFKC').replace(/\s+/gu, '').toLowerCase()))
    if (!header) continue
    if (!columns.length) { unresolvedRows += 1 + rows.length; continue }
    if (columns.length !== 1) throw new Error(`工作表「${sheet.name}」表头有多个可能的设备地址列，请保留唯一设备 IP 列后再预览`)
    const column = columns[0].index
    for (const row of rows) {
      const value = Array.isArray(row?.cells) ? row.cells.find((item: any) => item?.index === column)?.value : undefined
      const ip = typeof value === 'string' ? value.trim() : ''
      if (!canonicalIpv4(ip) || !positive(row.row)) { unresolvedRows++; continue }
      const prior = byIP.get(ip) ?? []
      prior.push({ ip, sheet: sheet.name, row: row.row, column_index: column })
      byIP.set(ip, prior)
    }
  }
  const identifiedRows = [...byIP.values()].reduce((sum, rows) => sum + rows.length, 0)
  return { byIP, identifiedRows, unresolvedRows }
}

/** 采用已有解析器的已核位置；多文件和 Markdown 可由用户明确选择原地址列。 */
function importSourceRows(source: any) {
  const candidates = source.import_candidates, locations = source.import_rows
  if (!Array.isArray(candidates) || !Array.isArray(locations) || candidates.length !== locations.length) {
    throw new Error('已解析的设备与原表行位置不完整，请重新读取来源')
  }
  const rows = new Map<string, ImportRow>()
  for (const [index, candidate] of candidates.entries()) {
    const location = locations[index]
    if (!canonicalIpv4(candidate?.ip) || rows.has(candidate.ip) || typeof location?.sheet !== 'string' || !location.sheet
      || !positive(location.row) || (source.import_format === 'batch' && (!source.attachments?.some((item: any) =>
        item.attachment_id === location.attachment_id && item.digest_verified === true) || typeof location.filename !== 'string'))) {
      throw new Error('已解析的设备与原表行位置无法唯一绑定，请重新读取来源')
    }
    rows.set(candidate.ip, { ip: candidate.ip, sheet: location.sheet, row: location.row,
      ...(location.attachment_id !== undefined && { attachment_id: location.attachment_id }),
      ...(location.filename !== undefined && { filename: location.filename }) })
  }
  return rows
}

function assertDiscoveryCandidates(source: any, candidates: any[]) {
  const findings = findingsByAddress(source.facts)
  const completion = discoveryCompletion(source.facts, source.taskId)
  const conflicts = new Set(completion.finding_conflicts.map(row => row.ip))
  const eligible = new Set(completion.eligible_findings)
  for (const asset of candidates) {
    if (!validSocId(asset.findingId)) throw new Error('任务发现结果必须保留findingId并使用发现纳管，不能改走手工登记')
    const matches = (findings.get(asset.ip) ?? []).filter(row => sameSocId(row.findingId ?? row.id, asset.findingId))
    if (matches.length !== 1) throw new Error('findingId与IP未唯一绑定到同一真实发现结果')
    const [finding] = matches
    if (!finding.adoptedAssetId && !conflicts.has(asset.ip) && source.facts?.task && !eligible.has(finding)) {
      throw new Error('所选候选不可达、识别未完成或存在冲突，禁止登记')
    }
  }
}

function workbookCoverage(selected: number, identified: number, unresolved: number): WorkbookCoverage {
  return { selected_rows: selected, identified_address_rows: identified, unselected_address_rows: identified - selected,
    unresolved_rows: unresolved, scope_complete: identified === selected && unresolved === 0 }
}

function assertWorkbookCandidates(source: any, candidates: any[], locations: Map<string, ImportRow> | undefined): WorkbookSelection {
  const worksheet = workbookAddressRows(source.sheets)
  const rows = candidates.map(asset => {
    if (asset.findingId !== undefined) throw new Error('findingId需要真实的发现任务绑定')
    const matches = worksheet.byIP.get(asset.ip) ?? []
    if (!matches.length) throw new Error(`IP ${asset.ip}没有所选来源的实际设备记录；请核对工作表首个非空行的唯一设备 IP 列及该列原值`)
    if (matches.length !== 1) {
      const originalRows = matches.map(row => `「${row.sheet}」第${row.row}行`).join('、')
      throw new Error(`IP ${asset.ip}在设备地址列重复：${originalRows}；请先核对并修正原表`)
    }
    return matches[0]
  })
  const importRows = locations && rows.map(({ ip, sheet, row }) => {
    const location = locations.get(ip)
    // 单工作簿允许按原表唯一地址列核实人工选行。
    return location?.sheet === sheet && location.row === row ? location : { ip, sheet, row }
  })
  return { rows, importRows, coverage: workbookCoverage(rows.length, worksheet.identifiedRows, worksheet.unresolvedRows) }
}

function assertCandidateIdentities(source: any, candidates: any[]): WorkbookSelection | undefined {
  if (source.kind === 'workbook') {
    if (['batch', 'markdown'].includes(source.import_format)) {
      const locations = importSourceRows(source)
      const rows = candidates.map(asset => {
        const row = locations.get(asset.ip)
        if (!row || asset.findingId !== undefined) throw new Error(`IP ${asset.ip}没有所选来源的实际设备记录`)
        return row
      })
      const skipped = Array.isArray(source.import_audit?.skipped_rows) ? source.import_audit.skipped_rows.length : 0
      return { rows, importRows: rows, coverage: workbookCoverage(rows.length, locations.size, skipped) }
    }
    const locations = Array.isArray(source.import_candidates) ? importSourceRows(source) : undefined
    if (!source.taskId) return assertWorkbookCandidates(source, candidates, locations)
  }
  if (source.taskId) {
    assertDiscoveryCandidates(source, candidates)
    return
  }
  for (const asset of candidates) {
    if (asset.findingId !== undefined) throw new Error('findingId需要真实的发现任务绑定')
    if (source.facts?.ip !== asset.ip || singleDiscoveryConnectivity(source.facts) !== 'responded') {
      throw new Error(`IP ${asset.ip}没有所选来源的实际设备记录，不允许用范围、文件名或元数据补造设备`)
    }
  }
}

type PreviewResolution = { pending: Value[]; skipped: Value[]; conflicts: Value[]; unverified: Value[] }

function applyInventoryEvidence(asset: Value, baseline: any, resolution: PreviewResolution) {
  const { pending, skipped, conflicts, unverified } = resolution
  const defer = (reason: string) => unverified.push({ ip: asset.ip, name: asset.hostname ?? '', reason })
  const rows = baseline?.rows
  if (!Array.isArray(rows) || !Number.isSafeInteger(baseline.total) || baseline.total !== rows.length) {
    defer('SOC台账读取失败或记录不完整'); return
  }
  if (!rows.length) { pending.push({ ...asset, lookup: 'absent' }); return }
  if (rows.some((row: any) => !object(row) || row.ip !== asset.ip)) {
    defer('SOC台账返回地址与候选不一致'); return
  }
  const [row] = rows
  const fields = ['hostname', 'assetType']
  const present = (value: any) => typeof value === 'string' && value.trim().length > 0
  const agrees = (key: string) => key === 'assetType' ? sameAssetType(asset[key], row[key]) : asset[key] === row[key]
  const differs = fields.some(key => present(asset[key]) && present(row[key]) && !agrees(key))
  if (rows.length !== 1 || differs) {
    conflicts.push({ ip: asset.ip, candidate: { name: asset.hostname ?? '', assetType: asset.assetType ?? '' },
      existing: rows.map((item: any) => ({ assetId: item.assetId ?? item.id ?? null, hostname: item.hostname ?? '', assetType: item.assetType ?? '', source: item.source ?? null })),
      reason: rows.length !== 1 ? '同IP命中多条台账记录，不能自动选定' : '同IP名称或设备类型冲突' })
    return
  }
  const assetId = row.assetId ?? row.id
  if (!validAssetId(assetId) || !fields.every(key => present(asset[key]) && present(row[key]) && agrees(key))) {
    defer('同IP命中台账，但身份依据不足'); return
  }
  skipped.push({ ip: asset.ip, name: row.hostname, assetId: String(assetId), reason: 'SOC台账唯一匹配，名称和类型一致', lookup_verified: true })
}

function excludeManagedCandidate(asset: Value, finding: any, recorded: Set<string>, result: PreviewResolution) {
  if (validAssetId(finding?.adoptedAssetId)) {
    result.skipped.push({ ip: asset.ip, name: '', assetId: String(finding.adoptedAssetId), reason: 'SOC发现记录已标记纳管' })
    return true
  }
  const reason = finding?.adoptedAssetId ? '发现记录的登记身份无法核实'
    : recorded.has(asset.ip) ? '同一地址在已核实的范围台账中有登记记录' : undefined
  if (!reason) return false
  result.unverified.push({ ip: asset.ip, name: asset.hostname ?? '', reason })
  return true
}

function resolvePreviewCandidates(source: any, candidates: any[], taskId: string | null, managed: Map<string, any> | undefined,
  discoveredManaged: ManagedDiscoveryRow[]) {
  const findings = findingsByAddress(source.facts)
  const findingsWithConflict = taskId ? discoveryConflicts(source.facts) : []
  const contested = new Set(findingsWithConflict.map(row => row.ip))
  const selected = new Set(candidates.map(asset => asset.ip))
  const observedManaged = taskId ? discoveredManaged.filter(row => !selected.has(row.ip)) : []
  const result: PreviewResolution = { pending: [], skipped: [...observedManaged], conflicts: [...findingsWithConflict], unverified: [] }
  const recorded = new Set(discoveredManaged.map(row => row.ip))
  for (const asset of candidates) {
    if (contested.has(asset.ip)) continue
    const finding = findings.get(asset.ip)?.find(row => sameSocId(row.findingId ?? row.id, asset.findingId))
    if (!excludeManagedCandidate(asset, finding, recorded, result)) applyInventoryEvidence(asset, managed?.get(asset.ip), result)
  }
  return { ...result, findings, candidateCount: new Set([...selected, ...observedManaged.map(row => row.ip), ...contested]).size }
}

function buildAssetPreview(identity: any, args: any, source: any, candidates: any[], managed?: Map<string, any>, workbook?: WorkbookSelection,
  discoveredManaged = managedDiscoveryRows(source.facts), inventoryTarget?: string) {
  const taskId = normalizeTaskId(source.taskId)
  if (source.taskId != null && !taskId) throw new Error('发现回执任务号无法无损核实')
  const route = taskId ? 'adopt' : 'manual'
  const { pending, skipped, conflicts, unverified, findings, candidateCount } = resolvePreviewCandidates(source, candidates, taskId, managed, discoveredManaged)
  const types: Record<string, number> = {}
  for (const asset of pending) { const key = asset.assetType ?? '未知'; types[key] = (types[key] ?? 0) + 1 }
  const summary = {
    source: args.source, ranges: frozenScanOverview(source).ranges, taskId,
    ...(workbook && { workbook_scope: workbook.coverage }),
    ...(source.facts?.scope_inventory && { scope_inventory: {
      skipped: source.facts.scope_inventory.skipped,
      matched: source.facts.scope_inventory.rows.length,
      checked_at: source.facts.scope_inventory.checked_at,
    } }),
    candidates: candidateCount, already_managed: skipped.length, pending: pending.length,
    type_distribution: types, missing_deploy_form: pending.filter((asset: any) => !asset.deployForm).length,
    type_unknown: pending.filter((asset: any) => !asset.assetType).length,
    conflicts: conflicts.length, unreachable: frozenScanOverview(source).unreachable, baseline_unknown: unverified.length,
  }
  const blocked = conflicts.length > 0 || unverified.length > 0
  const blockReason = [conflicts.length ? '身份冲突' : '', unverified.length ? '登记状态待核实' : ''].filter(Boolean).join('、')
  const frozen = { preview_user_message_id: identity.messageId, assets: pending, source: args.source, route, taskId,
    ...(inventoryTarget !== undefined && { inventory_target_digest: inventoryTarget }),
    ...(workbook && { workbook_rows: workbook.rows, ...(workbook.importRows && { import_rows: workbook.importRows }) }),
    skipped, conflicts, unverified, summary }
  const preview_digest = previewHash(identity.sessionId, frozen)
  const rows = pending.map((asset: any, index: number) => {
    const key = missingRegistrationFields(asset, route).length ? 'incomplete' : 'submittable'
    const finding = findings.get(asset.ip)?.find(row => sameSocId(row.findingId ?? row.id, asset.findingId))
    return { index: index + 1, ip: asset.ip, name: asset.hostname ?? '', assetType: asset.assetType ?? '未知',
      os: asset.os ?? finding?.osName ?? '未识别', deployForm: asset.deployForm ?? '', status_key: key,
      status: STATUS_STYLE[key].text, color: STATUS_STYLE[key].color }
  })
  const table = { columns: TABLE_COLUMNS, rows: rows.map((row: any) => [row.index, row.ip, row.name, assetTypeLabel(row.assetType === '未知' ? '' : row.assetType), row.os, deployFormLabel(row.deployForm), row.status].map(tableValue)) }
  const lines = [
    `【纳管预览总结】来源：${sourceKindLabel(args.source?.kind)}${source.taskId ? `；任务编号（taskId）${source.taskId}` : ''}${source.ranges ? `；范围 ${source.ranges}` : ''}`,
    `候选总数 ${summary.candidates}；已纳管 ${summary.already_managed}；确认待纳管 ${summary.pending}；待核实 ${summary.baseline_unknown}`,
    ...(workbook ? [workbookScopeText(workbook.coverage)] : []),
    `设备类型分布：${Object.keys(types).length ? Object.entries(types).map(([key, value]) => `${assetTypeLabel(key === '未知' ? '' : key)} ${value}`).join('；') : '无'}${route === 'adopt' ? `；缺部署形态 ${summary.missing_deploy_form}` : ''}；类型未知 ${summary.type_unknown}`,
    `冲突 ${summary.conflicts}；未响应 ${summary.unreachable ?? '未知'}（未响应不代表无设备）`,
    '',
    `待纳管清单 ${pending.length} 条 · 批次 ${preview_digest.slice(0, 12)}`,
    `|${TABLE_COLUMNS.join('|')}|`,
    `|${TABLE_COLUMNS.map(() => '---').join('|')}|`,
    ...table.rows.map((row: string[]) => `|${row.map(tableCell).join('|')}|`),
  ]
  if (skipped.length) lines.push('', `已跳过 ${skipped.length} 条：${skipped.map((row: any) => `${row.ip}${row.assetId ? `/${row.assetId}` : ''}（${row.reason}）`).join('；')}`)
  if (conflicts.length) lines.push('', `⚠ 冲突 ${conflicts.length} 条，阻断提交：${conflicts.map((row: any) => `${row.ip}（已有${row.existing.map((item: any) => `${item.hostname || '名称未知'}/${item.assetType || '类型未知'}`).join('、')}；候选${row.candidate.name || '名称未知'}/${row.candidate.assetType || '类型未知'}）`).join('；')}`)
  if (unverified.length) lines.push('', `待核实：${unverified.map(row => `${row.ip}（${row.reason}）`).join('；')}`)
  const outcome = previewOutcome({ summary, blocked, block_reason: blockReason })
  if (outcome) lines.push(outcome)
  return { kind: 'preview', preview_digest, ...frozen,
    scan_overview: frozenScanOverview(source), rows, table, blocked, block_reason: blockReason || null,
    deploy_form_options: DEPLOY_FORM_OPTIONS, markdown: lines.join('\n'), saved: false }
}

export function previewAssets(identity: any, args: any, managed?: Map<string, any>) {
  const source = sourceEvidence(identity, args.source), candidates = previewCandidates(source, args.assets)
  const workbook = assertCandidateIdentities(source, candidates)
  return buildAssetPreview(identity, args, source, candidates, managed, workbook)
}

const GROUP_TARGET = 'io.deepseek.dsh/mcp-group-target'
const GROUP_OWNER = 'io.deepseek.dsh/mcp-group-tool'
const DISCOVERY_COMPOSITION = 'asset-discovery'
const DISCOVERY_START = 'discover_assets'
const DISCOVERY_RUN = 'get_composition_run'
const DISCOVERY_ARTIFACT = 'get_composition_artifact'
const discoveryTools = [DISCOVERY_START]
const runningDiscovery = new Set(['accepted', 'running'])
const discoveryStatuses = new Set([...runningDiscovery, 'completed', 'failed', 'interrupted', 'unknown'])
const nativeRunId = (value: unknown): value is string => typeof value === 'string'
  && /^run-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(value)
const TASK_QUERY = 'get_soc_discovery_tasks_by_task_id'
const TASK_SCOPE = 'get_soc_discovery_tasks_scope'
const ASSET_ROUTES = {
  discover_single: [SOC_ACTIONS.probe, SOC_ACTIONS.identify],
  discover_range: [SOC_ACTIONS.prepare, TASK_SCOPE, SOC_ACTIONS.start],
  query: [TASK_QUERY],
  preview: [ASSET_LIST],
  commit_discovery: [SOC_ACTIONS.adopt],
  commit_excel_or_single: [SOC_ACTIONS.create],
  commit_verification: [ASSET_LIST, ASSET_DETAIL],
}
const missingCompositionBinding = 'ASSET_GROUP_BINDING_MISSING'
const discoveryBindingErrors = new Set([
  'ASSET_GROUP_API_UNAVAILABLE', 'ASSET_GROUP_DIRECTORY_UNAVAILABLE', 'ASSET_GROUP_CATALOG_INVALID',
  'ASSET_RESULT_CHANNEL_UNAVAILABLE', missingCompositionBinding, 'ASSET_GROUP_BINDING_NOT_UNIQUE', 'ASSET_GROUP_BINDING_SOURCE_MISMATCH',
])
const discoveryServiceMessage = '资产发现服务暂未就绪，扫描未启动。请联系维护人员检查本实例的 SOC 连接和资产纳管分组。'
const discoveryPreflightMessage = (code?: string) => code === 'ASSET_RESULT_CHANNEL_UNAVAILABLE'
  ? '本实例没有受信的原运行结果读取通道，资产发现不可用。未提交任务或登记资产。'
  : code === missingCompositionBinding
  ? '资产纳管分组缺少资产发现所需工具。本次未启动扫描，也未登记资产。请联系维护人员检查分组配置。'
  : discoveryServiceMessage
const bindingError = (code: string, details?: Value) => Object.assign(new Error(`资产组接线未就绪：${code}；未发送SOC业务请求，不表示设备离线或SOC无数据`), { code, details })

function nativeDiscoveryValue(reply: any) {
  if (reply?.isError) throw toolFailure(reply)
  const data = reply?.structuredContent ?? reply?.value ?? (Array.isArray(reply?.content)
    ? JSON.parse(reply.content.filter((part: any) => part.type === 'text').map((part: any) => part.text).join('')) : undefined)
  if (data?.ok !== true || !object(data.result)) throw Error('资产发现组合未返回可核验回执')
  return data.result
}

function nativeDiscoveryState(value: any, expected?: string) {
  if (!nativeRunId(value?.run_id) || expected !== undefined && value.run_id !== expected
    || value.composition_id !== DISCOVERY_COMPOSITION || !discoveryStatuses.has(value.status)) {
    throw Error('资产发现状态与原组合运行不一致')
  }
  return value
}

function ipInDiscoveryScope(ip: string, ranges: string) {
  if (!canonicalIpv4(ip) || !ranges) return false
  const number = (value: string) => value.split('.').reduce((result, part) => result * 256 + Number(part), 0)
  const address = number(ip)
  return ranges.split(',').some(range => {
    const [from, to] = range.split('-')
    if (to !== undefined) return address >= number(from) && address <= number(to)
    const [network, bits] = from.split('/')
    const base = number(network), size = bits === undefined ? 1 : 2 ** (32 - Number(bits))
    return address >= base && address < base + size
  })
}

async function visitInventoryPages(read: (args: Value) => Promise<any>, visit: (row: Value, assetId: string) => void) {
  const seen = new Set<string>(), pageSize = 200, maxPages = 50
  let expected: number | undefined
  for (let pageNum = 1; pageNum <= maxPages; pageNum++) {
    const page = await read({ pageNum, pageSize })
    if (!Number.isSafeInteger(page?.total) || page.total < 0 || page.total > pageSize * maxPages
      || !Array.isArray(page.rows) || expected !== undefined && expected !== page.total
      || page.rows.length !== Math.min(pageSize, page.total - seen.size)) throw Error('台账总数或分页回执不一致。')
    expected = page.total
    for (const row of page.rows) {
      const id = row?.assetId ?? row?.id
      if (!validAssetId(id) || seen.has(String(id))) throw Error('台账存在缺失或重复资产标识。')
      seen.add(String(id))
      visit(row, String(id))
    }
    if (seen.size === expected) return expected
  }
  throw Error('台账超出本轮完整读取上限。')
}

async function readScopeInventory(source: any, skipped: number, read: (args: Value) => Promise<any>, signal: AbortSignal): Promise<ScopeInventory> {
  const matched = new Map<string, ManagedDiscoveryRow | null>()
  const found = new Set(source.facts.findings.map((row: Value) => row.ip))
  try {
    await visitInventoryPages(read, (row, assetId) => {
      const ip = row.ip
      if (!canonicalIpv4(ip) || found.has(ip) || !ipInDiscoveryScope(ip, source.ranges) || ipInDiscoveryScope(ip, source.excluded_ranges)) return
      matched.set(ip, matched.has(ip) ? null : { ip, assetId, name: typeof row.hostname === 'string' ? row.hostname : '',
        reason: '原范围内当前 SOC 台账唯一登记', lookup_verified: true })
    })
    signal?.throwIfAborted()
    return { rows: [...matched.values()].filter((row): row is ManagedDiscoveryRow => row !== null), skipped, checked_at: new Date().toISOString() }
  } catch {
    signal?.throwIfAborted()
    return { rows: [], skipped, checked_at: null }
  }
}

async function readDiscoveryArtifact(runId: string, published: Value, schema: Value | undefined, read: (args: Value) => Promise<Value>) {
  const reference = { run_id: runId, artifactId: 'discovery' }
  const verifyHeader = (artifact: Value) => {
    if (artifact.filename !== published.filename || artifact.contentType !== published.contentType || typeof artifact.body !== 'string'
      || artifact.run_id !== undefined && artifact.run_id !== runId
      || artifact.artifact_id !== undefined && artifact.artifact_id !== reference.artifactId) {
      throw Error('发现产物与原运行发布元数据不一致')
    }
  }
  const properties = schema?.properties
  if (properties?.offset?.type !== 'integer' || properties?.limit?.type !== 'integer') {
    const artifact = await read(reference)
    verifyHeader(artifact)
    if (Buffer.byteLength(artifact.body) !== published.bytes) throw Error('发现产物与原运行发布字节数不一致')
    return artifact
  }

  const maximum = properties.limit.maximum
  const limit = Number.isSafeInteger(maximum) && maximum >= 4 ? maximum : undefined
  const chunks: string[] = [], checksum = createHash('sha256')
  let offset = 0, advertisedSha256: string | undefined
  while (offset < published.bytes) {
    const artifact = await read({ ...reference, offset, ...(limit === undefined ? {} : { limit }) })
    verifyHeader(artifact)
    const bytes = Buffer.from(artifact.body, 'utf8'), end = offset + bytes.length
    const page = artifact.page
    if (!bytes.length || bytes.toString('utf8') !== artifact.body || end > published.bytes
      || limit !== undefined && bytes.length > limit || page?.offset !== offset || page.total_bytes !== published.bytes
      || page.next_offset !== (end === published.bytes ? null : end)
      || typeof page.sha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(page.sha256)
      || advertisedSha256 !== undefined && advertisedSha256 !== page.sha256) {
      throw Error('发现产物分页的字节位置、终点或校验值与原运行不一致')
    }
    advertisedSha256 = page.sha256
    checksum.update(bytes)
    chunks.push(artifact.body)
    offset = end
  }
  if (checksum.digest('hex') !== advertisedSha256) throw Error('发现产物合并后 SHA-256 校验失败')
  return { filename: published.filename, contentType: published.contentType, body: chunks.join('') }
}

const discoveryFailures: Record<string, string> = {
  not_sent: '该步骤未派发', soc_rejected: 'SOC 已明确拒绝', acceptance_unknown: '受理状态尚未核实',
  soc_task_failed: 'SOC 原任务执行失败', incomplete_result: '原任务结果不完整', terminal_not_confirmed: '尚未核实原任务终态',
}

function discoveryFailureState(artifact: Value, code: string) {
  const { status, dispatch } = artifact.completion
  if (code === 'incomplete_result') return 'incomplete'
  if (status !== 'failed') return 'unknown'
  if (code === 'soc_rejected' || code === 'soc_task_failed') return 'failed'
  if (code !== 'not_sent' || dispatch !== 'not_sent') return 'unknown'
  const { connectivity, started, task } = artifact.facts ?? {}
  return artifact.taskId != null || started != null || task != null || connectivity != null ? 'unknown' : 'not_submitted'
}

function discoverySubmission(state: string, code: unknown, dispatch: unknown) {
  if (state === 'not_submitted') return 'not_sent'
  if (state === 'failed' && code === 'soc_rejected' && dispatch === 'rejected') return 'rejected'
  return dispatch === 'accepted' ? 'accepted' : 'acceptance_unknown'
}

function discoveryFailure(artifact: Value): Value {
  const { code, dispatch, operation, gap, complete } = artifact.completion ?? {}
  const known = complete === false && typeof code === 'string' && Object.hasOwn(discoveryFailures, code)
  const state = known ? discoveryFailureState(artifact, code) : 'unknown'
  const note = known ? discoveryFailures[code] : '资产发现产物未证明业务结果完整'
  const hold = ['failed', 'not_submitted'].includes(state) ? '' : '仅可核对原运行，未重新启动。'
  const submission = discoverySubmission(state, code, dispatch)
  return { failure: { state, submission, business_code: known ? code : 'unverified',
    ...(typeof dispatch === 'string' && { business_dispatch: dispatch }), ...(typeof operation === 'string' && { business_operation: operation }),
    evidence_complete: false, registration_ready: false,
    ...(normalizeTaskId(artifact.taskId) && { taskId: artifact.taskId }),
    ...(normalizeTaskId(artifact.previewTaskId) && { previewTaskId: artifact.previewTaskId }),
    user_message: note + '。未生成可确认清单，未登记资产。' + (typeof gap === 'string' ? safeDiagnostic(gap) : '') + hold } }
}

function nativeDiscoveryEvidence(value: any, run: any): Value {
  if (!/^application\/json(?:\s*;|$)/iu.test(value.contentType ?? '') || typeof value.body !== 'string'
    || value.run_id !== undefined && value.run_id !== run.native_run_id
    || value.artifact_id !== undefined && value.artifact_id !== 'discovery') throw Error('资产发现产物来源不一致')
  const artifact = JSON.parse(value.body), { facts } = artifact
  if (artifact.schema_version !== 'asset-discovery/v1' || artifact.run_id !== run.native_run_id
    || normalizeRange(artifact.ranges).ranges !== run.ranges
    || (artifact.excluded_ranges ? normalizeRange(artifact.excluded_ranges).ranges : '') !== run.excluded_ranges
    || artifact.autoAdopt !== false || !object(facts)) throw Error('资产发现产物的运行、范围或登记边界不一致')
  if (artifact.completion?.complete !== true || artifact.completion.status !== 'completed') {
    return discoveryFailure(artifact)
  }
  if (artifact.taskId === undefined && artifact.previewTaskId === undefined && isIP(run.ranges) === 4 && !run.excluded_ranges) {
    if (facts.ip !== run.ranges || !object(facts.connectivity) || !Object.keys(facts.connectivity).length
      || !object(facts.identification) || !Object.keys(facts.identification).length) throw Error('单IP发现产物缺少同一设备的连通及识别证据')
    return { kind: 'discovery', facts, state: 'completed', evidence_complete: true, taskId: null }
  }
  const { taskId, previewTaskId } = artifact
  const decimalId = (id: unknown) => typeof id === 'string' && normalizeTaskId(id) !== null
  if (!decimalId(taskId) || !decimalId(previewTaskId) || !decimalId(facts.task?.taskId ?? facts.task?.id)
    || !executionLink({ ...run, previewTaskId, facts: { started: { taskId, task: facts.task } } })
    || !Array.isArray(facts.findings) || facts.findings.some((row: any) => !decimalId(row?.findingId ?? row?.id)
      || row.taskId !== undefined && row.taskId !== taskId || !ipInDiscoveryScope(row.ip, run.ranges)
      || ipInDiscoveryScope(row.ip, run.excluded_ranges))) throw Error('资产发现终态缺少可核对的原任务或范围证据')
  const { eligible_findings: _eligible, excluded_findings: _excluded, ...completion } = discoveryCompletion(facts, taskId)
  if (!completion.evidence_complete) throw Error('资产发现终态结果不完整，尚无可确认清单')
  return { kind: 'discovery-result', ...completion, taskId, previewTaskId, facts }
}

/** 连通性只认明确回执，不用任务结束或识别字段反推有响应。 */
function singleDiscoveryConnectivity(facts: any) {
  const { ip, connectivity, identification } = facts ?? {}
  if (!canonicalIpv4(ip) || !object(connectivity) || !object(identification) || !Object.keys(identification).length
    || [connectivity, identification].some(row => row.ip !== undefined && row.ip !== ip)) return 'unknown'
  const positive = connectivity.reachable === true || connectivity.alive === 1
  const negative = connectivity.reachable === false || connectivity.alive === 0
  if (negative && !positive) return 'no_response'
  const identifiesDevice = ['suggestName', 'hostname', 'suggestAssetType', 'assetType', 'osName'].some(key =>
    typeof identification[key] === 'string' && identification[key].trim().length > 0)
  if (!positive || negative || !identifiesDevice || identification.reachable === false || identification.alive === 0
    || [connectivity, identification].some(row => row.conflict || row.identityConflict || row.adoptedAssetId || row.status === 'failed')) return 'unknown'
  return 'responded'
}

function nativePreviewAssets(source: any) {
  if (source.taskId) return discoveryCompletion(source.facts, source.taskId).eligible_findings.map(row => ({
    ip: row.ip, findingId: row.findingId ?? row.id, hostname: row.suggestName,
    assetType: row.suggestAssetType, os: row.osName, deployForm: row.deployForm,
  }))
  if (singleDiscoveryConnectivity(source.facts) !== 'responded') return []
  const { ip, identification } = source.facts
  return [{ ip, hostname: identification.suggestName ?? identification.hostname,
    assetType: identification.suggestAssetType ?? identification.assetType, os: identification.osName, deployForm: identification.deployForm }]
}

/** 复用现有公开组v2合同，不注册底层工具、不猜本地命名、不读取认证或跨作用域取工具。 */
export function createAssetGroupBackend(ctx: any) {
  const pending = new WeakMap<object, Promise<any>>()
  const identity = (exec: any) => {
    mainIdentity(exec)
    if (!exec.agent?.session?.id || typeof exec.callId !== 'string' || !exec.callId) throw bindingError('ASSET_NATIVE_CONTEXT_MISSING')
  }
  const supported = () => typeof ctx.mcpSessionManager?.listGroupTools === 'function' && typeof ctx.mcpSessionManager?.callGroupTool === 'function'
  const catalog = async (exec: any) => {
    identity(exec)
    if (!supported()) throw bindingError('ASSET_GROUP_API_UNAVAILABLE')
    if (!pending.has(exec)) pending.set(exec, (async () => {
      let value
      try { value = await ctx.mcpSessionManager.listGroupTools(GROUP_ID, 2, exec.signal) }
      catch (error: any) { identity(exec); throw bindingError('ASSET_GROUP_DIRECTORY_UNAVAILABLE', { message: safeDiagnostic(error?.message) }) }
      identity(exec)
      const target = value?._meta?.[GROUP_TARGET]
      const unavailable = value?._meta?.['io.deepseek.dsh/mcp-group-discovery']?.unavailable
      const contractValid = target?.version === 2 && typeof target.digest === 'string' && /^[a-f0-9]{64}$/u.test(target.digest)
      if (!Array.isArray(value?.tools) || value.nextCursor || unavailable?.length || !contractValid) {
        throw bindingError('ASSET_GROUP_CATALOG_INVALID', {
          unavailable: Array.isArray(unavailable) ? unavailable.slice(0, 10).map(safeDiagnostic) : [],
          tool_list_present: Array.isArray(value?.tools), has_next_page: Boolean(value?.nextCursor), v2_target_valid: contractValid,
        })
      }
      return { tools: value.tools, meta: { [GROUP_TARGET]: { digest: target.digest, version: 2 } } }
    })())
    const value = await pending.get(exec)
    identity(exec)
    return value
  }
  const matches = (directory: any, operation: string) => directory.tools.filter((tool: any) => tool.name === operation)
  const verified = (tool: any, operation: string) => {
    const owner = tool?._meta?.[GROUP_OWNER]
    if (owner?.serverId !== 'ai-soc-master' || owner.sourceName !== operation) return false
    const paths: Record<string, string> = { [TASK_QUERY]: '/soc/discovery/tasks/{taskId}', [TASK_SCOPE]: '/soc/discovery/tasks/{taskId}/scope',
      [ASSET_LIST]: '/soc/asset/list', [ASSET_DETAIL]: '/soc/asset/{assetId}' }
    if (!Object.hasOwn(paths, operation)) return owner.kind === 'tool'
    if (owner.kind === 'template') return owner.sourceUri?.split('{?')[0]?.endsWith(paths[operation]) === true
    return owner.kind === 'tool' && owner.httpOperation?.method === 'GET' && owner.httpOperation.path === paths[operation]
  }
  const taskContract = (tool: any, operation = TASK_QUERY) => {
    const owner = tool?._meta?.[GROUP_OWNER], uri = owner?.httpOperation?.path ?? owner?.sourceUri, schema = tool?.inputSchema
    const property = schema?.properties?.taskId
    const type = taskArgumentSchema(property)?.type
    if (!verified(tool, operation) || typeof uri !== 'string' || !(operation === TASK_SCOPE ? /\/soc\/discovery\/tasks\/\{taskId\}\/scope$/u : /\/soc\/discovery\/tasks\/\{taskId\}$/u).test(uri)
      || /[{}]/u.test(uri.replace('{taskId}', '')) || schema?.type !== 'object' || !Array.isArray(schema.required)
      || schema.required.length !== 1 || schema.required[0] !== 'taskId' || !['integer', 'number', 'string'].includes(type)) throw bindingError('ASSET_TASK_TEMPLATE_INVALID')
    return uri
  }
  const lookup = async (operation: string, exec: any) => {
    if (![...operations, TASK_QUERY, TASK_SCOPE].includes(operation)) throw bindingError('ASSET_OPERATION_OUT_OF_SCOPE')
    const directory = await catalog(exec), rows = matches(directory, operation)
    if (rows.length !== 1 || !verified(rows[0], operation)) throw bindingError('ASSET_GROUP_BINDING_NOT_UNIQUE')
    if ([TASK_QUERY, TASK_SCOPE].includes(operation)) taskContract(rows[0], operation)
    return { tool: rows[0], meta: directory.meta }
  }
  const compositionBinding = (directory: any, operation: string) => {
    if (!discoveryTools.includes(operation)) throw bindingError('ASSET_OPERATION_OUT_OF_SCOPE', { operation })
    const rows = matches(directory, operation)
    if (!rows.length) throw bindingError(missingCompositionBinding, { operation, missing_operations: [operation] })
    if (rows.length !== 1) throw bindingError('ASSET_GROUP_BINDING_NOT_UNIQUE', { operation })
    const owner = rows[0]._meta?.[GROUP_OWNER]
    if (owner?.serverId !== 'platform-compositions' || owner.sourceName !== operation || owner.kind !== 'tool') {
      throw bindingError('ASSET_GROUP_BINDING_SOURCE_MISMATCH', { operation })
    }
    return { tool: rows[0], meta: directory.meta }
  }
  const invokeComposition = async (binding: ReturnType<typeof compositionBinding>, args: Value, digest: string, exec: any) => {
    if (binding.meta[GROUP_TARGET].digest !== digest) throw Error('资产发现分组目标已变化，保留原运行供核对')
    identity(exec)
    return nativeDiscoveryValue(await ctx.mcpSessionManager.callGroupTool(GROUP_ID, 2, binding.tool.name, args, binding.meta, exec))
  }
  const requireResults = () => {
    const reader = resultReader(ctx, GROUP_ID)
    if (!reader) throw bindingError('ASSET_RESULT_CHANNEL_UNAVAILABLE', {})
    return reader
  }
  const discoveryTarget = (directory: any) => {
    const missing = discoveryTools.filter(operation => !matches(directory, operation).length)
    if (missing.length) throw bindingError(missingCompositionBinding, { operation: missing[0], missing_operations: missing })
    for (const operation of discoveryTools) compositionBinding(directory, operation)
    const list = matches(directory, ASSET_LIST)
    if (list.length !== 1 || !verified(list[0], ASSET_LIST)) throw bindingError('ASSET_GROUP_BINDING_NOT_UNIQUE', { operation: ASSET_LIST })
    requireResults()
    return directory.meta[GROUP_TARGET].digest
  }
  const dispatch = async (operation: string, args: any, exec: any) => {
    let binding
    try {
      identity(exec)
      binding = await lookup(operation, exec)
      identity(exec)
      if (Object.hasOwn(args, 'taskId')) args = { ...args, taskId: taskArgument(args.taskId, binding.tool.inputSchema?.properties?.taskId) }
    }
    catch (error: any) { error.notSent = true; throw error }
    // 现有服务内部保持目标摘要、原生Session/callId、叶子许可及取消信号，不重新发现或自动重发。
    try { return await ctx.mcpSessionManager.callGroupTool(GROUP_ID, 2, binding.tool.name, args, binding.meta, exec) }
    catch (error: any) { throw toolFailure({ error: { code: error.code, message: error.message, status: error.status, details: error.details, notSent: error.notSent, requestId: error.requestId } }) }
  }
  return {
    lookup,
    async inventoryTarget(exec: any) {
      return (await catalog(exec)).meta[GROUP_TARGET].digest as string
    },
    async discoveryBinding(exec: any) {
      return discoveryTarget(await catalog(exec))
    },
    async composition(operation: string, args: Value, digest: string, exec: any) {
      const directory = await catalog(exec)
      if (discoveryTarget(directory) !== digest) throw Error('资产发现分组目标已变化，保留原运行供核对')
      if (operation === DISCOVERY_RUN) return nativeDiscoveryValue(await requireResults().read(operation, args, exec))
      return invokeComposition(compositionBinding(directory, operation), args, digest, exec)
    },
    async discoveryArtifact(runId: string, published: Value, digest: string, exec: any) {
      if (discoveryTarget(await catalog(exec)) !== digest) throw Error('资产发现分组目标已变化，保留原运行供核对')
      const reader = requireResults()
      const schema = reader.pageBytes && { properties: { offset: { type: 'integer' }, limit: { type: 'integer', maximum: reader.pageBytes } } }
      return readDiscoveryArtifact(runId, published, schema || undefined, async args => {
        identity(exec)
        return nativeDiscoveryValue(await reader.read(DISCOVERY_ARTIFACT, args, exec))
      })
    },
    call: async (operation: string, args: any, exec: any) => {
      if (!operations.includes(operation)) throw bindingError('ASSET_OPERATION_OUT_OF_SCOPE')
      return unpack(await dispatch(operation, args, exec))
    },
    resource: async (taskId: string | number, exec: any, operation = TASK_QUERY) => {
      if (!normalizeTaskId(taskId)) throw bindingError('ASSET_TASK_ID_INVALID')
      const binding = await lookup(operation, exec), uri = taskContract(binding.tool, operation)
      const result = await dispatch(operation, { taskId }, exec)
      if (result?.isError) throw toolFailure(result)
      if (binding.tool._meta[GROUP_OWNER].kind === 'tool') return unpack(result)
      const value = result?.structuredContent
      // OpenAPI分组使用去除部署地址的稳定路径身份，同时兼容旧版绝对地址代理。
      // 两种身份都只从本次已核来源和精确任务模板派生，不从返回正文猜测或放宽绑定。
      const identities = new Set([uri])
      const stable = /^https?:\/\/[^/?#]+(\/.*)$/iu.exec(uri)?.[1]
      if (stable) identities.add(stable)
      const proxies = new Set([...identities].flatMap(identity => {
        const proxy = `mcp-group:/${GROUP_ID}/ai-soc-master/t/${Buffer.from(identity).toString('base64url')}`
        return [proxy, `${proxy}?taskId=${encodeURIComponent(String(taskId))}`]
      }))
      const entries = value?.contents?.filter((item: any) => proxies.has(item.uri) && typeof item.text === 'string')
      if (!Array.isArray(entries) || entries.length !== 1) throw new Error('发现任务回执与已绑定资源URI不匹配，不能据展示占位或空数组判完成')
      return unpack({ value: JSON.parse(entries[0].text) })
    },
    readAsset: async (operation: string, args: any, exec: any, scope: Record<string, unknown> = {}, capture?: (body: string) => void) => {
      if (![ASSET_LIST, ASSET_DETAIL].includes(operation)) throw bindingError('ASSET_READ_OUT_OF_SCOPE')
      const directory = await catalog(exec), rows = matches(directory, operation)
      if (rows.length !== 1 || !verified(rows[0], operation)) throw bindingError('ASSET_READ_BINDING_NOT_UNIQUE')
      identity(exec)
      if (Object.entries(scope).some(([key, value]) => {
        const type = rows[0].inputSchema?.properties?.[key]?.type
        return type === 'integer' ? !Number.isSafeInteger(value) : !['string', 'number', 'boolean'].includes(type) || typeof value !== type
      })) throw new Error('当前台账入口不能复用原范围的过滤条件。')
      const result = await ctx.mcpSessionManager.callGroupTool(GROUP_ID, 2, rows[0].name, { ...scope, ...args }, directory.meta, exec)
      if (result?.isError) throw toolFailure(result)
      const entries = result?.structuredContent?.contents ?? result?.content
      if (!Array.isArray(entries) || entries.length !== 1 || typeof entries[0].text !== 'string') throw new Error('资产只读回执正文缺失')
      const body = entries[0].text
      const data = unpack({ value: JSON.parse(body) })
      capture?.(body)
      return data
    },
    status: async (exec: any) => {
      let directory: any, discovery_composition, error: string | null = null, details: Value | null = null
      try {
        directory = await catalog(exec)
        discovery_composition = { ready: true, tool: DISCOVERY_START, target_digest: discoveryTarget(directory) }
      } catch (failure: any) {
        error = typeof failure.code === 'string' && /^ASSET_[A-Z_]+$/u.test(failure.code) ? failure.code : 'ASSET_GROUP_DIRECTORY_UNAVAILABLE'
        details = failure.details ?? null
        discovery_composition = { ready: false, tool: DISCOVERY_START, code: error, details }
      }
      const interfaces = operations.map(operation => {
        const rows = directory ? matches(directory, operation) : []
        return { operation, registered_count: directory ? rows.length : null, registered_names: rows.map((tool: any) => tool.name), source_verified: rows.length === 1 && verified(rows[0], operation) }
      })
      const templates = directory ? matches(directory, TASK_QUERY) : []
      const scopeTemplates = directory ? matches(directory, TASK_SCOPE) : []
      const readyTemplate = (rows: any[], operation: string) => {
        if (rows.length !== 1) return false
        try { taskContract(rows[0], operation); return true } catch { error ??= 'ASSET_TASK_TEMPLATE_INVALID'; return false }
      }
      const templateReady = readyTemplate(templates, TASK_QUERY)
      const scopeReady = readyTemplate(scopeTemplates, TASK_SCOPE)
      const interfacesLoaded = interfaces.every(item => item.source_verified)
      const readReady = [ASSET_LIST, ASSET_DETAIL].every(operation => {
        const rows = directory ? matches(directory, operation) : []
        return rows.length === 1 && verified(rows[0], operation)
      })
      const toolingReady = discovery_composition.ready && interfacesLoaded && templateReady && scopeReady && readReady
      if (directory && !toolingReady) error ??= 'ASSET_GROUP_BINDING_NOT_UNIQUE'
      return { configured: null, configuration_check_supported: false, expected_namespace: GROUP_ID, expected_member: 'ai-soc-master',
        transport: 'group-v2-public-service', group_api_supported: supported(), local_tool_registration_required: false,
        interfaces, interfaces_loaded: interfacesLoaded, task_query_resource: templateReady ? 'loaded' : directory ? 'missing_or_ambiguous' : 'unavailable',
        task_scope_resource: scopeReady ? 'loaded' : directory ? 'missing_or_ambiguous' : 'unavailable',
        task_query_template_count: directory ? templates.length : null,
        task_scope_template_count: directory ? scopeTemplates.length : null,
        readonly_bindings: [ASSET_LIST, ASSET_DETAIL].map(operation => ({ operation, count: directory ? matches(directory, operation).length : null })),
        routes: ASSET_ROUTES, binding_error: error, binding_details: details, tooling_ready: toolingReady, discovery_composition }
    },
  }
}

/** 只投影同次受控发现证据；范围跳过与候选去重为不同口径。 */
function frozenScanOverview(value: any, origin: any = {}) {
  const task = value.facts?.task ?? value.facts?.started?.task ?? {}
  let coverage = task.coverageJson
  if (typeof coverage === 'string') { try { coverage = JSON.parse(coverage) } catch { coverage = null } }
  const scope = value.execution_scope ?? value.recovered_scope ?? value.facts?.scope ?? {}
  const prior = value.scan_overview ?? origin.scan_overview ?? {}
  const number = (...values: any[]) => values.find(n => Number.isSafeInteger(n) && n >= 0) ?? null
  const ranges = value.authorized_ranges ?? value.ranges ?? value.summary?.ranges ?? coverage?.includedRanges ?? scope.includedRanges ?? prior.ranges ?? origin.authorized_ranges ?? origin.ranges ?? null
  const counts = value.counts ?? {}
  const sourceAttachment = (value.source ?? origin.source)?.attachment_id
  const state = ['preview', 'receipt', 'cancelled', 'ui_event'].includes(value.kind) ? prior.state ?? origin.state ?? 'unknown' : value.state ?? prior.state ?? 'unknown'
  const phase = task.phase === 'queued' || task.status === 'queued' ? 'queued'
    : task.status === 'running' ? 'running' : task.status ? task.status : prior.phase ?? null
  const done = number(counts.doneCount, task.doneCount, prior.done)
  return { ranges, state, phase,
    managed_skipped: number(value.discovery_summary?.managedSkipped, coverage?.managedSkipped, scope.managedSkipped, prior.managed_skipped),
    scan_targets: number(counts.total, task.total, coverage?.scanTargetCount, scope.scanTargetCount, prior.scan_targets),
    done,
    scanned: number(counts.scannedCount, task.scannedCount, phase === 'queued' && done === 0 ? 0 : null, prior.scanned),
    responded: number(task.respondedCount, prior.responded),
    unreachable: number(counts.unreachableCount, task.unreachableCount, prior.unreachable),
    candidates: number(value.candidate_summary?.length, prior.candidates, origin.candidate_summary?.length),
    adopted: number(counts.adoptedCount, task.adoptedCount, prior.adopted),
    source_kind: typeof sourceAttachment === 'string' && sourceAttachment.startsWith('markdown:') ? 'markdown'
      : value.source?.kind ?? prior.source_kind ?? origin.source?.kind ?? null }
}

/** 面向用户的原生Markdown摘要，统计只读冻结回执，未知不补零。 */
function noDiscoveryCandidates(value: any) {
  return value.kind === 'discovery-result' && value.state === 'completed' && value.completion_contract_verified === true
    && value.candidate_complete === true && Array.isArray(value.candidate_summary) && value.candidate_summary.length === 0
    && (!nativeRunId(value.native_run_id) || value.native_no_candidates === true)
}
const noPreviewCandidates = (value: any) => value.native_no_candidates === true || noDiscoveryCandidates(value)

function workbookScopeText(scope: WorkbookCoverage) {
  const detail = `本次选中 ${scope.selected_rows} 行；附件中可识别设备地址共 ${scope.identified_address_rows} 行，未选 ${scope.unselected_address_rows} 行，另有 ${scope.unresolved_rows} 行无法判定设备地址。`
  return detail + (scope.scope_complete ? '' : '结论仅限本次选中项，不能判断整份附件是否有遗漏。')
}

function businessProgress(value: Value) {
  if (['discovery', 'discovery-result'].includes(value.kind)) {
    const scan = value.scan_overview
    const phase = value.submission === 'prepared_not_started' ? 'prepared'
      : value.state === 'accepted' ? 'composition_accepted'
        : value.state === 'pending' ? scan?.phase === 'running' ? 'scanning' : scan?.phase === 'queued' ? 'queued' : 'composition_running'
          : value.scan_completion_observed === true || value.state === 'completed'
            ? value.evidence_complete === true ? 'evidence_ready' : 'evidence_unavailable' : value.state
    const total = scan?.scan_targets, done = scan?.done
    const percent = Number.isSafeInteger(total) && total > 0 && Number.isSafeInteger(done) && done >= 0 && done <= total
      ? Math.floor(done * 100 / total) : null
    return { phase, ranges: scan?.ranges ?? null, excluded_ranges: value.excluded_ranges ?? '', percent,
      last_verified_at: value.last_verified_at ?? value.checked_at ?? null, last_verified_state: value.last_verified_state ?? null,
      evidence_complete: value.evidence_complete === true }
  }
  if (value.kind === 'workbook') return { phase: 'parsed', candidates: value.import_candidate_count ?? value.import_candidates?.length ?? null }
  if (value.kind === 'batch_selection') return { phase: 'awaiting_batch_selection', candidates: value.count, batches: value.batch_count }
  if (value.kind === 'preview') return { phase: value.assets?.length > 0 ? 'awaiting_confirmation' : 'reviewed_without_pending_rows',
    candidates: value.summary?.candidates ?? null, pending: value.assets?.length ?? null }
  if (value.kind === 'receipt') return { phase: 'registration_receipt', state: value.state ?? null }
  if (value.kind === 'cancelled') return { phase: 'cancelled' }
  return undefined
}

export function scanOverviewRows(value: any): [string, string][] {
  const scan = frozenScanOverview(value), summary = value.summary ?? {}
  const finite = (n: any) => Number.isSafeInteger(n) && n >= 0
  const ranges = scan.ranges
  const scopeCount = ranges ? (() => { try { return normalizeRange(ranges).count } catch { return null } })() : null
  const pasted = scan.source_kind === 'markdown'
  const excel = scan.source_kind === 'excel' || pasted
  const address = excel ? '附件导入未执行网络扫描。' : [
    finite(scopeCount) ? `范围内 ${scopeCount} 个地址` : '范围地址总数未知',
    finite(scan.managed_skipped) ? `已跳过 ${scan.managed_skipped} 个已纳管地址` : '跳过数量未知',
    finite(scan.scan_targets) ? `计划扫描 ${scan.scan_targets} 个地址` : null,
    finite(scan.scanned) ? `本次实际扫描 ${scan.scanned} 个地址` : '实际扫描数量未知',
  ].filter(Boolean).join('，') + '。'
  const state = value.scan_state ?? scan.state
  const activeStatus = scan.phase === 'queued' ? '已排队' : scan.phase === 'running' ? '扫描中' : '已受理，等待进度'
  const status = excel ? '未执行网络扫描' : ({ completed: '已完成', pending: activeStatus, accepted: activeStatus, failed: '扫描失败', unknown: '状态待核实', not_submitted: '未启动' } as Value)[state] ?? '状态待核实'
  const candidate = scan.candidates ?? summary.candidates
  const found = [finite(candidate) ? (excel ? `从附件读取 ${candidate} 条资产候选` : `本次发现 ${candidate} 台设备`) : excel ? '附件候选数量未知' : '发现设备数量未知', !excel && (finite(scan.unreachable) ? `${scan.unreachable} 个地址未响应` : '未响应数量未知')].filter(Boolean).join('，') + (state === 'completed' || excel ? '。' : '；结果尚未完整。')
  const result = value.kind === 'receipt' ? receiptSummary(value) : value.kind === 'cancelled' || value.cancelled ? '已取消本次纳管，未提交本批次。'
    : value.kind === 'preview' && previewOutcome(value) ? previewOutcome(value)
    : value.submission === 'prepared_not_started' ? '已收到准备回执，扫描启动请求未发送。'
      : state === 'not_submitted' ? '未提交发现任务，未登记资产。' : noPreviewCandidates(value) ? '未登记资产。' : '尚未新增资产，核对清单并确认后才提交。'
  const reviewed = summary.scope_inventory
  const scopeNote = !reviewed ? '' : reviewed.checked_at
    ? `在原范围的当前 SOC 台账另核实 ${reviewed.matched} 个已登记地址。原发现回执仅记录跳过数量，无法逐条比对。`
    : `原发现跳过 ${reviewed.skipped} 个已纳管地址，台账读取失败，跳过地址明细未能核实。`
  const candidateScope = finite(summary.already_managed) ? `${reviewed ? '清单中' : '候选中'}已纳管 ${summary.already_managed} 台，确认待纳管 ${summary.pending} 台，冲突 ${summary.conflicts} 台，待核实 ${finite(summary.baseline_unknown) ? summary.baseline_unknown : '未知'} 台${reviewed ? '。' : '；不含范围跳过。'}` : ''
  return [
    ['扫描范围', ranges ? cell(ranges) : pasted ? '本轮粘贴的资产表' : excel ? '本会话上传的资产表' : '尚未取得范围信息'],
    ['扫描状态', `${status}${finite(scan.done) ? `，已完成 ${scan.done} 个地址` : ''}`],
    ['地址概况', address],
    ['发现结果', excel && summary.workbook_scope ? workbookScopeText(summary.workbook_scope) : found],
    ['纳管概要', candidateScope + scopeNote + result],
  ]
}

export function scanOverviewMarkdown(value: any) {
  return ['## 1 资产扫描概况', '', ...scanOverviewRows(value).map(([label, detail]) => `- ${label}：${detail}`)].join('\n')
}

function receiptSummary(value: any) {
  if (!Array.isArray(value.results)) return '原回执状态待核实，不重新提交。'
  const rows = value.results
  const success = rows.filter((row: any) => row.status === 'registered').length
  const failed = rows.filter((row: any) => row.status === 'failed').length
  const unknown = rows.filter((row: any) => ['unknown', 'pending', 'blocked_unknown'].includes(row.status)).length
  const newly = rows.filter((row: any) => row.status === 'registered' && row.registration_effect === 'newly_created').length
  const observedOnly = rows.filter((row: any) => row.status === 'registered' && row.registration_effect === 'newly_observed').length
  const reused = rows.filter((row: any) => row.status === 'previously_registered' || row.status === 'registered' && row.registration_effect === 'reused').length
  const notSubmitted = new Set<unknown>([...(Array.isArray(value.unsubmitted) ? value.unsubmitted : []), ...rows.filter((row: any) => row.status === 'not_submitted').map((row: any) => row.ip)]).size
  const verified = rows.filter((row: any) => row.status === 'registered' && row.readback?.verified === true).length
  return `登记成功 ${success} 台，失败 ${failed} 台，写入待核实 ${unknown} 台。${reused || notSubmitted ? `复用或沿用原回执 ${reused} 台，未提交 ${notSubmitted} 台。` : ''}${success ? `已核验本次新增 ${newly} 台${observedOnly ? `，另有 ${observedOnly} 台在提交前后新出现、未能确认由本次创建` : ''}；登记成功中 ${verified} 台读回一致，${success - verified} 台尚未通过读回核验。` : ''}`
}
/** 文本和原生卡片共用结论。成功比对当前候选不能证明独立发现的覆盖范围。 */
function previewOutcome(value: any) {
  const summary = value.summary
  if (value.blocked) return `本批暂不可提交：${value.block_reason || '候选仍需核对'}。待核实不等于确认待纳管；尚不能判定没有遗漏。`
  if (summary?.pending !== 0) return null
  return summary.candidates > 0 && summary.candidates === summary.already_managed
    ? '本次已核对的候选均已登记，不需新增这些设备；不代表全网没有遗漏。'
    : '本次没有确认待纳管项，不代表没有遗漏。'
}

function receiptHandoffAssets(value: any) {
  if (!Array.isArray(value.results)) return []
  return value.results.filter((row: any) => row.status === 'registered' && row.readback?.verified === true
    && validAssetId(row.assetId) && canonicalIpv4(row.ip)).map((row: any) => ({
    assetId: String(row.assetId), ip: row.ip, observed_at: row.readback.observed_at ?? null,
    registration_effect: row.registration_effect ?? 'unknown',
  }))
}
function displayMarkdown(value: any) {
  if (value.kind === 'discovery-result' && value.checked_at) {
    const scan = value.scan_overview
    const status = ({ completed: '扫描已完成', pending: '扫描中', failed: '扫描失败', unknown: '状态待核实' } as Value)[value.state] ?? '状态待核实'
    const count = (number: any) => Number.isSafeInteger(number) && number >= 0 ? number : '未知'
    return [
      `原任务 **${cell(value.taskId)}** · ${status}`,
      `范围 ${cell(scan.ranges)} · 查询时间 ${value.checked_at}`,
      `目标地址 ${count(scan.scan_targets)} · 已处理 ${count(scan.done)} · 实际扫描 ${count(scan.scanned)} · 已纳管跳过 ${count(scan.managed_skipped)} · 已响应 ${count(scan.responded)} · 未响应 ${count(scan.unreachable)} · 可进入预览 ${count(value.ready_count)}`,
      value.user_message,
      value.state === 'pending' ? '可回复“继续查询”查看原任务进度。' : null,
      value.state === 'completed' && value.ready_count === null ? '候选证据尚未核实完整。' : null,
      value.ready_count === 0 ? '本次回执无可纳管候选，不代表没有遗漏。' : null,
      value.ready_for_preview ? '可回复“查看待纳管清单”进入预览。' : null,
      '本轮查询未登记资产。',
    ].filter(Boolean).map(displayBusinessTime).join('\n\n')
  }
  const empty = noPreviewCandidates(value)
  const previewStop = value.kind === 'preview' ? previewOutcome(value) : null
  const terminal = value.kind === 'receipt' || value.kind === 'cancelled' || value.cancelled || ['failed', 'not_submitted'].includes(value.state) || empty || Boolean(previewStop)
  const result = value.kind === 'receipt' ? receiptSummary(value) : value.kind === 'cancelled' || value.cancelled ? '已取消本次纳管，未提交本批次。'
    : value.state === 'failed' ? '本次扫描失败，未进行资产登记；保留原任务供核对。' : previewStop ?? value.user_message ?? (empty ? '本次回执无可纳管候选，不代表没有遗漏。' : '')
  return displayBusinessTime(`${scanOverviewMarkdown(value)}\n\n## 2 ${terminal ? '纳管结果' : '待纳管清单'}${result ? `\n\n${result}` : ''}`)
}

const bareContinuation = (value: any) => /^(?:继续|继续查询)[。！!]?$/u.test((typeof value === 'string' ? value : text(value)).trim())
const selectedTaskId = (value: any) =>
  /^(?:查询(?:原)?任务(?:号|\s*ID)?\s*[：:]?\s*)?([1-9][0-9]*)[。！!]?$/iu.exec(text(value).trim())?.[1]
const readOnlyContinuation = (value: any) => bareContinuation(value) || selectedTaskId(value) !== undefined

function previousDiscovery(agent: any, message: any) {
  const events: any[] = agent.session.snapshotEvents()
  const current = events.findIndex(event => event.type === 'user/message' && event.data.id === message.id)
  // 原生 pre-step 的 messages 可先于当前 user/message 持久化。
  const preceding = current < 0 ? events : events.slice(0, current)
  const fromEnd = [...preceding].reverse().findIndex(event => event.type === 'user/message' && event.data.source?.kind === 'user' && !readOnlyContinuation(event.data))
  const previous = fromEnd < 0 ? -1 : preceding.length - fromEnd - 1
  if (previous < 0) return undefined
  const last = history(preceding).filter(({ value, index }) => index > previous && value.session_id === agent.id && value.group_id === GROUP_ID).at(-1)
  if (!last || !['discovery', 'discovery-result'].includes(last.value.kind)
    || preceding.slice(last.index + 1).some((event: any) => event.type === 'tool/call' && event.data.name !== TOOL_NAME)) return undefined
  const candidates = new Map<string, any>()
  for (const { value, index } of discoveryRecords(preceding, agent.id)) {
    const taskId = originalTask(value)
    if (index > previous && taskId && (value.evidence_id || value.source?.evidence_id)) candidates.set(taskId, value)
  }
  if (!candidates.size) return undefined
  const requested = selectedTaskId(message)
  if (requested && !candidates.has(requested)) return '当前发现记录中没有这个完整任务号，请核对原回执后再查询。'
  const lastSelection = preceding.slice(previous + 1).reverse().find(event =>
    event.type === 'user/message' && event.data.source?.kind === 'user' && selectedTaskId(event.data))
  const taskId = requested ?? selectedTaskId(lastSelection?.data)
  const value = taskId ? candidates.get(taskId) : candidates.size === 1 ? candidates.values().next().value : undefined
  if (value) return { source: { kind: 'discovery', evidence_id: value.evidence_id ?? value.source.evidence_id }, action: 'query' }
  if (candidates.size === 1) return '请核对本次发现的完整任务号后再查询。'
  return ['本会话有多个发现任务，请指定要查询的完整任务号。', ...[...candidates].map(([taskId, value]) =>
    `- \`${taskId}\` · ${cell(value.ranges ?? value.authorized_ranges ?? value.scan_overview?.ranges)}`)].join('\n')
}

function discoveryStep(agent: any, turn: number, step: number, signal: AbortSignal) {
  if (step < 2) return undefined
  const { events, current, sessionId } = mainIdentity({ agent, signal })
  const previous = events.slice(events.indexOf(current) + 1).filter(event => event.data?.turn === turn && event.data.step === step - 1)
  if (previous.filter(event => event.type === 'tool/call').length !== 1 || previous.filter(event => event.type === 'tool/result').length !== 1) return undefined
  const [record] = discoveryRecords(previous, sessionId)
  const value = record?.value
  if (value?.kind === 'discovery' && !value.native_phase && value.state === 'accepted' && value.next_action === 'query' && originalTask(value) && value.evidence_id) {
    return { action: 'query', source: { kind: 'discovery', evidence_id: value.evidence_id } }
  }
  if (value?.kind === 'discovery-result' && value.checked_at
    && (value.ready_for_preview !== true || readOnlyContinuation(current.data))) return value.display_markdown
  return undefined
}

function previewClosure(value: any) {
  const { candidates, already_managed: managed, pending, conflicts } = value.summary ?? {}
  const count = (number: any) => Number.isSafeInteger(number) && number >= 0
  if (![candidates, managed, pending, conflicts].every(count) || value.blocked || conflicts !== 0
    || managed + pending !== candidates) return '清单核对存在未解决的冲突或缺项，请核对原清单；尚未新增资产。'
  if (value.summary.baseline_unknown > 0) {
    return '已读取这份清单，部分设备的 SOC 台账暂未核实。本次没有新增资产，请核对后再提交。'
  }
  const scope = value.summary.scope_inventory
  if (scope && (!scope.checked_at || scope.matched < scope.skipped)) {
    return `本次核实已纳管 ${managed} 台，待纳管 ${pending} 台。部分跳过地址的台账明细未能核实，尚未新增资产。`
  }
  return `已核对这份清单，已纳管 ${managed} 台，待纳管 ${pending} 台。${pending ? '尚未新增资产。' : '无需新增。'}`
}

/** 只接续本轮独立成功的预览；缺交互通道时由程序原样展示冻结正文。 */
function previewPresentationReply(agent: any, turn: number, step: number, signal: AbortSignal) {
  if (step < 2) return undefined
  try {
    const { events, current, sessionId, messageId } = mainIdentity({ agent, signal })
    const start = [...events].reverse().find(event => event.type === 'turn/start')
    if (start?.data.turn !== turn) return undefined
    const previous = events.slice(events.indexOf(current) + 1).filter(event => event.data?.turn === turn && event.data.step === step - 1)
    const calls = previous.filter(event => event.type === 'tool/call')
    const results = previous.filter(event => event.type === 'tool/result')
    const [call] = calls, [result] = results
    if (calls.length !== 1 || results.length !== 1 || call.data.name !== TOOL_NAME
      || previous.indexOf(result) <= previous.indexOf(call)) return undefined
    const message = result.data.message, meta = message?.meta ?? result.data.meta
    const callId = call.data.callId
    if (typeof callId !== 'string' || !callId || message?.role !== 'tool' || message.toolCallId !== callId || message.source?.callId !== callId) return undefined
    const [record] = history([call, result])
    const value = record?.value
    if (value?.kind !== 'preview' || value.session_id !== sessionId || value.group_id !== GROUP_ID
      || value.preview_user_message_id !== messageId || previewHash(sessionId, value) !== value.preview_digest) return undefined
    if (value.presentation?.schema === 'asset-preview/v1' && value.presentation.status === 'markdown_fallback'
      && value.presentation.native_card === false && value.presentation.ui_id === callId
      && ['tool_missing', 'interaction_unsupported'].includes(value.presentation.reason)
      && typeof value.markdown === 'string' && value.markdown) return `${markdownPreviewNotice}\n\n${value.markdown}`
    if (value.presentation?.native_card !== true || meta?.status !== 'presented' || meta.ui_id !== callId
      || meta.presentation?.schema !== 'asset-preview/v1' || typeof meta.html !== 'string'
      || !htmlMatchesPreview(htmlPreviewData(meta.html), value)) return undefined
    return value.inventory_evidence && value.user_message ? value.user_message : ''
  } catch {
    // 缺少完整预览证据时交回现有回复路径。
    return undefined
  }
}

function matchExplicitAssetDiscovery(normalized: string) {
  const list = String.raw`${RANGE_TOKEN}(?:\s*[,，、]\s*${RANGE_TOKEN})*`
  // 仅覆盖明确的资产动作，普通IP提及、咨询和复合任务交回原路由。
  return new RegExp(String.raw`^(?:请\s*)?(?:帮我\s*)?(?:对\s*)?(?<ranges>${list})\s*(?:进行|执行|做)?\s*(?:一次)?(?:资产(?:发现|扫描)(?:(?:和|并|后)纳管)?|资产纳管|(?:发现|扫描)(?:和|并)纳管)(?:[，,]\s*排除\s*(?<excluded>${list}))?[。！!]*$`, 'u').exec(normalized)
    ?? new RegExp(String.raw`^(?:请\s*)?(?:帮我\s*)?(?:资产发现|资产扫描|(?:发现|扫描)(?:和|并)纳管|纳管)\s*(?<ranges>${list})(?:\s*的(?:设备|资产))?(?:[，,]\s*排除\s*(?<excluded>${list}))?[。！!]*$`, 'u').exec(normalized)
}

const newDiscoveryPrefix = /^(?:请\s*)?(?:重新|再次|再)\s*(?=对|资产发现|资产扫描)/u

function explicitAssetDiscovery(request: string) {
  const match = matchExplicitAssetDiscovery(normalizeRangeText(request).replace(newDiscoveryPrefix, ''))
  if (!match?.groups) return undefined
  try {
    validateDiscoveryIntent(request)
    const { range, excluded } = validateDiscoveryRanges(request, match.groups.ranges, match.groups.excluded)
    return { action: 'discover', ranges: range.ranges, ...(excluded && { excluded_ranges: excluded }) }
  } catch { return undefined }
}

const continueDiscovery = /^继续(?:查询(?:原)?(?:资产)?发现(?:任务|运行)?)?$/u
const discoveryProgress = /^(?:请\s*)?(?:(?:查看|查询|看一下)(?:刚才的|原(?:来的)?)?(?:资产)?(?:扫描|发现)(?:任务|运行)?(?:的)?(?:进度|状态)|(?:刚才的)?(?:资产)?(?:扫描|发现)(?:任务)?(?:到哪了|进行到哪了))[。！？?!]*$/u

function requestedPreviewBatch(identity: any) {
  const match = /^(?:请\s*)?(?:查看|预览|打开|选择)\s*(?:清单\s*([a-f0-9]{12})\s*(?:的)?\s*)?第\s*([1-9]\d{0,3})\s*批(?:的)?(?:待纳管)?清单[。！!]*$/u.exec(identity.request)
  if (match) return { listId: match[1], index: Number(match[2]) }
  if (!/^(?:请\s*)?继续(?:看|查看|预览)下一(?:小)?批(?:待纳管清单)?[。！!]*$/u.test(identity.request)) return undefined
  const recent = history(identity.events).filter(({ value }) => value.session_id === identity.sessionId && value.group_id === GROUP_ID
    && ['batch_selection', 'preview'].includes(value.kind)).at(-1)?.value
  let batch = recent?.batch
  while (batch?.index >= batch?.count && batch.parent) {
    const ancestor = openBatchSelection(identity, batch.parent.list_id)[0]
    if (!ancestor) break
    batch = { ...batch.parent, parent: ancestor.parent }
  }
  return batch?.list_id ? { listId: batch.list_id, index: batch.index + 1 }
    : { listId: recent?.kind === 'batch_selection' ? recent.list_id : undefined, index: 1 }
}

function openBatchSelection(identity: any, listId?: string) {
  const options = new Map<string, Value>()
  for (const { value } of history(identity.events)) {
    if (value.kind === 'batch_selection' && value.session_id === identity.sessionId && value.group_id === GROUP_ID
      && (!listId || listId === value.list_id)) {
      options.set(value.list_id ?? JSON.stringify(value.source), value)
    }
  }
  return [...options.values()]
}

function previewPartitionEnds(rows: Value[], from: number, to: number) {
  const ends: number[] = []
  let start = from, bytes = 0
  for (let i = from; i < to; i++) {
    // Assets are repeated as structured rows, table cells and Markdown in the existing presentation contract.
    const rowBytes = Buffer.byteLength(JSON.stringify(rows[i])) * 4 + 64
    if (i > start && (i - start === MAX_ASSETS || bytes + rowBytes > MAX_OUTPUT - 8192)) {
      ends.push(i)
      start = i
      bytes = 0
    }
    bytes += rowBytes
  }
  ends.push(to)
  return ends
}

function partitionSelection(identity: any, source: Value, total: number, start: number, ends: number[], parent?: Value) {
  const listId = hash([identity.sessionId, source, start, ends, parent?.list_id ?? null]).slice(0, 12)
  return { kind: 'batch_selection', source, list_id: listId, count: ends.at(-1)! - start, original_count: total,
    batch_count: ends.length, start, partition_ends: ends, saved: false,
    ...(parent && { parent: { list_id: parent.list_id, index: parent.index, count: parent.count } }),
    user_message: `清单 ${listId} 保留 ${ends.at(-1)! - start} 条记录，共 ${ends.length} 批。请回复“查看清单 ${listId} 第1批待纳管清单”或“继续看下一小批”。` }
}

function retryRequest(request: string) {
  return /^(?:请\s*)?(?:只\s*)?重试\s*(?:上一批|这批|刚才那批|批次\s*([a-f0-9]{12}(?:[a-f0-9]{52})?)\s*)(?:的)?明确失败的(?:设备|资产|纳管项|记录)[。！!]*$/u.exec(request)
}

function originalReceiptForRetry(identity: any, reference?: string) {
  const records = history(identity.events).filter(({ value }) => value.session_id === identity.sessionId && value.group_id === GROUP_ID)
  const receipts = new Map<string, Value>()
  for (const { value } of records) if (value.kind === 'receipt' && /^[a-f0-9]{64}$/u.test(value.preview_digest ?? '')
    && (!reference || value.preview_digest.startsWith(reference)) && !value.replayed) receipts.set(value.preview_digest, value)
  if (reference && receipts.size !== 1) return undefined
  const digest = [...receipts.keys()].at(-1)
  const prior = records.filter(({ value }) => value.kind === 'preview' && value.preview_digest === digest).at(-1)?.value
  if (!digest || !prior?.source || !Array.isArray(prior.assets)) return undefined
  return { prior, digest, source: { ...prior.source, retry_of: digest } }
}

function progressSelection(request: string): { ranges?: string; runId?: string; taskId?: string } | undefined {
  if (discoveryProgress.test(request)) return {}
  const reference = /^(?:请\s*)?(?:查看|查询|查)\s*([^\r\n]+?)\s*的(?:那一笔|发现进度|扫描进度|发现状态|扫描状态)[。！？?!]*$/u.exec(request)?.[1]
  if (!reference) return undefined
  if (nativeRunId(reference)) return { runId: reference }
  const taskId = normalizeTaskId(reference)
  if (taskId) return { taskId }
  try { return { ranges: normalizeRange(reference).ranges } } catch { return undefined }
}

function nativeProgressRecords(identity: any, selection: NonNullable<ReturnType<typeof progressSelection>>) {
  const runs = new Map<string, Value>()
  for (const { value } of discoveryRecords(identity.events, identity.sessionId)) {
    if (nativeRunId(value.native_run_id)) runs.set(value.native_run_id, value)
  }
  return [...runs.values()].filter(value => (!selection.ranges || discoveryScopeKey(value.ranges) === discoveryScopeKey(selection.ranges))
    && (!selection.runId || value.native_run_id === selection.runId)
    && (!selection.taskId || normalizeTaskId(value.taskId) === selection.taskId))
}

function assetImportIntent(request: string) {
  return /(?:纳管|导入|预览.*资产|资产.*预览)/u.test(request)
    && !/^(?:请\s*)?(?:如何|怎么|能否|是否|哪些|取消)/u.test(request.trim())
    && !/(?:不|别|无需|禁止)(?:要)?(?:再)?(?:导入|预览)/u.test(request)
}

function skipImportRows(request: string) {
  return /(?:明确)?(?:跳过|忽略|排除)(?:这些|上述|明确的|已定位的)?(?:坏行|错误行|无效行|异常行)/u.test(request)
    && !/(?:不|别|不要|无需|禁止)(?:再)?(?:跳过|忽略|排除)/u.test(request)
}

function inventoryIntent(request: string): 'count' | 'unmanaged' | undefined {
  if (/取消|停止|撤销|(?:怎么|如何|能否|是否)(?=纳管|扫描|发现)/u.test(request)) return undefined
  if (/(?:在线|离线|掉线|可达)(?:的)?\s*(?:网络设备|设备|交换机|路由器|防火墙)|(?:网络设备|设备|交换机|路由器|防火墙).{0,10}(?:在线|离线|掉线|可达)(?:率|数|多少)/u.test(request)) return undefined
  if (/(?:哪些|还有什么|列出).{0,24}(?:还没|还未|没有|尚未|没|未)(?:有)?纳管/u.test(request)) return 'unmanaged'
  if (/\b\d{1,3}(?:\.\d{1,3}){3}\b|附件|表格|网段|(?:扫描|发现).{0,8}(?:后|并|再)/u.test(request)) return undefined
  if (!/[？?。！!；;\r\n][\s\S]/u.test(request)
    && /(?:有多少|总数|数量|多少台|几台)/u.test(request)
    && /网络设备|交换机|路由器|防火墙|(?:SOC|台账).{0,8}(?:资产|设备)/iu.test(request)) return 'count'
  return undefined
}

function inventoryScope(request: string) {
  const departments = [...new Set(Array.from(request.matchAll(/部门(?:编号|\s*ID)\s*[：:]?\s*([1-9]\d*)(?!\d)/giu), match => match[1]))]
  const layers = [...new Set(Array.from(request.matchAll(/图层(?:编号|\s*ID)\s*[：:]?\s*([1-9]\d{0,18}|未分配)(?!\d)/giu), match => match[1]))]
  if (departments.length > 1 || layers.length > 1) return { error: '本轮包含多个部门或图层，请指定要统计的一个范围。' }
  const [dept] = departments
  const [layer] = layers
  const location = (/^(?:请\s*)?([^，。？?\r\n]{1,60}?)现场\s*(?:的)?(?:有多少|有几台|网络设备|设备数量)/u.exec(request)?.[1]
    ?? /^(?:请\s*)?(?:查看|查询|统计|查)?\s*(?:现场|位置)\s*[：:]?\s*([^，。？?\r\n]{1,60}?)\s*(?:的网络设备|有多少|有几台|设备总数)/u.exec(request)?.[1])?.trim()
  if (dept && !positive(Number(dept)) || /部门(?:编号|\s*ID)/iu.test(request) && !dept || /图层(?:编号|\s*ID)/iu.test(request) && !layer
    || !location && /区域|园区|现场/u.test(request) && !dept && !layer) {
    return { error: '请提供 SOC 部门编号、图层编号，或资产位置栏中登记的确切现场名称。' }
  }
  return { filters: { ...(dept && { deptId: Number(dept) }), ...(layer && { layerId: layer === '未分配' ? 'null' : layer }) }, location }
}

function namedDiscoveryNeedsRange(request: string) {
  return /^(?:请\s*)?(?:帮我\s*)?对[^\r\n。！？?]{1,80}(?:区域|现场|园区|网区)\s*(?:执行|做|进行)?\s*(?:资产)?(?:发现|扫描|探测|纳管)[。！!]*$/u.test(request)
    && !new RegExp(RANGE_TOKEN, 'u').test(normalizeRangeText(request))
}

function priorUnmanagedReference(request: string) {
  const reference = /^(?:请\s*)?(?:(?:查询|查|核对|查看)\s*)?(?:原范围\s*)?([^\r\n]+?)\s*(?:的)?(?:那次|那一笔|上次)(?:发现|扫描)?[，,、\s]*(?:还有|还|仍|有)?(?:哪些|什么)/u.exec(request)?.[1]?.trim()
  if (!reference) return undefined
  if (nativeRunId(String(reference))) return { runId: reference }
  const taskId = normalizeTaskId(reference)
  if (taskId) return { taskId }
  try { return { ranges: normalizeRange(reference.replace(/\s*(?:范围|网段)$/u, '')).ranges } } catch { return {} }
}

function reviewCompletedDiscovery(report: any) {
  if (report?.state !== 'completed' || report.evidence_complete !== true) return undefined
  if (report.ready_for_preview && report.evidence_id) return { args: { action: 'preview', source: { kind: 'discovery', evidence_id: report.evidence_id } } }
  if (report.native_no_candidates === true) return { text: '原发现范围 ' + cell(report.ranges) + ' 内没有可核实的待纳管候选。' }
  return undefined
}

function scopedInventoryFollowUp(identity: any) {
  const selection = priorUnmanagedReference(identity.request)
  if (selection) {
    if (!Object.keys(selection).length) return { text: '请指定原发现的完整 IP 范围、任务号或运行标识。' }
    const sources = nativeProgressRecords(identity, selection)
    if (sources.length > 1) return { text: '该范围有多笔发现，请指定原任务号或运行标识。' }
    return reviewCompletedDiscovery(sources[0]) ?? { text: sources.length
      ? '找到原发现记录，候选证据尚未核实完整。请先查询该笔发现的状态。'
      : '本会话没有找到与该标识或范围相符的原发现。请核对范围或任务号。' }
  }
  const records = history(identity.events).filter(({ value }) => value.session_id === identity.sessionId && value.group_id === GROUP_ID)
  const previousUser = identity.events.filter((event: any) => event.type === 'user/message'
    && event.data?.source?.kind === 'user' && event.data?.id !== identity.messageId).at(-1)?.data
  if (/(?:这|该|本|刚才|上次)(?:一)?份?(?:附件|表格|清单)|(?:这|该|本)(?:一)?批(?:次)?/u.test(identity.request)) {
    const previews = new Map<string, Value>()
    for (const { value } of records) {
      if (['cancelled', 'receipt'].includes(value.kind) && value.preview_digest) {
        previews.delete(value.preview_digest)
        continue
      }
      if (value.kind !== 'preview' || !['excel', 'manual', 'discovery'].includes(value.source?.kind)
        || value.preview_digest !== previewHash(identity.sessionId, value)) continue
      for (const [digest, prior] of previews) {
        if (digest === value.preview_digest || prior.source?.attachment_id && prior.source.attachment_id === value.source.attachment_id
          && prior.source.batch_index === value.source.batch_index) previews.delete(digest)
      }
      previews.set(value.preview_digest, value)
    }
    const recent = [...previews.values()].filter(value => value.preview_user_message_id === previousUser?.id)
    const options = recent.length ? recent : [...previews.values()]
    if (options.length !== 1) return { text: options.length
      ? '当前有多份可核对的清单。请指定刚才的附件或发现批次。'
      : '当前会话没有找到这份清单的有效核对结果，请指明原附件或发现批次。' }
    const preview = options[0]
    const summary = previewClosure(preview)
    if (preview.blocked || preview.summary?.conflicts !== 0 || !Array.isArray(preview.assets) || !preview.assets.length) return { text: summary }
    const ips = preview.assets.map((asset: Value) => asset.ip).filter((ip: unknown) => typeof ip === 'string' && isIP(ip) === 4)
    if (ips.length !== preview.summary?.pending) return { text: summary + '完整地址以原清单为准。' }
    return { text: summary + '\n\n本批待纳管设备 ' + ips.join('、') + '。' }
  }
  const priorInventory = records.filter(({ value }) => value.kind === 'inventory' && value.complete === true
    && value.inventory_user_message_id === previousUser?.id).at(-1)?.value
  if (priorInventory) return { text: inventorySummary(priorInventory)
    + '目前有台账结果。请提供要核对的 IP、起止范围或网段，才能确认范围内还有哪些设备待纳管。' }
  const report = records.filter(({ value }) => ['discovery', 'discovery-result'].includes(value.kind)
    && value.state === 'completed' && value.evidence_complete === true && value.native_user_message_id === previousUser?.id).at(-1)?.value
  return reviewCompletedDiscovery(report) ?? { args: { action: 'inventory' } }
}

function inventorySummary(value: any) {
  if (value.inventory_view && typeof value.display_markdown === 'string') return value.display_markdown
  if (!value.complete) return 'SOC台账未完整核对，设备总数暂无法确认。' + (value.message ?? '')
  const counts = value.type_counts ?? {}
  const scope = value.scope?.location ? `位置登记为「${cell(value.scope.location)}」的` : value.scope?.filters
    ? [value.scope.filters.deptId && `部门 ${value.scope.filters.deptId}（含下级）`,
      value.scope.filters.layerId && `图层 ${value.scope.filters.layerId === 'null' ? '未分配' : value.scope.filters.layerId}`].filter(Boolean).join('、') + '的' : ''
  const locationGap = value.location_unassigned > 0 ? `另有 ${value.location_unassigned} 条资产位置未登记，所属现场待核实。` : ''
  return scope + 'SOC台账共 ' + value.inventory_total + ' 条。按已知类型核对，交换机 ' + (counts.switch ?? 0)
    + ' 台、路由器 ' + (counts.router ?? 0) + ' 台、防火墙 ' + (counts.firewall ?? 0)
    + ' 台，三类共 ' + value.network_total + ' 台。' + locationGap
}

function explicitAssetImport(user: any, request: string) {
  if (Object.hasOwn(user.source, 'dshUiReceipt')) return undefined
  const table = assetMarkdownTableIndex(request)
  const directive = table < 0 ? request : request.split(/\r?\n/u).slice(0, table).join('\n')
  if (!assetImportIntent(directive)) return undefined
  let files
  try { files = [...collectAssetFileAttachments([{ type: 'user/message', data: user }]).values()] }
  catch (error: any) { return { text: safeDiagnostic(error.message) } }
  const scanDirective = directive.replace(/(?:不|别|无需|禁止)(?:要)?(?:再)?(?:扫描|探测|发现)/gu, '')
  if ((table >= 0 || files.length) && /(?:扫描|探测)/u.test(scanDirective)) {
    return { text: '这条消息同时提到清单和扫描，请指定本轮要预览清单还是执行明确范围的发现。' }
  }
  if (table >= 0) {
    if (files.length) return { text: '收到附件和粘贴的表格，请明确本次要预览的来源。' }
    return { args: { action: 'read_markdown' } }
  }
  const named = files.filter(item => request.includes(item.name))
  if (files.length === 2 && /(?:两|二|2)份/u.test(request) || files.length > 1 && /合并|一起|(?:全部|所有)附件/u.test(request)) {
    const chosen = named.length > 1 ? named : files
    if (named.length === 1) return { text: '请明确要合并的各个文件。' }
    return { args: { action: 'read_files', attachment_ids: chosen.map(item => item.attachmentId).sort() } }
  }
  if (named.length > 1) return { args: { action: 'read_files', attachment_ids: named.map(item => item.attachmentId).sort() } }
  const selected = named.length === 1 ? named[0] : files.length === 1 ? files[0] : undefined
  if (selected) return { args: { action: 'read_files', attachment_ids: [selected.attachmentId] } }
  if (files.length > 1) return { text: '收到多份附件，请指定本次要预览的文件。' }
  return undefined
}

function compoundAssetRequest(user: any, request: string) {
  if (!user?.source || Object.hasOwn(user.source, 'dshUiReceipt')) return undefined
  const clauses = request.split(/(?:[，,；;]|\r?\n)\s*(?:同时|另外|并且)\s*/u)
  if (clauses.length !== 2) return undefined
  for (const [importText, discoveryText] of [clauses, [...clauses].reverse()]) {
    const discovery = explicitAssetDiscovery(discoveryText.trim())
    if (!discovery || /发现|扫描|探测/u.test(importText)) continue
    const importing = explicitAssetImport(user, importText.trim())
    if (importing?.args?.action !== 'read_files') continue
    return { importText, discoveryText, discovery, importing: importing.args }
  }
  return undefined
}

function compoundSourceView(identity: any) {
  const match = /^(?:请\s*)?(?:查看|预览|打开)\s*(?:本次|刚才的)\s*(附件|发现)(?:的)?(?:待纳管)?清单[。！!]*$/u.exec(identity.request)
  if (!match) return undefined
  const record = history(identity.events).filter(({ value }) => value.kind === 'compound_review'
    && value.session_id === identity.sessionId && value.group_id === GROUP_ID).at(-1)?.value
  if (!record) return { text: '本会话没有可核实的附件和发现对照记录。' }
  if (match[1] === '附件') return record.attachment?.source ? { args: { action: 'preview', source: record.attachment.source } }
    : { text: '这次附件尚未形成可核实的清单。' }
  const run = record.discovery?.run_id && nativeProgressRecords(identity, { runId: record.discovery.run_id })[0]
  return reviewCompletedDiscovery(run) ?? (record.discovery?.source ? { args: { action: 'preview', source: record.discovery.source } }
    : { text: '这次发现尚无可预览的清单。可以查看原范围的扫描进度。' })
}

const continuedComparison = (request: string) =>
  /^(?:请\s*)?继续(?:对账|核对附件和发现结果)(?:\s*(?:编号\s*)?([a-f0-9]{12}(?:[a-f0-9]{52})?))?[。！!]*$/u.exec(request)

function compoundReviewOrigin(identity: any, records: { value: Value }[]) {
  const current = compoundAssetRequest(identity.current.data, identity.request)
  if (current) return { messageId: identity.messageId, combined: current }
  const continuation = continuedComparison(identity.request)
  if (!continuation) return undefined
  const reference = continuation[1]
  const original = new Map<string, Value>()
  for (const { value } of records) if (value.kind === 'compound_review' && typeof value.comparison_status?.id === 'string'
    && (!reference || value.comparison_status.id.startsWith(reference))) original.set(value.comparison_status.id, value)
  if (reference && original.size !== 1) return undefined
  const previous = [...original.values()].at(-1)
  const ready = new Set(records.filter(({ value }) => value.kind === 'workbook' && value.complete === true).map(({ value }) => value.import_user_message_id))
  const interrupted = records.filter(({ value }) => value.evidence_complete === true && typeof value.compound_user_message_id === 'string'
    && ready.has(value.compound_user_message_id)).at(-1)?.value.compound_user_message_id
  const messageId = reference ? previous?.compound_user_message_id : interrupted ?? previous?.compound_user_message_id
  const published = reference ? previous : [...original.values()].filter(value => value.compound_user_message_id === messageId).at(-1)
  const user = identity.events.find((event: any) => event.type === 'user/message' && event.data?.id === messageId
    && event.data?.source?.kind === 'user')?.data
  const combined = user && compoundAssetRequest(user, text(user).trim())
  return combined ? { messageId, combined, published } : undefined
}

function importColumnReply(request: string) {
  const text = request.trim().replace(/[。！？?!]+$/u, '')
  const numbered = /^(?:(?:请)?(?:用|选|使用)\s*)?第\s*(\d+|[一二三四五六七八九十])\s*列(?:\s*(?:作(?:为)?|设为)\s*(?:纳管\s*)?IP)?$/iu.exec(text)
  if (numbered) return { column: Number(numbered[1]) || '零一二三四五六七八九十'.indexOf(numbered[1]) }
  const label = /^(?:(?:请)?(?:用|选|使用)\s*)?[「“【"]?([^「」“”【】"]+?)[」”】"]?\s*列?\s*(?:作(?:为)?|设为)\s*(?:纳管\s*)?IP$/iu.exec(text)
  if (label) return { label: label[1].trim() }
}

function importFollowUp(identity: any) {
  const selection = importColumnReply(identity.request)
  const skip = skipImportRows(identity.request) && /预览|导入|清单/u.test(identity.request)
  if (!skip && !selection) return undefined
  const users = identity.events.filter((event: any) => event.type === 'user/message' && event.data?.source?.kind === 'user'
    && event.data?.id !== identity.messageId)
  const previousErrors = new Map<string, Value>(history(identity.events).filter(({ value }) => value.session_id === identity.sessionId
    && value.group_id === GROUP_ID && value.kind === 'error').map(({ value }) => [value.import_user_message_id, value]))
  let failed
  for (let i = users.length - 1; i >= 0; i--) {
    const user = users[i].data
    const error = previousErrors.get(user.id)
    if (error) { failed = error; break }
    if (!importColumnReply(text(user))) break
  }
  if (!failed) return undefined
  const ipColumns = [...(failed.import_ip_columns ?? [])]
  if (selection) {
    if (!Array.isArray(failed.ip_header_choices) || !failed.ip_header_choices.length) return undefined
    const matches = failed.ip_header_choices.filter((choice: any) => selection.column !== undefined
      ? selection.column === choice.column : selection.label === choice.label.trim())
    if (matches.length !== 1) return { error: failed.error as string }
    ipColumns.push(matches[0])
  } else if (!Array.isArray(failed.row_errors) || !failed.row_errors.length) {
    return undefined
  }
  const ids = failed.selected_import_attachment_ids ?? failed.attachments?.map((item: any) => item.attachment_id)
    ?? (failed.original_attachment_id ? [failed.original_attachment_id] : [])
  if (ids.length) return { action: 'read_files' as const, attachment_ids: [...new Set(ids as string[])].sort(), ipColumns, skip }
  const original = users.findLast((event: any) => event.data.id === (failed.import_original_message_id ?? failed.import_user_message_id))?.data
  if (failed.original_format === 'markdown' && original && assetMarkdownTableIndex(text(original)) >= 0) {
    return { action: 'read_markdown' as const, markdown: text(original), messageId: original.id, ipColumns, skip }
  }
  return undefined
}

function originalNativeDiscovery(identity: any) {
  const selection = progressSelection(identity.request)
  if (selection) {
    const runs = nativeProgressRecords(identity, selection)
    return runs.length === 1 ? runs[0] : undefined
  }
  const item = history(identity.events).filter(record => record.value.session_id === identity.sessionId
    && record.value.group_id === GROUP_ID && ['discovery', 'discovery-result'].includes(record.value.kind)).at(-1)
  const run = item?.value
  if (!item || !nativeRunId(run?.native_run_id) || !['accepted', 'pending', 'unknown'].includes(run.state)) return undefined
  if (identity.events.slice(item.index + 1).some((event: any) => event.type === 'user/message'
    && event.data?.source?.kind === 'user' && event.data.id !== identity.messageId)) return undefined
  if (run.native_phase === 'start' && run.native_user_message_id === identity.messageId || run.compound_user_message_id === identity.messageId
    || (continueDiscovery.test(identity.request) || bareContinuation(identity.request))) return run
  return undefined
}

const networkCountQuestion = /^(?:请问\s*)?(?:现在\s*)?(?:网络中|网内)(?:现在)?有多少(?:台)?网络设备[？?。]?$/u
const registryCountQuestion = /^(?:请问\s*)?(?:现在\s*)?SOC\s*台账(?:中|里)?有多少(?:项|个)?资产[？?。]?$/iu
const unscopedOmission = /^(?:有)?哪些(?:资产|设备)还没(?:有)?纳管(?:[，,]\s*(?:请)?(?:进行|执行)?(?:扫描|发现)(?:和|并)纳管)?[？?。]?$/u

function inventoryReply(user: any, identity: any, signal: AbortSignal): ProgramReply | undefined {
  if (typedBatchAction(user, networkCountQuestion)) return { signal, args: { action: 'inventory', inventory_view: 'network_devices' } }
  if (typedBatchAction(user, registryCountQuestion)) return { signal, args: { action: 'inventory', inventory_view: 'registry' } }
  if (!typedBatchAction(user, unscopedOmission)) return undefined
  const records = history(identity.events).filter(({ value, index }) => value.session_id === identity.sessionId
    && value.group_id === GROUP_ID && index < identity.events.indexOf(identity.current))
  const inventory = records.filter(({ value }) => value.kind === 'inventory').at(-1)?.value
  // 这里只接续快捷盘点；明示范围或其他候选证据交回原有选源、续查和对账路径。
  if (!inventory?.inventory_view || records.some(({ value }) => ['discovery', 'discovery-result', 'preview'].includes(value.kind)
    || value.kind === 'workbook' && value.complete === true)) return undefined
  const count = Number.isSafeInteger(inventory.registered_total) && inventory.registered_total >= 0 ? inventory.registered_total : null
  const baseline = count === null ? '前次未核实 SOC 台账总数。' : `前次 SOC 台账核实登记 ${count} 项，在册项不用重复登记。`
  const subtype = count !== null && inventory.inventory_view === 'network_devices' && Number.isSafeInteger(inventory.verified_subtotal)
    && inventory.verified_subtotal >= 0 && inventory.verified_subtotal <= count ? `已核实的网络设备分类小计 ${inventory.verified_subtotal} 台。` : ''
  const ask = /(?:扫描|发现)(?:和|并)纳管/u.test(identity.request) ? '\n\n如需继续发现，请提供获准核查的 IP 或网段。' : ''
  return { signal, text: `${baseline}${subtype}仅凭台账无法确定哪些资产漏纳管。本轮没有扫描或新增资产。${ask}` }
}

type ProgramReply = { signal: AbortSignal, text?: string, args?: Value, toolName?: string, discoveryTool?: string, userId?: string, agent?: any }

function eventInventoryReply(events: any[], signal: AbortSignal, resolveTool: (group: string, operation: string) => string | undefined): ProgramReply | undefined {
  const plan = threatInventoryPlan(events, resolveTool)
  if (!plan) return undefined
  if (plan.step !== 'stopped') return { signal, args: plan.args, ...(plan.step !== 'handoff' && { toolName: plan.tool }) }
  if (plan.reason === 'handoff_attempted') return undefined
  if (plan.reason === 'verified_inventory_match') return { signal, text: plan.asset_ids.length === 1
    ? `事件目标 ${plan.ip} 已在台账登记，资产编号 ${plan.asset_ids[0]}。`
    : `事件目标 ${plan.ip} 有多个登记记录，请核实对应设备。资产编号为 ${plan.asset_ids.join('、')}。` }
  const message = { incident_unverified: '这次未能从原事件核实目标和范围。请核对事件编号及设备 IP。',
    inventory_source_unavailable: '当前台账查询入口不可用，目标设备的纳管状态待核实。',
    no_verified_inventory_gap: '未取得完整且唯一的台账证据，目标设备的纳管状态待核实。' }
  return { signal, text: message[plan.reason] }
}

function programAssetReply(agent: any, turn: number, step: number, signal: AbortSignal, messages: any[], discoveryTool: string | undefined,
  resolveTool: (group: string, operation: string) => string | undefined): ProgramReply | undefined {
  try { requireAssetRootAgent({ agent, signal }) } catch { return undefined }
  if (messages.some(message => ['schedule', 'subagent-settled'].includes(message.source?.kind))) return undefined
  const userMessages = messages.filter(message => message.source?.kind === 'user')
  if (userMessages.length) {
    if (userMessages.length !== 1 || !userMessages[0].id) return undefined
    const user = userMessages[0], request = text(user).trim(), sessionId = agent.session?.id
    const identity = { events: agent.session.snapshotEvents(), sessionId, messageId: user.id, request }
    if ([networkCountQuestion, registryCountQuestion, unscopedOmission].some(pattern => typedBatchAction(user, pattern))) {
      let active
      try { active = mainIdentity({ agent, signal }) } catch { return undefined }
      if (active.messageId !== user.id) return undefined
      const inventory = inventoryReply(user, active, signal)
      if (inventory) return inventory
    }
    const compound = compoundAssetRequest(user, request)
    if (compound) return { signal, text: '先核对所选附件，再对明确给出的 IP 范围发起一次资产发现。', args: compound.importing }
    if (continuedComparison(request) && !Object.hasOwn(user.source, 'dshUiReceipt')) return { signal, args: { action: 'compound_review' } }
    const evidenceRequest = requestedInventoryEvidence(request)
    if (evidenceRequest && !Object.hasOwn(user.source, 'dshUiReceipt')) {
      const evidence = findInventoryEvidence(identity, evidenceRequest[1])
      return evidence ? { signal, args: { action: 'inventory_evidence', evidence_id: evidence.id, page: Number(evidenceRequest[2] ?? 1) } }
        : { signal, text: '本会话没有找到唯一匹配的台账证据，请核对编号。' }
    }
    const sourceView = compoundSourceView(identity)
    if (sourceView) return { signal, ...sourceView }
    const retry = retryRequest(request)
    if (retry && !Object.hasOwn(user.source, 'dshUiReceipt')) {
      const original = originalReceiptForRetry(identity, retry[1])
      return original ? { signal, args: { action: 'preview', source: original.source } }
        : { signal, text: '未找到可唯一核实的原登记回执。请核对本会话的批次编号。' }
    }
    const batch = requestedPreviewBatch(identity)
    if (batch) {
      const sources = openBatchSelection(identity, batch.listId)
      if (sources.length !== 1) return { signal, text: sources.length
        ? '本会话有多份分批清单，请在指令中加清单编号。可选编号为 ' + sources.map(value => value.list_id).filter(Boolean).join('、') + '。'
        : '未找到对应的分批清单，请核对原结果中的清单编号。' }
      const [selection] = sources
      if (batch.index > selection.batch_count) return { signal, text: `这份清单只有 ${selection.batch_count} 批，请选择有效批次。` }
      return { signal, args: { action: 'preview', source: { ...selection.source, batch_index: batch.index,
        ...(selection.list_id && { batch_list_id: selection.list_id }) } } }
    }
    const discovery = explicitAssetDiscovery(request)
    if (discovery && !Object.hasOwn(user.source, 'dshUiReceipt')) return { signal, args: discovery }
    if (namedDiscoveryNeedsRange(request)) return { signal, text: '当前目录没有该区域对应的可核实网段。请给出获准发现的 IP 范围。' }
    const importing = explicitAssetImport(user, request)
    if (importing) {
      const files = collectAssetFileAttachments([{ type: 'user/message', data: user }])
      const selected = [...files.values()].filter(file => importing.args?.attachment_ids?.includes(file.attachmentId))
      return { signal, ...importing, ...(importing.args && { text: selected.length
        ? `开始读取资产清单 ${selected.map(file => cell(file.name)).join('、')}。`
        : '开始解析本轮粘贴的资产表。' }) }
    }
    const retryImport = importFollowUp(identity)
    if (retryImport?.error) return { signal, text: retryImport.error }
    if (retryImport?.action) return { signal, args: retryImport.action === 'read_markdown' ? { action: 'read_markdown' }
      : { action: 'read_files', attachment_ids: retryImport.attachment_ids } }
    const simpleInventoryMessage = typedBatchAction(user, /^[^\r\n]+$/u)
    const inventory = simpleInventoryMessage ? inventoryIntent(request) : undefined
    if (inventory === 'count') return { signal, args: { action: 'inventory' } }
    if (inventory === 'unmanaged') {
      const explicitGapRequest = scopedInventoryFollowUp(identity)
      if (typedBatchAction(user, unscopedOmission) && explicitGapRequest.args?.action === 'inventory') {
        return { signal, text: '仅凭台账无法确定哪些资产漏纳管。本轮没有扫描或新增资产。请提供获准核查的 IP 范围，或明确指定本会话需要核对的附件或原发现记录。' }
      }
      return { signal, ...explicitGapRequest }
    }
    const journal = identity.events.some((event: any) => event.type === 'user/message' && event.data?.id === user.id)
      ? identity.events : [...identity.events, { type: 'user/message', seq: (identity.events.at(-1)?.seq ?? 0) + 1, data: user }]
    const eventInventory = eventInventoryReply(journal, signal, resolveTool)
    if (eventInventory) return eventInventory
    const gap = inventoryGapHandoff(journal, resolveTool)
    if (gap.state === 'candidate') return { signal, args: { action: 'inventory_lookup' } }
    if (gap.state === 'ambiguous') return { signal, text: '前面的证据涉及多个设备或现场。请指定要复核的 IP 和所在范围。' }
    const selection = progressSelection(request)
    if (selection) {
      const runs = nativeProgressRecords(identity, selection)
      if (runs.length === 1) return { signal, args: { action: 'query' } }
      return { signal, text: runs.length ? '本会话有多笔资产发现，请指定要查询的原范围或任务号。' : '本会话没有可核实的资产发现任务。' }
    }
    if ((continueDiscovery.test(request) || bareContinuation(request)) && originalNativeDiscovery(identity)) return { signal, args: { action: 'query' } }
    if (readOnlyContinuation(user)) {
      const original = previousDiscovery(agent, user)
      if (original !== undefined) return typeof original === 'string' ? { signal, text: original } : { signal, args: original }
    }
    const hasUiReceipt = Object.hasOwn(user.source, 'dshUiReceipt')
    const confirming = hasUiReceipt ? confirmation.test(request) : typedBatchAction(user, confirmation)
    const cancelling = hasUiReceipt ? cancellation.test(request) : typedBatchAction(user, cancellation)
    if (!confirming && !cancelling) return undefined
    const { record, ambiguous } = selectedPreview(identity, confirming ? 'asset-table:confirm' : 'asset-table:cancel', user)
    if (ambiguous) return { signal, text: ambiguousPreviewMessage }
    if (!record) return hasUiReceipt ? { signal, text: `${confirming ? '确认' : '取消'}回执与当前清单不匹配，请核对最新清单后再操作。` } : undefined
    const digest = record.value.preview_digest
    if (confirming) return { signal, args: { action: 'commit', preview_digest: digest } }
    return { signal, args: { action: 'cancel', preview_digest: digest } }
  }
  const preview = previewPresentationReply(agent, turn, step, signal)
  if (preview !== undefined) return { signal, text: preview }
  let identity
  try { identity = mainIdentity({ agent, signal }) } catch { return undefined }
  const legacy = discoveryStep(agent, turn, step, signal)
  if (legacy !== undefined) return typeof legacy === 'string' ? { signal, text: legacy } : { signal, args: legacy }
  const previous = identity.events.filter(event => event.data?.turn === turn && event.data.step === step - 1)
  const calls = previous.filter(event => event.type === 'tool/call'), results = previous.filter(event => event.type === 'tool/result')
  const [call] = calls, [result] = results
  if (calls.length !== 1 || results.length !== 1) return undefined
  const eventInventory = eventInventoryReply(identity.events, signal, resolveTool)
  if (eventInventory) return eventInventory
  const direct = isDirectDiscoveryCall(call.data) || typeof discoveryTool === 'string' && discoveryTool === call.data.name
  if (call.data.name !== TOOL_NAME && !direct) return undefined
  const record = history(previous).at(-1)?.value
  const programmed = isDirectDiscoveryCall(call.data) || typeof call.data.callId === 'string' && call.data.callId.startsWith('asset-program-')
  const compound = compoundAssetRequest(identity.current.data, identity.request)
  if (compound && programmed) {
    let operation
    try { operation = JSON.parse(call.data.arguments).action } catch { /* An invalid call has no action. */ }
    if (operation === 'read_files') return { signal, text: record?.kind === 'workbook'
      ? `附件已解析。开始提交范围 ${compound.discovery.ranges} 的发现请求。`
      : '附件解析未取得完整结果。继续提交已明确请求的发现范围。', args: compound.discovery }
    if (operation === 'discover' || direct) {
      if (record && originalNativeDiscovery(identity)) return { signal, text: record.user_message, args: { action: 'query' } }
      return { signal, args: { action: 'compound_review' } }
    }
    if (operation === 'query') return { signal, args: { action: 'compound_review' } }
  }
  if (!record) {
    let discoveryAction = direct
    try { discoveryAction ||= JSON.parse(call.data.arguments).action === 'discover' } catch { /* 保留普通错误。 */ }
    if ((programmed || discoveryAction) && result.data.message?.source?.callId === call.data.callId) {
      const raw = text(result.data.message)
      let stop = safeDiagnostic(raw)
      try { if (discoveryAction) stop = safeDiagnostic(JSON.parse(raw).user_message ?? raw) } catch { /* 保留工具原错误。 */ }
      return { signal, text: `纳管操作未取得可用回执。${stop}` }
    }
    return undefined
  }
  if (record.session_id !== identity.sessionId || record.group_id !== GROUP_ID) return undefined
  if (programmed && record.kind === 'inventory' && record.inventory_user_message_id === identity.messageId) {
    return { signal, text: inventorySummary(record) + (inventoryIntent(identity.request) === 'unmanaged'
      ? '请提供要核对的 IP、起止范围或网段。' : '') }
  }
  if (programmed && record.kind === 'workbook' && record.import_user_message_id === identity.messageId
    && record.complete === true && (record.import_candidate_count ?? record.import_candidates?.length) > 0) {
    return { signal, text: `已解析 ${record.import_candidate_count ?? record.import_candidates.length} 条候选，正在核对 SOC 台账。`,
      args: { action: 'preview', source: { kind: 'excel', attachment_id: record.attachment_id } } }
  }
  if (programmed && record.kind === 'error' && record.import_user_message_id === identity.messageId) {
    const rows = Array.isArray(record.row_errors) ? record.row_errors.slice(0, 10) : []
    const conflicts = Array.isArray(record.conflicts) ? record.conflicts.slice(0, 10) : []
    const location = (row: any) => `${cell(row.filename)} ${cell(row.sheet)} 第 ${cell(row.row)} 行`
    return { signal, text: [record.error, ...rows.map((row: any) => location(row) + '。' + cell(row.error)),
      ...conflicts.map((issue: any) => `${cell(issue.ip)} 涉及 ${issue.locations?.map(location).join('、') ?? '来源行待核实'}。`)].join('\n') }
  }
  if (record.native_phase === 'start' && originalNativeDiscovery(identity)) {
    return { signal, args: { action: 'query' } }
  }
  if (record.native_phase === 'query' && progressSelection(identity.request)) {
    const continued = record.state === 'completed' && record.ready_for_preview ? '原发现任务已完成，证据已核实。可查看本次待纳管清单。' : record.user_message
    return { signal, text: continued ?? record.display_markdown }
  }
  if (record.native_phase === 'query' && record.ready_for_preview && record.native_user_message_id === identity.messageId) {
    return { signal, args: { action: 'preview', source: { kind: 'discovery', evidence_id: record.evidence_id } } }
  }
  if (record.native_phase || programmed) return { signal, text: record.kind === 'preview'
    ? record.inventory_evidence ? record.user_message : '原任务证据已保存，当前清单界面未交付，未登记资产。'
    : record.display_markdown ?? record.user_message ?? '纳管操作已结束，请核对原回执。' }
  return undefined
}

export async function assertPreviewActive(sessionId: string, digest: string) {
  if (await cancelledBatch(sessionId, digest)) throw new Error('本批次已取消，旧确认失效；请重新预览')
  try { await readFile(join(STATE_ROOT, hash([GROUP_ID, sessionId]), `invalidated-${digest}.json`), 'utf8') }
  catch (error: any) { if (error.code === 'ENOENT') return; throw error }
  throw new Error('清单已编辑更新，旧摘要已失效；请核对最新预览后重新确认')
}

export function apply(ctx: any) {
  const locks = new Map<string, Promise<any>>()
  const previewReplies = new Map<string, ProgramReply>()
  const issued = new Map<string, { id: string, name: string, agent: any, userId: string, args: string }>()
  const directResults = new WeakMap<object, Value>()
  const resolveTool = (group: string, operation: string) => {
    try { return ctx.mcpSessionManager?.resolveTool?.(group, operation) } catch { return undefined }
  }
  const actualDiscoveryTool = () => {
    try {
      return ctx.mcpSessionManager?.resolveTool?.(GROUP_ID, DISCOVERY_START)
        ?? (ctx.mcpSessionManager?.currentGroup?.(GROUP_ID, 2)?.targetDigest ? `mcp__${GROUP_ID}__${DISCOVERY_START}` : undefined)
    } catch { return undefined }
  }
  const discoveryInput = (args: Value) => ({ ranges: args.ranges, ...(args.excluded_ranges && { excluded_ranges: args.excluded_ranges }) })
  const allows = (exec: any) => {
    const ticket = issued.get(exec.agent?.id)
    if (!ticket || ticket.id !== exec.callId || ticket.agent !== exec.agent || exec.parent
      || ticket.name !== exec.name || exec.name !== actualDiscoveryTool()) return false
    try { return ticket.userId === mainIdentity(exec).messageId && ticket.args === JSON.stringify(discoveryInput(exec.arguments))
      && Object.keys(exec.arguments).every(key => key === 'ranges' || key === 'excluded_ranges') } catch { return false }
  }
  ctx.provide?.('assetDiscoveryAdmission', { allows })
  ctx.on?.('agent/pre-step', async ({ agent, turn, step, signal }: any, next: any) => {
    const decision = await next()
    previewReplies.delete(agent.id)
    issued.delete(agent.id)
    if (signal.aborted || decision?.kind !== 'enter') return decision
    const reply = programAssetReply(agent, turn, step, signal, decision.messages, actualDiscoveryTool(), resolveTool)
    if (!reply) return decision
    if (reply.toolName && !ctx.tools.get?.(reply.toolName, agent)) {
      previewReplies.set(agent.id, { signal, text: '当前实例缺少核对该事件资产所需的只读入口，纳管状态待核实。' })
      return decision
    }
    if (reply.args?.action === 'discover'
      && (typeof ctx.mcpSessionManager?.resolveTool === 'function' || typeof ctx.mcpSessionManager?.currentGroup === 'function')) {
      const tool = actualDiscoveryTool()
      let user = decision.messages.find((message: any) => message.source?.kind === 'user')
      let compound
      if (!user) {
        const identity = mainIdentity({ agent, signal })
        compound = compoundAssetRequest(identity.current.data, identity.request)
        if (compound) user = identity.current.data
      }
      if (typeof tool === 'string' && tool.startsWith('mcp__') && ctx.tools.get?.(tool, agent) && user?.id) {
        reply.discoveryTool = tool
        reply.userId = user.id
        reply.agent = agent
      } else {
        previewReplies.set(agent.id, { signal, text: '当前实例未装载资产发现组合的直接入口，本次未启动扫描。',
          ...(compound && { args: { action: 'compound_review' } }) })
        return decision
      }
    }
    previewReplies.set(agent.id, reply)
    return decision
  })
  ctx.on?.('llm/stream', (request: any, next: any) => {
    const reply = previewReplies.get(request.sessionId)
    if (!reply || !ownsLoopRequest(request, reply.signal)) return next()
    previewReplies.delete(request.sessionId)
    return (async function* () {
      request.signal.throwIfAborted()
      const offset = reply.text ? 1 : 0
      if (reply.text) {
        yield { type: 'block-start', index: 0, blockType: 'text' }
        yield { type: 'text-delta', index: 0, text: reply.text }
        yield { type: 'block-end', index: 0, block: { type: 'text', text: reply.text } }
      }
      if (reply.args) {
        const direct = reply.discoveryTool
        const id = `${direct ? 'asset-discovery' : 'asset-program'}-${randomUUID()}`
        const tool = direct ?? reply.toolName ?? TOOL_NAME, args = JSON.stringify(direct ? discoveryInput(reply.args) : reply.args)
        if (direct && reply.userId) issued.set(request.sessionId, { id, name: direct, agent: reply.agent, userId: reply.userId, args })
        yield { type: 'block-start', index: offset, blockType: 'tool-call' }
        yield { type: 'tool-call-delta', index: offset, id, name: tool, argumentsDelta: args }
        yield { type: 'block-end', index: offset, block: { type: 'tool-call', id, name: tool, arguments: args } }
      }
      yield { type: 'finish', reason: { kind: reply.args ? 'tool-calls' : 'stop' } }
    })()
  })
  const clear = (id: string) => { previewReplies.delete(id); issued.delete(id) }
  ctx.on?.('session/event', (session: any, event: any) => { if (event.type === 'turn/end') clear(session.id) })
  ctx.on?.('agent/disposed', ({ agent }: any) => clear(agent.id))
  let pipeline: any
  // 原生高层工具拥有固定流程。底层SOC工具不对模型开放，内部仍沿既有MCP连接，不新增HTTP代理。
  ctx.tools.guard((exec: any) => {
    if (exec.name === actualDiscoveryTool() || exec.name.startsWith(`mcp__${GROUP_ID}__`)) {
      return allows(exec) ? undefined : '仅允许受信程序启动资产发现；底层接口不能绕过清单与真实用户确认'
    }
    if (exec.name === 'read_mcp_resource' && exec.arguments?.server === GROUP_ID) return '资产纳管资源仅供受信业务程序读取'
  })
  const { lookup, call, resource, status, readAsset, inventoryTarget, discoveryBinding, composition, discoveryArtifact } = createAssetGroupBackend(ctx)
  const resultFor = (identity: any, value: any) => {
    const { raw_adopt_result: _raw, submitted_assets: _submitted, ...projection } = value
    const result: any = { ...projection, schema_version: 'asset-onboarding/v1', session_id: identity.sessionId, group_id: GROUP_ID }
    if (value.kind === 'receipt') result.handoff_assets = receiptHandoffAssets(value)
    if (['discovery', 'discovery-result'].includes(value.kind)) {
      if (Object.hasOwn(value, 'taskId')) result.taskId = normalizeTaskId(value.taskId)
      if (Object.hasOwn(value, 'previewTaskId')) result.previewTaskId = normalizeTaskId(value.previewTaskId)
      const single = value.kind === 'discovery' && !normalizeTaskId(value.taskId)
      result.ready_for_preview = value.state === 'completed' && value.evidence_complete === true
        && (single || value.candidate_complete === true) && !value.native_no_candidates && !noDiscoveryCandidates(value)
        && (!value.checked_at || value.ready_count > 0)
      const queryOriginal = (['accepted', 'pending'].includes(value.state) || value.state === 'unknown' && nativeRunId(value.native_run_id))
        && (nativeRunId(value.native_run_id) || normalizeTaskId(value.taskId))
      result.next_action = result.ready_for_preview ? 'preview' : queryOriginal ? 'query' : 'none'
    }
    if (['discovery', 'discovery-result', 'preview', 'receipt', 'cancelled'].includes(value.kind) || value.cancelled) {
      const records = history(identity.events).filter(item => item.value.session_id === identity.sessionId && item.value.group_id === GROUP_ID)
      const preview = value.preview_digest ? records.filter(item => item.value.kind === 'preview' && item.value.preview_digest === value.preview_digest).at(-1)?.value : null
      const source = preview?.source ?? value.source
      const discovery = records.filter(item => ['discovery', 'discovery-result'].includes(item.value.kind)
        && (source?.evidence_id ? item.value.evidence_id === source.evidence_id : sameTaskId(item.value.taskId, value.taskId))).at(-1)?.value
      const origin = preview?.scan_overview ? preview : discovery ? { ...discovery, scan_overview: frozenScanOverview(discovery) } : preview ?? {}
      result.scan_overview = frozenScanOverview(result, origin)
      if (result.summary === undefined && preview?.summary !== undefined) result.summary = preview.summary
      result.display_markdown = displayMarkdown(result)
      // 详情留在原生工具结果折叠区；不向Markdown正文注入不受支持的HTML标签。
      result.display_details = { taskId: value.taskId ?? preview?.taskId ?? null, task_status: value.task_status ?? value.facts?.task?.status ?? null, results: value.results ?? null }
    }
    const progress = businessProgress(result)
    if (progress !== undefined) result.business_progress = progress
    if (jsonBytes(result) <= MAX_OUTPUT) return result
    if (value.kind === 'receipt') return { schema_version: 'asset-onboarding/v1', session_id: identity.sessionId, group_id: GROUP_ID, kind: 'receipt', preview_digest: value.preview_digest, state: value.state, saved: value.saved, handoff_assets: result.handoff_assets, business_timing_ms: result.business_timing_ms, output_limited: true, message: '原批次已保存完整回执，输出超过预算；不能据此判断未提交或重发，请核对原记录。' }
    if (nativeRunId(result.native_run_id) && result.ready_for_preview && result.raw_evidence?.evidence_id === result.evidence_id) {
      const { candidate_summary: _detail, ...retained } = result
      const compact = { ...retained, output_limited: true, evidence_storage: 'session_managed_cache' }
      if (jsonBytes(compact) <= MAX_OUTPUT) return compact
    }
    if (value.kind === 'discovery-result' && value.checked_at) {
      const { schema_version, session_id, group_id, kind, taskId, source, checked_at, attempts, authorized_ranges,
        excluded_ranges, evidence_id, scan_overview, state, ready_count, raw_evidence, diagnostic } = result
      const bounded = { schema_version, session_id, group_id, kind, taskId, source, checked_at, attempts,
        authorized_ranges, excluded_ranges, scan_overview, state, ready_count: ready_count ?? null,
        ...(raw_evidence ? { raw_evidence, evidence_id } : {}), ...(diagnostic ? { diagnostic } : {}),
        output_limited: true, evidence_complete: false, candidate_complete: false, ready_for_preview: false,
        next_action: 'none', saved: false, autoAdopt: false,
        user_message: '候选明细超过本轮输出预算，已保留原始回执。当前显示已核实的任务状态和数量。' }
      return { ...bounded, display_markdown: displayMarkdown(bounded) }
    }
    if (['discovery', 'discovery-result'].includes(value.kind)) return { schema_version: 'asset-onboarding/v1', session_id: identity.sessionId, group_id: GROUP_ID, kind: value.kind, taskId: normalizeTaskId(value.taskId), evidence_id: value.evidence_id, evidence_complete: false, ready_for_preview: false, next_action: 'none', state: value.state ?? 'received', saved: false, autoAdopt: false, message: '已收到发现回执，但完整证据超过展示预算；未新增资产，不生成部分清单或重新扫描，请缩小后续处理范围。' }
    throw Object.assign(new Error('完整清单超过输出预算，尚未生成可确认的预览。'), { code: 'ASSET_RESULT_BUDGET' })
  }
  const startDiscovery = async (args: any, exec: any, start: (input: Value, digest: string) => Promise<any>) => {
    const identity = mainIdentity(exec)
    const compound = compoundAssetRequest(identity.current.data, identity.request)
    const request = compound?.discoveryText.trim() ?? identity.request
    const started = performance.now()
    const respond = (value: any) => resultFor(identity, { ...value, ...(compound && { compound_user_message_id: identity.messageId }), business_timing_ms: {
      ...value.business_timing_ms, discovery_submission: durationMs(started),
    } })
    validateDiscoveryIntent(request)
    const { range, excluded } = validateDiscoveryRanges(request, args.ranges, args.excluded_ranges)
    const scopeKey = discoveryScopeKey(range.ranges, excluded)!
    const original = history(identity.events).filter(item => item.value.session_id === identity.sessionId
      && item.value.group_id === GROUP_ID && ['discovery', 'discovery-result'].includes(item.value.kind)
      && discoveryScopeKey(item.value.ranges, item.value.excluded_ranges) === scopeKey).at(-1)?.value
    const explicitlyNew = original && original.native_user_message_id !== identity.messageId
      && (original.submission === 'not_sent' && original.state === 'not_submitted'
        || newDiscoveryPrefix.test(request) && ['completed', 'failed'].includes(original.state))
    if (original && !explicitlyNew) return respond({ ...original, replayed: true, native_phase: 'original',
      user_message: '同一范围已有原请求，已保留原任务，没有重新启动。' })
    const state: any = { kind: 'discovery', ranges: range.ranges, excluded_ranges: excluded,
      evidence_complete: false, autoAdopt: false, saved: false, state: 'unknown',
      native_phase: 'start', native_user_message_id: identity.messageId }
    try { state.native_group_digest = await discoveryBinding(exec) }
    catch (error: any) {
      if (!discoveryBindingErrors.has(error.code)) throw error
      return respond({ ...state, state: 'not_submitted', submission: 'not_sent', phase: 'group_preflight',
        user_message: discoveryPreflightMessage(error.code), diagnostic: { code: error.code, ...error.details } })
    }
    const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
    await mkdir(directory, { recursive: true, mode: 0o700 })
    const requestKey = explicitlyNew ? [scopeKey, identity.messageId] : [scopeKey]
    const legacyKey = explicitlyNew ? [range.ranges, excluded, identity.messageId] : [range.ranges, excluded]
    const path = join(directory, `discovery-${hash(requestKey)}.json`)
    const issuedHere = await readJournal(path)
    const existing = issuedHere ?? await readJournal(join(directory, `discovery-${hash(legacyKey)}.json`))
    const safeToRetry = existing?.submission === 'not_sent' && existing.state === 'not_submitted'
      && existing.native_user_message_id !== identity.messageId
    if (existing && !safeToRetry) return respond({ ...existing, replayed: true, native_phase: 'original',
      user_message: '本会话已有原发现请求。可核对原回执，未重新创建或启动。' })
    if (issuedHere) await saveLocalJournal(path, state)
    else await writeFile(path, JSON.stringify(state), { flag: 'wx', mode: 0o600, flush: true })
    try {
      const input = { ranges: range.ranges, ...(excluded && { excluded_ranges: excluded }) }
      const run = nativeDiscoveryState(await start(input, state.native_group_digest))
      const failed = ['interrupted', 'failed'].includes(run.status)
      const scope = `范围 ${range.ranges}${excluded ? `（排除 ${excluded}）` : ''}`
      Object.assign(state, { native_run_id: run.run_id, native_run_status: run.status,
        state: failed ? 'failed' : run.status === 'unknown' ? 'unknown' : 'accepted', submission: 'accepted',
        last_verified_state: run.status, last_verified_at: new Date().toISOString(),
        user_message: `${scope}的资产发现组合${failed ? '受理后未成功执行' : '已受理'}，运行标识 ${run.run_id}。` })
    } catch (error: any) {
      state.state = error.notSent ? 'not_submitted' : 'unknown'
      state.submission = error.notSent ? 'not_sent' : 'acceptance_unknown'
      state.user_message = `资产发现启动回执不可核对，未重发。${safeDiagnostic(error.message)}`
    }
    await saveLocalJournal(path, state)
    return respond(state)
  }
  ctx.on?.('tools/execute', async (exec: any, next: any) => {
    if (!allows(exec)) return next()
    issued.delete(exec.agent.id)
    let outcome: any
    const state = await startDiscovery(exec.arguments, exec, async (_input, digest) => {
      const current = ctx.mcpSessionManager.currentGroup?.(GROUP_ID, 2)
      if (exec.name !== actualDiscoveryTool() || current?.targetDigest && current.targetDigest !== digest) {
        throw Object.assign(new Error('资产发现分组来源已变化，本次未启动'), { notSent: true })
      }
      outcome = await next()
      if (outcome.isError) throw toolFailure(outcome)
      return nativeDiscoveryValue(outcome.value ?? outcome)
    })
    directResults.set(exec, { ...state, native_start_call_id: exec.callId })
    if (outcome) return outcome
    return { isError: true, error: { message: state.user_message }, content: [{ type: 'text', text: state.user_message }] }
  })
  ctx.on?.('tools/post-execute', async (exec: any, _result: any, next: any) => {
    // 保留原生工具的Schema与调用日志，只把程序核对过的启动回执交给会话。
    const state = directResults.get(exec)
    const decision = await next()
    if (!state || decision.kind !== 'accept') return decision
    directResults.delete(exec)
    return { ...decision, content: [{ type: 'text', text: JSON.stringify(state) }] }
  })
  const perform = async (args: any, exec: any) => {
    const identity = mainIdentity(exec)
    const started = performance.now(), timings: Record<string, number> = {}
    const respond = (value: any) => resultFor(identity, { ...value, business_timing_ms: {
      ...value.business_timing_ms, ...timings, operation: durationMs(started),
    } })
    if (args.action === 'inventory' && args.inventory_view !== undefined) {
      if (!['registry', 'network_devices'].includes(args.inventory_view) || Object.keys(args).some(key => !['action', 'inventory_view'].includes(key))) throw new Error('只读盘点仅接受台账总数或已知网络设备分类')
      const observedFrom = new Date().toISOString()
      const types = [['switch', '交换机'], ['firewall', '防火墙'], ['router', '路由器']] as const
      const readCount = async (type?: string) => {
        try {
          exec.signal?.throwIfAborted()
          const page = await readAsset(ASSET_LIST, { pageNum: 1, pageSize: 1, ...(type && { assetType: type }) }, exec)
          exec.signal?.throwIfAborted()
          const total = page?.total, rows = page?.rows
          return Number.isSafeInteger(total) && total >= 0 && Array.isArray(rows) && rows.length === Math.min(total, 1)
            && (!type || rows.every((row: any) => row?.assetType === type)) ? total : null
        } catch { exec.signal?.throwIfAborted(); return null }
      }
      const total = await readCount()
      const categories = args.inventory_view === 'network_devices' && total !== null
        ? await Promise.all(types.map(async ([code, label]) => ({ code, label, count: await readCount(code) }))) : []
      const known = categories.filter(row => row.count !== null)
      const sum = known.reduce((count, row) => count + row.count!, 0)
      const compatible = Number.isSafeInteger(sum) && total !== null && sum <= total
      const complete = total !== null && (args.inventory_view === 'registry' || known.length === types.length && compatible)
      const display = [`SOC 台账已登记：${total === null ? '无法核实' : `${total} 项资产`}。`]
      if (categories.length) {
        display.push(categories.map(row => `${row.label} ${row.count === null ? '未核实' : `${row.count} 台`}`).join('、') + '。')
        if (known.length && compatible) display.push(`已核实的 ${known.length} 类小计 ${sum} 台，不是全网设备总数。`)
        else if (!compatible) display.push('分类与本次台账总数不一致，不能合计，需重新核对。')
      }
      display.push('在册不等于在线、采集正常或可管理；全网实际设备数未核实。')
      return respond({ kind: 'inventory', inventory_user_message_id: identity.messageId, evidence_scope: 'SOC台账；不覆盖独立设备发现、在线、采集或可管理状态', observed_from: observedFrom,
        observed_through: new Date().toISOString(), inventory_view: args.inventory_view, status: complete ? 'complete' : 'partial', registered_total: total,
        categories, verified_subtotal: known.length && compatible ? sum : null, scan_performed: false, registration_performed: false,
        display_markdown: display.join(' ') })
    }
    if (args.action === 'inventory_evidence') {
      const request = requestedInventoryEvidence(identity.request)
      const evidence = request && findInventoryEvidence(identity, request[1])
      const page = Number(request?.[2] ?? 1)
      if (!evidence || args.evidence_id !== evidence.id || args.page !== page
        || Object.hasOwn(identity.current.data.source, 'dshUiReceipt')) throw Error('只能按本轮指明的编号读取本会话台账证据。')
      const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
      const record = await readJournal(join(directory, `inventory-evidence-${evidence.id}.json`))
      if (record?.session_id !== identity.sessionId || record.ip !== evidence.ip || typeof record.receipt !== 'string'
        || hash(record) !== evidence.id) throw Error('台账证据已不可核验，请重新预览该设备。')
      const pages = evidencePages(record.receipt)
      if (page > pages.length) return respond({ kind: 'inventory_evidence_not_found', saved: false,
        user_message: `这份台账证据共有 ${pages.length} 段，请选择有效段号。` })
      const segment = pages[page - 1]
      const shortId = evidence.id.slice(0, 12)
      const following = page < pages.length ? `\n\n继续查看可回复“查看台账证据 ${shortId} 第${page + 1}段”。` : ''
      return respond({ kind: 'inventory_evidence', evidence_id: evidence.id, ip: evidence.ip, page, page_count: pages.length,
        segment, saved: false, user_message: `台账证据 ${shortId} · ${evidence.ip} · 第 ${page} / ${pages.length} 段\n\n`
          + segment.split('\n').map(line => `    ${line}`).join('\n') + following })
    }
    if (args.action === 'compound_review') {
      const records = history(identity.events).filter(({ value }) => value.session_id === identity.sessionId && value.group_id === GROUP_ID)
      if (Object.hasOwn(identity.current.data.source, 'dshUiReceipt')) throw Error('对账需要本轮明确提出核对或续办。')
      const origin = compoundReviewOrigin(identity, records)
      if (!origin) return respond({ kind: 'compound_review_not_found', saved: false,
        user_message: '本会话未找到可唯一核对的附件和发现记录。请核对原对账编号。' })
      const { combined, messageId, published } = origin
      const pinnedAttachment = published?.attachment?.source?.attachment_id, pinnedDiscovery = published?.discovery?.source?.evidence_id
      const file = records.filter(({ value }) => value.import_user_message_id === messageId && ['workbook', 'error'].includes(value.kind)
        && (!pinnedAttachment || value.attachment_id === pinnedAttachment)).at(-1)?.value
      const run = records.filter(({ value }) => value.compound_user_message_id === messageId && ['discovery', 'discovery-result'].includes(value.kind)
        && (!pinnedDiscovery || value.evidence_id === pinnedDiscovery)).at(-1)?.value
      const fileSource = file?.kind === 'workbook' && file.complete === true && { kind: 'excel', attachment_id: file.attachment_id }
      const runSource = run?.state === 'completed' && run.evidence_complete === true && run.evidence_id
        && { kind: 'discovery', evidence_id: run.evidence_id }
      const attachment: Value = { status: fileSource ? 'parsed' : 'unavailable', source: fileSource || null,
        count: file?.import_candidate_count ?? file?.import_candidates?.length ?? null }
      const discovery: Value = { status: run?.state ?? 'not_submitted', source: runSource || null,
        ranges: combined.discovery.ranges, excluded_ranges: combined.discovery.excluded_ranges ?? '', run_id: run?.native_run_id ?? null }
      const load = async (source: Value | false | undefined, summary: Value) => {
        if (!source) return undefined
        try { return await loadVerifiedSource(identity, source) }
        catch { summary.status = 'evidence_unavailable'; summary.source = null; return undefined }
      }
      const [workbook, evidence] = await Promise.all([load(fileSource, attachment), load(runSource, discovery)])
      let comparison, comparison_status
      if (workbook && evidence) {
        const imported: Value[] = workbook.import_candidates
        const discovered = nativePreviewAssets(evidence)
        const byIp = new Map<string, Value[]>()
        for (const asset of discovered) {
          const group = byIp.get(asset.ip) ?? []
          group.push(asset)
          byIp.set(asset.ip, group)
        }
        const importedIps = new Set(imported.map(asset => asset.ip))
        const overlap = imported.filter(asset => byIp.has(asset.ip))
        const consistent = overlap.filter(asset => {
          const group = byIp.get(asset.ip)!
          return group.length === 1 && ['hostname', 'assetType'].every(key => !asset[key] || !group[0][key] || asset[key] === group[0][key])
        })
        const verifiable = consistent.filter(asset => asset.hostname && asset.assetType
          && asset.hostname === byIp.get(asset.ip)?.[0]?.hostname && sameAssetType(asset.assetType, byIp.get(asset.ip)?.[0]?.assetType))
        const id = hash([identity.sessionId, messageId, fileSource, runSource])
        if (published && id !== published.comparison_status.id) throw Error('原对账来源已变化，不能沿用旧编号。')
        const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
        const path = join(directory, `comparison-${id}.json`)
        const snapshot = hash([run.native_group_digest, imported, discovered])
        const saved = await readJournal(path)
        if (saved && (saved.snapshot !== snapshot || !Array.isArray(saved.observations) || saved.observations.length !== verifiable.length)) {
          throw Error('原对账进度与原候选不符，保留现有记录供核对。')
        }
        type Observation = { state: 'verified' | 'conflict' | 'unverified', asset_id: string | null, observed_at: string }
        const observations: (Observation | null)[] = saved?.observations ?? verifiable.map(() => null)
        const pending = observations.flatMap((row, index) => row === null ? [index] : []).slice(0, MAX_ASSETS)
        let pauseReason: string | undefined
        if (pending.length) {
          try {
            if (await discoveryBinding(exec) !== run.native_group_digest) pauseReason = '当前分组目标与原发现不同，已保留对账进度。'
          } catch {
            exec.signal?.throwIfAborted()
            pauseReason = '当前无法核实原发现的分组目标，已保留对账进度。'
          }
          if (!pauseReason) await mkdir(directory, { recursive: true, mode: 0o700 })
        }
        for (let start = 0; !pauseReason && start < pending.length; start += 4) {
          exec.signal?.throwIfAborted()
          const group = pending.slice(start, start + 4)
          await Promise.all(group.map(async index => {
            const asset = verifiable[index]
            let assetId: string | null = null
            let state: Observation['state'] = 'unverified'
            try {
              const page = await readAsset(ASSET_LIST, { ip: asset.ip, pageNum: 1, pageSize: 200 }, exec)
              const rows = page?.rows
              if (Array.isArray(rows) && page.total === rows.length && rows.every(row => row?.ip === asset.ip && validAssetId(row.assetId ?? row.id))) {
                const ids = new Set(rows.map(row => String(row.assetId ?? row.id)))
                const entry = rows[0]
                if (ids.size > 1 || (rows.length === 1 && ((entry.hostname && entry.hostname !== asset.hostname) || (entry.assetType && !sameAssetType(entry.assetType, asset.assetType))))) {
                  state = 'conflict'
                } else if (rows.length === 1 && entry.hostname === asset.hostname && sameAssetType(entry.assetType, asset.assetType)) {
                  state = 'verified'
                  assetId = String(entry.assetId ?? entry.id)
                }
              }
            } catch { if (exec.signal?.aborted) return }
            observations[index] = { state, asset_id: assetId, observed_at: new Date().toISOString() }
          }))
          // A cancelled turn may still have finished reads in the current group. Save those before returning the abort.
          if (group.some(index => observations[index] !== null)) await saveLocalJournal(path, { snapshot, observations })
          exec.signal?.throwIfAborted()
        }
        const processed = observations.filter(row => row !== null).length
        const stillVerified = observations.filter(row => row?.state === 'verified').length
        const inventoryConflicts = observations.filter(row => row?.state === 'conflict').length
        const remaining = verifiable.length - processed
        comparison = { attachment_only: imported.length - overlap.length,
          discovery_only: discovered.filter(asset => !importedIps.has(asset.ip)).length, same_ip_conflict: overlap.length - consistent.length + inventoryConflicts,
          same_ip_unverified: consistent.length - verifiable.length + processed - stillVerified - inventoryConflicts, verified_existing_identity: stillVerified }
        comparison_status = { id, processed, total: verifiable.length, remaining, state: remaining ? 'pending' : 'completed',
          ...(pauseReason && { pause_reason: pauseReason }) }
        discovery.count = discovered.length
      }
      const scanMessage = run?.user_message ?? (discovery.status === 'completed' ? `范围 ${discovery.ranges} 的资产发现已完成。`
        : discovery.status === 'not_submitted' ? '本次发现未启动。' : '本次发现尚未形成可核对的清单。')
      const progress = comparison_status && comparison_status.remaining > 0
        ? `对账 ${comparison_status.id.slice(0, 12)} 已核对 ${comparison_status.processed} / ${comparison_status.total} 条。`
          + (comparison_status.pause_reason ?? `可回复“继续对账 ${comparison_status.id.slice(0, 12)}”。`)
        : comparison_status && `对账已完成，已核对 ${comparison_status.processed} / ${comparison_status.total} 条需要查台账的候选。`
      const user_message = [attachment.source ? `附件已解析 ${attachment.count} 条。可回复“查看本次附件清单”。` : String(file?.error ?? '附件未取得完整结果。'),
        scanMessage, discovery.source && '可回复“查看本次发现清单”。', progress, comparison &&
          `${comparison_status?.remaining ? '当前对账结果。' : ''}只在附件候选中 ${comparison.attachment_only} 条，只在发现候选中 ${comparison.discovery_only} 条。同 IP 冲突 ${comparison.same_ip_conflict} 条，身份待核实 ${comparison.same_ip_unverified} 条，已核实为同一台账资产 ${comparison.verified_existing_identity} 条。`,
        '两份清单各自保留来源，本轮尚未登记资产。'].filter(Boolean).join('\n')
      return respond({ kind: 'compound_review', compound_user_message_id: messageId, attachment, discovery, comparison,
        comparison_status, user_message, saved: false })
    }
    if (args.action === 'inventory_lookup') {
      const gap = inventoryGapHandoff(identity.events, resolveTool)
      if (gap.state !== 'candidate') throw Error('本轮缺少可核对的原台账证据或唯一设备。')
      const { ip, scope, observed_at, source } = gap
      const base = { kind: 'inventory_lookup', ip, original_scope: scope, original_observed_at: observed_at, source, saved: false }
      const caption = `复核 ${ip}。原台账证据时间为 ${observed_at}。`
      try {
        // The fault composition's requested object records the original target, not SOC list filters.
        const filters = source.run_id ? {} : scope
        if (source.run_id && (!object(scope.requested) || Object.keys(scope.requested as Value).some(key => key !== 'asset'))) {
          throw Error('当前台账入口不能复用排故的其他范围条件。')
        }
        const page = await readAsset(ASSET_LIST, { ip, pageNum: 1, pageSize: 200 }, exec, filters)
        if (!Array.isArray(page?.rows) || page.total !== page.rows.length || page.rows.length > 200
          || !page.rows.every((row: any) => row?.ip === ip && validAssetId(row?.assetId ?? row?.id))
          || new Set(page.rows.map((row: any) => String(row.assetId ?? row.id))).size !== page.rows.length) {
          throw Error('回执缺页或资产身份与本次目标不一致。')
        }
        const checked_at = new Date().toISOString()
        if (page.rows.length === 0) return respond({ ...base, state: 'not_listed', checked_at,
          user_message: caption + '本次在对应的 SOC 台账范围内未找到该 IP。若要继续，请明确要求对该 IP 执行资产发现。' })
        const assets = page.rows.map((row: any) => ({ assetId: row.assetId ?? row.id, ip, hostname: row.hostname ?? null }))
        return respond({ ...base, state: assets.length === 1 ? 'listed' : 'ambiguous', assets, checked_at,
          user_message: caption + (assets.length === 1
            ? `本次已找到登记记录，资产编号 ${assets[0].assetId}。`
            : `该 IP 有 ${assets.length} 条台账记录，请指定设备。资产编号为 ${assets.map((item: any) => item.assetId).join('、')}。`) })
      } catch (error: any) {
        exec.signal?.throwIfAborted()
        return respond({ ...base, state: 'unknown', user_message: caption + '本次台账情况暂无法核实。' + safeDiagnostic(error.message) })
      }
    }
    if (args.action === 'inventory') {
      if (!inventoryIntent(identity.request)) throw Error('请先明确要查询SOC台账数量或未纳管情况。')
      const scope = inventoryScope(identity.request)
      const base = { kind: 'inventory', inventory_user_message_id: identity.messageId, saved: false }
      if (scope.error) return respond({ ...base, complete: false, message: scope.error })
      const filters = scope.filters ?? {}
      const counts: Record<string, number> = Object.create(null)
      let selected = 0, locationUnknown = 0
      try {
        const expected = await visitInventoryPages(args => readAsset(ASSET_LIST, args, exec, filters), row => {
          if (scope.location && row.location !== scope.location) {
            if (typeof row.location !== 'string' || !row.location.trim()) locationUnknown++
            return
          }
          selected++
          const type = typeof row.assetType === 'string' ? displayCell('设备类型', row.assetType) : ''
          const category = Object.hasOwn(ASSET_TYPE_LABELS, type) ? type : 'unclassified'
          counts[category] = (counts[category] ?? 0) + 1
        })
        return respond({ ...base, complete: true, checked_at: new Date().toISOString(),
          scope: scope.location || Object.keys(filters).length ? { filters, ...(scope.location && { location: scope.location }) } : 'visible_soc_inventory',
          inventory_total: selected, network_total: (counts.switch ?? 0) + (counts.router ?? 0) + (counts.firewall ?? 0),
          ...(scope.location && { location_unassigned: locationUnknown, inventory_rows_checked: expected }), type_counts: counts })
      } catch (error: any) {
        exec.signal?.throwIfAborted()
        return respond({ ...base, complete: false, inventory_total: null, network_total: null, message: safeDiagnostic(error.message) })
      }
    }
    if (args.action === 'status') {
      const backend = await status(exec)
      const { discovery_composition } = backend
      return respond({ kind: 'status', tool_name: TOOL_NAME, local_entry_loaded: true, evidence_scope: 'current_session_group_v2_directory_only', backend,
        business_verification: 'not_performed', registration_performed: false,
        message: discovery_composition.ready ? '资产发现组合目录检查通过。本次仅核对接线，未执行扫描或登记。' : discoveryPreflightMessage(discovery_composition.code ?? undefined) })
    }
    if (args.action === 'read_excel' && typeof args.attachment_id !== 'string') throw new Error('请先列出真实附件，再传入要解析的attachment_id')
    if (['attachments', 'read_excel'].includes(args.action)) {
      const input = await readAssetWorkbook(ctx, exec, args.action === 'read_excel' ? args.attachment_id : undefined)
      timings[args.action === 'read_excel' ? 'attachment_read' : 'attachment_listing'] = durationMs(started)
      return respond({ ...input, import_user_message_id: identity.messageId,
        ...(input.kind === 'error' && args.action === 'read_excel' ? { original_attachment_id: args.attachment_id } : {}),
        backend_connection_checked: false, group_id_is_connection_proof: false })
    }
    if (args.action === 'read_files') {
      const compound = compoundAssetRequest(identity.current.data, identity.request)
      const validated = compound?.importing ?? explicitAssetImport(identity.current.data, identity.request)?.args ?? importFollowUp(identity)
      if (validated?.action !== 'read_files' || !Array.isArray(args.attachment_ids)
        || hash(validated.attachment_ids) !== hash([...args.attachment_ids].sort())) throw Error('合并清单必须对应当前用户选择的真实附件。')
      const retry = importFollowUp(identity)
      const ipColumns = retry?.action === 'read_files' ? retry.ipColumns : []
      const input = await readAssetWorkbooks(ctx, exec, validated.attachment_ids!, {
        skipInvalidRows: retry?.skip || skipImportRows(compound?.importText ?? identity.request), managedLargeImport: true, ipColumns,
      })
      timings.attachment_read = durationMs(started)
      const retryEvidence = { selected_import_attachment_ids: validated.attachment_ids, import_ip_columns: ipColumns }
      const attachmentId = input.kind === 'workbook'
        ? 'multi:' + hash([input.source_id, input.import_audit.skip_invalid_rows, ...ipColumns]) : input.attachment_id
      const record = { ...input, import_user_message_id: identity.messageId, attachment_id: attachmentId,
        ...(input.kind === 'error' && retryEvidence) }
      if (jsonBytes(input) <= MAX_OUTPUT / 2 && !(input.kind === 'workbook' && input.import_candidates.length > MAX_ASSETS)) return respond(record)
      const id = hash([identity.sessionId, record])
      const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
      await mkdir(directory, { recursive: true, mode: 0o700 })
      await writeFile(join(directory, `import-${id}.json`), JSON.stringify(record), { mode: 0o600, flush: true })
      if (input.kind === 'error') return respond({ kind: 'error', complete: false, import_authorized: false, import_cache_id: id,
        import_user_message_id: identity.messageId, code: input.code, error: input.error, ...retryEvidence,
        ...(input.ip_header_choices !== undefined && { ip_header_choices: input.ip_header_choices }),
        ...(input.attachments !== undefined && { attachments: input.attachments.map(({ attachment_id }) => ({ attachment_id })) }),
        ...(input.row_errors !== undefined && { row_errors: input.row_errors.slice(0, 10) }),
        ...(input.conflicts !== undefined && { conflicts: input.conflicts.slice(0, 10)
          .map(issue => ({ ...issue, locations: issue.locations.slice(0, 10) })) }),
        row_error_count: input.row_errors?.length ?? 0, conflict_count: input.conflicts?.length ?? 0 })
      return respond({ kind: 'workbook', complete: true, import_authorized: false, requires_confirmation: true, import_cache_id: id,
        attachment_id: attachmentId, import_user_message_id: identity.messageId, import_format: input.import_format,
        row_count: input.row_count, import_candidate_count: input.import_candidates.length,
        import_audit: { skip_invalid_rows: input.import_audit.skip_invalid_rows, skipped_row_count: input.import_audit.skipped_rows.length,
          duplicate_row_count: input.import_audit.duplicate_rows.length } })
    }
    if (args.action === 'read_markdown') {
      const followUp = importFollowUp(identity)
      const original = assetMarkdownTableIndex(identity.request) < 0 && followUp?.action === 'read_markdown' ? followUp : undefined
      const input = original?.markdown ?? identity.request
      const tableIndex = assetMarkdownTableIndex(input)
      const directive = tableIndex < 0 ? input : input.split(/\r?\n/u).slice(0, tableIndex).join('\n')
      if (tableIndex < 0 || !assetImportIntent(directive)) throw new Error('请在当前用户消息中明确要求导入或预览，并粘贴带表头的资产表。')
      try {
        const parsed = parseAssetMarkdown(input, { skipInvalidRows: original?.skip || skipImportRows(directive), ipColumns: original?.ipColumns })
        timings.attachment_read = durationMs(started)
        return respond({ ...parsed, kind: 'workbook', complete: true, import_authorized: false, import_format: 'markdown',
          import_user_message_id: identity.messageId, attachment_id: 'markdown:' + hash([identity.sessionId, original?.messageId ?? identity.messageId, input, parsed.import_audit?.skip_invalid_rows, ...(original?.ipColumns ?? [])]),
          requires_confirmation: true })
      } catch (error: any) {
        return respond({ kind: 'error', complete: false, import_authorized: false,
          import_user_message_id: identity.messageId, original_format: 'markdown',
          import_original_message_id: original?.messageId ?? identity.messageId, import_ip_columns: original?.ipColumns ?? [],
          ...(error.ip_header_choices !== undefined && { ip_header_choices: error.ip_header_choices }),
          ...(error.code !== undefined && { code: error.code }),
          ...(error.row_errors !== undefined && { row_errors: error.row_errors }),
          ...(error.conflicts !== undefined && { conflicts: error.conflicts }), error: safeDiagnostic(error.message) })
      }
    }
    if (args.action === 'receipt') {
      if (typeof args.preview_digest !== 'string' || !/^[a-f0-9]{64}$/u.test(args.preview_digest)) throw Error('缺少可核验的纳管批次摘要')
      if (!history(identity.events).some(item => item.value.session_id === identity.sessionId && item.value.group_id === GROUP_ID && item.value.preview_digest === args.preview_digest)) throw new Error('只能读取本会话真实批次的原回执')
      const path = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]), `${args.preview_digest}.json`)
      return respond({ kind: 'receipt', ...derivedReceipt(JSON.parse(await readFile(path, 'utf8'))), replayed: true })
    }
    if (args.action === 'resume') {
      validateDiscoveryIntent(identity.request)
      if (!/继续|续办|恢复/u.test(identity.request)) throw new Error('恢复原任务需要本轮真实用户明确继续授权')
      const { range, excluded } = validateDiscoveryRanges(identity.request, args.ranges, args.excluded_ranges)
      const originals = history(identity.events).filter(item => item.value.session_id === identity.sessionId && item.value.group_id === GROUP_ID && item.value.kind === 'discovery'
        && item.value.ranges === range.ranges && item.value.excluded_ranges === excluded)
      const prior = originals.at(-1)?.value, prepared = prior?.facts?.prepared
      const taskId = preparedTaskId(prepared)
      if (!prior || !taskId || prepared.autoAdopt !== false || prepared.stage !== 'preview' || typeof prepared.previewHash !== 'string'
        || normalizeRange(prepared.includedRanges).ranges !== range.ranges || (prepared.excludedRanges ? normalizeRange(prepared.excludedRanges).ranges : '') !== (excluded ?? '')
        || prior.facts?.started || prior.phase === SOC_ACTIONS.start) throw new Error('缺少本会话真实且明确未启动的prepared证据，禁止绑定或重放')
      const facts = await resource(taskId, exec), scope = await resource(taskId, exec, TASK_SCOPE)
      if (!sameTaskId(facts?.task?.id ?? facts?.taskId ?? facts?.id, taskId) || !sameTaskId(scope?.taskId, taskId)) throw new Error('原任务身份不一致')
      if (['running', 'done', 'failed'].includes((facts?.task ?? facts)?.status)) {
        if (!matchesDiscoveryScope(scope, taskId, range.ranges, excluded)) throw new Error('原任务scope与当前授权范围不一致')
        return respond({ kind: 'discovery-result', taskId, facts, evidence_id: hash([identity.sessionId, taskId, facts]),
          ...discoveryCompletion(facts, taskId), resumed_query_only: true, recovered_prepared_query_only: true, evidence_complete: false,
          candidate_complete: false, registration_ready: false, write_authorized: false, saved: false })
      }
      if (scope.stage !== 'preview' || scope.autoAdopt !== false || scope.canStart !== true || scope.requiresConfirmation !== true || scope.previewHash !== prepared.previewHash
        || normalizeRange(scope.includedRanges).ranges !== range.ranges || (scope.excludedRanges ? normalizeRange(scope.excludedRanges).ranges : '') !== (excluded ?? '')) throw new Error('原任务scope与当前授权或原previewHash不一致，禁止启动')
      const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
      await mkdir(directory, { recursive: true, mode: 0o700 })
      const path = join(directory, taskId.length <= 19 ? `resume-${taskId}.json` : `resume-sha256-${hash(taskId)}.json`)
      let previous
      try { previous = JSON.parse(await readFile(path, 'utf8')) } catch (error: any) { if (error.code !== 'ENOENT') throw error }
      if (previous) return respond({ ...previous, replayed: true, message: '已记录同任务start意图，只能查询原任务，不再次启动' })
      const state: any = { kind: 'discovery', taskId, previewTaskId: taskId, evidence_id: hash([identity.sessionId, taskId, 'resume']), ranges: range.ranges, excluded_ranges: excluded,
        autoAdopt: false, saved: false, state: 'pending', phase: SOC_ACTIONS.start, recovered_from_evidence: prior.evidence_id, facts: { prepared, scope } }
      await writeFile(path, JSON.stringify(state), { flag: 'wx', mode: 0o600, flush: true })
      try {
        state.facts.started = await call(SOC_ACTIONS.start, { taskId, body: { previewHash: scope.previewHash } }, exec)
        const linked = executionLink(state)
        if (state.facts.started?.task && !linked) throw new Error('start回执execution关联不符')
        if (linked) state.taskId = linked.taskId
        state.state = 'accepted'
      }
      catch (error: any) { state.state = 'unknown'; state.reason = safeDiagnostic(error.message); state.message = '原任务start结果未知，只查询原任务，不重发' }
      await writeFile(path, JSON.stringify(state), { mode: 0o600, flush: true })
      return respond(state)
    }
    if (args.action === 'discover') return startDiscovery(args, exec, (input, digest) => composition(DISCOVERY_START, input, digest, exec))
    if (args.action === 'query' && args.task_id === undefined && args.source === undefined) {
      const original = originalNativeDiscovery(identity)
      if (!original) throw Error('当前轮没有可续查的本会话原资产发现运行')
      const { native_run_id: runId, native_group_digest: digest } = original
      const state = { ...original, native_phase: 'query', native_user_message_id: identity.messageId,
        ready_for_preview: false, candidate_complete: false, evidence_complete: false }
      let recent: string | undefined = original.last_verified_state, observedAt: string | undefined = original.last_verified_at
      try {
        const deadline = Date.now() + 75_000
        let run = nativeDiscoveryState(await composition(DISCOVERY_RUN, { run_id: runId }, digest, exec), runId)
        recent = run.status
        observedAt = new Date().toISOString()
        let interval = 1_000
        while (runningDiscovery.has(run.status) && Date.now() < deadline) {
          await delay(Math.min(interval, deadline - Date.now()), undefined, { signal: exec.signal })
          if (Date.now() >= deadline) break
          run = nativeDiscoveryState(await composition(DISCOVERY_RUN, { run_id: runId }, digest, exec), runId)
          recent = run.status
          observedAt = new Date().toISOString()
          interval = Math.min(interval * 2, 8_000)
        }
        Object.assign(state, { last_verified_state: recent, last_verified_at: observedAt })
        timings.discovery_status_read = durationMs(started)
        if (runningDiscovery.has(run.status)) return respond({ ...state, state: 'pending', native_run_status: run.status,
          user_message: `原发现运行 ${runId} 尚在执行，可回复“继续”查询原运行。` })
        if (run.status === 'unknown') return respond({ ...state, state: 'unknown', native_run_status: run.status,
          user_message: `原发现运行 ${runId} 当前状态待核实，可回复“继续”只读查询原运行。` })
        if (run.status !== 'completed') return respond({ ...state, state: 'failed', native_run_status: run.status,
          user_message: `原发现运行 ${runId} 未成功结束，未生成待纳管清单。` })
        const reports = Array.isArray(run.artifacts) ? run.artifacts.filter((entry: any) => entry?.id === 'discovery') : []
        const [published] = reports
        if (reports.length !== 1 || typeof published.filename !== 'string' || !positive(published.bytes)) throw Error('原运行未发布唯一的可核对发现产物')
        const artifactStarted = performance.now()
        const artifact = await discoveryArtifact(runId, published, digest, exec)
        const evidence = nativeDiscoveryEvidence(artifact, original)
        if (evidence.failure) return respond({ ...state, ...evidence.failure, native_run_status: run.status })
        const { facts: sourceFacts, taskId, ...verified } = evidence
        timings.discovery_artifact_read = durationMs(artifactStarted)
        const { scope_inventory: _ignoredScopeInventory, ...discovered } = sourceFacts
        const skipped = frozenScanOverview({ facts: discovered }).managed_skipped
        let facts = discovered
        if (taskId && skipped > 0) {
          const inventoryStarted = performance.now()
          const scopeInventory = await readScopeInventory({ ...original, facts: discovered }, skipped,
            args => readAsset(ASSET_LIST, args, exec), exec.signal)
          facts = { ...discovered, scope_inventory: scopeInventory }
          timings.inventory_check = durationMs(inventoryStarted)
        }
        const evidenceId = hash([identity.sessionId, taskId, facts])
        const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
        await mkdir(directory, { recursive: true, mode: 0o700 })
        await writeFile(join(directory, `evidence-${evidenceId}.json`),
          JSON.stringify({ session_id: identity.sessionId, taskId, evidence_id: evidenceId, facts }), { mode: 0o600, flush: true })
        const compact = taskId ? compactDiscovery(facts) : { facts: { ip: facts.ip } }
        const { user_message: _pendingMessage, ...terminalState } = state
        const record = { ...terminalState, ...compact, ...verified, taskId, native_run_status: run.status, evidence_id: evidenceId,
          raw_evidence: { digest: hash(facts), storage: 'session_managed_cache', evidence_id: evidenceId } }
        if (!taskId) {
          const connectivity = singleDiscoveryConnectivity(facts)
          if (connectivity !== 'responded') return respond({ ...record, native_no_candidates: true, candidate_summary: [],
            single_connectivity: connectivity,
            user_message: connectivity === 'no_response'
              ? '本次未取得该地址的响应，不代表设备不存在；未生成待纳管清单，也未登记资产。'
              : '该地址的连通性或设备身份未能核实；未生成待纳管清单，也未登记资产。' })
        } else if (!facts.scope_inventory && !verified.finding_conflicts?.length && !nativePreviewAssets({ facts, taskId }).length && !managedDiscoveryRows(facts).length) return respond({ ...record, candidate_summary: [],
          native_no_candidates: true, user_message: '当前回执没有可纳管的候选，不代表没有遗漏；未登记资产。' })
        return respond(record)
      } catch (error: any) {
        exec.signal?.throwIfAborted()
        const completed = recent === 'completed'
        const verified = completed ? '原发现组合已报告运行结束，候选证据仍待核实。' : observedAt ? `最近一次查询时间为 ${observedAt}。` : ''
        return respond({ ...state, state: 'unknown', last_verified_state: recent, last_verified_at: observedAt,
          scan_completion_observed: completed, user_message: `未取得原发现运行 ${runId} 的完整证据。${verified}${safeDiagnostic(error.message)}` })
      }
    }
    if (args.action === 'query') {
      const records = discoveryRecords(identity.events, identity.sessionId)
      const { taskId, origin, selected } = selectOriginalTask(records, args)
      const link = executionLink(origin)
      const authority = origin ?? selected
      const prepared = authority.facts?.prepared
      const ranges = authority.ranges ?? authority.authorized_ranges ?? prepared?.includedRanges ?? authority.scan_overview?.ranges
      const excluded = authority.excluded_ranges ?? prepared?.excludedRanges ?? ''
      const recovered = selected.recovered_prepared_query_only === true || Boolean(prepared && !authority.facts?.started && authority.state !== 'accepted')
      const source = { kind: 'discovery', evidence_id: authority.evidence_id }
      const deadline = performance.now() + 20_000
      let latest: any, failure: any, attempts = 0
      const outerSignal: AbortSignal = exec.signal ?? new AbortController().signal
      for (const wait of [0, 2_000, 5_000]) {
        outerSignal.throwIfAborted()
        if (deadline - performance.now() <= wait) { failure = deadlineError(); break }
        if (wait) await delay(wait, undefined, { signal: outerSignal })
        const budget = Math.min(4_000, Math.ceil(deadline - performance.now()))
        if (budget <= 0) { failure = deadlineError(); break }
        const timeout = AbortSignal.timeout(budget)
        const signal = AbortSignal.any([outerSignal, timeout])
        const sampleExec = { ...exec, signal }
        attempts++
        try {
          latest = await withinSignal(async () => {
            const facts = await resource(taskId, sampleExec)
            signal.throwIfAborted()
            const returnedId = facts?.taskId ?? facts?.task?.taskId ?? facts?.task?.id ?? facts?.id
            if (!sameTaskId(returnedId, taskId)) throw new Error('SOC回执任务号与原任务不符')
            const scopeId = link?.previewTaskId ?? taskId
            const scope = await resource(scopeId, sampleExec, TASK_SCOPE)
            signal.throwIfAborted()
            if (!matchesDiscoveryScope(scope, scopeId, ranges, excluded)) throw new Error('原任务scope身份、范围、排除或autoAdopt不符')
            if (link && !executionLink({ ...origin, facts: { ...origin.facts, started: { taskId, task: facts?.task ?? facts } } })) throw new Error('execution与原preview scope关联不符')
            return { facts, scope, status: discoveryCompletion(facts, taskId) }
          }, signal)
          failure = undefined
          if (latest.status.state !== 'pending') break
        } catch (error: any) {
          outerSignal.throwIfAborted()
          failure = timeout.aborted ? deadlineError() : error
          if (!retryableQuery(failure)) break
        }
      }
      outerSignal.throwIfAborted()
      const checked_at = new Date().toISOString()
      const base = { kind: 'discovery-result', taskId, source, checked_at, attempts, authorized_ranges: ranges, excluded_ranges: excluded, autoAdopt: false, saved: false }
      if (failure && (!retryableQuery(failure) || !latest)) {
        const code = failure.diagnostic?.code ?? failure.code ?? 'ASSET_QUERY_UNVERIFIED'
        const mismatch = ['ASSET_TASK_ID_CONTRACT_MISMATCH', 'OPENAPI_TASK_ID_CONTRACT_MISMATCH'].includes(code)
        return respond({ ...base, state: 'unknown', evidence_complete: false, candidate_complete: false,
          diagnostic: { code, message: safeDiagnostic(failure.message) },
          user_message: mismatch ? '当前 SOC 查询接口无法无损接收原任务号。原回执已保留，请核对上游任务号契约。'
            : '本次未能核实原任务的状态和范围，已保留原回执。' })
      }
      const { facts, scope, status } = latest
      const evidenceId = hash([identity.sessionId, taskId, facts])
      const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
      await mkdir(directory, { recursive: true, mode: 0o700 })
      outerSignal.throwIfAborted()
      await writeFile(join(directory, `evidence-${evidenceId}.json`), JSON.stringify({ session_id: identity.sessionId, taskId, evidence_id: evidenceId, facts }), { mode: 0o600, flush: true })
      const compact = compactDiscovery(facts)
      const { eligible_findings, excluded_findings: _excluded, ...statusProjection } = status
      return respond({ ...base, evidence_id: evidenceId, ...compact,
        raw_evidence: { digest: hash(facts), storage: 'session_managed_cache', evidence_id: evidenceId },
        ...statusProjection, ready_count: !recovered && status.candidate_complete ? eligible_findings.length : null,
        ...(link ? { previewTaskId: link.previewTaskId } : {}), execution_scope: scope,
        scan_overview: frozenScanOverview({ ...base, ...compact, ...statusProjection, facts, execution_scope: scope }, authority),
        ...(recovered ? { recovered_prepared_query_only: true, evidence_complete: false, candidate_complete: false, registration_ready: false, write_authorized: false } : {}),
        ...(failure ? { user_message: '末次读取未成功，显示本轮最近核实的进度。' } : {}),
        execution_stage: facts?.executionStage ?? facts?.stage ?? facts?.task?.executionStage ?? facts?.task?.stage ?? null,
        request_correlation: facts?.requestId ?? facts?.task?.requestId ?? null,
      })
    }
    if (args.action === 'ui_event') {
      // 表格事件只做服务端复核，不写SOC；隐藏字段一律以服务端冻结记录为准。
      const event = args.event
      if (!object(event) || !['edit', 'confirm', 'cancel'].includes(event.type)) throw new Error('表格事件类型无效')
      if (event.session !== identity.sessionId) throw new Error('表格事件会话与当前会话不一致')
      const { record, ambiguous } = selectedPreview(identity, event.type === 'cancel' ? 'asset-table:cancel' : 'asset-table:confirm')
      if (ambiguous) throw new Error(ambiguousPreviewMessage)
      if (!record && Object.hasOwn(identity.current.data.source, 'dshUiReceipt')) {
        throw new Error(`${event.type === 'cancel' ? '取消' : '确认'}回执与当前清单不匹配，请核对最新清单后再操作`)
      }
      if (!record || record.value.preview_digest !== args.preview_digest) throw new Error('表格事件引用的预览不是本会话最新预览')
      const preview = record.value
      if (previewHash(identity.sessionId, preview) !== preview.preview_digest) throw new Error('预览摘要与冻结字段不符')
      if (event.type === 'cancel') {
        const receipt = cancellationReceipt(identity, record)
        await cancelPreviewBatch(identity, preview)
        if (receipt) receipt.consumed = true
        return respond({ kind: 'ui_event', accepted: true, cancelled: true, preview_digest: preview.preview_digest, write_authorized: false,
          message: '已取消本次纳管预览；未写SOC，旧批次不可再提交，需重新预览确认' })
      }
      await assertPreviewActive(identity.sessionId, preview.preview_digest)
      if (event.type === 'confirm') {
        // 批次确认不绑定单行；只核本会话最新摘要与桥回执（模型无法伪造 source 回执）。
        const ui = nativePreviewCard(identity.events, record.index)
        const receipt = ui && uiReceiptFor(identity, preview.preview_digest, ui.callId)
        const shown = ui ? htmlPreviewData(ui.html) : null
        const htmlVerified = Boolean(ui && htmlMatchesPreview(shown, preview))
        if (!receipt) throw new Error('缺少当前批次的真实UI确认回执，编辑回执不能授权确认')
        if (!htmlVerified) throw new Error('确认前必须完整展示当前冻结清单')
        if (receipt && htmlVerified) uiConfirmations.set(`${identity.sessionId}:${preview.preview_digest}`, {
          ui_call_id: ui!.callId,
          html_hash: hash(shown),
          columns_hash: hash(shown.table.columns),
          rows_hash: hash(displayRows(shown.table.columns, shown.table.rows)),
          rows_count: shown.table.rows.length,
          confirmed_at: new Date().toISOString(),
        })
        return respond({ kind: 'ui_event', accepted: true, batch_confirm: true, preview_digest: preview.preview_digest,
          requires_user_confirmation: false, ui_receipt_verified: Boolean(receipt), ui_html_verified: htmlVerified, write_authorized: false,
          message: '已记录本批UI确认；请直接commit该preview_digest并读回，不再要求用户文字确认' })
      }
      const index = Number(event.row_index)
      if (!Number.isSafeInteger(index) || index < 1 || index > preview.assets.length) throw new Error('表格事件行号越界')
      const asset = preview.assets[index - 1]
      if (event.ip !== asset.ip) throw new Error('表格事件IP与冻结行不一致')
      const fields = event.fields ?? {}
      if (!object(fields) || Object.keys(fields).some(key => !['hostname', 'assetType', 'os', 'deployForm'].includes(key))) throw new Error('表格事件包含不可编辑字段；状态与隐藏字段不能由前端修改')
      const edits: any = {}
      if (fields.hostname !== undefined) edits.hostname = String(fields.hostname).trim()
      if (fields.assetType !== undefined) edits.assetType = String(fields.assetType).trim()
      if (fields.os !== undefined) edits.os = String(fields.os).trim()
      if (fields.deployForm !== undefined) { try { edits.deployForm = normalizeDeployForm(fields.deployForm) ?? '' } catch { throw new Error('部署形态无效') } }
      const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
      await mkdir(directory, { recursive: true, mode: 0o700 })
      await writeFile(join(directory, `invalidated-${preview.preview_digest}.json`), JSON.stringify({ session_id: identity.sessionId, preview_digest: preview.preview_digest, invalidated_at: new Date().toISOString(), row_index: index }), { mode: 0o600, flush: true })
      uiConfirmations.delete(`${identity.sessionId}:${preview.preview_digest}`)
      return respond({ kind: 'ui_event', accepted: true, row_index: index, ip: asset.ip, edits, source: preview.source, taskId: preview.taskId,
        preview_invalidated: true, message: '编辑会改变冻结清单，旧preview_digest已失效；须重新preview并由用户重新确认后再提交' })
    }
    if (args.action === 'preview') {
      const retryOf = args.source?.retry_of
      let retryAssets: Value[] | undefined
      let retryTarget: string | undefined
      if (retryOf !== undefined) {
        const retry = retryRequest(identity.request)
        const original = retry && originalReceiptForRetry(identity, retry[1])
        if (!original || original.digest !== retryOf || hash(args.source) !== hash(original.source) || args.assets !== undefined
          || Object.hasOwn(identity.current.data.source, 'dshUiReceipt')) throw Error('重试预览须引用本轮指定的原登记回执。')
        const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
        const journal = derivedReceipt(await readJournal(join(directory, `${original.digest}.json`)))
        if (journal?.preview_digest !== original.digest || journal.state === 'pending' || !Array.isArray(journal.results)) throw Error('原登记回执尚未完成或无法核实。')
        retryTarget = journal.inventory_target_digest ?? original.prior.inventory_target_digest
        if (!/^[a-f0-9]{64}$/u.test(retryTarget ?? '')) throw Error('原登记回执缺少分组目标证据，请核对原台账后重新预览。')
        const submitted = journal.submitted_assets ?? original.prior.assets
        const failed = new Set(journal.results.filter((row: any) => row.status === 'failed' && !validAssetId(row.assetId)).map((row: any) => row.ip))
        retryAssets = []
        for (const { lookup: _lookup, ...asset } of submitted) {
          if (failed.has(asset.ip) && await definiteFailure(directory, await readJournal(targetJournal(directory, asset.ip)), asset, retryOf)) {
            retryAssets.push(asset)
          }
        }
        if (!retryAssets.length) return respond({ kind: 'retry_status', retry_of: retryOf, saved: false,
          user_message: '原批次当前没有可以重试的明确失败设备。结果待核实的设备请先查原写入记录。' })
      }
      const verifiedSource = await loadVerifiedSource(identity, args.source)
      const target = await inventoryTarget(exec)
      if (verifiedSource.native_group_digest !== undefined && verifiedSource.native_group_digest !== target
        || retryTarget !== undefined && retryTarget !== target) throw Error('台账分组目标已变更。保留原证据，请按当前目标重新取得匹配的来源。')
      // 先查SOC清单再分类：已纳管/冲突不进入待纳管表；读失败保留未知，不当作0。
      const imported = Array.isArray(verifiedSource.import_candidates) ? verifiedSource.import_candidates : undefined
      const native = nativeRunId(verifiedSource.native_run_id) && verifiedSource.raw_evidence ? nativePreviewAssets(verifiedSource) : undefined
      const authority = imported ?? native
      const complete = authority?.length ? normalizeAssets(authority, MAX_HOSTS) : authority
      // 单个 XLSX 兼容按唯一设备地址列选行；其他自动解析来源使用完整程序候选，再按批次或原失败项选择。
      const selectedWorkbook = verifiedSource.kind === 'workbook' && (!verifiedSource.import_format || verifiedSource.import_format === 'xlsx')
        && args.assets !== undefined && args.source.batch_index === undefined && !retryAssets
      if (!selectedWorkbook && complete && args.assets !== undefined
        && hash(complete) !== hash(args.assets.length ? normalizeAssets(args.assets, MAX_HOSTS) : args.assets)) {
        throw new Error('初始清单必须与已核实的源行一致；需要更改的字段请在清单中编辑。')
      }
      let supplied = retryAssets ?? (selectedWorkbook ? args.assets : complete ?? args.assets)
      let discoveredManaged = retryAssets ? [] : managedDiscoveryRows(verifiedSource.facts)
      const all = complete ? [...complete, ...discoveredManaged] : undefined
      let start = 0, end = all?.length ?? 0, batchInfo: Value | undefined
      const { batch_index: batchIndex, batch_list_id: listId, ...source } = args.source
      if (!retryAssets && batchIndex !== undefined) {
        const batch = requestedPreviewBatch(identity)
        const choices = openBatchSelection(identity, batch?.listId)
        const [choice] = choices
        if (!all || !complete || batch?.index !== batchIndex || choices.length !== 1
          || hash(source) !== hash(choice.source) || listId !== choice.list_id || all.length !== (choice.original_count ?? choice.count)
          || batchIndex <= 0 || batchIndex > choice.batch_count) throw new Error('所选子批未对应当前用户指定的原完整清单。')
        start = choice.partition_ends ? choice.partition_ends[batchIndex - 2] ?? choice.start : (batchIndex - 1) * MAX_ASSETS
        end = choice.partition_ends ? choice.partition_ends[batchIndex - 1] : Math.min(all.length, batchIndex * MAX_ASSETS)
        supplied = complete.slice(start, end)
        discoveredManaged = discoveredManaged.slice(Math.max(0, start - complete.length), Math.max(0, end - complete.length))
        batchInfo = { list_id: choice.list_id, index: batchIndex, count: choice.batch_count,
          original_candidates: complete.length, ...(choice.parent && { parent: choice.parent }) }
      } else if (!retryAssets && !selectedWorkbook && all?.length) {
        const ends = previewPartitionEnds(all, start, end)
        if (ends.length > 1) return respond(partitionSelection(identity, source, all.length, start, ends))
      }
      const candidates = previewCandidates(verifiedSource, supplied)
      const workbook = assertCandidateIdentities(verifiedSource, candidates)
      const managed = new Map<string, any>()
      let rawReceipt: string | undefined
      const checkStarted = performance.now()
      const concurrency = 4
      for (let start = 0; start < candidates.length; start += concurrency) {
        exec.signal?.throwIfAborted()
        const baselines = await Promise.all(candidates.slice(start, start + concurrency).map(async asset => {
          try { return [asset.ip, await readAsset(ASSET_LIST, { ip: asset.ip, pageNum: 1, pageSize: 200 }, exec, {},
            candidates.length === 1 ? body => { rawReceipt = body } : undefined)] as const }
          catch { return [asset.ip, null] as const }
        }))
        exec.signal?.throwIfAborted()
        for (const [ip, baseline] of baselines) managed.set(ip, baseline)
      }
      timings.inventory_check = durationMs(checkStarted)
      const buildStarted = performance.now()
      const preview = buildAssetPreview(identity, args, verifiedSource, candidates, managed, workbook, discoveredManaged, target)
      timings.preview_build = durationMs(buildStarted)
      try { return respond(batchInfo ? { ...preview, batch: batchInfo } : preview) }
      catch (error: any) {
        if (error.code === 'ASSET_RESULT_BUDGET' && candidates.length === 1 && rawReceipt !== undefined) {
          const [asset] = candidates
          const known = managed.get(asset.ip)
          const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId]))
          const record = { session_id: identity.sessionId, ip: asset.ip, observed_at: new Date().toISOString(),
            source: args.source, operation: ASSET_LIST, receipt: rawReceipt }
          const id = hash(record)
          await mkdir(directory, { recursive: true, mode: 0o700 })
          await saveLocalJournal(join(directory, `inventory-evidence-${id}.json`), record)
          const rows = Array.isArray(known?.rows) ? known.rows.filter((row: any) => row?.ip === asset.ip) : []
          const asset_ids = [...new Set<string>(rows.map((row: any) => row.assetId ?? row.id).filter(validSocId).map(String))]
          const conflict_fields = [asset.hostname && rows.some((row: any) => row.hostname && row.hostname !== asset.hostname) && '资产名称',
            asset.assetType && rows.some((row: any) => row.assetType && !sameAssetType(row.assetType, asset.assetType)) && '设备类型',
            asset_ids.length > 1 && '资产编号'].filter(Boolean)
          const inventory_evidence = { id, ip: asset.ip, asset_ids, conflict_fields, page_count: evidencePages(rawReceipt).length }
          const description = preview.conflicts.length ? `身份冲突涉及 ${conflict_fields.join('、') || '台账记录'}，当前不允许登记。`
            : preview.blocked || preview.assets.length ? '身份仍待核实，当前不允许登记。' : '台账已有记录，本条无需新增。'
          const user_message = `${asset.ip} 的台账明细已保存。资产编号 ${asset_ids.join('、') || '待核实'}。${description}可回复“查看台账证据 ${id.slice(0, 12)} 第1段”。`
          const batch = batchInfo && { batch: batchInfo }
          if (preview.assets.length) return respond({ kind: 'preview_not_ready', ...batch, source: args.source, inventory_evidence, saved: false, user_message })
          const compact = { ...preview, ...batch, inventory_evidence, user_message, markdown: user_message,
            conflicts: preview.conflicts.map((conflict: any) => ({ ...conflict, existing: asset_ids.map(assetId => ({ assetId })) })),
            skipped: preview.skipped.map((row: any) => ({ ...row, name: String(row.name ?? '').slice(0, 120) })) }
          return respond({ ...compact, preview_digest: previewHash(identity.sessionId, compact) })
        }
        if (error.code !== 'ASSET_RESULT_BUDGET' || !all || retryAssets) throw error
        if (end - start < 2) return respond({ kind: 'preview_not_ready', source: args.source, saved: false,
          user_message: '该记录的台账明细超出单条预览预算。原始来源已保留，请先核对该设备的台账身份。' })
        return respond(partitionSelection(identity, source, all.length, start, [Math.floor((start + end) / 2), end], batchInfo))
      }
    }
    if (args.action === 'cancel') {
      const { record: target, ambiguous } = selectedPreview(identity, 'asset-table:cancel')
      if (ambiguous) throw new Error(ambiguousPreviewMessage)
      if (!target && Object.hasOwn(identity.current.data.source, 'dshUiReceipt')) throw new Error('取消回执与当前清单不匹配，请核对最新清单后再操作')
      if (args.preview_digest && target?.value.preview_digest !== args.preview_digest) throw new Error('取消引用的预览不是本会话最新预览')
      if (!target) return respond({ kind: 'cancelled', saved: false, message: '当前没有可取消的纳管预览；未写SOC' })
      if (previewHash(identity.sessionId, target.value) !== target.value.preview_digest) throw new Error('预览摘要与冻结字段不符')
      const receipt = cancellationReceipt(identity, target)
      await cancelPreviewBatch(identity, target.value)
      if (receipt) receipt.consumed = true
      return respond({ kind: 'cancelled', saved: false, preview_digest: target.value.preview_digest, write_authorized: false,
        message: '已取消本次纳管预览；旧批次不可再提交，需重新预览确认' })
    }
    if (args.action !== 'commit') throw new Error('未知资产纳管动作')
    const confirmation = confirmedPreview(identity, args.preview_digest)
    let { preview } = confirmation
    await assertPreviewActive(identity.sessionId, preview.preview_digest)
    const { uiReceipt } = confirmation
    const directory = join(STATE_ROOT, hash([GROUP_ID, identity.sessionId])), path = join(directory, `${preview.preview_digest}.json`)
    const previous = await readJournal(path)
    if (previous) return respond({ kind: 'receipt', ...derivedReceipt(previous), replayed: true, hint: '本批次已发送，不重复新增；未知项需核对SOC原记录' })
    if (!/^[a-f0-9]{64}$/u.test(preview.inventory_target_digest ?? '')) throw Error('历史清单缺少台账分组目标证据，请重新预览后确认。')
    if (preview.inventory_target_digest !== await inventoryTarget(exec)) throw Error('台账分组目标已变更，请重新预览后确认。')
    if (preview.source?.kind === 'excel' && (!Array.isArray(preview.workbook_rows) || !object(preview.summary?.workbook_scope))) {
      throw new Error('旧版 Excel 清单未冻结设备地址行及核对范围，请重新预览并确认；本次未发送SOC写请求')
    }
    await lookup(preview.route === 'adopt' ? SOC_ACTIONS.adopt : SOC_ACTIONS.create, exec)
    const draft = confirmedDraft(identity, preview, confirmation.card, uiReceipt)
    preview = draft.preview
    // 旧回执优先返回；仅新批次在SOC写入前做整批预检。冲突阻断；缺字段只列序号/IP/字段，不发SOC写请求。
    if ((preview.summary?.baseline_unknown ?? 0) > 0 || preview.unverified?.length || preview.assets?.some((asset: any) => asset.lookup === 'unknown')) {
      throw new Error('清单存在登记状态待核实的设备，未发送SOC写请求；请核实后重新预览并确认')
    }
    if (preview.blocked || preview.conflicts?.length) {
      throw new Error(`同IP冲突，阻断提交：${preview.conflicts.map((row: any) => `${row.ip}（已有${row.existing.map((item: any) => `${item.hostname || '名称未知'}/${item.assetType || '类型未知'}`).join('、')}；候选${row.candidate.name || '名称未知'}/${row.candidate.assetType || '类型未知'}）`).join('；')}；请先核对后重新预览`)
    }
    if (!preview.assets?.length) throw new Error('没有待纳管设备；已纳管或已跳过项不提交，也不重建清单')
    // 设备类型是登记基本字段，两条路线都须补齐；部署形态仅对发现纳管（SOC已证实必填）强制。
    const gaps = preview.assets.map((asset: any, index: number) => ({
      index: index + 1, ip: asset.ip,
      missing: missingRegistrationFields(asset, preview.route),
    })).filter((row: any) => row.missing.length)
    if (gaps.length) {
      const error: any = new Error(`提交前缺字段，未发送SOC写请求：${gaps.map((row: any) => `第${row.index}条 ${row.ip} 缺${row.missing.join('、')}`).join('；')}；补齐后须重新预览并由用户重新确认`)
      error.required_field_gaps = gaps
      throw error
    }
    // 不再逐格重新preview；确认时仍复核SOC基线，避免绕过原去重/冲突门禁。
    await verifyDiscoveryBeforeCommit(identity, preview)
    const confirmedBaseline: any[] = []
    const baselineStarted = performance.now()
    for (const asset of preview.assets) {
      let data
      try { data = await readAsset(ASSET_LIST, { ip: asset.ip, pageNum: 1, pageSize: 200 }, exec) }
      catch { throw new Error(`SOC基线读取失败，未发送写请求：${asset.ip}；请重新核对`) }
      if (!Array.isArray(data?.rows)) throw new Error(`SOC基线状态未知，未发送写请求：${asset.ip}`)
      if (data.rows.length) throw new Error(`IP ${asset.ip} 已纳管或存在身份冲突，未发送本批写请求；请重新预览核对`)
      if (data.total !== 0) throw new Error(`SOC基线状态未知，未发送写请求：${asset.ip}`)
      confirmedBaseline.push({ ip: asset.ip, observed_at: new Date().toISOString(), facts: data })
    }
    timings.registration_baseline_read = durationMs(baselineStarted)
    const journal: any = { preview_digest: preview.preview_digest, inventory_target_digest: preview.inventory_target_digest, taskId: preview.taskId, scan_overview: frozenScanOverview(preview), summary: preview.summary, state: 'pending', results: [], saved: false, baseline: confirmedBaseline,
      submitted_assets: preview.assets, ...(preview.confirmed_draft_digest ? { confirmed_draft_digest: preview.confirmed_draft_digest } : {}) }
    await mkdir(directory, { recursive: true, mode: 0o700 })
    if (mainIdentity(exec).messageId !== identity.messageId) throw new Error('当前会话收到新的用户消息，原确认已失效，未发送SOC写请求')
    await writeFile(path, JSON.stringify(journal), { flag: 'wx', mode: 0o600, flush: true })
    if (uiReceipt) uiReceipt.record.consumed = true
    if (draft.record) { draft.record.consumed = true; draft.record.close?.() }
    uiConfirmations.delete(`${identity.sessionId}:${preview.preview_digest}`)
    const save = async () => writeFile(path, JSON.stringify(journal), { mode: 0o600, flush: true })
    const previousResult = (asset: any, previous: any) => previous.state === 'registered'
      ? { ip: asset.ip, status: 'previously_registered', previous_receipt: previous.result, reason: '返回此前登记回执，未刷新当前SOC状态，本批次不重复登记或覆盖属性' }
      : { ip: asset.ip, status: 'blocked_unknown', previous_preview_digest: previous.preview_digest, reason: '本会话此前有同IP待核写入，不能换清单、来源或接口重发；先核对SOC原记录' }
    const registrationStarted = performance.now()
    if (preview.route === 'adopt') {
      const active: any[] = []
      for (const asset of preview.assets) {
        const reservation = await reserveTarget(directory, asset, preview)
        journal.results.push(reservation.previous ? previousResult(asset, reservation.previous) : { ip: asset.ip, findingId: asset.findingId, status: 'pending' })
        if (!reservation.previous) active.push({ asset, path: reservation.path, index: journal.results.length - 1 })
      }
      await save()
      if (active.length) {
        try {
          // 沿SOC统一登记表单：只传本次已确认并冻结的字段；无型号按真实前端合同显式-1，findingId仍取发现绑定值。
          const data = await call(SOC_ACTIONS.adopt, { taskId: preview.taskId, body: active.map(item => {
            const form = socAssetForm(item.asset)
            return { ...form, modelId: form.modelId ?? -1, findingId: item.asset.findingId }
          }) }, exec)
          journal.raw_adopt_result = data
          const count = (value: any) => Number.isSafeInteger(value) && value >= 0 ? value : null
          journal.adopt_summary = { adopted: count(data?.adopted), failed: count(data?.failed) }
          const rows = Array.isArray(data?.results) ? data.results : Array.isArray(data?.items) ? data.items : []
          const owners = new Map<string, Set<string>>()
          for (const row of rows) {
            const ids = [row?.assetId, row?.data?.assetId].filter(validAssetId)
            for (const id of ids) {
              const key = String(id)
              const findings = owners.get(key) ?? new Set<string>()
              findings.add(String(row?.findingId ?? ''))
              owners.set(key, findings)
            }
          }
          for (const item of active) {
            const matches = rows.filter((row: any) => sameSocId(row?.findingId, item.asset.findingId))
            const row = matches.length === 1 ? matches[0] : null
            const assetId = row?.assetId ?? row?.data?.assetId
            const error = [row?.error, row?.data?.error].some(value => typeof value === 'string' && value.trim())
            const conflictingIds = row?.assetId != null && row?.data?.assetId != null && String(row.assetId) !== String(row.data.assetId)
            const wrongIP = [row?.ip, row?.data?.ip].some(ip => ip !== undefined && ip !== item.asset.ip)
            const rejection = rejectedInRaw(data, item.asset.findingId, item.asset.ip)
            const identity = validAssetId(assetId) && owners.get(String(assetId))?.size === 1 && !error && !conflictingIds && !wrongIP
            journal.results[item.index] = identity
              ? { ip: item.asset.ip, findingId: item.asset.findingId, status: 'registered', assetId, created: row.created ?? row.data?.created ?? null }
              : rejection
                ? { ip: item.asset.ip, findingId: item.asset.findingId, status: 'failed', reason: rejection, phase: SOC_ACTIONS.adopt, submission: 'rejected' }
                : { ip: item.asset.ip, findingId: item.asset.findingId, status: 'unknown', reason: '批量回执未提供唯一且一致的登记身份；不重发' }
          }
        } catch (error: any) {
          for (const item of active) {
            journal.results[item.index] = { ip: item.asset.ip, findingId: item.asset.findingId, status: error.notSent ? 'not_submitted' : error.businessFailure ? 'failed' : 'unknown', reason: safeDiagnostic(error.message), diagnostic: error.diagnostic ?? null, phase: preview.route === 'adopt' ? SOC_ACTIONS.adopt : SOC_ACTIONS.create, submission: error.notSent ? 'not_sent' : error.businessFailure ? 'rejected' : 'acceptance_unknown' }
          }
        }
        // 本地落盘不属于SOC回执处理；落盘失败不改写其他行的已知结果。
        await save()
        for (const item of active) await settleTarget(item.path, journal.results[item.index], preview)
      }
    } else {
      for (let index = 0; index < preview.assets.length; index++) {
        try { mainIdentity(exec) } catch (error: any) { journal.interruption_reason = error.message; break }
        const asset = preview.assets[index]
        const reservation = await reserveTarget(directory, asset, preview)
        if (reservation.previous) { journal.results.push(previousResult(asset, reservation.previous)); await save(); continue }
        journal.results.push({ ip: asset.ip, status: 'pending' }); await save()
        try {
          const data = await call(SOC_ACTIONS.create, { body: socAssetForm(asset) }, exec)
          const assetId = validAssetId(data) ? data : data?.assetId
          if (!validAssetId(assetId)) throw new Error('SOC未返回有效资产ID，写入结果未知')
          journal.results[index] = { ip: asset.ip, status: 'registered', assetId, created: object(data) ? data.created ?? null : null }
        } catch (error: any) { journal.results[index] = { ip: asset.ip, status: error.notSent ? 'not_submitted' : error.businessFailure ? 'failed' : 'unknown', reason: safeDiagnostic(error.message), diagnostic: error.diagnostic ?? null, phase: preview.route === 'adopt' ? SOC_ACTIONS.adopt : SOC_ACTIONS.create, submission: error.notSent ? 'not_sent' : error.businessFailure ? 'rejected' : 'acceptance_unknown' } }
        await settleTarget(reservation.path, journal.results[index], preview)
        await save()
      }
    }
    timings.registration = durationMs(registrationStarted)
    const readbackStarted = performance.now()
    for (const result of journal.results.filter((row: any) => row.status === 'registered')) {
      const readParam = readAssetIdParam(result.assetId)
      if (readParam === null) {
        // 当前资源模板assetId仍为integer；超出JS安全整数时保留原字符串，不发送失真参数。
        result.readback = { verified: false, state: 'unreadable', reason: '当前资源参数契约为integer且该assetId超出JS安全整数，无法无损读取；原ID保留，不重发写入', assetId_preserved: result.assetId }
      } else try {
        const detail = await readAsset(ASSET_DETAIL, { assetId: readParam }, exec)
        const expected = preview.assets.find((row: any) => row.ip === result.ip)
        result.readback = { observed_at: new Date().toISOString(), facts: detail,
          verified: sameSocId(detail?.assetId ?? detail?.id, result.assetId) && detail?.ip === expected.ip && (!expected.hostname || detail?.hostname === expected.hostname) && (!expected.assetType || sameAssetType(detail?.assetType, expected.assetType)) }
      } catch (error: any) { result.readback = { verified: false, state: 'unknown', reason: safeDiagnostic(error.message) } }
      const baseline = journal.baseline.find((row: any) => row.ip === result.ip)?.facts
      const baselineAbsent = baseline?.total === 0 && Array.isArray(baseline.rows) && baseline.rows.length === 0
      const baselineSameAsset = Array.isArray(baseline?.rows) && baseline.rows.some((row: any) => sameSocId(row.assetId ?? row.id, result.assetId))
      // 并发会话可以同时看到空基线；有读回不等于本次请求创建。显式非新建回执优先于时间差观察。
      result.registration_effect = result.readback?.verified !== true ? 'unknown'
        : result.created === false || baselineSameAsset && result.created !== true ? 'reused'
        : baselineAbsent ? result.created === true ? 'newly_created' : 'newly_observed' : 'unknown'
      result.effect_basis = result.registration_effect === 'newly_created' ? '提交前SOC空基线、SOC明确新建回执、同assetId/字段读回一致'
        : result.registration_effect === 'reused' ? 'SOC明确非新建回执或已有同assetId，且字段读回一致'
        : result.registration_effect === 'newly_observed' ? '提交前未见、提交后读回一致，不能归因于本次请求'
        : '前后证据不足或不一致，不推断新增或复用'
    }
    journal.results.forEach((row: any, index: number) => {
      const style = row.status === 'registered' ? STATUS_STYLE.submitted : row.status === 'failed' ? STATUS_STYLE.failed : row.status === 'not_submitted' ? STATUS_STYLE.incomplete : STATUS_STYLE.review
      row.index = index + 1
      row.status_key = row.status === 'registered' ? 'submitted' : row.status === 'failed' ? 'failed' : row.status === 'not_submitted' ? 'incomplete' : 'review'
      row.status_label = style.text
      row.status_color = style.color
    })
    timings.readback = durationMs(readbackStarted)
    journal.business_timing_ms = { ...timings }
    journal.registration_complete = journal.results.every((item: any) => item.status === 'registered') && journal.results.length === preview.assets.length
    journal.readback_verified = journal.registration_complete && journal.results.every((item: any) => item.readback?.verified === true)
    const rejected = journal.results.filter((item: any) => item.status === 'failed')
    if (rejected.length) journal.rejections = { count: rejected.length, reasons: [...new Set(rejected.map((item: any) => item.reason).filter(Boolean))] }
    const allRejected = journal.results.length === preview.assets.length && journal.results.every((item: any) => item.status === 'failed')
    journal.state = journal.readback_verified ? 'completed' : journal.registration_complete ? 'registered_readback_unverified' : allRejected ? 'rejected' : 'partial_or_unknown'
    // SOC汇总可保留作排障，不作为逐项成功或读取一致的证据。
    journal.saved = journal.results.some((item: any) => item.status === 'registered')
    journal.unsubmitted = [...journal.results.filter((item: any) => item.status === 'not_submitted').map((item: any) => item.ip), ...preview.assets.slice(journal.results.length).map((item: any) => item.ip)]
    await save()
    return respond({ kind: 'receipt', ...journal, message: allRejected
      ? `SOC明确拒绝本批${rejected.length}条且均未返回资产ID，不是未知；原因：${journal.rejections.reasons.join('；')}；补齐后需重新预览并由用户重新确认，不重发本批`
      : '逐条以SOC回执及实际资产ID为准；相同IP可能复用已有资产，未返回created不称全部新建；历史回执未刷新，未知项不换批次或接口重发' })
  }
  ctx.tools.register({
    name: TOOL_NAME,
    description: '资产纳管受管入口。inventory 只读核对 SOC 台账，不代表全网覆盖。自动纳管关闭。status只读返回SOC动作路由和当前分组绑定。按明确IP范围提交发现后，按回执next_action办理：query沿用原taskId，preview须有ready_for_preview。attachments/read_excel只读本会话资产附件，read_markdown只读当前用户粘贴的资产表。明确确认的清单才登记，未知写入不重放。',
    parameters: { type: 'object', additionalProperties: false, required: ['action'], properties: {
      action: { type: 'string', enum: ['status', 'inventory', 'inventory_lookup', 'inventory_evidence', 'attachments', 'read_excel', 'read_files', 'read_markdown', 'discover', 'resume', 'query', 'compound_review', 'preview', 'ui_event', 'commit', 'receipt', 'cancel'] },
      evidence_id: { type: 'string', pattern: '^[a-f0-9]{64}$' },
      page: { type: 'integer', minimum: 1 },
      attachment_ids: { type: 'array', minItems: 1, uniqueItems: true, items: { type: 'string', pattern: '^sha256:[a-f0-9]{64}$' } },
      inventory_view: { type: 'string', enum: ['registry', 'network_devices'], description: '仅用于 inventory；registry 统计全部登记记录，network_devices 另查交换机、防火墙、路由器分类小计。' },
      attachment_id: { type: 'string', pattern: '^sha256:[a-f0-9]{64}$' }, ranges: { type: 'string' }, excluded_ranges: { type: 'string', description: '用户明确排除的IP或范围，不能省略排除约束' }, task_id: { description: '本会话原任务号，使用十进制字符串；与source.evidence_id二选一', oneOf: [{ type: 'string', pattern: taskIdPattern }, { type: 'integer', minimum: 1, maximum: Number.MAX_SAFE_INTEGER }] },
      source: { type: 'object', additionalProperties: false, required: ['kind'], properties: { kind: { type: 'string', enum: ['excel', 'discovery'] }, attachment_id: { type: 'string' }, evidence_id: { type: 'string' }, batch_index: { type: 'integer', minimum: 1 }, batch_list_id: { type: 'string', pattern: '^[a-f0-9]{12}$' }, retry_of: { type: 'string', pattern: '^[a-f0-9]{64}$' } } },
      assets: { type: 'array', minItems: 1, maxItems: MAX_ASSETS, items: { type: 'object', additionalProperties: false, required: ['ip'], properties: { ip: { type: 'string' }, hostname: { type: 'string' }, assetType: { type: 'string' }, os: { type: 'string' }, modelId: { type: 'integer' }, deployForm: { type: 'string' }, hostAssetId: { type: 'integer' }, findingId: { oneOf: [{ type: 'string', pattern: '^[1-9][0-9]{0,18}$' }, { type: 'integer', minimum: 1, maximum: Number.MAX_SAFE_INTEGER }] } } } },
      preview_digest: { type: 'string', pattern: '^[a-f0-9]{64}$' },
      event: { type: 'object', additionalProperties: false, required: ['type', 'session'], properties: { type: { type: 'string', enum: ['edit', 'confirm', 'cancel'] }, session: { type: 'string' }, row_index: { type: 'integer', minimum: 1 }, ip: { type: 'string' }, fields: { type: 'object', additionalProperties: false, properties: { hostname: { type: 'string' }, assetType: { type: 'string' }, os: { type: 'string' }, deployForm: { type: 'string' } } } } },
    } },
    output: {
      schema: { type: 'object', additionalProperties: true },
      render: (_args: any, value: any) => [{ type: 'text', text: JSON.stringify(value.presentation?.schema === 'asset-preview/v1'
        ? { ...value, presentation: { ...value.presentation, html: undefined, native_card: value.presentation.status === 'presented' }, message: value.presentation.status === 'presented'
          ? '本批概览和清单已通过dsh-ui-html展示。不要转抄，也不要再次调用show_ui。'
          : '当前表格交互通道不可用。请按原样展示回执 markdown（含概况、核对范围和完整表格），可在其前说明交互通道不可用；不要拼装HTML或在本轮提交。' }
        : value) }],
      presentationMeta: (_args: any, value: any) => value.presentation?.schema === 'asset-preview/v1' && value.presentation.status === 'presented' ? {
        v: 1, status: value.presentation.status, ui_id: value.presentation.ui_id,
        title: '资产纳管', description: '', waitForInteraction: false,
        html: value.presentation.html, presentation: { schema: 'asset-preview/v1', renderer: 'dsh-ui-html' },
      } : null,
    },
    timeoutMs: 120000, isConcurrencySafe: () => false,
    async execute(args: any, exec: any) {
      const key = hash(mainIdentity(exec).sessionId)
      const previous = locks.get(key) ?? Promise.resolve()
      const current = previous.catch(() => {}).then(() => perform(args, exec))
      locks.set(key, current)
      try {
        const value = await current
        if (args.action === 'preview' && value.kind === 'preview') {
          const fallback = (reason: 'tool_missing' | 'interaction_unsupported') => {
            value.presentation = { schema: 'asset-preview/v1', status: 'markdown_fallback', ui_id: exec.callId, reason }
            return value
          }
          exec.signal.throwIfAborted()
          if (!ctx.tools.get?.('show_ui', exec.agent)) return fallback('tool_missing')
          const deliveryStarted = performance.now()
          const html = renderAssetPreview(value, scanOverviewRows(value))
          if (!pipeline) {
            const { ToolExecutionPipeline } = runtimeRequire()('@deepseek-ai/dsh-tools/pipeline')
            pipeline = new ToolExecutionPipeline(ctx, { get(name: string, scope: any, toolStep: any) {
              const tool = ctx.tools.get(name, scope)
              return tool && (!toolStep || toolStep.declares(tool)) ? tool : undefined
            } })
          }
          const prepared = await pipeline.prepare({ name: 'show_ui', callId: exec.callId, rootCallId: exec.rootCallId,
            parent: { token: exec.token, host: exec.host }, arguments: { html, title: '资产纳管' }, agent: exec.agent, toolStep: exec.toolStep, signal: exec.signal })
          const outcome = prepared.kind === 'dispatch' ? await pipeline.dispatch(prepared.exec) : prepared
          const shown = await pipeline.complete(prepared.exec, outcome)
          // 只有明确不支持交互才可降级；权限拒绝、取消、错误或回执错配保持原来的停止边界。
          exec.signal.throwIfAborted()
          if (shown.isError || shown.value?.ui_id !== exec.callId) throw new Error('资产清单展示失败，未执行纳管')
          if (shown.value.status === 'unsupported') return fallback('interaction_unsupported')
          if (shown.value.status !== 'presented') throw new Error('资产清单未取得有效界面呈现回执，未执行纳管')
          for (const context of shown.additionalContexts ?? []) exec.deferContext(context)
          value.presentation = { schema: 'asset-preview/v1', renderer: 'dsh-ui-html', html,
            status: shown.value.status, ui_id: shown.value.ui_id }
          value.business_timing_ms = { ...value.business_timing_ms, preview_delivery: durationMs(deliveryStarted) }
        }
        return value
      } finally { if (locks.get(key) === current) locks.delete(key) }
    },
  })
}
