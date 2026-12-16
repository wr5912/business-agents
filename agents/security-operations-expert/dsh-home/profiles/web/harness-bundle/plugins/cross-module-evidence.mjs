import { createHash } from 'node:crypto'
import { isIP } from 'node:net'
import { selectInspectionRuns } from './security-report-source.mjs'

const INSPECTION = 'inspection-compositions'
const ASSET_LIST = 'list_soc_asset'
export const THREAT_INVENTORY_TARGET = 'threat-inventory-target'
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const id = value => typeof value === 'string' && /^[\w:./-]{1,256}$/u.test(value)
const assetId = value => (typeof value === 'number' && Number.isSafeInteger(value) && value > 0)
  || (typeof value === 'string' && /^[1-9][0-9]{0,19}$/u.test(value))
const time = value => typeof value === 'string' && /T.+(?:Z|[+-]\d{2}:\d{2})$/iu.test(value)
  && Number.isFinite(Date.parse(value))
const denied = /取消|停止|撤销|只(?:想|要)?(?:了解|咨询|看已有|解释)|仅(?:咨询|预览)|(?:不要|暂不|先别|不用|无需|不|别)\s*(?:实际)?\s*(?:排查|排故|诊断|启动|执行|纳管)|(?:怎么|如何)(?:排查|排故|诊断)/u
const ipv4s = request => [...new Set((request.match(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/gu) ?? []).filter(ip => isIP(ip) === 4))]
const detailsTool = 'get_composition_details'
const correlate = 'ai-soc-correlate'
const incidentOperation = 'get_correlate_incident_by_incident_id'
const digestPattern = /^[a-f0-9]{64}$/u
const incidentIds = request => [...new Set(request.match(/\bINC-\d{8}-\d{6}\b/gu) ?? [])]

export function assetPreviewDigest(sessionId, preview) {
  const fields = ['asset-management', sessionId, preview.preview_user_message_id,
    preview.assets, preview.source, preview.route, preview.taskId ?? null]
  if (preview.inventory_target_digest !== undefined) fields.push(preview.inventory_target_digest)
  const detail = {}
  if (Array.isArray(preview.unverified)) {
    detail.skipped = preview.skipped
    detail.conflicts = preview.conflicts
    detail.unverified = preview.unverified
  }
  if (Array.isArray(preview.workbook_rows)) detail.workbook_rows = preview.workbook_rows
  if (Array.isArray(preview.import_rows)) detail.import_rows = preview.import_rows
  if (object(preview.summary?.workbook_scope)) detail.workbook_scope = preview.summary.workbook_scope
  if (Object.keys(detail).length) fields.push(detail)
  return createHash('sha256').update(JSON.stringify(fields)).digest('hex')
}

function ipIdentity(ip) {
  if (isIP(ip) !== 6) return ip
  const scope = ip.indexOf('%')
  const address = scope < 0 ? ip : ip.slice(0, scope)
  return new URL(`http://[${address}]`).hostname.slice(1, -1) + (scope < 0 ? '' : ip.slice(scope))
}

export function requestedIps(request) {
  const ipv6 = [...request.matchAll(/(?:(?:[\da-f]{1,4}:)+|::)[\da-f.:]*(?:%[a-z0-9_.-]+)?/giu)]
    .map(match => ({ index: match.index, ip: match[0].replace(/\.$/u, '') })).filter(({ ip }) => isIP(ip) === 6)
  const withoutV6 = ipv6.reduceRight((text, { index, ip }) => text.slice(0, index) + ' ' + text.slice(index + ip.length), request)
  return [...new Set([...ipv4s(withoutV6), ...ipv6.map(({ ip }) => ip)].map(ipIdentity))]
}

export function businessAccessRequest(request) {
  const failure = /(?:访问|连接).{0,35}(?:不通|失败|异常|时通时断)/u.test(request)
  if (!failure) return false
  if (/(?:排查|排故|诊断|核查)[^。！？，,；]{0,16}(?:离线|不在线)|(?:为什么|为何).{0,8}(?:设备|主机|交换机|防火墙)?(?:离线|不在线)/u.test(request)) return false
  const directional = /(?:从|源(?:端|地址)).{0,50}(?:访问|连接).{0,50}(?:到|目标|目的(?:端|地址))/u.test(request)
  if (requestedIps(request).length >= 2 || directional) return true
  return /业务访问|访问.{0,18}(?:服务|端口)|(?:排查|诊断).{0,12}(?:访问|连接)/u.test(request)
    && /(?:协议|端口|服务)|\b(?:TCP|UDP)\b/iu.test(request)
}

export function deviceOfflineRequest(request) {
  return !denied.test(request) && !businessAccessRequest(request)
    && /离线|不在线/u.test(request) && /排查|排故|诊断|分析|查原因|为什么|为何|怎么回事/u.test(request)
}

export function offlinePathEndpoints(request) {
  const observer = /(?:^|[，。;\s])(?:从|用|以)\s*([^\s，。；;]+)\s*(?:作为观察点|观察|作为源端)(?=$|[\s，。,；;])/u.exec(request)?.[1]
  if (!observer || !isIP(observer)) return {}
  const source = ipIdentity(observer)
  const targets = requestedIps(request).filter(ip => ip !== source)
  return { source, target: targets.length === 1 ? targets[0] : undefined }
}

function text(parts) {
  if (typeof parts === 'string') return parts
  if (!Array.isArray(parts) || !parts.every(item => item?.type === 'text' && typeof item.text === 'string')) return undefined
  return parts.map(item => item.text).join('')
}

function parse(value) {
  if (typeof value !== 'string' || value.length > 4_000_000) return undefined
  try {
    const result = JSON.parse(value)
    return object(result) ? result : undefined
  } catch { return undefined }
}

function context(events) {
  if (!Array.isArray(events) || events.some((event, index) => !object(event?.data)
    || !Number.isSafeInteger(event.seq) || (index > 0 && event.seq <= events[index - 1].seq))) return {}
  const cut = events.findLastIndex(event => event.type === 'session/end-seed' && event.data.inherited === true)
  const own = events.slice(cut + 1)
  const user = own.findLast(event => event.type === 'user/message' && event.data.role === 'user'
    && event.data.source?.kind === 'user' && id(event.data.id))
  if (!user) return {}
  return { own, user, prior: own.filter(event => event.seq < user.seq), request: text(user.data.content) ?? '' }
}

function records(events, matches) {
  const calls = new Map(), results = new Map()
  for (const event of events) {
    const callId = event.data.callId, resultId = event.data.message?.toolCallId
    if (event.type === 'tool/call' && id(callId)) {
      if (calls.has(callId)) calls.set(callId, null)
      else calls.set(callId, event)
    }
    if (event.type === 'tool/result' && id(resultId)) {
      if (results.has(resultId)) results.set(resultId, null)
      else results.set(resultId, event)
    }
  }
  const records = []
  for (const [callId, call] of calls) {
    if (!call || !matches(call.data.name)) continue
    const args = parse(call.data.arguments)
    if (!args) continue
    const receipt = results.get(callId), message = receipt?.data.message
    if (!receipt || call.seq >= receipt.seq || !Number.isSafeInteger(call.data.turn) || !Number.isSafeInteger(call.data.step)
      || call.data.turn !== receipt.data.turn || call.data.step !== receipt.data.step || message.role !== 'tool'
      || message.source?.kind !== 'tool' || message.source.callId !== callId
      || message.isError === true || receipt.data.isError === true || receipt.data.error !== undefined
      || receipt.sourceEventSeqs !== undefined && (!Array.isArray(receipt.sourceEventSeqs)
        || !receipt.sourceEventSeqs.includes(call.seq) || receipt.sourceEventSeqs.some(seq => !Number.isSafeInteger(seq) || seq >= receipt.seq))) {
      records.push({ callId, call, args })
      continue
    }
    const parts = message.content
    const blocks = Array.isArray(parts) ? parts.filter(block => block?.type === 'tool-result') : []
    const block = blocks.length === 1 && blocks[0].toolCallId === callId && blocks[0].isError !== true ? blocks[0] : undefined
    const value = parse(text(blocks.length ? block?.content : parts))
    records.push({ callId, call, args, receipt, value })
  }
  return records
}

function canonical(resolve, group, operations) {
  const names = new Map()
  for (const raw of operations) {
    try {
      const actual = resolve?.(group, raw)
      if (id(actual)) names.set(actual, names.has(actual) ? null : raw)
    } catch { /* A missing directory does not establish a source. */ }
  }
  return names
}
const observTime = record => {
  const receipt = record.receipt
  for (const value of [receipt?.time, receipt?.ts, receipt?.data.message?.createdAt]) {
    if (time(value) || Number.isSafeInteger(value) && Number.isFinite(new Date(value).getTime())) return new Date(value).toISOString()
  }
}

function inspectionPage(record, runId, statusNode) {
  const value = record.value?.ok === true && record.value.result
  const { node_id: node, offset = 0 } = record.args
  if (!object(value) || value.run_id !== runId || value.node_id !== node || ![statusNode, 'root'].includes(node)
    || value.offset !== offset || !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(value.total)
    || value.total < 0 || !Array.isArray(value.items) || offset + value.items.length > value.total) return
  return { node, offset, total: value.total, items: value.items, callId: record.callId }
}

function completePages(pages, node) {
  const offsets = new Map(pages.filter(page => page.node === node).map(page => [page.offset, page]))
  const first = offsets.get(0)
  if (!first) return { nextOffset: 0 }
  const rows = []
  let offset = 0
  do {
    const page = offsets.get(offset)
    if (!page) return { nextOffset: offset }
    if (page.total !== first.total || !page.items.length && offset < first.total) return {}
    rows.push(...page.items.map(item => ({ item, callId: page.callId })))
    offset += page.items.length
  } while (offset < first.total)
  return { rows }
}

function byCurrentTarget(candidates, request, getAsset, implicit, nameWords) {
  const ips = requestedIps(request)
  if (ips.length > 1) return []
  if (ips.length === 1) return candidates.filter(item => ipIdentity(getAsset(item).ip) === ips[0])
  const names = candidates.filter(item => {
    const hostname = getAsset(item).hostname
    if (typeof hostname !== 'string' || !hostname.trim()) return false
    const escaped = hostname.replace(/[.*+?^\x24{}()|[\]\\]/gu, '\\$&')
    return new RegExp(`(?<![\\p{L}\\p{N}_.-])${escaped}(?![\\p{L}\\p{N}_.-])`, 'iu').test(request)
      || nameWords && requestSubject(request, nameWords).toLowerCase() === hostname.toLowerCase()
  })
  return names.length ? names : implicit ? candidates : []
}

const implicitOfflineWords = /你刚才报的|刚才发现(?:的)?|上一轮|刚才|本次|本轮|巡检里面的|巡检中的|巡检里的|巡检的|巡检发现(?:的)?|巡检|哪台设备|哪一台设备|那台设备|这台设备|目标设备|一台设备|设备|为什么|为何|帮我|排查原因|排查|排故|诊断|查(?:一下)?(?:原因|故障)|查一下|查查|(?:离线|不在线)(?:的)?|(?:只用|仅用)\s*SOC\s*已有证据(?=[\s\p{P}]*$)|请/iu
const implicitInventoryWords = /这个\s*IP|该\s*IP|该设备|这台设备|那台设备|这个设备|帮我|看看|看一下|看下|核实|核对|能不能纳管|能否纳管|是否已纳管|是否纳管|台账缺口|台账情况|有无纳管|可否纳管|确认|查一下|查下|查查|请/iu

function requestSubject(request, words) {
  return request.replace(new RegExp(words.source, `${words.flags}g`), '').replace(/^[\s\p{P}]+|[\s\p{P}]+$/gu, '')
}

function stableScope(scope) {
  return JSON.stringify(Object.fromEntries(Object.keys(scope).sort().map(key => {
    const items = scope[key]
    return [key, Array.isArray(items) ? [...items].sort() : items]
  })))
}

function frozenAssetIds(scope) {
  if (!Array.isArray(scope?.assetIds) || !scope.assetIds.length || !scope.assetIds.every(assetId)
    || scope.count !== scope.assetIds.length) return
  const ids = scope.assetIds.map(String)
  if (new Set(ids).size === ids.length) return ids.sort().join(',')
}

function matchesProjectedInspectionInput(requested, input) {
  if (!object(input)) return false
  const actual = stableScope(input)
  if (actual === stableScope(requested)) return true
  return Array.isArray(requested.assetIds) && Object.keys(requested).every(key => ['assetIds', 'ips'].includes(key))
    && actual === stableScope({ assetIds: requested.assetIds })
}

function completedInspectionEvidence(own, names, run, origin, saved) {
  if (!origin) return
  const start = origin.value?.result ?? origin.value
  const originalScope = start?.scope ?? (object(origin.args.scope) ? { requested: origin.args.scope } : undefined)
  const latest = records(own, name => names.get(name) === 'get_composition_run')
    .findLast(record => record.call.seq > origin.call.seq && record.args.run_id === run.run_id)
  const value = latest?.value?.ok === true ? latest.value.result : saved
  if (value?.status !== 'completed') return { scope: originalScope, statusNode: 'status', completed: false }
  if (value.run_id !== run.run_id || value.composition_id !== run.workflow || !object(value.scope)) return
  const before = start?.scope?.requested ?? start?.input?.scope ?? originalScope?.requested
  const after = value.scope.requested
  const declaredStatus = value.detail_nodes?.status
  const statusNode = Array.isArray(declaredStatus) && declaredStatus.includes('root/status') ? 'root/status' : 'status'
  if (object(before) && (object(after) ? stableScope(before) !== stableScope(after)
    : after !== undefined || Object.keys(before).length > 0)) {
    // Completed runs may project away requested filters. Recover them only for the same frozen batch.
    const originalIds = frozenAssetIds(originalScope), completedInput = value.input?.scope
    if ((after !== undefined && (!object(after) || Object.keys(after).length)) || !Object.keys(before).length
      || !matchesProjectedInspectionInput(before, completedInput)
      || !originalIds || originalIds !== frozenAssetIds(value.scope) || !time(originalScope.frozen_at)
      || value.scope.frozen_at !== originalScope.frozen_at) return
    return { scope: { ...value.scope, requested: before }, statusNode, completed: true }
  }
  return { scope: value.scope, statusNode, completed: true }
}

function inspectionReportEvidence(prior, origin, run) {
  const report = records(prior, name => name === 'export_security_report').findLast(({ call, args, receipt }) => {
    const meta = receipt?.data.meta
    return call.seq > (origin?.call.seq ?? Infinity) && args.kind === 'inspection'
      && (args.run_id === undefined || args.run_id === run.run_id)
      && meta?.schema_version === 'security-report/v1' && meta.kind === 'inspection'
      && meta.source?.kind === 'inspection' && meta.source.run_id === run.run_id
      && meta.inspection_handoff?.run_id === run.run_id
      && meta.inspection_handoff.composition_id === run.workflow
  })
  if (!report) return
  const snapshot = report.receipt.data.meta.inspection_handoff
  const ids = frozenAssetIds(snapshot.scope)
  if (!ids || !time(snapshot.scope.frozen_at) || !Array.isArray(snapshot.items)
    || snapshot.items.length !== snapshot.scope.count
    || !snapshot.items.every(item => object(item) && assetId(item.assetId))
    || snapshot.items.map(item => String(item.assetId)).sort().join(',') !== ids) return
  return { snapshot, callId: report.callId }
}

function pendingInspectionRead(run_id, names, operation, args) {
  const tool = [...names].find(([, raw]) => raw === operation)?.[0]
  return { state: 'unknown', run_id, ...(tool && { next_read: { tool, arguments: { run_id, ...args } } }) }
}

function inInspectionScope(item, scope) {
  const selected = scope.assetIds, requested = scope.requested
  if (selected !== undefined && (!Array.isArray(selected) || !selected.every(assetId)
    || scope.count !== undefined && selected.length !== scope.count || !selected.some(id => String(id) === String(item.assetId)))) return false
  if (!object(requested)) return Array.isArray(selected)
  if (requested.assetIds !== undefined && (!Array.isArray(requested.assetIds)
    || !requested.assetIds.some(id => assetId(id) && String(id) === String(item.assetId)))) return false
  if (requested.ips !== undefined && (!Array.isArray(requested.ips)
    || !requested.ips.some(ip => typeof ip === 'string' && isIP(ip) && ipIdentity(ip) === ipIdentity(item.ip)))) return false
  if (Array.isArray(selected)) return true
  const filters = Object.keys(requested)
  return filters.length > 0 && filters.every(key => key === 'assetIds' || key === 'ips')
}

function selectedOffline(prior, request, resolveTool) {
  const ordinal = request.trim().match(/^(?:选\s*)?(?:第\s*)?([\d一二三四五六七八九十]+)\s*(?:台|项)?[。！!]?$/u)?.[1]
  if (!ordinal) return
  const index = /^\d+$/u.test(ordinal) ? Number(ordinal) : ['一', '二', '三', '四', '五', '六', '七', '八', '九', '十'].indexOf(ordinal) + 1
  const { user } = context(prior)
  if (!user) return
  const listing = records(prior, name => name === 'read_cross_module_evidence')
    .findLast(record => record.call.seq > user.seq && record.args.domain === 'inspection-offline')
  if (listing?.value?.state !== 'ambiguous') return
  const previous = inspectionOfflineHandoff(prior, resolveTool, false)
  if (previous.state !== 'ambiguous' || JSON.stringify(previous.candidates) !== JSON.stringify(listing.value.candidates)) return
  const candidate = previous.candidates[index - 1]
  return candidate ? { state: 'confirmed', candidate } : previous
}

export function inspectionOfflineHandoff(events, resolveTool, acceptsOrdinal = true) {
  const { own, user, prior, request = '' } = context(events)
  if (!own || businessAccessRequest(request)) return { state: 'unrelated' }
  if (!/离线|不在线|巡检.{0,22}(?:异常|查为什么)/u.test(request)) {
    return (acceptsOrdinal && selectedOffline(prior, request, resolveTool)) || { state: 'unrelated' }
  }
  const operations = ['inspection_routine', 'inspection_deep', 'get_composition_run', detailsTool]
  const names = canonical(resolveTool, INSPECTION, operations)
  const matchesStart = event => event.type === 'tool/call' && names.get(event.data.name)?.startsWith('inspection_')
  const mention = /巡检/u.test(request)
    || prior.some(matchesStart) && (/(?:刚才|上一轮|这台|那台|第一台).{0,26}(?:离线|不在线)/u.test(request)
      || !requestedIps(request).length && /为什么.{0,5}(?:离线|不在线)/u.test(request))
  if (!mention) return { state: 'unrelated' }
  if (denied.test(request) || !/为什么|为何|排查|排故|诊断|查.{0,5}原因/u.test(request)) return { state: 'disallowed' }

  let run
  try {
    const canon = name => names.get(name) ? `mcp__${INSPECTION}__${names.get(name)}` : undefined
    ;[run] = selectInspectionRuns(prior, undefined, canon, 'latest_completed')
  } catch { return { state: 'unknown' } }
  const origin = records(prior, name => names.get(name)?.startsWith('inspection_'))
    .find(record => record.value?.result?.run_id === run.run_id || record.value?.run_id === run.run_id)
  const report = inspectionReportEvidence(prior, origin, run)
  const { scope, statusNode, completed } = completedInspectionEvidence(own, names, run, origin, report?.snapshot) ?? {}
  if (!object(scope)) return { state: 'unknown', run_id: run.run_id }

  const details = records(own, name => names.get(name) === detailsTool).filter(record => record.args.run_id === run.run_id)
  const pages = details.map(record => inspectionPage(record, run.run_id, statusNode)).filter(Boolean)
  const status = completePages(pages, statusNode)
  const savedRows = completed && report && frozenAssetIds(scope) === frozenAssetIds(report.snapshot.scope)
    && scope.frozen_at === report.snapshot.scope.frozen_at
    ? report.snapshot.items.map(item => ({ item, callId: report.callId })) : undefined
  const node = status.rows || savedRows ? statusNode : 'root'
  const rows = status.rows ?? savedRows ?? completePages(pages, node).rows
  if (!rows) {
    if (!completed) return pendingInspectionRead(run.run_id, names, 'get_composition_run', {})
    if (status.nextOffset !== undefined) return pendingInspectionRead(run.run_id, names, detailsTool,
      { node_id: statusNode, offset: status.nextOffset, limit: 5 })
    return { state: 'unknown', run_id: run.run_id }
  }
  const observed = new Map()
  for (const { item, callId } of rows) {
    if (typeof item?.ip !== 'string' || !isIP(item.ip) || !assetId(item.assetId) || !time(item.observed_at)
      || !['offline', 'online'].includes(item.facts?.online)) continue
    if (!inInspectionScope(item, scope)) return { state: 'unknown', run_id: run.run_id }
    const key = JSON.stringify([item.ip, String(item.assetId)])
    const prior = observed.get(key)
    const stamp = Date.parse(item.observed_at)
    if (!prior || stamp > Date.parse(prior.item.observed_at)) observed.set(key, { item, callId, conflict: false })
    else if (stamp === Date.parse(prior.item.observed_at) && item.facts.online !== prior.item.facts.online) prior.conflict = true
  }
  const previousUser = context(prior).user
  const seenInPreviousTurn = previousUser && (origin.call.seq > previousUser.seq
    || details.some(record => record.call.seq > previousUser.seq && record.receipt?.seq < user.seq))
  const available = [...observed.values()].filter(({ item, conflict }) =>
    !conflict && item.status === 'abnormal' && item.facts.online === 'offline').map(({ item, callId }) => ({
      asset: { assetId: item.assetId, ip: item.ip, ...(typeof item.hostname === 'string' && { hostname: item.hostname }) },
      observed_at: item.observed_at, anomaly: 'offline', scope,
      source: { tool: callId === report?.callId ? 'export_security_report' : `mcp__${INSPECTION}__${detailsTool}`,
        call_id: callId, run_id: run.run_id, node_id: node },
    }))
  const ids = [...new Set([...request.matchAll(/(?:资产(?:编号|ID)?|设备(?:编号|ID))\s*[:：]?\s*([1-9][0-9]{0,19})(?![\d.])/giu)]
    .map(match => match[1]))]
  const ips = requestedIps(request)
  const candidates = ids.length
    ? available.filter(({ asset }) => ids.includes(String(asset.assetId)) && (!ips.length || ips.includes(ipIdentity(asset.ip))))
    : byCurrentTarget(available, request, item => item.asset, seenInPreviousTurn && !requestSubject(request, implicitOfflineWords), implicitOfflineWords)
  if (candidates.length === 1) return { state: 'confirmed', candidate: candidates[0] }
  return candidates.length ? { state: 'ambiguous', candidates } : { state: 'unknown', run_id: run.run_id }
}

function inventoryScope(args) {
  return Object.fromEntries(Object.keys(args).sort().filter(key => !['ip', 'pageNum', 'pageSize'].includes(key)).map(key => [key, args[key]]))
}

function requestsInventoryLookup(request) {
  return !denied.test(request)
    && /(?:看看|看下|看一下|核对|核实|确认|查一下|查下|查查).{0,76}(?:能不能纳管|能否纳管|是否已?纳管|台账(?:缺口|情况)|(?:有无|可否)纳管)/u.test(request)
    && !/(?:扫描|探测|(?:执行|发起|开始|确认|立即)纳管|登记(?!情况))/u.test(request)
}

export async function readThreatInventoryTarget(events, readIncident) {
  const { request = '' } = context(events)
  const ids = incidentIds(request), ips = ipv4s(request)
  if (ids.length !== 1 || ips.length > 1 || !requestsInventoryLookup(request)) return { state: 'unrelated' }
  const [incident_id] = ids
  try {
    const { value, digest } = await readIncident(incident_id)
    const incident = String(value?.code) === '200' ? value.data : undefined
    if (!digestPattern.test(digest ?? '') || incident?.incidentId !== incident_id
      || isIP(typeof incident.targetIp === 'string' ? incident.targetIp : '') !== 4
      || ips.length === 1 && incident.targetIp !== ips[0]) return { state: 'unknown', incident_id }
    // The endpoint does not define how an incident's separate scope maps to SOC inventory filters.
    if (incident.scope != null && incident.scope !== 'visible_soc_inventory') {
      return { state: 'unknown', reason: 'inventory_scope_unmapped', incident_id }
    }
    return { state: 'target', ip: incident.targetIp, scope: {}, incident_ref: {
      incident_id, source_id: correlate, operation: incidentOperation, target_digest: digest,
      observed_at: new Date().toISOString(),
    } }
  } catch { return { state: 'unknown', incident_id } }
}

function verifiedThreatTarget(own, user, incidentId) {
  const evidence = threatTargetAttempt(own, user)
  const value = evidence?.value, source = value?.incident_ref
  if (value?.state !== 'target' || !id(evidence.callId) || !object(value.scope) || Object.keys(value.scope).length
    || !time(source?.observed_at) || isIP(typeof value.ip === 'string' ? value.ip : '') !== 4
    || source.incident_id !== incidentId || source.source_id !== correlate || source.operation !== incidentOperation
    || !digestPattern.test(source.target_digest ?? '')) return
  return { ip: value.ip, seq: evidence.receipt.seq, reference: { ...source, evidence_call_id: evidence.callId } }
}

function threatTargetAttempt(own, user) {
  return records(own, name => name === 'read_cross_module_evidence')
    .findLast(record => record.call.seq > user.seq && record.args.domain === THREAT_INVENTORY_TARGET)
}

export function threatInventoryPlan(events, resolveTool) {
  const { own, user, request = '' } = context(events)
  const incidents = incidentIds(request)
  if (!own || incidents.length !== 1 || ipv4s(request).length > 1 || !requestsInventoryLookup(request)) return
  if (!threatTargetAttempt(own, user)) return { step: 'resolve_incident', tool: 'read_cross_module_evidence', args: { domain: THREAT_INVENTORY_TARGET } }
  const target = verifiedThreatTarget(own, user, incidents[0])
  if (!target) return { step: 'stopped', reason: 'incident_unverified' }
  if (records(own, name => name === 'asset_onboarding').some(record => record.call.seq > target.seq && record.args.action === 'inventory_lookup')) {
    return { step: 'stopped', reason: 'handoff_attempted' }
  }
  const names = canonical(resolveTool, 'soc-readonly', [ASSET_LIST])
  const tool = [...names.keys()][0]
  if (!tool) return { step: 'stopped', reason: 'inventory_source_unavailable' }
  const attempt = records(own, name => name === tool).findLast(record => record.call.seq > target.seq
    && record.args.ip === target.ip && record.args.pageNum === 1 && !Object.keys(inventoryScope(record.args)).length)
  if (!attempt) return { step: 'read_inventory', tool, args: { ip: target.ip, pageNum: 1, pageSize: 200 } }
  if (inventoryGapHandoff(events, resolveTool).state === 'candidate') {
    return { step: 'handoff', tool: 'asset_onboarding', args: { action: 'inventory_lookup' } }
  }
  const result = attempt.value?.data ?? attempt.value
  if (['200', '0'].includes(String(attempt.value?.code)) && Array.isArray(result.rows)
    && result.rows.length > 0 && result.total === result.rows.length
    && result.rows.every(row => row?.ip === target.ip && assetId(row.assetId ?? row.id))) {
    const asset_ids = [...new Set(result.rows.map(row => String(row.assetId ?? row.id)))]
    if (asset_ids.length === result.rows.length) return { step: 'stopped', reason: 'verified_inventory_match', ip: target.ip, asset_ids }
  }
  return { step: 'stopped', reason: 'no_verified_inventory_gap' }
}

function inventoryGap(record, scope) {
  const { args, value } = record
  if (isIP(args.ip ?? '') !== 4 || args.pageNum !== 1 || !['200', '0'].includes(String(value?.code))) return
  const result = value.data ?? value
  const observed_at = observTime(record)
  if (!observed_at || result.total !== 0 || !Array.isArray(result.rows) || result.rows.length) return
  return { state: 'candidate', ip: args.ip, scope, observed_at,
    source: { tool: 'mcp__soc-readonly__list_soc_asset', call_id: record.callId } }
}

function faultInventoryMatches(events, resolveTool) {
  const group = 'troubleshooting-compositions', start = 'diagnose_device_offline'
  const names = canonical(resolveTool, group, [start, detailsTool])
  const recordsForGroup = records(events, name => Boolean(names.get(name)))
  const runs = new Map()
  for (const record of recordsForGroup) {
    if (names.get(record.call.data.name) !== start) continue
    const run = record.value?.ok === true && record.value.result
    const target = record.args.asset
    if (!id(run?.run_id) || run.composition_id !== 'troubleshooting-device-offline'
      || run.workflow !== undefined && run.workflow !== run.composition_id || isIP(target?.ip ?? '') !== 4
      || run.scope?.requested?.asset?.ip !== target.ip || run.scope.requested.asset.assetId !== target.assetId) continue
    runs.set(run.run_id, runs.has(run.run_id) ? undefined : { run, target, seq: record.call.seq })
  }
  const lookups = []
  for (const record of recordsForGroup) {
    if (names.get(record.call.data.name) !== detailsTool) continue
    const detail = record.value?.ok === true && record.value.result
    const runId = record.args.run_id, origin = runs.get(runId)
    if (!origin || record.call.seq <= origin.seq || detail?.run_id !== runId || detail.node_id !== record.args.node_id
      || detail.offset !== (record.args.offset ?? 0) || !Array.isArray(detail.items)) continue
    for (const item of detail.items) {
      if (item?.run_id !== runId || item.check !== 'resolve' || !id(item.node_id)
        || !Array.isArray(item.request_attempts) || !Array.isArray(item.raw_receipt_refs)) continue
      const ip = origin.target.ip
      const attempt = item.request_attempts.find(source => source?.source_id === 'ai-soc-master' && source.name === ASSET_LIST
        && source.status === 'completed' && source.response_received === true && id(source.id))
      const reference = item.raw_receipt_refs.find(ref => ref?.run_id === runId && ref.node_id === item.node_id && ref.receipt_id === attempt?.id)
      const observed_at = time(item.observed_at) ? item.observed_at : time(item.recorded_at) ? item.recorded_at : observTime(record)
      const verifiedGap = item.executed === true && item.execution_status === 'completed' && item.status === 'unknown'
        && item.ready === false && item.exact_matches?.asset === 0 && Array.isArray(item.candidates?.asset) && !item.candidates.asset.length
        && attempt && reference && observed_at
      lookups.push({ ip, scopeKey: JSON.stringify([group, origin.target.assetId ?? null]), seq: record.call.seq,
        candidate: verifiedGap ? { state: 'candidate', ip, scope: origin.run.scope,
        observed_at, source: { tool: `mcp__${group}__${detailsTool}`, call_id: record.callId,
          run_id: runId, node_id: item.node_id, receipt_id: reference.receipt_id } } : undefined })
    }
  }
  return lookups
}

export function inventoryGapHandoff(events, resolveTool) {
  const { own, user, prior, request = '' } = context(events)
  if (!prior || !requestsInventoryLookup(request)) return { state: 'unrelated' }
  const names = canonical(resolveTool, 'soc-readonly', [ASSET_LIST])
  const ips = ipv4s(request), incidents = incidentIds(request)
  const explicit = requestedIps(request).length > 0
  const previousUser = context(prior).user
  const implicit = !explicit && Boolean(previousUser) && !requestSubject(request, implicitInventoryWords)
  const threat = incidents.length === 1 && verifiedThreatTarget(own, user, incidents[0])
  if (incidents.length > 1 || incidents.length && !threat && ips.length !== 1) return { state: 'unknown' }
  const lookups = incidents.length ? [] : faultInventoryMatches(prior, resolveTool)
  const latestByTarget = new Map()
  for (const record of records(own, name => names.get(name) === ASSET_LIST)) {
    if (isIP(record.args.ip ?? '') !== 4) continue
    const scope = inventoryScope(record.args)
    if (threat) {
      if (record.call.seq <= threat.seq || record.args.ip !== threat.ip || Object.keys(scope).length) continue
    } else if (record.call.seq >= user.seq && (ips.length !== 1 || record.args.ip !== ips[0])) continue
    const candidate = inventoryGap(record, scope)
    if (threat && candidate) candidate.source.incident_ref = threat.reference
    lookups.push({ ip: record.args.ip, scopeKey: JSON.stringify(scope), seq: record.call.seq, candidate })
  }
  for (const lookup of lookups.sort((left, right) => left.seq - right.seq)) {
    if (!explicit && !threat && (!implicit || lookup.seq <= previousUser.seq)) continue
    latestByTarget.set(JSON.stringify([lookup.ip, lookup.scopeKey]), lookup.candidate)
  }
  const candidates = byCurrentTarget([...latestByTarget.values()].filter(Boolean), request, candidate => candidate, Boolean(threat) || implicit)
  if (candidates.length === 1) return candidates[0]
  return { state: candidates.length > 1 ? 'ambiguous' : 'unknown' }
}

export function assetOnboardingBackground(events, sessionId) {
  const { prior, request = '' } = context(events)
  const threat = /\bINC-\d{8}-\d{6}\b|威胁研判/u.test(request)
  if (!prior || !/(?:纳管|资产|这批|刚才|这个发现)/u.test(request)
    || !threat && !/(?:策略|处置).*建议|(?:研判|分析).{0,18}(?:资产|设备)|(?:资产|设备).{0,18}(?:研判背景|背景)/u.test(request)
    || /取消|停止|(?:执行|提交|下发|审批|立即|确认)(?:策略|处置|动作|变更)/u.test(request)) return { state: 'unrelated' }
  if (threat && (!/(?:参考|结合|核对|查看).{0,30}(?:纳管|资产)/u.test(request) || ipv4s(request).length !== 1)) return { state: 'unknown' }
  const batches = new Map()
  for (const record of records(prior, name => name === 'asset_onboarding')) {
    const value = record.value
    if (!['commit', 'receipt'].includes(record.args.action) || value?.schema_version !== 'asset-onboarding/v1'
      || value.group_id !== 'asset-management' || value.session_id !== sessionId || value.kind !== 'receipt'
      || !id(value.preview_digest) || !Array.isArray(value.handoff_assets)) continue
    batches.set(value.preview_digest, record)
  }
  const grouped = []
  for (const { callId, value } of batches.values()) {
    const candidates = byCurrentTarget(value.handoff_assets.filter(item => assetId(item?.assetId) && typeof item.ip === 'string'
      && Boolean(isIP(item.ip)) && time(item.observed_at)).map(item => ({
      asset: { assetId: item.assetId, ip: item.ip }, observed_at: item.observed_at,
      registration_effect: ['newly_observed', 'reused'].includes(item.registration_effect) ? item.registration_effect : 'unknown',
      scope: { preview_digest: value.preview_digest }, source: { tool: 'asset_onboarding', call_id: callId },
    })), request, item => item.asset, true)
    if (candidates.length) grouped.push(candidates)
  }
  if (grouped.length === 1 && (!threat || grouped[0].length === 1)) return { state: 'confirmed', candidates: grouped[0] }
  return { state: grouped.length ? 'ambiguous' : 'unknown' }
}
