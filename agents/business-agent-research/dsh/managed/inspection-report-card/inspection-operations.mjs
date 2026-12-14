import { BlockList, isIP } from 'node:net'
import {
  buildAdvice, codeLabel as adviceCodeLabel, EXECUTION_BOUNDARY, failureReason, inspectionGapGuidance,
  safeEvidenceJson, safeText, selectInspectionPlans,
} from './advice.mjs'

export function cidrMatch(ip, cidr) {
  const [address, prefix, extra] = cidr.split('/'), family = isIP(address), bits = family === 4 ? 32 : 128
  if (!family || prefix === undefined || extra !== undefined || !/^\d+$/.test(prefix) || +prefix > bits) throw new Error(`CIDR 无效：${cidr}`)
  const block = new BlockList(); block.addSubnet(address, +prefix, family === 4 ? 'ipv4' : 'ipv6')
  return isIP(ip) === family && block.check(ip, family === 4 ? 'ipv4' : 'ipv6')
}

export function selectedRuleTypes(input) {
  const types = input.ruleTypes ?? ['REQUIRED', 'FORBIDDEN']
  if (!Array.isArray(types) || !types.length || types.some(type => !['REQUIRED', 'FORBIDDEN'].includes(type)) || new Set(types).size !== types.length) throw new Error('ruleTypes 须为不重复的 REQUIRED/FORBIDDEN 列表')
  return [...types].sort()
}

export function matches(asset, selector, layers) {
  if (!selector || selector.bizIds?.length || !['ASSETS', 'ALL', null, undefined].includes(selector.scope)) throw new Error('规则含当前无法解析的选择条件')
  const hasCriteria = ['cidrs', 'networkTiers', 'assetTypes'].some(key => selector[key]?.length)
  if (!hasCriteria && selector.scope !== 'ALL') throw new Error('规则没有明确的目标条件')
  if (selector.networkTiers?.length && !Array.isArray(layers)) throw new Error('网络层目录未成功冻结，无法核对规则 networkTiers')
  const layer = asset.layerId == null ? undefined : layers?.find(layer => layer.category === 'network_tier' && String(layer.id) === String(asset.layerId))
  const networkTier = asset.networkTier ?? layer?.code
  return (!selector.cidrs?.length || selector.cidrs.some(value => isIP(value) ? asset.ip === value : cidrMatch(asset.ip ?? '', value))) && (!selector.networkTiers?.length || selector.networkTiers.includes(networkTier)) && (!selector.assetTypes?.length || selector.assetTypes.includes(asset.assetType))
}

export function applicableRule(rule) {
  if (rule.selectorIssues?.some(issue => issue?.reason !== 'LAYER_NOT_FOUND') || !['FORBIDDEN', 'REQUIRED'].includes(rule.ruleType) || rule.allowedPorts || rule.destPort && (!/^\d+$/.test(String(rule.destPort)) || Number(rule.destPort) < 1 || Number(rule.destPort) > 65535) || rule.protocol && !['tcp', 'udp', 'icmp'].includes(String(rule.protocol).toLowerCase())) throw new Error('当前证据无法解释该规则的选择条件或策略条件，未核查路径')
}

export const inputSchema = {
  type: 'object', additionalProperties: false, required: ['scope'], properties: {
    scope: { type: 'object', additionalProperties: false, minProperties: 1, properties: {
      all: { type: 'boolean', const: true },
      assetIds: { type: 'array', minItems: 1, items: { type: 'integer', minimum: 1 }, uniqueItems: true },
      ips: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 }, uniqueItems: true },
      cidrs: { type: 'array', minItems: 1, items: { type: 'string', minLength: 3 }, uniqueItems: true },
      assetTypes: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 }, uniqueItems: true },
      layerIds: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 }, uniqueItems: true },
      networkTiers: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 }, uniqueItems: true },
      deptIds: { type: 'array', minItems: 1, items: { type: 'integer', minimum: 1 }, uniqueItems: true },
    } },
    ruleTypes: { type: 'array', minItems: 1, uniqueItems: true, items: { type: 'string', enum: ['REQUIRED', 'FORBIDDEN'] } },
    reachability: { type: 'object', additionalProperties: false, required: ['srcIp', 'dstIp'], properties: {
      srcIp: { type: 'string' }, dstIp: { type: 'string' }, mode: { type: 'string', enum: ['FULL', 'MUST_PASS'] },
      via: { type: 'array', minItems: 1, items: { type: 'string' } }, port: { type: 'integer', minimum: 1, maximum: 65535 }, protocol: { type: 'string', enum: ['tcp', 'udp', 'icmp'] },
    } },
  },
}

export function rows(value) {
  const result = value.rows ?? value.data?.rows ?? value.data?.records ?? value.data?.list ?? value.data
  if (!Array.isArray(result)) throw new Error('上游响应缺少列表，不能作为空结果')
  return result
}
function preparationError(code, message, details) {
  return Object.assign(new Error(`${message}；${JSON.stringify({ code, ...details })}`), { code, reasonCode: code, details })
}
export function reachabilityGap(ruleTypes) {
  return preparationError('REACHABILITY_INPUT_REQUIRED', '没有适用于冻结范围和所选类型的可达性规则；须补充实际连接参数，本次未创建运行', { missingFields: ['reachability.srcIp', 'reachability.dstIp'], ruleTypes })
}

function stableAssetTotal(reply, expected) {
  const total = reply.total ?? reply.data?.total
  if (!Number.isSafeInteger(total) || total < 0 || expected !== undefined && expected !== total) {
    throw new Error('资产分页总数缺失或运行期间变化，请重新提交')
  }
  return total
}

function addAssetPage(assets, page) {
  for (const asset of page) {
    if (!Number.isSafeInteger(asset.assetId) || asset.assetId <= 0) throw new Error('资产记录缺少稳定 ID')
    assets.set(String(asset.assetId), asset)
  }
}

async function listAssets(request, connection, signal, deptId, context) {
  const assets = new Map()
  let expected
  for (let pageNum = 1; ; pageNum++) {
    signal.throwIfAborted()
    const reply = await request(connection, 'list_soc_asset', { pageNum, pageSize: 200, includeUnits: true, ...(deptId ? { deptId } : {}) }, signal, context)
    const page = rows(reply)
    expected = stableAssetTotal(reply, expected)
    const before = assets.size
    addAssetPage(assets, page)
    if (assets.size > expected) throw new Error('资产分页结果超过声明总数，请重新提交')
    if (assets.size === expected) return [...assets.values()]
    if (!page.length || assets.size === before) throw new Error('资产分页未完整返回，未创建运行')
  }
}

function validateScope(scope) {
  if (!scope || !Object.keys(scope).length || scope.all && Object.keys(scope).length > 1) {
    throw new Error('须提供明确范围；全部资产不能与其他筛选混用')
  }
  for (const ip of scope.ips ?? []) if (!isIP(ip)) throw new Error(`IP 无效：${ip}`)
  for (const cidr of scope.cidrs ?? []) cidrMatch('', cidr)
}

function validateReachability(reachability, ruleTypes) {
  if (!reachability) return
  const missingFields = ['srcIp', 'dstIp'].filter(key => !reachability[key]).map(key => `reachability.${key}`)
  if (reachability.mode === 'MUST_PASS' && !reachability.via?.length) missingFields.push('reachability.via')
  if (missingFields.length) throw preparationError('REACHABILITY_INPUT_REQUIRED', '可达性连接参数缺失，本次未创建运行', { missingFields })
  if (!isIP(reachability.srcIp) || !isIP(reachability.dstIp)) throw new Error('可达性源、目的必须为有效 IP')
  if (!ruleTypes.includes('REQUIRED')) throw preparationError('REACHABILITY_RULE_TYPE_CONFLICT', '显式连接检查为 REQUIRED，不能使用排除 REQUIRED 的规则筛选', { ruleTypes })
}

async function readScopeAssets(request, scope, connection, signal, context) {
  if (scope.assetIds && !scope.deptIds) {
    return Promise.all(scope.assetIds.map(async assetId => {
      const reply = await request(connection, 'get_soc_asset_by_asset_id', { assetId }, signal, context)
      if (reply.data?.assetId !== assetId) throw new Error('指定资产不存在或返回身份不一致；请核对 ID，本次未创建运行')
      return reply.data
    }))
  }
  const groups = []
  // 部门列表包含下级部门，保留上游范围语义。
  for (const deptId of scope.deptIds ?? [undefined]) groups.push(await listAssets(request, connection, signal, deptId, context))
  return groups.flat()
}

function assetMatchesScope(asset, scope) {
  return (!scope.assetIds || scope.assetIds.includes(asset.assetId))
    && (!scope.ips || scope.ips.includes(asset.ip))
    && (!scope.cidrs || scope.cidrs.some(cidr => cidrMatch(asset.ip ?? '', cidr)))
    && (!scope.assetTypes || scope.assetTypes.includes(asset.assetType))
    && (!scope.layerIds || scope.layerIds.includes(String(asset.layerId)))
    && (!scope.networkTiers || scope.networkTiers.includes(asset.networkTier))
}

const snapshotAssetFields = ['assetId', 'ip', 'hostname', 'assetType', 'hostAssetId', 'deptId', 'layerId', 'networkTier', 'status', 'online', 'onlineBasis', 'lastSeenAt', 'lastProbeAt', 'probeState', 'onlineWindowMinutes', 'heartbeatWindowSeconds', 'stateEvidence']
function projectSnapshotAsset(asset) {
  return Object.fromEntries(snapshotAssetFields.filter(key => Object.hasOwn(asset, key)).map(key => [key, asset[key]]))
}

function selectScopeAssets(loaded, scope) {
  const unique = new Map(loaded.map(asset => [asset.assetId, asset]))
  const inventory = [...unique.values()]
  const assets = inventory.filter(asset => assetMatchesScope(asset, scope)).sort((a, b) => a.assetId - b.assetId)
  if (!assets.length) throw new Error('所选范围没有资产；请核对范围，本次未创建运行')
  if (scope.assetIds?.some(id => !unique.has(id))) throw new Error('部分指定资产不存在或不在部门范围内；请核对 ID')
  if (scope.ips?.some(ip => !inventory.some(asset => asset.ip === ip))) throw new Error('部分指定 IP 没有对应资产；请核对 IP')
  const ambiguities = scope.assetIds ? [] : (scope.ips ?? []).map(ip => ({ ip, candidates: assets.filter(asset => asset.ip === ip).map(projectSnapshotAsset) })).filter(item => item.candidates.length > 1)
  if (ambiguities.length) throw preparationError('AMBIGUOUS_ASSET_IP', 'IP 对应多个真实资产，请使用 assetIds 或其他范围条件消歧，本次未创建运行', { ambiguities })
  return assets
}

async function prepareScope(request, input, config, signal, context) {
  const scope = input.scope
  validateScope(scope)
  const ruleTypes = selectedRuleTypes(input)
  validateReachability(input.reachability, ruleTypes)
  const connection = config.connections?.master
  if (!connection) throw new Error('未绑定资产连接')
  const loaded = await readScopeAssets(request, scope, connection, signal, context)
  const assets = selectScopeAssets(loaded, scope)
  return { connection, scope: { requested: scope, frozen_at: new Date().toISOString(), count: assets.length, assetIds: assets.map(asset => asset.assetId), ruleTypes }, assets: assets.map(projectSnapshotAsset) }
}

async function readRules(request, config, signal, context) {
  try {
    const rules = rows(await request(config.connections.graph, 'get_graph_compliance_rules', {}, signal, context))
    if (rules.some(rule => !rule || typeof rule !== 'object' || Array.isArray(rule))) throw new Error('规则列表包含无效记录，不能作为零规则')
    return { rules, rules_error: undefined }
  } catch (error) {
    signal.throwIfAborted()
    return { rules: [], rules_error: error.message }
  }
}

async function readLayers(request, connection, signal, context) {
  let layers
  try {
    const directory = rows(await request(connection, 'list_soc_layer', {}, signal, context))
    if (directory.some(layer => !layer || layer.id == null || typeof layer.code !== 'string' || typeof layer.category !== 'string')) {
      throw new Error('网络层目录记录缺少 id/code/category，不能作为完整映射')
    }
    layers = directory.map(layer => ({ id: layer.id, code: layer.code, category: layer.category }))
    return { layers, layers_error: undefined, layers_observed_at: new Date().toISOString() }
  } catch (error) {
    signal.throwIfAborted()
    return { layers, layers_error: error.message, layers_observed_at: undefined }
  }
}

function assertFrozenConnections(fingerprints, fingerprint) {
  for (const [id, value] of Object.entries(fingerprints)) {
    if (value !== fingerprint(id)) throw new Error('准备期间连接已变化，请重新提交')
  }
}

export function createInspectionPreparation(request, fingerprint) {
  async function prepare(input, config, signal, withRules = false, context) {
    const fingerprints = Object.fromEntries([...new Set(Object.values(config.connections ?? {}))].map(id => [id, fingerprint(id)]))
    const snapshot = { ...await prepareScope(request, input, config, signal, context), connection_fingerprints: fingerprints }
    assertFrozenConnections(fingerprints, fingerprint)
    if (!withRules || input.reachability) return snapshot

    const { rules: incoming, rules_error } = await readRules(request, config, signal, context)
    assertFrozenConnections(fingerprints, fingerprint)
    const ruleTypes = snapshot.scope.ruleTypes
    const rules = incoming.filter(rule => ruleTypes.includes(rule.ruleType) || input.ruleTypes === undefined && !['REQUIRED', 'FORBIDDEN'].includes(rule.ruleType))
    const enabledRules = rules.filter(rule => rule.enabled === true || rule.enabled === 1)
    if (!rules_error && !enabledRules.length) throw reachabilityGap(ruleTypes)
    const needsLayers = !rules_error && enabledRules.some(rule => rule.sourceSelector?.networkTiers?.length || rule.destSelector?.networkTiers?.length)
    const layers = needsLayers ? await readLayers(request, snapshot.connection, signal, context)
      : { layers: undefined, layers_error: undefined, layers_observed_at: undefined }
    assertFrozenConnections(fingerprints, fingerprint)
    return { ...snapshot, rules, rules_error, rules_frozen_at: new Date().toISOString(), graphConnection: config.connections.graph, ...layers }
  }

  async function snapshot(input, config, context, withRules = false) {
    const shared = context.shared
    if (!shared) return prepare(input, config, context.signal, withRules, context)
    if (shared.connection !== config.connections.master
      || JSON.stringify(shared.scope?.requested) !== JSON.stringify(input.scope)
      || JSON.stringify(shared.scope?.ruleTypes) !== JSON.stringify(selectedRuleTypes(input))
      || !Object.values(config.connections ?? {}).every(id => Object.hasOwn(shared.connection_fingerprints ?? {}, String(id)) && shared.connection_fingerprints[id] === fingerprint(String(id)))
      || withRules && !input.reachability && (!Array.isArray(shared.rules) || shared.graphConnection !== config.connections.graph)) {
      throw new Error('运行快照与范围、规则或连接不一致；保留原范围，本次不重新准备')
    }
    return shared
  }
  async function scopeItems(input, config, context, withRules = false) {
    const frozen = await snapshot(input, config, context, withRules)
    return { ...input, items: frozen.assets }
  }

  return { prepare, snapshot, scopeItems }
}

/** 巡检直接呈现SOC当前状态；来源证据保留，不在本端重新判定时效或覆盖状态。 */
export function classifyStatus(asset) {
  const facts = { online: asset.online, onlineBasis: asset.onlineBasis, lastSeenAt: asset.lastSeenAt, lastProbeAt: asset.lastProbeAt, probeState: asset.probeState, stateEvidence: asset.stateEvidence }
  if (asset.online === 'online') return { status: 'normal', message: '在线', facts }
  if (asset.online === 'offline') return { status: 'abnormal', message: '离线', facts, recommendation: '核实设备离线情况；尚未执行处置。' }
  if (asset.online === 'unknown') return { status: 'unknown', message: 'SOC未采集到状态数据', facts }
  return { status: 'unknown', message: 'SOC未返回有效状态字段', facts }
}

/** 业务结论与执行完成性分离：unknown 只有明确的上游业务终态才算完成。 */
export function withCompletion(kind, item) {
  let reasonCode = item?.reasonCode
  const businessComplete = kind === 'status' && item?.facts?.online === 'unknown'
    || kind === 'baseline' && ['NO_TEMPLATE', 'NO_DATA'].includes(reasonCode)
    || kind === 'reachability' && reasonCode === 'NO_MATCHING_PAIRS'
  if (kind === 'status' && item?.status === 'unknown' && item?.facts?.online === 'unknown') reasonCode ??= 'SOC_STATUS_NOT_COLLECTED'
  const complete = item?.complete !== false && !item?.error && (
    ['normal', 'abnormal', 'not_applicable'].includes(item?.status)
    || item?.status === 'unknown' && businessComplete
  )
  return { ...item, ...(reasonCode ? { reasonCode } : {}), complete }
}

export function summary(kind, items, context, executionStatus = 'unknown') {
  const shared = context.shared ?? {}, generatedAt = new Date().toISOString()
  const connections = Object.keys(shared.connection_fingerprints ?? {}).map(connectionId => ({ connectionId }))
  const source = { connections, connection_fingerprints: shared.connection_fingerprints ?? {}, ...(shared.graphConnection ? { graphConnection: shared.graphConnection } : {}) }
  items = items.map(item => withCompletion(kind, item))
  const complete = (items.length > 0 || ['routine', 'deep'].includes(kind)) && items.every(item => item.complete)
  return { kind, run_id: context.runId, generated_at: generatedAt, execution_status: executionStatus, source, scope: shared.scope, complete, status: complete ? 'completed' : 'incomplete',
    counts: Object.fromEntries(['normal', 'abnormal', 'unknown', 'not_applicable', 'failed'].map(status => [status, items.filter(item => item.status === status).length])), items }
}

export function assetItem(asset, result) {
  return { assetId: asset.assetId, ...(asset.hostAssetId === undefined ? {} : { hostAssetId: asset.hostAssetId }), ip: asset.ip, hostname: asset.hostname, observed_at: new Date().toISOString(), ...result }
}

/** 父检查不能凭 completed 标签掩盖失败、缺证据或未执行的子结果。 */
export function checkComplete(check) {
  if (!check || check.status !== 'completed' || check.complete === false || check.error) return false
  if (Array.isArray(check.items) && !check.items.every(item => withCompletion(check.kind, item).complete)) return false
  if (check.checks && !Object.values(check.checks).every(checkComplete)) return false
  return true
}

const obj = (v) => v && typeof v === 'object' && !Array.isArray(v) ? v : {}
const list = (v) => Array.isArray(v) ? v : []
const unique = (v) => [...new Set(v)]
const secret = /password|passwd|token|api.?key|secret|private.?key|credential|authorization|cookie/i
const businessFields = new Set(('id vulnerabilityId vulnerability_id cve cveId cve_id cveIds name title description detail details severity severityName severityLevel riskLevel risk_level level score cvss cvssScore cvssVector cvssVersion recommendation recommendations solution solutions remediation fix fixSuggestion repairAdvice repairSuggestion advice suggestion suggestions references reference url source sourceId sourceName sourceAssetId assetId hostAssetId software softwareName product vendor version affectedVersion affectedVersions fixedVersion patch patchId port protocol service status state detectedAt firstSeenAt lastSeenAt observed_at observedAt recorded_at checked_at scanTime scan_time discoveryTime publishTime updatedAt createTime updateTime exploit evidence component path').split(' '))
function vulnerabilityFields(source, project) {
  const fields = Object.create(null)
  for (const [key, value] of Object.entries(source)) {
    if (!businessFields.has(key) || secret.test(key)) continue
    const field = project(value)
    if (field !== undefined) fields[key] = field
  }
  return fields
}

/** 独立漏洞业务投影，不将原响应、凭据或未知嵌套对象直接公开。 */
function vulnerabilityRecord(view, value) {
  const { safeProjection } = view
  const ancestors = new Set()
  const visit = (v, depth) => {
    if (typeof v === 'string') return safeProjection(v)
    if (v === null || typeof v === 'boolean' || typeof v === 'number' && Number.isFinite(v)) return v
    if (!v || typeof v !== 'object') return undefined
    if (depth > 32 || ancestors.has(v)) return '[结构无法安全展开]'
    ancestors.add(v)
    const child = field => visit(field, depth + 1)
    const out = Array.isArray(v) ? v.map(child).filter(field => field !== undefined) : vulnerabilityFields(v, child)
    ancestors.delete(v)
    return out
  }
  return obj(visit(value, 0))
}
function assetId(view, value) {
  const { text } = view
  const id = text(value).trim()
  if (!id || ['null', 'undefined', 'any', '-', '0'].includes(id.toLowerCase())) return undefined
  if (/^\d+$/.test(id)) return BigInt(id).toString() === '0' ? undefined : BigInt(id).toString()
  return id
}
const reasons = { NO_TEMPLATE: '设备未绑定基线模板', NO_DATA: 'SOC未采集到基线数据', SOC_STATUS_UNKNOWN: 'SOC未采集到状态数据', NO_DEVICE_RECORD: '冻结范围内设备没有返回检查明细', MISSING_ITEMS: '未返回检查明细数组' }
function sourceSections(view, result) {
  const { text } = view
  if (result.checks && typeof result.checks === 'object' && !Array.isArray(result.checks)) return Object.entries(result.checks).map(([kind, value]) => ({ kind: text(obj(value).kind) || kind, source: obj(value) }))
  return [{ kind: text(result.kind) || 'inspection', source: result }]
}
/** 业务状态与读取失败分开：403等真实错误不能被空模板或未采集原因覆盖。 */
function hasReadFailure(view, item) {
  const { text } = view
  const facts = obj(item.facts)
  return ['failed', 'partial', 'incomplete', 'not_executed', 'not_checked'].includes(text(item.status)) || [item, facts, obj(facts.report), obj(facts.readiness)].some(value => !!value.error || list(value.errors).length > 0)
}
function baselineSocReason(view, item) {
  const { text } = view
  if (hasReadFailure(view, item)) return ''
  const facts = obj(item.facts), report = obj(facts.report), ready = obj(facts.readiness), run = obj(report.run)
  const reason = text(item.reasonCode ?? item.notCheckedReason ?? run.notCheckedReason ?? ready.coverageReason)
  // 原子合同的显式null表示未绑定；缺字段不作null。真实报告或明确结论不能被覆盖。
  const hasReport = Object.keys(run).some(key => !['assetId', 'templateId', 'notCheckedReason'].includes(key)) || run.passFlag != null || item.passFlag != null || report.passFlag != null || ['normal', 'abnormal'].includes(text(item.status)) || ['BASELINE_EVIDENCE_CONFLICT', 'BASELINE_ASSET_MISMATCH', 'BASELINE_TEMPLATE_MISMATCH', 'INVALID_BASELINE_REPORT', 'INVALID_BASELINE_EVIDENCE'].includes(reason)
  if (!hasReport && (reason === 'NO_TEMPLATE' || [item, report, ready].some(value => Object.hasOwn(value, 'templateId') && value.templateId === null))) return 'NO_TEMPLATE'
  return reason === 'NO_DATA' && !hasReport ? 'NO_DATA' : ''
}
function noApplicablePairs(view, item) {
  const { text } = view
  const reason = text(item.reasonCode)
  return !hasReadFailure(view, item) && (['NO_MATCHING_PAIRS', 'NO_MATCHING_RULES', 'NO_APPLICABLE_PAIRS'].includes(reason) || !reason && /no matching|未匹配到规则的完整检查对|规则只匹配同一地址，未生成跨地址检查对/i.test(text(item.message)))
}
function deviceStatusMessage(view, item) {
  const { text } = view
  // SOC字段权威，不能由状态检查的abnormal或路径、心跳信号推导online。
  const raw = item.online ?? obj(item.facts).online
  const online = raw === 'online' || raw === 'offline' ? raw : 'unknown'
  if (online === 'unknown' && hasReadFailure(view, item)) return { online, message: safeText(failureReason(item)) || 'SOC状态读取失败或未执行', reason: text(item.reasonCode) || 'SOC_STATUS_READ_FAILED' }
  return { online, message: online === 'online' ? '在线' : online === 'offline' ? '离线' : reasons.SOC_STATUS_UNKNOWN, reason: online === 'unknown' ? 'SOC_STATUS_UNKNOWN' : text(item.reasonCode) }
}

function checkMessage(view, item, kind) {
  const { text } = view
  if (kind === 'status') return deviceStatusMessage(view, item)
  const reason = (kind === 'baseline' ? baselineSocReason(view, item) : '') || text(item.reasonCode ?? item.notCheckedReason ?? obj(obj(item.facts).report).run?.notCheckedReason ?? obj(obj(item.facts).readiness).coverageReason)
  if (hasReadFailure(view, item)) {
    const base = safeText(text(item.message)), detail = safeText(failureReason(item))
    const message = base && detail && !base.includes(detail) ? `${base}：${detail}` : base || detail || '读取失败，未提供原因'
    return { message: kind === 'baseline' ? `基线读取失败：${message}` : message, reason: reason || (kind === 'vulnerabilities' ? 'VULNERABILITIES_INCOMPLETE' : `${kind.toUpperCase()}_READ_FAILED`) }
  }
  return { message: reasons[reason] || safeText(text(item.message)) || '未提供检查说明', reason }
}
function appendVulnerabilitySources(item, text, add) {
  // 原始来源形态与assess后的sources.records计数形态均可使用，不把计数当明细。
  for (const source of list(item.sources)) for (const record of list(obj(source).records)) add(record, text(obj(record).id ?? obj(record).cveId), obj(source).assetId, source)
}

function vulnerabilities(view, item, checkId) {
  const { safeProjection, text } = view
  const out = []
  const add = (record, identity, source, evidence) => out.push({ id: `${checkId}:V${out.length + 1}`, identity: /^[\s]*[\[{"']/.test(identity) ? '' : identity, ...(assetId(view, source) ? { sourceAssetId: assetId(view, source) } : {}), record: vulnerabilityRecord(view, record), evidence: obj(safeProjection(evidence)) })
  for (const finding of list(item.findings)) {
    const f = obj(finding), observations = list(f.observations)
    if (observations.length) for (const observation of observations) {
      const o = obj(observation)
      add(o.record, text(f.identity), o.sourceAssetId, { ...f, observations: [o] })
    } else add(f.record ?? f, text(f.identity ?? f.id ?? f.cveId), f.sourceAssetId, f)
  }
  for (const key of ['vulnerabilities', 'records']) for (const record of list(item[key])) add(record, text(obj(record).id ?? obj(record).cveId), item.assetId, record)
  if (!out.length) appendVulnerabilitySources(item, text, add)
  return out
}
function severitySummary(view, device) {
  const { text } = view
  const counts = new Map()
  for (const vulnerability of device.vulnerabilities) {
    const record = vulnerability.record, severity = text(record.severity ?? record.riskLevel ?? record.risk_level ?? record.severityName ?? record.severityLevel ?? record.level)
    if (severity !== '') counts.set(severity, (counts.get(severity) ?? 0) + 1)
  }
  return counts.size ? `（原严重度：${[...counts].map(([key, count]) => `${key} ${count}条`).join('、')}）` : ''
}

function operationState(view) {
  const { safeProjection, text } = view
  const devices = [], byId = new Map()
  const rules = [], byRule = new Map(), gaps = new Map()
  const ruleReadChecks = [], coverageNotes = [], socStates = new Map()
  const ensureDevice = (value, fallback) => {
    const id = assetId(view, value.assetId ?? value.asset_id), key = id ? `asset:${id}` : `unidentified:${fallback}`
    let device = byId.get(key)
    if (!device) {
      device = { id: key, number: `D${String(devices.length + 1).padStart(2, '0')}`, ...(id ? { assetId: id } : {}), name: '', ips: [], address: '', online: 'unknown', hasStatus: false, abnormal: false, checks: [], vulnerabilities: [], problems: [], planIds: [], ruleIds: [] }
      byId.set(key, device); devices.push(device)
    }
    const name = safeText(text(safeProjection(value.hostname ?? value.assetName ?? value.asset_name ?? value.name)))
    if (!device.name && name) device.name = name
    const ip = text(safeProjection(value.ip ?? value.primary_ip)).trim()
    if (ip && !device.ips.includes(ip)) device.ips.push(ip)
    return device
  }
  const addGap = (reason, label, kind, checkId, deviceId, ruleId, advice, verification) => {
    const key = reason || `${kind}:UNKNOWN`, existing = gaps.get(key)
    const guidance = inspectionGapGuidance(reason, kind)
    const group = existing ?? { reason: key, label, deviceIds: [], ruleIds: [], checkIds: [], ...guidance, advice: advice || (/INCOMPLETE|READ_FAILED/.test(reason) ? '请核查受影响操作与资产的连接授权、业务访问权限和重试条件。' : guidance.action), verification: verification || guidance.verification, executionBoundary: EXECUTION_BOUNDARY }
    if (deviceId && !group.deviceIds.includes(deviceId)) group.deviceIds.push(deviceId)
    if (ruleId && !group.ruleIds.includes(ruleId)) group.ruleIds.push(ruleId)
    if (!group.checkIds.includes(checkId)) group.checkIds.push(checkId)
    if (!existing) gaps.set(key, group)
  }
  return { devices, rules, byRule, ruleReadChecks, gaps, coverageNotes, socStates, ensureDevice, addGap }
}

function operationCheck(view, item, kind, id) {
  const { safeProjection, text } = view
  const mapped = checkMessage(view, item, kind)
  const projectedEvidence = obj(safeProjection(item))
  for (const field of ['srcAssetId', 'dstAssetId']) if (assetId(view, item[field])) projectedEvidence[field] = assetId(view, item[field])
  const labelText = [text(item.hostname ?? item.assetName ?? item.name), text(item.ip), assetId(view, item.assetId ?? item.asset_id) ? `资产 ${assetId(view, item.assetId ?? item.asset_id)}` : ''].filter(Boolean).join('／')
  const guidance = buildAdvice(kind, item, labelText)
  const check = { id, kind, status: text(item.status) || 'unknown', reason: text(safeProjection(mapped.reason)), message: text(safeProjection(mapped.message)), evidence: projectedEvidence, advice: guidance.advice, verification: guidance.verification, executionBoundary: guidance.executionBoundary, evidenceSummary: guidance.evidenceSummary }
  if (kind === 'reachability' && noApplicablePairs(view, item)) {
    check.disposition = 'no_applicable_pairs'; check.message = '无适用检查对；规则已完整读取，不计正常或通过'
    const facts = obj(item.facts)
    for (const [key, value] of [['sourceCount', facts.sourceCount ?? item.sourceCount], ['destinationCount', facts.destinationCount ?? item.destinationCount]]) if (Number.isFinite(value)) check.evidence[key] = value
  }
  return { mapped, check }
}

function ruleRequirement(type) {
  return type === 'REQUIRED' ? '应允许' : type === 'FORBIDDEN' ? '应阻断' : '规则要求待核实'
}

function collectRule(view, { byRule, rules, ruleReadChecks, addGap }, item, kind, id, check, mapped) {
  const { safeProjection, text } = view
  const rid = text(item.ruleId ?? item.rule_id ?? obj(obj(item.facts).rule).id), key = rid ? `rule:${rid}` : `connection:${id}`
  if (!rid && !text(item.srcIp) && !text(item.dstIp) && !['normal', 'abnormal'].includes(check.status)) {
    ruleReadChecks.push(check)
    if (check.disposition !== 'no_applicable_pairs') addGap(check.reason || 'RULE_READ_INCOMPLETE', check.message, kind, id, undefined, undefined, check.advice, check.verification)
    return
  }
  let rule = byRule.get(key)
  if (!rule) {
    const type = item.ruleType ?? obj(obj(item.facts).rule).ruleType
    rule = { id: key, ...(rid ? { ruleId: rid } : {}), name: safeText(text(safeProjection(item.ruleName ?? obj(obj(item.facts).rule).name))) || '未命名规则／连接', requirement: ruleRequirement(type), status: check.status, deviceIds: [], checks: [] }
    byRule.set(key, rule); rules.push(rule)
  }
  rule.checks.push(check)
  if (check.status === 'abnormal') rule.status = 'abnormal'
  else if (rule.status !== 'abnormal' && check.status !== 'normal') rule.status = check.status
  if (check.disposition !== 'no_applicable_pairs' && (hasReadFailure(view, item) || !['normal', 'abnormal', 'not_applicable'].includes(check.status))) addGap(mapped.reason || 'RULE_INCOMPLETE', mapped.message, kind, id, undefined, rule.id, check.advice, check.verification)
}

function recordDeviceStatus(device, mapped, kind, id, addGap) {
  device.hasStatus = true
  const online = mapped.online
  // 同一冻结结果中若SOC状态冲突，保留各记录，汇总未知而不择一覆盖。
  const previous = device.checks.filter(c => c.kind === 'status').slice(0, -1)
  device.online = previous.length && device.online !== online ? 'unknown' : online
  if (device.online === 'unknown' && previous.some(c => c.evidence.online !== mapped.online && obj(c.evidence.facts).online !== mapped.online)) addGap('SOC_STATUS_CONFLICT', '同一设备SOC状态记录不一致，需核对时间', kind, id, device.id)
}

function recordSocState(socStates, socReason, item, device, check, id) {
  check.disposition = 'soc_state'
  const socGuidance = buildAdvice(socReason === 'SOC_STATUS_UNKNOWN' ? 'status' : 'baseline', item)
  const group = socStates.get(socReason) ?? { reason: socReason, label: reasons[socReason], deviceIds: [], checkIds: [], action: socGuidance.advice, advice: socGuidance.advice, verification: socGuidance.verification, executionBoundary: socGuidance.executionBoundary, evidenceSummary: socGuidance.evidenceSummary }
  group.deviceIds = unique([...group.deviceIds, device.id]); group.checkIds.push(id); socStates.set(socReason, group)
}

function recordDeviceProblems(device, mapped, kind, check, records, socReason, isGap) {
  if (kind === 'status') {
    if (mapped.online !== 'online') device.problems.push(check.message)
    if (mapped.online === 'offline') {
      device.abnormal = true
      device.planIds.push('A1')
    }
    return
  }
  if ((!isGap && check.status === 'abnormal') || records.length > 0) device.abnormal = true
  const showStatus = kind !== 'vulnerabilities' || !records.length
  if (isGap || (showStatus && check.status !== 'normal')) device.problems.push(check.message)
  if (kind === 'vulnerabilities' && records.length) device.planIds.push('A2')
  if (kind === 'baseline' && (socReason || isGap || check.status === 'abnormal')) device.planIds.push('A3')
}

function collectDevice(view, { ensureDevice, addGap, socStates }, item, kind, index, id, check, mapped) {
  const device = ensureDevice(item, `${kind}:${index}`)
  device.checks.push(check)
  if (kind === 'status') recordDeviceStatus(device, mapped, kind, id, addGap)
  const records = kind === 'vulnerabilities' ? vulnerabilities(view, item, id) : []
  device.vulnerabilities.push(...records)
  const socReason = kind === 'status' && mapped.online === 'unknown' && !hasReadFailure(view, item) ? 'SOC_STATUS_UNKNOWN' : kind === 'baseline' ? baselineSocReason(view, item) : ''
  if (socReason) recordSocState(socStates, socReason, item, device, check, id)
  const isGap = !socReason && (hasReadFailure(view, item) || (kind === 'status' ? mapped.online === 'unknown' : !['normal', 'abnormal', 'not_applicable'].includes(check.status)))
  if (isGap) addGap(hasReadFailure(view, item) && ['NO_TEMPLATE', 'NO_DATA', 'SOC_STATUS_UNKNOWN'].includes(mapped.reason) ? `${kind.toUpperCase()}_READ_FAILED` : mapped.reason || `${kind.toUpperCase()}_INCOMPLETE`, mapped.message, kind, id, device.id, undefined, check.advice, check.verification)
  recordDeviceProblems(device, mapped, kind, check, records, socReason, isGap)
}

function collectSections(view, state, sections, expectedKinds, frozenIds) {
  const { ensureDevice, addGap, coverageNotes } = state
  for (const id of frozenIds) ensureDevice({ assetId: id }, '')
  for (const kind of expectedKinds) if (!sections.some(section => section.kind === kind)) {
    addGap('MISSING_SECTION', `未返回${kind}检查维度`, kind, `section:${kind}`)
    coverageNotes.push(`未返回${kind}检查维度，不能据此声称巡检完整。`)
  }
  let checkIndex = 0
  for (const { kind, source } of sections) {
    if (!Array.isArray(source.items)) { addGap('MISSING_ITEMS', `${kind}：${reasons.MISSING_ITEMS}`, kind, `section:${kind}`); continue }
    for (const [index, value] of source.items.entries()) {

      const item = obj(value), id = `check:${checkIndex++}`
      const { mapped, check } = operationCheck(view, item, kind, id)
      if (kind === 'reachability' || item.ruleId != null || item.rule_id != null) collectRule(view, state, item, kind, id, check, mapped)
      else collectDevice(view, state, item, kind, index, id, check, mapped)
    }
  }
}

function finalizeDevices(view, { devices, addGap }) {
  for (const device of devices) {
    device.name ||= device.assetId ? `资产 ${device.assetId}` : '未提供设备名称（缺少稳定资产ID，不按IP归并）'
    device.address = device.ips.length ? device.ips.map(ip => isIP(ip) ? ip : `地址待核实（源值：${ip}）`).join('、') : '地址待核实'
    if (!device.checks.length) { device.problems.push(reasons.NO_DEVICE_RECORD); addGap('NO_DEVICE_RECORD', reasons.NO_DEVICE_RECORD, 'inspection', `device:${device.id}`, device.id) }
    if (device.vulnerabilities.length) device.problems.push(`历史漏洞${device.vulnerabilities.length}条，当前待复核${severitySummary(view, device)}`)
    device.problems = unique(device.problems); device.planIds = unique(device.planIds)
  }
}

function linkRuleEvidence(view, rule, item, devices) {
  const { text } = view
  for (const side of ['src', 'dst']) {
    const explicit = assetId(view, item[`${side}AssetId`]), ip = text(item[`${side}Ip`])
    const candidates = explicit ? devices.filter(d => d.assetId === explicit) : ip && isIP(ip) ? devices.filter(d => d.ips.includes(ip)) : []
    if (candidates.length === 1) { const d = candidates[0]; rule.deviceIds = unique([...rule.deviceIds, d.id]); d.ruleIds = unique([...d.ruleIds, rule.id]) }
  }
}

// 规则归属不改变设备异常口径，IP 只用于关联唯一候选。
function linkRules(view, { devices, rules }) {
  for (const rule of rules) for (const check of rule.checks) linkRuleEvidence(view, rule, check.evidence, devices)
}

function describeScopeCoverage({ devices, coverageNotes, addGap }, raw, frozenIds) {
  const declaredCount = obj(raw.scope).count
  if (Number.isSafeInteger(declaredCount) && declaredCount >= 0) {
    if (Array.isArray(obj(raw.scope).assetIds) && declaredCount !== frozenIds.length) coverageNotes.push(`范围声明${declaredCount}台，冻结assetIds有效去重数${frozenIds.length}台，数量不一致。`)
    if (declaredCount !== devices.length) coverageNotes.push(`范围声明${declaredCount}台，当前可识别设备${devices.length}台，覆盖数量不一致。`)
  } else coverageNotes.push('范围设备总数未提供或无效，不能确认完整覆盖。')
  if (frozenIds.length) {
    const unexpected = devices.filter(d => d.assetId && !frozenIds.includes(d.assetId))
    if (unexpected.length) coverageNotes.push(`${unexpected.length}台有检查记录的设备不在冻结assetIds中，需核对范围。`)
  }
  for (const [index, note] of coverageNotes.entries()) if (note.includes('不一致') || note.includes('不在冻结')) addGap('SCOPE_MISMATCH', note, 'inspection', `scope:${index}`)
}

function operationCounts({ devices, rules, ruleReadChecks, gaps, coverageNotes }, sections, expectedKinds) {
  const ruleSection = sections.find(s => s.kind === 'reachability')
  const rulesUnknown = expectedKinds.includes('reachability') && !ruleSection || !!ruleSection && !Array.isArray(ruleSection.source.items) || ruleReadChecks.some(c => c.disposition !== 'no_applicable_pairs') || rules.some(r => !r.ruleId)
  if (rulesUnknown) coverageNotes.push('业务规则总数未取得；无规则标识的读取失败或连接记录不能作为规则数。')
  const abnormalDevices = devices.filter(d => d.abnormal), gapGroups = [...gaps.values()]
  const gapDeviceList = unique(gapGroups.flatMap(g => g.deviceIds)), gapRuleList = unique(gapGroups.flatMap(g => g.ruleIds)), gapOnly = gapGroups.filter(g => !g.deviceIds.length && !g.ruleIds.length).length
  const counts = { devices: devices.length, abnormalDevices: abnormalDevices.length, offlineDevices: devices.filter(d => d.online === 'offline').length, vulnerabilityDevices: devices.filter(d => d.vulnerabilities.length).length, vulnerabilityRecords: devices.reduce((n, d) => n + d.vulnerabilities.length, 0), rules: rulesUnknown ? null : rules.length, abnormalRules: rules.filter(r => r.ruleId && r.status === 'abnormal').length, gapDevices: gapDeviceList.length, gapRules: gapRuleList.length, gapItems: gapDeviceList.length + gapRuleList.length + gapOnly }
  return { abnormalDevices, gapGroups, counts }
}

function operationSummary(counts, abnormalDevices) {
  const focus = [counts.offlineDevices ? '设备离线' : '', counts.vulnerabilityRecords ? '历史漏洞待复核' : '', abnormalDevices.some(d => d.checks.some(c => c.kind === 'baseline' && c.status === 'abnormal')) ? '基线不达标记录' : ''].filter(Boolean)
  const priority = [
    counts.offlineDevices ? '核对离线原因与心跳' : '',
    abnormalDevices.some(d => d.checks.some(c => c.kind === 'baseline' && c.status === 'abnormal')) ? '核查基线不达标项' : '',
    counts.vulnerabilityRecords ? '复核历史漏洞适用性' : '',
    counts.abnormalRules ? '核对规则路径与策略证据' : '',
  ].filter(Boolean)
  const summary = `本次已记录${counts.devices}台设备，设备异常记录涉及${counts.abnormalDevices}台${counts.offlineDevices ? `，其中${counts.offlineDevices}台离线` : ''}${counts.vulnerabilityRecords ? `；${counts.vulnerabilityDevices}台关联${counts.vulnerabilityRecords}条历史漏洞记录，当前待复核` : ''}${counts.abnormalRules ? `；另有${counts.abnormalRules}条业务规则异常` : ''}。${focus.length ? `问题集中在${focus.join('、')}，建议优先${priority.join('、') || '核对本机证据'}。` : '仅依据已返回记录判断，缺失结果不代表正常。'}`
  return summary
}

function buildInspectionOperations(view, result) {
  const { safeProjection, text } = view
  const raw = obj(result), scope = obj(safeProjection(raw.scope))
  const state = operationState(view)
  const { devices, rules, ruleReadChecks, coverageNotes, socStates } = state
  const sections = sourceSections(view, raw)
  const expectedKinds = ['deep', 'routine'].includes(text(raw.kind))
    ? ['status', 'baseline', 'reachability', ...(raw.kind === 'deep' ? ['vulnerabilities'] : [])] : []
  const frozenIds = unique(list(obj(raw.scope).assetIds).map(value => assetId(view, value)).filter(Boolean))
  collectSections(view, state, sections, expectedKinds, frozenIds)
  finalizeDevices(view, state)
  linkRules(view, state)
  describeScopeCoverage(state, raw, frozenIds)
  const { abnormalDevices, gapGroups, counts } = operationCounts(state, sections, expectedKinds)
  const summary = operationSummary(counts, abnormalDevices)
  const usedPlans = new Set(devices.flatMap(d => d.planIds)); if (rules.some(r => r.checks.some(c => c.disposition !== 'no_applicable_pairs' && !['normal', 'not_applicable'].includes(c.status)))) usedPlans.add('A4')
  return { ...(text(raw.reportId ?? raw.report_id) ? { reportId: text(safeProjection(raw.reportId ?? raw.report_id)) } : {}), ...(text(raw.runId ?? raw.run_id) ? { runId: text(safeProjection(raw.runId ?? raw.run_id)) } : {}), kind: text(raw.kind), ...(text(raw.generatedAt ?? raw.generated_at) ? { observedAt: text(raw.generatedAt ?? raw.generated_at) } : {}), scope, summary, coverageNotes, devices, abnormalDevices, rules, ruleReadChecks, gapGroups, socStateGroups: [...socStates.values()], plans: selectInspectionPlans(usedPlans), counts }
}

function displayStatus(value) { return ({ normal: '正常', abnormal: '异常', unknown: '未知', failed: '读取失败', not_applicable: '不适用', partial: '部分完成', incomplete: '未完成' })[value] ?? '结论待核实' }
function checkStatus(check) { return check.disposition === 'soc_state' ? '已取得的SOC状态（不计正常或通过）' : check.disposition === 'no_applicable_pairs' ? '无适用检查对（不计正常或通过）' : displayStatus(check.status) }
function ruleStatus(rule) { return rule.checks.every(c => c.disposition === 'no_applicable_pairs') ? '无适用检查对（不计正常或通过）' : displayStatus(rule.status) }
function checkTone(check) {
  if (check.disposition === 'no_applicable_pairs') return ''
  if (['NO_TEMPLATE', 'NO_DATA'].includes(check.reason)) return 'warning'
  if (check.kind === 'status') return check.message === '离线' ? 'danger' : check.message === '在线' ? '' : 'warning'
  return check.status === 'abnormal' ? 'danger' : check.status === 'normal' ? '' : 'warning'
}
function problemTone(device, problem) {
  if (problem.startsWith('历史漏洞') && device.vulnerabilities.length) return 'danger'
  const checks = device.checks.filter(c => c.message === problem)
  if (checks.some(c => checkTone(c) === 'warning')) return 'warning'
  return checks.some(c => checkTone(c) === 'danger') ? 'danger' : 'warning'
}
function problemsHtml(view, device) {
  const { e } = view
  return device.problems.map(problem => problemTone(device, problem) === 'danger' ? `<strong class="danger">${e(problem)}</strong>` : `<span class="warning">${e(problem)}</span>`).join('；')
}
function problemsMarkdown(view, device) {
  const { md } = view
  return device.problems.map(problem => problemTone(device, problem) === 'danger' ? `**${md(problem)}**` : md(problem)).join('；')
}
function summaryMarkdown(view, model) {
  const { md } = view
  return md(model.summary).replace(/(\d+)(台|条)/g, '**$1$2**')
}
function deviceLabel(d) { return `${d.name}／${d.address}${d.assetId ? `（资产 ${d.assetId}）` : ''}` }
function firstSteps(d, model) { return d.planIds.map(id => `${id}：${model.plans.find(p => p.id === id)?.firstStep ?? ''}`).join('；') || '核对本机证据后明确处理方案' }
function ruleConnection(view, check) {
  const { text } = view
  const item = check.evidence
  if (check.disposition === 'no_applicable_pairs') {
    const source = Number.isFinite(item.sourceCount) ? item.sourceCount : undefined, destination = Number.isFinite(item.destinationCount) ? item.destinationCount : undefined
    return `本次范围无匹配对象／无适用检查对${source !== undefined || destination !== undefined ? `（源对象 ${source ?? '未提供'} 台、目的对象 ${destination ?? '未提供'} 台）` : ''}`
  }
  return `${text(item.srcIp) || '源对象待核实'} → ${text(item.dstIp) || '目的对象待核实'}${item.protocol ? `；协议 ${text(item.protocol)}` : ''}${item.port != null ? `；端口 ${text(item.port)}` : ''}`
}
/** 必须保留英文原因码时统一显示为“英文（中文说明）”。 */
const codeLabel = adviceCodeLabel
const KIND_LABELS = { status: '设备在线状态', baseline: '基线核查', vulnerabilities: '漏洞观测', reachability: '互联规则' }
function kindLabel(view, value) {
  const { text } = view
  const code = text(value); return KIND_LABELS[code] ? `${code}（${KIND_LABELS[code]}）` : code
}
/** 聊天用简短原因标签，原始长说明只保留一次。 */
function shortLabel(view, value, max = 40) {
  const { text } = view
  const first = text(value).split(/[；;。]/)[0].replace(/^未完成原因[:：]\s*/, '').trim()
  return first.length > max ? `${first.slice(0, max)}…` : first
}
function statusTally(checks) {
  const counts = new Map()
  for (const check of checks) {
    const key = check.disposition === 'no_applicable_pairs' ? '无适用检查对' : check.disposition === 'soc_state' ? '已取得SOC状态' : displayStatus(check.status)
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return [...counts].map(([key, count]) => `${key} ${count}`).join('、')
}

/** 首轮聊天只给短摘要；完整设备、规则、漏洞和原始证据由同 Run 报告卡/HTML承载。 */
function chatHighlights(view, model) {
  const { md } = view
  const clean = (value) => md(value).replace(/[。；;]+$/, '')
  const gapLines = model.gapGroups.map(gap => {
    const scopeParts = [gap.deviceIds.length ? `${gap.deviceIds.length} 台设备` : '', gap.ruleIds.length ? `${gap.ruleIds.length} 条规则` : ''].filter(Boolean)
    return `- **${md(codeLabel(gap.reason))}**：${scopeParts.length ? scopeParts.join('、') : '必需证据缺失'}；原因：${clean(shortLabel(view, gap.label, 100))}。建议：${clean(gap.advice || gap.action)}；验证：${clean(gap.verification)}。`
  })
  const mainGroups = []
  if (gapLines.length) mainGroups.push(['### 真实执行缺口', ...gapLines])
  if (model.counts.offlineDevices) mainGroups.push([`### 设备离线（${model.counts.offlineDevices} 台）`, '建议：核对资产身份、维护计划和离线／心跳时间；区分采集心跳异常与业务/管理实际不可达，再恢复对应环节。', '验证：取得新的在线和持续采集记录，受影响业务复测通过。'])
  const abnormalRules = model.rules.filter(rule => rule.status === 'abnormal')
  if (abnormalRules.length) mainGroups.push([`### 业务规则异常（${abnormalRules.length} 条）`, '建议：核对规则要求、源、目的、服务及实际路径／策略证据；在授权范围内验证访问后，再按最小范围修正。', '验证：应允许的业务可用，应阻断的访问被阻断；路径计算不代表已完成应用实测。'])
  if (model.counts.vulnerabilityRecords) mainGroups.push([`### 历史漏洞待复核（${model.counts.vulnerabilityRecords} 条）`, '建议：请核对漏洞记录、影响资产、严重度和来源，逐条复核适用性。', '验证：完成逐条复核并取得处置或接受风险记录；本次未执行扫描或修复。'])
  return mainGroups.slice(0, 4).flat()
}

function renderInspectionChatMarkdown(view, result) {
  const { text, md } = view
  const model = buildInspectionOperations(view, result), raw = obj(result), scope = obj(raw.scope)
  const executionRaw = text(raw.execution_status ?? raw.executionStatus) || 'unknown'
  const execution = md(executionRaw === 'unverified' ? 'unverified（未核验）' : codeLabel(executionRaw))
  const overall = md(codeLabel(text(raw.status) || (raw.complete === true ? 'completed' : 'incomplete')))
  const scopeCount = Number.isFinite(Number(scope.count)) ? Number(scope.count) : model.counts.devices
  const scopeText = scope.all === true ? 'scope.all（全量范围）' : '已筛选范围'
  const soc = reason => model.socStateGroups.find(group => group.reason === reason)
  const noMatchRules = model.rules.filter(rule => rule.checks.some(check => check.disposition === 'no_applicable_pairs'))
  const mainLines = chatHighlights(view, model)
  const lines = [
    '# 巡检概览（30秒速读）', '',
    ...(model.runId ? [`- 运行：${md(model.runId)}`] : []),
    `- 执行状态：${execution}；整体结论：${overall}`,
    `- 冻结范围：${scopeText}，${scopeCount} 台（含单元）${scope.frozen_at ? `；冻结时间：${md(scope.frozen_at)}` : ''}`,
    `- 真实执行缺口：${model.counts.gapItems} 项${model.counts.gapItems ? `（${model.counts.gapDevices} 台设备、${model.counts.gapRules} 条规则）` : ''}`,
  ]
  const stateSummary = [
    model.counts.offlineDevices ? `${model.counts.offlineDevices} 台离线` : '',
    soc('NO_TEMPLATE')?.deviceIds.length ? `未绑定基线模板 ${soc('NO_TEMPLATE').deviceIds.length} 台` : '',
    soc('NO_DATA')?.deviceIds.length ? `未采集基线数据 ${soc('NO_DATA').deviceIds.length} 台` : '',
    soc('SOC_STATUS_UNKNOWN')?.deviceIds.length ? `未采集状态数据 ${soc('SOC_STATUS_UNKNOWN').deviceIds.length} 台` : '',
    noMatchRules.length ? `无适用检查对 ${noMatchRules.length} 项` : '',
  ].filter(Boolean)
  if (stateSummary.length) lines.push(`- 已取得状态/范围结论：${stateSummary.join('；')}`)
  lines.push('', '## 主要问题与处理建议', '', ...(mainLines.length ? mainLines : ['本次没有需要首轮展开的主要问题。']))
  lines.push('', '## 详情与下载', '', '完整设备、规则、漏洞和原始证据请用同 Run 报告卡的“查看设备明细 / 查看规则 / 查看漏洞 / 展开证据”按钮查看；下载使用“下载同 Run 报告”。首轮不展开设备逐行表、完整规则表或原始证据。', '', EXECUTION_BOUNDARY)
  return lines.join('\n')
}
function appendDeviceMarkdown(view, model, lines) {
  const { md } = view
  lines.push('', '## 异常设备与处理指引', '', '| 编号 | 设备／IP | 本机具体问题 | 处理指引 |', '| --- | --- | --- | --- |')
  for (const device of model.abnormalDevices) lines.push(`| ${device.number} | ${md(deviceLabel(device))} | ${problemsMarkdown(view, device)} | ${md(firstSteps(device, model))} |`)
  if (!model.abnormalDevices.length) lines.push('', '没有已记录的设备异常；未采集、未绑定状态或检查缺口不计入异常设备，也不计正常或通过。')
  const deviceAdvice = model.devices.flatMap(device => device.checks.filter(check => check.advice).map(check => `- ${md(deviceLabel(device))} · ${md(kindLabel(view, check.kind))}：建议：${md(check.advice)}；验证：${md(check.verification || '未提供')}；${md(check.executionBoundary || EXECUTION_BOUNDARY)}`))
  if (deviceAdvice.length) lines.push('', '## 逐项建议与验证', '', ...deviceAdvice)
  if (model.plans.length) lines.push('', '## 对应处理办法')
  for (const plan of model.plans) {
    lines.push('', `### ${plan.id}｜${plan.title}`, '', `适用：${md(plan.appliesTo)}`, '', `1. ${md(plan.firstStep)}。`)
    plan.steps.forEach((step, i) => lines.push(`${i + 2}. ${md(step)}`))
    lines.push('', '**结果分支：**', ...plan.branches.map(branch => `- ${md(branch)}`), '', `**验证条件：**${md(plan.verification)}`)
  }
}

function ruleCheckMarkdown(view, check) {
  const { md } = view
  return `- ${md(ruleConnection(view, check))}；${md(check.message)}${check.advice ? `；建议：${md(check.advice)}` : ''}${check.verification ? `；验证：${md(check.verification)}` : ''}${check.executionBoundary ? `；${md(check.executionBoundary)}` : ''}${check.evidence.recommendation ? `；原建议：${md(check.evidence.recommendation)}` : ''}`
}

function appendRuleMarkdown(view, rule, lines) {
  const { md } = view
  lines.push('', `**${md(rule.name)}${rule.ruleId ? `（规则 ${md(rule.ruleId)}）` : ''}：${md(rule.requirement)}；原结论 ${md(ruleStatus(rule))}。**`)
  const actionable = rule.checks.filter(check => ['abnormal', 'failed'].includes(check.status) || check.disposition === 'soc_state')
  const shown = rule.checks.length <= 12 ? rule.checks : actionable.length ? actionable.slice(0, 12) : rule.checks.slice(0, 3)
  for (const check of shown) lines.push(ruleCheckMarkdown(view, check))
  const rest = rule.checks.filter(check => !shown.includes(check))
  if (rest.length) lines.push(`- 其余 ${rest.length} 个连接结论：${md(statusTally(rest))}；完整明细见完整HTML，可按本条规则追问。`)
  lines.push(rule.checks.every(check => check.disposition === 'no_applicable_pairs')
    ? '- 本次范围无匹配对象，不属待补查；不要求修改规则、绑定图层或补充对象，规则关联不计入设备异常。'
    : '- 路径／策略模型不代表已完成应用实测；异常或缺口按A4核查，规则关联不计入设备异常。')
}

function appendRuleResults(view, model, lines) {
  const { md } = view
  if (model.rules.length) lines.push('', '## 业务规则（独立口径）')
  for (const rule of model.rules) appendRuleMarkdown(view, rule, lines)
  for (const check of model.ruleReadChecks) lines.push('', `业务规则读取：${md(checkStatus(check))}；${md(check.message)}。${check.disposition === 'no_applicable_pairs' ? '不计为一条规则，也不属待补查。' : '规则数未取得，不计为一条规则。'}`)
}

function appendSocStates(view, model, lines) {
  const { md } = view
  if (model.socStateGroups.length) lines.push('', '## 已取得的SOC状态/后续按需处理', '', '以下状态不属本次未完成，不计正常或通过；补采或绑定不是完成本次巡检的前提。')
  for (const group of model.socStateGroups) {
    const names = group.deviceIds.map(id => deviceLabel(model.devices.find(d => d.id === id)))
    const shown = names.slice(0, 6), more = names.length - shown.length
    lines.push(`- **${md(shortLabel(view, group.label))}**：${names.length} 台${shown.length ? `（${md(shown.join('；'))}${more > 0 ? `；其余 ${more} 台` : ''}）` : ''}${more > 0 ? '；完整名单见完整HTML，可按需追问' : ''}。建议：${md(group.advice || group.action)}；验证：${md(group.verification || '')}${group.evidenceSummary ? `；证据摘要：${md(group.evidenceSummary)}` : ''}；${md(group.executionBoundary || EXECUTION_BOUNDARY)}`)
  }
}

function appendOperationGaps(view, model, lines) {
  const { md } = view
  if (model.gapGroups.length) lines.push('', '## 待补查与进展')
  for (const gap of model.gapGroups) {
    const names = gap.deviceIds.map(id => deviceLabel(model.devices.find(d => d.id === id)))
    const shownNames = names.slice(0, 10), more = names.length - shownNames.length
    const ruleLabels = gap.ruleIds.map(id => { const rule = model.rules.find(item => item.id === id); return rule ? `${rule.name}（规则 ${rule.ruleId ?? id.replace(/^rule:/, '')}）` : id })
    const scope = [...shownNames, ...(more ? [`其余 ${more} 台`] : []), ...ruleLabels].join('；') || '检查维度缺口，未提供对象明细'
    lines.push(`- **${md(shortLabel(view, gap.label))}**（${md(codeLabel(gap.reason))}）：${gap.deviceIds.length}台设备、${gap.ruleIds.length}条规则。范围：${md(scope)}${more ? '；完整设备名单见完整HTML，可按需追问' : ''}。建议：${md(gap.advice || gap.action)}；验证：${md(gap.verification)}；${md(gap.executionBoundary || EXECUTION_BOUNDARY)}`)
  }
}

function renderInspectionMarkdown(view, result) {
  const { md } = view
  const model = buildInspectionOperations(view, result)
  const lines = ['# 安全巡检报告', '', '## 巡检概要', '', summaryMarkdown(view, model)]
  if (model.coverageNotes.length) lines.push('', ...model.coverageNotes.map(note => `口径提示：${md(note)}`))
  if (model.reportId || model.runId) lines.push('', `报告／运行：${md(model.reportId ?? model.runId)}`)
  if (model.gapGroups.length) lines.push('', `检查缺口：${model.counts.gapDevices}台设备及${unique(model.gapGroups.flatMap(g => g.ruleIds)).length}条规则待补查，按原因列于后文。`)
  appendDeviceMarkdown(view, model, lines)
  appendRuleResults(view, model, lines)
  appendSocStates(view, model, lines)
  appendOperationGaps(view, model, lines)
  const emptyVulnerabilities = model.devices.filter(d => d.checks.some(c => c.kind === 'vulnerabilities' && c.status === 'normal' && c.message === '没有漏洞') && !d.vulnerabilities.length)
  if (emptyVulnerabilities.length) lines.push('', `${emptyVulnerabilities.length}台设备完整读取SOC已有漏洞记录，结果为“没有漏洞”；逐设备检查证据见完整HTML。`)
  lines.push('', `本次未执行扫描、修复、配置变更或处置。修复执行与复核以已保存记录为准，未记录的执行与成功结果尚未确认。`)
  return lines.join('\n')
}
function evidence(view, value) {
  const { e } = view
  return `<details><summary>展开证据</summary><pre>${e(safeEvidenceJson(value))}</pre></details>`
}
/** 可嵌入现有renderDocument；不生成html/head/body、脚本、外部资源或虚假下载入口。 */
function renderInspectionOperationsParts(view, result) {
  const { e, text } = view
  const model = buildInspectionOperations(view, result)
  const planHtml = model.plans.map(p => `<article id="inspection-${p.id}"><h3>${p.id}｜${e(p.title)}</h3><p>${e(p.appliesTo)}</p><ol>${[p.firstStep, ...p.steps].map(s => `<li>${e(s)}</li>`).join('')}</ol><h4>结果分支</h4><ul>${p.branches.map(s => `<li>${e(s)}</li>`).join('')}</ul><p><strong>验证条件：</strong>${e(p.verification)}</p></article>`).join('')
  const abnormalRows = model.abnormalDevices.map(d => `<tr><td>${d.number}</td><td>${e(deviceLabel(d))}</td><td>${problemsHtml(view, d)}</td><td>${e(firstSteps(d, model))}</td></tr>`).join('')
  const devices = model.devices.map(d => `<details id="inspection-device-${e(d.number)}" class="card"><summary><strong class="${d.abnormal ? 'danger' : d.problems.length ? 'warning' : ''}">${d.number} ${e(deviceLabel(d))}</strong> · ${e(d.hasStatus ? d.online === 'unknown' ? reasons.SOC_STATUS_UNKNOWN : d.online === 'online' ? '在线' : '离线' : '未返回SOC状态检查')}</summary><p>${d.problems.length ? problemsHtml(view, d) : '已返回检查没有记录设备异常；不推断未检查项目'}</p>${d.checks.map(c => `<section><h4>${e(kindLabel(view, c.kind))} · ${e(checkStatus(c))}</h4><p class="${checkTone(c)}">${checkTone(c) === 'danger' ? `<strong>${e(c.message)}</strong>` : e(c.message)}</p>${c.advice ? `<p><strong>建议：</strong>${e(c.advice)}</p>` : ''}${c.verification ? `<p><strong>验证：</strong>${e(c.verification)}</p>` : ''}${c.evidenceSummary ? `<p class="muted">证据摘要：${e(c.evidenceSummary)}</p>` : ''}${c.executionBoundary ? `<p>${e(c.executionBoundary)}</p>` : ''}${evidence(view, c.evidence)}</section>`).join('')}${d.vulnerabilities.length ? `<p class="muted">该设备已有漏洞 ${d.vulnerabilities.length} 条；完整记录见唯一“漏洞记录”明细组，不在设备组重复。</p>` : ''}${d.ruleIds.length ? `<p>关联规则：${e(d.ruleIds.join('、'))}；不自动计入设备异常。</p>` : ''}</details>`).join('')
  const rulesHtml = model.rules.map(r => `<article><h3>${e(r.name)}${r.ruleId ? ` · 规则 ${e(r.ruleId)}` : ''}</h3><p>${e(r.requirement)} · 原结论：<strong class="${r.checks.every(c => c.disposition === 'no_applicable_pairs') || r.status === 'normal' ? '' : r.status === 'abnormal' ? 'danger' : 'warning'}">${e(ruleStatus(r))}</strong></p>${r.checks.map(c => `<p>${e(ruleConnection(view, c))}；${e(c.message)}${c.advice ? `<br><strong>建议：</strong>${e(c.advice)}` : ''}${c.verification ? `<br><strong>验证：</strong>${e(c.verification)}` : ''}${c.executionBoundary ? `<br>${e(c.executionBoundary)}` : ''}${c.evidenceSummary ? `<br><span class="muted">证据摘要：${e(c.evidenceSummary)}</span>` : ''}</p>${evidence(view, c.evidence)}`).join('')}<p>${r.checks.every(c => c.disposition === 'no_applicable_pairs') ? '本次范围无匹配对象，不属待补查；不要求修改规则、绑定图层或补充对象，规则关联不计入设备异常。' : '路径／策略模型不代表已完成应用实测。异常或缺口参见A4。'}</p></article>`).join('')
  const ruleReadHtml = model.ruleReadChecks.map(c => `<article${c.disposition === 'no_applicable_pairs' ? '' : ' class="warning"'}><h3>业务规则读取：${e(checkStatus(c))}</h3><p>${e(c.message)}；${c.disposition === 'no_applicable_pairs' ? '不计为一条规则，也不属待补查。' : '规则数未取得，不计为一条规则。'}</p>${evidence(view, c.evidence)}</article>`).join('')
  const socStateHtml = model.socStateGroups.map(g => `<article><h3>${e(shortLabel(view, g.label))}</h3><p>${e(g.deviceIds.map(id => deviceLabel(model.devices.find(d => d.id === id))).join('；'))}</p><p><strong>建议：</strong>${e(g.advice || g.action)}</p><p><strong>验证：</strong>${e(g.verification || '')}</p>${g.evidenceSummary ? `<p class="muted">证据摘要：${e(g.evidenceSummary)}</p>` : ''}<p>${e(g.executionBoundary || EXECUTION_BOUNDARY)}</p></article>`).join('')
  const gapHtml = model.gapGroups.map(g => `<article class="warning"><h3>${e(shortLabel(view, g.label))}（${e(codeLabel(g.reason))}）</h3><p>${g.deviceIds.length}台设备、${g.ruleIds.length}条规则：${e([...g.deviceIds.map(id => deviceLabel(model.devices.find(d => d.id === id))), ...g.ruleIds].join('；') || '检查维度缺口，未返回对象明细')}</p><p><strong>建议：</strong>${e(g.advice || g.action)}</p><p><strong>验证：</strong>${e(g.verification)}</p><p>${e(g.executionBoundary || EXECUTION_BOUNDARY)}</p></article>`).join('')
  const overview = `<section class="card overview"><h1>安全巡检报告</h1><p>${e(model.summary)}</p>${model.coverageNotes.map(note => `<p class="warning">口径提示：${e(note)}</p>`).join('')}${model.reportId || model.runId ? `<p class="muted">报告／运行：${e(model.reportId ?? model.runId)}</p>` : ''}${model.gapGroups.length ? `<p class="warning">检查缺口：${model.counts.gapDevices}台设备及${unique(model.gapGroups.flatMap(g => g.ruleIds)).length}条规则待补查。</p>` : ''}</section>`
  const abnormal = `<section class="card"><h2>异常设备与处理指引</h2><div class="table-wrap"><table><thead><tr><th>编号</th><th>设备／IP</th><th>本机具体问题</th><th>处理指引</th></tr></thead><tbody>${abnormalRows}</tbody></table></div>${!model.abnormalDevices.length ? '<p>没有已记录的设备异常；未采集、未绑定状态或检查缺口不计入异常设备，也不计正常或通过。</p>' : ''}</section>`
  const plans = planHtml ? `<section class="card"><h2>对应处理办法</h2>${planHtml}</section>` : ''
  const allDevices = `<section class="card"><h2>全部设备及检查证据</h2>${devices || '<p>未返回设备记录。</p>'}</section>`
  const rulesContent = rulesHtml + ruleReadHtml
  const rules = rulesContent ? `<section class="card"><h2>业务规则（独立口径）</h2>${rulesContent}</section>` : ''
  const vulnerabilities = (() => {
    const rows = [...model.devices ?? []].flatMap(d => (d.vulnerabilities ?? []).map(v => ({ device: d, v })))
    if (!rows.length) return ''
    return `<section class="card"><h2>漏洞记录 · 已有数据</h2><p>仅整理同Run已保存漏洞记录，不发起扫描、不改变严重度或原始结论。</p>${rows.map(({ device, v }) => `<details class="card"><summary>${e(deviceLabel(device))} · ${e(text(v.record.cveId ?? v.record.cve ?? v.record.id) || v.identity || v.id)}</summary><pre>${e(safeEvidenceJson(v.record))}</pre>${evidence(view, v.evidence)}</details>`).join('')}</section>`
  })()
  const soc = socStateHtml ? `<section class="card"><h2>已取得的SOC状态/后续按需处理</h2><p>以下状态不属本次未完成，不计正常或通过；补采或绑定不是完成本次巡检的前提。</p>${socStateHtml}</section>` : ''
  const gaps = gapHtml ? `<section class="card"><h2>待补查与进展</h2>${gapHtml}</section>` : ''
  const tail = '<p class="muted">本次未执行扫描、修复、配置变更或处置。修复执行与复核以已保存记录为准，未记录的执行与成功结果尚未确认。</p>'
  return { overview, abnormal, plans, devices: allDevices, rules, vulnerabilities, soc, gaps, tail }
}

function renderInspectionOperationsHtml(view, result) {
  const p = renderInspectionOperationsParts(view, result)
  return [p.overview, p.abnormal, p.plans, p.devices, p.rules, p.vulnerabilities, p.soc, p.gaps, p.tail].join('')
}

/** 使用平台的同一套公开投影及转义，生成巡检操作视图。 */
export function createInspectionOperations({ escapeHtml: e, safeProjection }) {
  const text = v => ['string', 'number', 'boolean'].includes(typeof v) ? String(safeProjection(String(v))) : ''
  function md(value) {
    return e(text(value)).replace(/\\/g, '&#92;').replace(/\r\n|[\r\n\u2028\u2029]/g, ' ／ ').replace(/([`*_\[\]{}!>~])/g, '\\$1').replace(/\|/g, '&#124;')
  }
  const view = { e, safeProjection, text, md }
  const markdown = result => renderInspectionMarkdown(view, result)
  return {
    buildInspectionOperations: result => buildInspectionOperations(view, result),
    renderInspectionChatMarkdown: result => renderInspectionChatMarkdown(view, result),
    renderInspectionMarkdown: markdown,
    renderInspectionMarkdownDetailed: markdown,
    renderInspectionOperationsParts: result => renderInspectionOperationsParts(view, result),
    renderInspectionOperationsHtml: result => renderInspectionOperationsHtml(view, result),
  }
}
