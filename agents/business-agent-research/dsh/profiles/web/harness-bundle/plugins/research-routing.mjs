import { candidateTool } from './policy-dispatch-turn.mjs'

const policy = 'policy-configuration'
const knowledge = 'security-knowledge'
const tasks = {
  [policy]: '按原始请求核对策略范围、流量端点与执行设备的区别、只读限制和缺项。只返回简短核对意见，主会话另查真实数据，不生成规则。',
  [knowledge]: '只检索授权知识库，围绕问题给出有出处的建议。区分原文和通用建议；检索不足如实说明，禁止现场操作。',
}
const entry = role => `specialist_${role.replaceAll('-', '_')}`
const parse = value => { try { return typeof value === 'string' ? JSON.parse(value) : value } catch { return undefined } }
const clean = value => String(value ?? '').replace(/[\p{Cc}\p{Cf}]/gu, ' ').replace(/[\\`*_{}[\]()<>#!|~]/gu, '\\$&')
const label = item => `${clean(item.name || item.deviceId)}${item.ip ? `（${clean(item.ip)}）` : ''}`
const identity = item => JSON.stringify([item.assetId, item.deviceId])

// 仅固定的无端点清单请求走目录；有过滤条件、混合意图或指定设备交回原业务流程。
const catalogQuery = /^(?:请|帮我|先|麻烦|给我|现在|当前|目前|一下|看看|列出|列一下|查一下|查询|哪些|有哪些|显示|支持|能够|可以|能|可|配置|新增|下发|在线|的|可用|访问策略|ACL|防火墙|设备|清单|列表|候选|只读|只查|不做修改|别修改|不要修改|不修改|不下发|不执行|不预览|[,，。？?！!\s])+$/iu
const refreshQuery = /^(?:请|再|帮我|重新|刷新|一下|刚才|上次|上轮|的|在线|候选|设备|防火墙|访问策略|列表|清单|看看|有无|有没有|变化|还是|不要修改|别修改|不修改|只读|[,，。？?！!\s])+$/u
function catalogIntent(text, prior) {
  if (/刷新/u.test(text)) return !!prior && refreshQuery.test(text)
  return /访问策略|ACL/iu.test(text) && /设备|防火墙/u.test(text) && /列|查询|查一下|哪些|看看|显示/u.test(text) && catalogQuery.test(text)
}

function catalogResult(turn, call, receipt) {
  const msg = receipt(turn, call)
  if (!msg || msg.isError) return
  const value = parse(msg.content?.find(part => part.type === 'text')?.text)
  const catalog = value?.diagnostics?.catalog
  if (value?.schema_version !== 'policy-firewall-candidates/v1' || value.diagnostics?.path?.reason !== 'catalog_only'
    || !['verified', 'verification_incomplete'].includes(catalog?.status) || !Number.isFinite(Date.parse(catalog.checkedAt))
    || !Array.isArray(catalog.unverified) || !Array.isArray(catalog.excluded) || !Array.isArray(value.candidates)) return
  const items = value.candidates
  if (!items.every(row => row?.assetId && row.deviceId && row.online === 'online' && row.assetType === 'firewall'
    && row.supportedOperation?.configKind === 'ACL' && row.supportedOperation.operation === 'ADD')) return
  return { items, ...catalog, complete: catalog.status === 'verified' && !catalog.unverified.length }
}

function display(current, previous, refresh) {
  if (!current) return '未取得完整可核对的设备目录，本次无法确认在线清单或变化。未做修改。'
  const { items, excluded, unverified, checkedAt } = current
  const offline = excluded.filter(item => item.reason === 'offline').length
  const lines = [`${checkedAt}（UTC）核对访问策略新增能力目录与 SOC 资产详情：已核实在线防火墙 **${items.length} 台**，离线 ${offline} 台，其他排除 ${excluded.length - offline} 台，未核实 ${unverified.length} 台。`,
    ...items.map((item, index) => `${index + 1}. ${label(item)} · 在线状态：在线`)]
  if (refresh) {
    if (!current.complete || !previous?.complete) lines.push('两次核对未全部完成，无法可靠比较变化。')
    else {
      const diff = (a, b) => a.filter(item => !b.some(other => identity(item) === identity(other))).map(label)
      const added = diff(items, previous.items), removed = diff(previous.items, items)
      lines.push(`与 ${previous.checkedAt}（UTC）相比，${added.length || removed.length
        ? `新增候选：${added.join('、') || '无'}；不再入选：${removed.join('、') || '无'}。` : '在线候选设备没有变化。'}`)
    }
  }
  return [...lines, '仅查询，未进行预览或修改。'].join('\n\n')
}

export function readRole(tool) {
  if (tool === candidateTool || tool === 'mcp__policy-response__get_ingest_dispatch_dispatchable_devices') return policy
  if (tool?.startsWith('mcp__knowledgebase__')) return knowledge
}

function selectedRole(latest, canonical, turn, receipt) {
  if (!latest) return
  const { name, arguments: args } = latest.data
  if (name === 'skill') {
    const skill = parse(args)?.name
    const loaded = receipt(turn, latest)
    if (Object.hasOwn(tasks, skill) && loaded && !loaded.isError) return skill
    return
  }
  return readRole(canonical(name)) ?? Object.keys(tasks).find(key => entry(key) === name)
}

function failure(result, role) {
  const raw = result?.content?.find(block => block.type === 'text')?.text
  if (result?.isError && raw?.includes('专岗服务连接失败')) return '目前无法连接专业核对服务，本轮已停止。请在服务恢复后重新发起请求。'
  const value = parse(raw)
  if (result?.isError || value?.role !== role || value.authority !== false || !value.child || !value.analysis?.trim()) return '未取得本轮专业核对结果，已停止，未继续操作。'
}

// 复用本轮原生技能选择，不解析附件或工具正文来决定路由。
export function readReview({ turn, text, canonical, receipt, emit, say, pending }) {
  const calls = turn.events.filter(event => event.type === 'tool/call' && event.seq > turn.user.seq)
  const priorUser = turn.events.findLast(e => e.seq < turn.user.seq && e.type === 'user/message' && e.data.source?.kind === 'user')
  const isCatalog = e => e.data.name === candidateTool && parse(e.data.arguments)?.catalogOnly === true
  const prior = priorUser && turn.events.findLast(e => e.seq > priorUser.seq && e.seq < turn.boundary.seq && e.type === 'tool/call' && isCatalog(e))
  const catalog = catalogIntent(text, prior)
  const role = catalog ? policy : selectedRole(calls.at(-1), canonical, turn, receipt)
  if (!role) return
  if (pending) return say('请求已变化，本轮停止核对。')
  const review = calls.findLast(event => event.data.name === entry(role))
  if (!review) return emit(entry(role), { task: catalog ? `查询范围为访问策略新增的在线防火墙目录。${tasks[role]}` : tasks[role] })
  const error = failure(receipt(turn, review), role)
  if (error) return say(error)
  if (!catalog) return
  const query = calls.findLast(isCatalog)
  if (!query) return emit(candidateTool, { catalogOnly: true })
  if (query.seq < review.seq || receipt(turn, query)?.isError) return say('未取得本次在线清单，不能核实设备变化。未做修改。')
  return say(display(catalogResult(turn, query, receipt), prior && catalogResult(turn, prior, receipt), text.includes('刷新')))
}
