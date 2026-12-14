import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const skill = readFileSync(new URL('../dsh/workspace/.agents/skills/policy-configuration/SKILL.md', import.meta.url), 'utf8')
const reference = readFileSync(new URL('../dsh/workspace/.agents/skills/policy-configuration/references/acl-match.md', import.meta.url), 'utf8')
const instructions = readFileSync(new URL('../dsh/workspace/AGENTS.md', import.meta.url), 'utf8')
const evaluation = readFileSync(new URL('../evaluation.md', import.meta.url), 'utf8')
// 静态资产回归，不代表真实模型遵循、实例实际装载或 SOC 业务通过。
test('策略准备分开流量端点、资产标识和执行设备', () => {
  assert.match(skill, /不以 `assetId`、流量端点 IP 或主机名替代执行 `deviceId`/)
  assert.match(skill, /源目的地址只描述规则匹配条件，不等于执行设备/)
  assert.match(instructions, /允许\/阻断 A 到 B 的某个端口[^\n]*只加载 `policy-configuration`[^\n]*只有明确要改某台主机自身[^\n]*`source=XX3AG`[^\n]*`host-policy`/u)
  assert.match(skill, /按原样传 `hostname`（本身就是模糊查询）[^\n]+唯一全名匹配优先/)
  assert.match(skill, /同一轮两端复用该入口。真正的查询失败或零命中不换分组/)
  assert.match(skill, /多个合理匹配只让用户选择有歧义的一端，不自动取首条/)
  assert.match(skill, /IPv4 CIDR 原样保留（包括 `\/32`），不查台账、不改掩码/)
  assert.match(instructions, /CIDR 原样保留；只确定流量地址，不把端点当成执行设备/)
  assert.match(instructions, /明确指定防火墙时只核验指定目标和真实 `deviceId`，不查路径、不自动换设备/)
})

test('受管单条不读参考，完整 ACL 参数才读；保留组合执行时校验', () => {
  assert.match(skill, /端点解析 → 执行设备选择与状态核对 → 按入口准备参数并核验实时字段 → 真实预览/)
  const preparation = skill.match(/### 2\. 一次准备完整参数\n([\s\S]*?)\n### 3\./)?.[1] ?? ''
  const referenceLinks = [...preparation.matchAll(/^.*\(references\/acl-match\.md\).*$/gm)]
  assert.equal(referenceLinks.length, 1, '不在受管路径另设参考文件前置')
  assert.match(referenceLinks[0][0], /只有需要自行构造完整 ACL 参数时，先读/)
  assert.match(preparation, /`preview_single_acl_change`，不读取 ACL 参考文件，不自行组装底层 `match`/)
  assert.match(preparation, /参考不可读就说明停点，不反复探路径、不换入口/)
  assert.match(preparation, /不要把读取参考与依赖该参考的调用放在同一次模型响应中/)
  assert.match(preparation, /有效合同直接复用，不逐条重复读/)
  assert.match(preparation, /组合内部的设备及合同重校验是执行时校验/)
  assert.ok(!skill.includes('```json'), '完整示例只在包内参考维护')
})

function example(acceptsChanges) {
  const inputs = [...reference.matchAll(/```json\n([\s\S]*?)\n```/g)].map(block => JSON.parse(block[1]))
  const matches = inputs.filter(input => acceptsChanges(input.changes))
  assert.equal(matches.length, 1)
  return matches[0]
}

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)

test('单条全局 IPv4 ACL 业务对象示例只传业务值，由 SOC 合同决定可选字段', () => {
  const input = example(isObject)
  assert.equal(input.stop, 'preview')
  assert.deepEqual(Object.keys(input).sort(), ['changes', 'stop'])
  const acl = input.changes
  assert.deepEqual(Object.keys(acl).sort(), [
    'action', 'bindingScope', 'destinationAddresses', 'destinationPort', 'deviceId', 'enabled', 'positionMode', 'protocol', 'ruleName', 'sourceAddresses',
  ])
  assert.deepEqual(acl.sourceAddresses, ['192.0.2.0/24', '198.51.100.20'])
  assert.deepEqual(acl.destinationAddresses, ['203.0.113.8/32'])
  assert.ok(Number.isInteger(acl.destinationPort) && acl.destinationPort >= 1 && acl.destinationPort <= 65535)
  assert.ok(['tcp', 'udp'].includes(acl.protocol))
  assert.ok(['1', '0'].includes(acl.enabled))
  assert.equal(acl.bindingScope, 'global')
  assert.equal(acl.positionMode, 'LAST')
  assert.match(reference, /`ruleName`、`direction`、`positionMode`（`FIRST`\/`LAST`）、`policyConfigKey` 是 Schema 的可选项，但 SOC 合同要求时须补齐/)
  assert.match(reference, /`ruleName` 对应规则的 `rule_name`，外层任务标题 `name` 不能代替规则名/)
  assert.match(reference, /用 `LAST`，不补 `direction` 或 `both`[；，][^\n]+按用户明确的方向和 `FIRST` 填写/)
})

test('实际 Schema 同时公布对象与数组时才选业务对象，旧入口及参数准备停点保留', () => {
  assert.match(skill, /`policy_change` 的实际 Schema 同时公布 `changes` 的业务对象和完整变更数组/)
  assert.match(skill, /模型只填一次业务字段，程序按输入合同构造并保留原生请求，确认后原样复用/)
  assert.match(skill, /单台已核实设备的单条全局 ACL 新增，匹配条件能用已声明的字段完整表达/)
  assert.match(reference, /`changes\.oneOf` 保留 `\[object, array\]` 两个分支；对象分支声明两套互斥的地址字段/)
  assert.match(reference, /`sourceAddresses`、`destinationAddresses`[^\n]+原生非空数组，每项是 IPv4 或 IPv4 CIDR 字符串/)
  assert.match(reference, /旧 `sourceIp`、`destinationIp` 只兼容，各填一个不带掩码的 IPv4 地址，必须完整成对[^\n]+两套字段不得混用/)
  assert.match(skill, /`preview_single_acl_change`[^\n]+只传独立业务字段[^\n]+不传 `changes`、`payload`、`match` 或 `stop`/)
  assert.match(skill, /旧预览字段 `sourceIp`、`destinationIp` 仅兼容完整的单 IPv4 对，不与数组字段混用/)
  assert.match(skill, /单条规则含 CIDR 或多个地址不等于批量；符合受管合同的同一条规则不得用完整数组绕过受管入口/)
  assert.match(skill, /实时 `input-fields` 并组装规则/)
  assert.match(skill, /已装载但调用失败时不换入口/)
  assert.match(skill, /程序复用 `previewInput` 的完整原业务对象及外层字段，未传字段保持缺省/)
  assert.match(skill, /未升级时按当前会话实际公布的合同，只有旧 Schema 明确提供 `aclAdd` 且本次符合其合同才用 `aclAdd`，否则只用实际公布的适用完整入口/)
  assert.match(skill, /不能由描述或示例推断对象可用。没有可核实的适用入口就停止/)
  assert.match(skill, /`aclAdd`、`changes`、`taskId` 三者只传一个/)
  assert.match(skill, /缺必填项时停在参数准备，只补问缺项/)
  assert.match(skill, /明确选择 `policyConfigKey` 后才继续，不取首项/)
})

test('已有同设备字段限制就等用户决定，否则由原编排核验', () => {
  assert.match(skill, /同一设备、配置类型、操作和配置键的有效字段合同.*明确不支持用户指定的值时，告知支持的选项，等用户决定；不调用预览试错，不把明确要求的 `FIRST` 改成 `LAST`/)
  assert.match(skill, /没有这样的现场回执时，直接交原编排核验，不额外查询一遍/)
})

function checkFullChanges(input) {
  assert.ok(Array.isArray(input.changes), '完整 changes 必须为数组')
  for (const change of input.changes) {
    assert.ok(isObject(change.payload), '完整变更的 payload 必须为对象')
    assert.deepEqual(Object.keys(change).sort(), ['configKind', 'deviceId', 'operation', 'payload'])
    for (const field of ['enabled', 'action', 'binding_scope', 'direction', 'address_family', 'position_mode', 'match']) {
      assert.ok(Object.hasOwn(change.payload, field), `${field} 必须放在 payload 内`)
    }
    assert.equal(typeof change.payload.match.source_negated, 'boolean')
    assert.equal(change.payload.match.source_addresses[0].kind, 'ip')
    assert.ok(Number.isInteger(change.payload.match.services[0].destination_ports[0].value))
  }
}

test('完整数组示例保留 payload 结构，不混入业务对象、不把对象或数组字符串化', () => {
  const input = example(Array.isArray)
  assert.equal(input.stop, 'preview')
  assert.deepEqual(Object.keys(input).sort(), ['changes', 'stop'])
  assert.ok(input.changes.length > 0)
  checkFullChanges(input)
  const acl = example(isObject).changes
  assert.throws(() => checkFullChanges({ ...input, changes: JSON.stringify(input.changes) }), /changes 必须为数组/)
  assert.throws(() => checkFullChanges({ ...input, changes: [...input.changes, acl] }), /payload 必须为对象/)
  const stringPayload = structuredClone(input)
  stringPayload.changes[0].payload = JSON.stringify(stringPayload.changes[0].payload)
  assert.throws(() => checkFullChanges(stringPayload), /payload 必须为对象/)
  const outside = structuredClone(input)
  outside.changes[0].action = outside.changes[0].payload.action
  delete outside.changes[0].payload.action
  assert.throws(() => checkFullChanges(outside))
  assert.match(reference, /把 `changes` 对象或数组、`payload` 对象转成 JSON 字符串[^\n]+按实际 Schema 传原生对象或数组/)
  assert.match(reference, /将业务对象混入 `changes` 完整数组[^\n]+完整数组只含完整变更对象/)
})

test('U-POL-020 按实际两形态 Schema 验收对象入口，仍要求单次确认和原任务执行证据', () => {
  const entry = evaluation.match(/^#### U-POL-020 [^\n]+\n([\s\S]*?)(?=^#### U-POL-021 )/m)?.[1]
  assert.ok(entry)
  assert.match(entry, /实际发现的 `policy_change` 输入 Schema 明确同时公布 `changes` 的业务对象和完整变更数组时，使用结构化 `changes` 业务对象/)
  assert.match(entry, /其余按实际公布的合同选择适用入口，参数不得字符串化/)
  assert.match(entry, /本地工具只弹一次「是否下发？」/)
  assert.match(entry, /固定输入评测只验到实际待确认，不模拟正向点击、无写入/)
  assert.match(entry, /恰好一次由程序发起的 `policy_change`[^\n]+复用当次 `previewInput`[^\n]+模型零次重组参数/)
  assert.match(entry, /同一个 SOC 原任务对应的服务身份审批通过记录、设备执行结果及该规则回读证据/)
})

test('规则补正只改已同意字段，缺同设备有效证据时先核验，不旁路或重发', () => {
  const recovery = skill.match(/## 失败恢复\n([\s\S]*?)\n## /)?.[1] ?? ''
  assert.match(recovery, /只补正用户明确同意的字段，设备和其余规则条件不变；仍须有与补正后流量条件相符的本轮设备证据/)
  assert.match(recovery, /没有有效证据时，先按步骤 1 核验同一设备，再调用预览，不先发预览试错/)
  assert.match(recovery, /核验结果指向其他设备或无法唯一确定原设备时，不自动换设备/)
  assert.match(recovery, /沿用已核实且仍有效的条件和原请求的只读限制/)
  assert.match(skill, /不得直接调用原始预览、创建、提交或执行接口代替组合/)
  assert.match(recovery, /不能只去空格或重排 JSON/)
  assert.match(recovery, /缺项、换值或改变业务意图须先取得用户补答/)
  assert.match(skill, /不得换到另一台防火墙试预览/)
  assert.match(skill, /没有环境变化证据不重复提交相同预览/)
  assert.match(skill, /组合已复查则不补查/)
})

test('明确指定仅核验目标，单 IP 与 CIDR／多地址由程序分流候选', () => {
  assert.match(skill, /用户本轮明确指定设备[^\n]+名称、管理 IP 或 `deviceId`[^\n]+歧义时先澄清[^\n]+不调用 `discover_policy_firewalls`，不查路径；只核验指定目标[^\n]+不换设备、不预览/)
  assert.match(skill, /两端各一个不带掩码的 IPv4[^\n]+由 `discover_policy_firewalls` 查路径并核验候选/)
  assert.match(skill, /`recommended_unique`[^\n]+`recommended_multiple`[^\n]+不自动取首条/)
  assert.match(skill, /路径为空、查询失败或候选无法可信核验时由工具查目录[^\n]+未能推荐可信的下发防火墙/)
  assert.match(skill, /CIDR（包括 `\/32`）或多个地址[^\n]+仍调用 `discover_policy_firewalls`，由程序直接查在线能力目录，不查询路径/)
  assert.match(skill, /`diagnostics\.path\.status=not_queried`，`diagnostics\.path\.reason=address_range_outside_single_ip_contract`[^\n]+本次地址范围不适用单 IP 路径查询/)
  assert.match(skill, /`discover_policy_firewalls`，传已解析的 `sourceAddresses`、`destinationAddresses`，以及本条规则的 `protocol` 和目的 `port`[^\n]+两端各用原生非空数组/)
  assert.match(skill, /旧 `srcIp`、`dstIp` 仅兼容完整的单 IPv4 对，不与数组字段混用/)
  assert.match(instructions, /由 `discover_policy_firewalls` 分流：单 IP 对走路径推荐及目录兜底，CIDR 或多地址只查目录/)
})

test('目录不是推荐或授权，未选定不预览，独立咨询到清单即止', () => {
  assert.match(skill, /仅展示 SOC 明确核验在线且支持本次操作的候选/)
  assert.match(skill, /`offline`、`unknown`、缺失、失败或身份\/状态冲突均不作为可选项/)
  assert.match(skill, /目录候选不是推荐，也不是下发授权[^\n]+`fallback_manual` 即使只有一台也须本轮经原生单选选定/)
  assert.match(skill, /`policy-firewall-choice`[^\n]+只认可本轮原生结构化选项，不用自由文本、跳过或旧选择代替/)
  assert.match(skill, /工具未装载、调用失败或没有可靠候选时，不拿默认设备、旧选择或独立目录结果代替本轮候选来预览/)
  assert.match(skill, /未按对应路径确定设备时不进入字段准备、预览或写入/)
  assert.match(instructions, /目录候选须本轮原生选定才可预览/)
  assert.match(instructions, /设备清单咨询也属于 `aisoc\.policy`。先加载 `policy-configuration` Skill/)
  assert.match(skill, /只咨询候选不要求流量端点，到清单即止/)
  assert.match(skill, /注明「在线状态：在线」及 SOC 来源/)
})

test('完整单命中与已核验候选均直接复用，不重复查询', () => {
  assert.match(skill, /`total=1` 且已收到该条记录时，不改页大小、不重查、不另读详情/)
  assert.match(skill, /只有回执明确还有未读页时才按原条件续页/)
  assert.match(skill, /候选回执就是本轮执行设备核验结果[^\n]+`online=online`[^\n]+`supportedOperation=ACL\/ADD`/)
  assert.match(skill, /本轮源、目的全部地址（保留掩码）、协议和目的端口与候选回执、原生选择（如需）和 `deviceId` 关联；这些条件或设备变更后不沿用旧候选、选择或预览/)
  assert.match(skill, /不再单独调用图路径、`get_soc_asset_by_asset_id` 或 `get_ingest_dispatch_dispatchable_devices`/)
  assert.match(skill, /独立目录分支[^\n]+不用于重复核验 `discover_policy_firewalls` 已返回的候选/)
  assert.match(skill, /保留 `policy_change` 内部的执行时校验，此回执不是规则参数默认值或下发授权/)
})

test('进度在业务查询前，选设备不授权，正文草案在原生确认前', () => {
  assert.match(skill, /把可见正文和对应查询放在同一个助手响应里/u)
  assert.match(skill, /🔍 正在按主机名查询资产台账/u)
  assert.match(skill, /discover_policy_firewalls[^\n]+单 IP 对[^\n]+查询候选防火墙路径[^\n]+CIDR 或多个地址[^\n]+查询在线且支持 ACL 新增的防火墙目录/u)
  assert.match(skill, /路径不完整只说明设备是推荐项，不代表流量必经或可达/u)
  assert.match(skill, /同阶段不重复播报，不为进度多发一轮或多查一次/u)
  assert.match(skill, /选设备的卡片只呈现选设备所需的信息，不询问是否下发/)
  assert.match(skill, /同一个助手消息：可见正文原样放 `draftMarkdown`，紧接着只调用 `confirm_single_acl_dispatch`，参数为 `\{\}`/)
  assert.match(skill, /不得另发 `ask_user_question`，不等待用户另发聊天消息/)
  assert.match(skill, /在用户可见正文展示完整 Markdown，然后调用原生 `ask_user_question`；不等用户另发一条消息/)
  assert.match(skill, /首行原样写 `## 策略草案`[\s\S]+配置参数[\s\S]+下发设备与规则位置[\s\S]+影响范围/)
  assert.match(skill, /不加状态副标题/)
  assert.match(skill, /机器值 `FIRST`）只显示「插入位置：1」，不是设备的运行序号/)
  assert.match(skill, /不在中文后附英文枚举；TCP\/UDP、IP、设备原名和必要的规则标识可原样保留/)
  assert.match(skill, /草案写到影响范围为止，不附通用的预览或未生效免责声明/)
  assert.match(skill, /只改变展示，不更改工具参数/)
  assert.match(skill, /不要把主要内容藏在确认框或留到用户回答以后/)
  assert.match(skill, /确认交互收尾只报\*\*办理结果\*\*，不重贴变更内容和影响范围/)
})

test('进度、失败说明和补问只展示业务含义，技术值留在详情', () => {
  assert.match(skill, /进度、失败说明、补问及其选项都用中文业务词，不在中文后括注英文枚举，不把接口字段名带进正文/u)
  assert.match(skill, /字段名、枚举和原始错误保留在工具详情；只有用户明确问接口参数或技术诊断时才展开/u)
  assert.match(skill, /这台防火墙只支持在末尾添加规则。刚才未生成草案，也没有下发。/u)
  assert.match(skill, /只列与本次决定有关的选项，不附带解释已经通过校验的动作或其他参数/u)
})

test('普通变更只有一次下发确认，取消不写入；保留原任务和证据边界', () => {
  for (const stop of ['preview', 'draft', 'apply']) assert.ok(skill.includes(`stop=${stop}`))
  assert.match(skill, /不让用户选择内部办理阶段/)
  assert.match(skill, /明确只保存 SOC 草稿[^\n]+`stop=draft` 保存，不弹下发确认/)
  assert.match(skill, /`preview_single_acl_change` 只做预览，不保存任务/)
  assert.match(skill, /执行类请求先以 `stop=preview` 做真实预览/)
  assert.match(skill, /入参支持 `dispatchPreviewFingerprint`，且本次真实预览确实返回该字段/)
  assert.match(skill, /旧版只送审.+不发下发确认，不用旧版 `apply` 代替/)
  assert.match(skill, /无待确认风险只给「执行下发」「取消」；有可接受风险只给「接受上述风险并执行下发」「取消」/)
  assert.match(skill, /当前问题返回对应正向选项的结构化单选且没有 `custom` 文本，才用 `stop=apply` 调一次/)
  assert.match(skill, /照抄当次完整预览业务输入（含当时已传的 `name`、`changeReason`，未传的不要补填）并原样带回当次 `dispatchPreviewFingerprint`/)
  assert.match(skill, /不用展开后的数组替换原业务对象。只有旧 `aclAdd` 入口额外传当次 `aclPreviewFingerprint`/)
  assert.match(skill, /旧 `aclAdd` 入口缺少 `aclPreviewFingerprint`、可确认风险缺少 `riskReview\.fingerprint` 时，说明停点，不发下发确认/)
  assert.match(skill, /不拿新指纹重试本次下发，不自动重试写入。同一个确认不重复调用 `apply`/)
  assert.match(skill, /聊天文字、模型转述、取消、关闭、跳过或历史「提交审批」回执均不能发起执行/)
  assert.match(skill, /明确只预览，或要求不下发[^\n]+两者均不发下发确认/)
  assert.match(instructions, /普通变更按该 Skill 预览后只确认一次/)
  assert.match(skill, /续办只允许同一 `DRAFT`.+不重建，不传 `changes`/)
  assert.match(skill, /在正文说明确认的含义：由 SOC 服务账号办理审批，审批通过后下发一次/)
  assert.match(skill, /只发\*\*一个原生单选问题\*\*，题干固定为「是否下发？」/)
  assert.match(skill, /不在题干、`detail` 或选项说明里复述设备、规则、风险或审批流程/)
  assert.match(skill, /不提供仅送审选项或理由题/)
  assert.match(skill, /有风险时传 `riskAck: \{fingerprint, reason\}`：`fingerprint` 取本次 `riskReview\.fingerprint`/)
  assert.match(skill, /`reason` 固定为「系统记录：用户确认接受本次展示的预检风险，并授权 SOC 服务身份办理本次审批及审批通过后执行一次。」由调用方在取得正向选择后填入，不要求用户手填；无风险不传/)
  assert.match(skill, /items\[\]\.status=blocked 不等于风险待确认/)
  assert.match(skill, /设备生效须有执行与回读证据/)
  assert.ok(instructions.includes('hostIds=[String(sourceSoftwareId)]'))
})

test('直接交付首次回读，稍后按原任务续查，不展示内部信息', () => {
  assert.match(skill, /下发后复用编排首次回读/)
  assert.match(skill, /直接报告「执行中」和任务号，不自动补查、不等待终态、不安排后台查询/)
  assert.match(skill, /用户稍后询问时，复用该任务号已核实的原任务标识，只读核对同一任务一次/)
  assert.doesNotMatch(skill, /补查原任务三次/)
  assert.match(skill, /「下发结果：执行中」.+「稍后可用此任务号核对结果。」/)
  assert.match(skill, /「任务状态：已完成，规则已生效」.+「任务已完成，规则生效待核实」/)
  assert.match(skill, /不附英文状态括注、接口动作名、设备计数字段、设备命令、回执原文或查询次数/)
  assert.match(skill, /优先给业务任务号，缺失时才给原任务 ID；不同时列两套编号/)
})
