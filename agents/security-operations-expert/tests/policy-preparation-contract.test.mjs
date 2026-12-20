import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const skill = readFileSync(new URL('../dsh-home/skills/policy-configuration/SKILL.md', import.meta.url), 'utf8')
const reference = readFileSync(new URL('../dsh-home/skills/policy-configuration/references/acl-match.md', import.meta.url), 'utf8')
const instructions = readFileSync(new URL('../dsh-home/AGENTS.md', import.meta.url), 'utf8')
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
  assert.match(preparation, /`policy_change` 的 `changes` 对象中，使用 `stop=preview`/)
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

test('Skill 使用当前编排发布的两种预览输入', () => {
  assert.match(skill, /单条全局 IPv4 ACL 新增/)
  assert.match(skill, /`changes` 对象/)
  assert.match(skill, /`changes` 完整数组/)
  assert.match(reference, /`changes\.oneOf`/)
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

test('U-POL-020 验收到同一预览的原生批准和可核对的写入结果', () => {
  const current = evaluation.match(/#### U-POL-020[^\n]*\n([\s\S]*?)(?=\n#### |$)/u)?.[1]
  assert.ok(current)
  for (const term of ['approvalPreview', 'run_id', '允许一次', '拒绝', '隔离写入验收', '设备执行和规则回读']) {
    assert.ok(current.includes(term), term)
  }
})

test('参数反馈按当前原编排和同设备的实时合同核对', () => {
  assert.match(skill, /当次 `policy_change` 的原失败回执及 `parameterIssue`/)
  assert.match(skill, /业务阻断不进入确认/)
  assert.match(skill, /设备不匹配时核对原身份和能力目录/)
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

test('候选问答和策略执行审批各有独立业务范围', () => {
  assert.match(skill, /设备选择和旧面板决定均不授予下发权限/)
  assert.match(skill, /DSH 原生审批面板展示冻结草案/)
  assert.match(instructions, /由 DSH 原生审批接管/)
})

test('进度、失败说明和补问只展示业务含义，技术值留在详情', () => {
  assert.match(skill, /进度、失败说明、补问及其选项都用中文业务词，不在中文后括注英文枚举，不把接口字段名带进正文/u)
  assert.match(skill, /字段名、枚举和原始错误保留在工具详情；只有用户明确问接口参数或技术诊断时才展开/u)
  assert.match(skill, /这台防火墙只支持在末尾添加规则。刚才未生成草案，也没有下发。/u)
  assert.match(skill, /只列与本次决定有关的选项，不附带解释已经通过校验的动作或其他参数/u)
})

test('保存草稿和查询原任务保留，执行只引用一份已核实的预览', () => {
  for (const term of ['stop=preview', 'stop=draft', 'stop=apply', 'run_id']) assert.ok(skill.includes(term), term)
  assert.match(skill, /历史已送审或已执行任务只查状态/)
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
