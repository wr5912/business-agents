import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'

export const name = 'research-specialists'
export const inject = ['tools','subagents']
export const standaloneProjection = 'native-v1'
const roles = {
  "policy-configuration": "策略下发",
  "threat-analysis": "威胁研判",
  "security-inspection": "安全巡检",
  "asset-onboarding": "资产纳管",
  "fault-analysis": "故障诊断",
  "incident-response": "事件处置",
  "emergency-action": "应急响应",
  "host-policy": "主机策略",
  "host-command": "主机指令",
  "security-knowledge": "安全知识",
  "security-investigation": "安全调查",
  "playbook-impact-assessment": "剧本影响评估"
}
const entry = role => `specialist_${role.replaceAll('-','_')}`
export const specialistTools = Object.keys(roles).map(entry)
const pending = agent => [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(m => m.source?.kind === 'user')
function request(agent) {
  const events = agent.session.snapshotEvents()
  const start = events.findLast(e => e.type === 'turn/start' || e.type === 'turn/end')
  const user = events.findLast(e => e.type === 'user/message' && ['user','schedule'].includes(e.data.source?.kind))
  if (start?.type !== 'turn/start' || !(user?.seq > start.seq) || pending(agent)) throw Error('请先核对当前用户请求')
  return {events, user, text:user.data.content.filter(b=>b.type==='text').map(b=>b.text).join('\n')}
}
function evidenceOf({events,user},id) {
  const call = events.findLast(e=>e.seq>user.seq && e.type==='tool/call' && e.data.callId===id)
  const msg = call && events.find(e=>e.seq>call.seq && e.type==='tool/result' && e.data.message?.toolCallId===id)?.data.message
  if (!msg || msg.isError || msg.source?.kind!=='tool' || msg.source.callId!==id) throw Error('缺少本轮同案取证回执')
  return msg.content.filter(b=>b.type==='text').map(b=>b.text).join('\n')
}
// 运行时在每个已绑定岗位的只读预设上投影最终模型；必须在首步准备前选定同一路由。
function projectedPreset(preset) {
  const source = readFileSync(new URL(`../presets/${preset}/agent.cordis.yml`, import.meta.url), 'utf8')
  const { parseEntryYaml } = createRequire('/opt/dsh/apps/cli/package.json')('@deepseek-ai/cordis-plugin-include')
  return parseEntryYaml(source)
}
function specialization(preset, load) {
  const bindings = load(preset).filter(row => row?.id === 'harness-model-binding')
  const row = bindings[0], selection = row?.config?.selection
  const valid = value => typeof value === 'string' && !!value.trim()
  if (bindings.length !== 1 || row.disabled || row.name !== 'file:///opt/harness-model-runtime/model-binding-runtime.mjs'
    || row.config?.presetId !== preset || !valid(selection?.provider) || !valid(selection?.model)
    || (selection.reasoningEffort !== undefined && !valid(selection.reasoningEffort))) {
    throw Error('专岗模型绑定缺失或不一致，已停止委派')
  }
  const { provider, model, reasoningEffort } = selection
  return { provider, model, ...(reasoningEffort === undefined ? {} : { reasoningEffort }) }
}
export async function consult(ctx,exec,role,args,load = projectedPreset) {
  const {agent,signal}=exec
  if (!Object.hasOwn(roles,role) || agent?.session.header.agentPreset!=='business-agent-research' || (agent.session.header.delegationDepth??0)!==0 || exec.parent) throw Error('仅业务智能体研究主会话可分派')
  const turn=request(agent)
  const evidence=args.receipt ? evidenceOf(turn,args.receipt) : undefined
  signal.throwIfAborted()
  const agentPreset = `research-${role}`
  const bound = role === 'policy-configuration' || role === 'threat-analysis'
  const run = await ctx.subagents.startActivation({
    provider: 'spawn', delivery: 'caller', parent: agent, agentPreset,
    ...(bound ? { agentOptions: specialization(agentPreset, load) } : {}),
    maxDepth: ctx.subagents.resolveMaxDepth(1), label: roles[role], signal,
    prompt: [{ type: 'text', text: JSON.stringify({ request: turn.text, assignment: args.task, evidence }) }],
  })
  const abort=Promise.withResolvers()
  const cancel=()=>abort.reject(signal.reason)
  signal.addEventListener('abort',cancel,{once:true})
  try {
    signal.throwIfAborted()
    const result=await Promise.race([run.result,abort.promise])
    signal.throwIfAborted()
    if (result.stopReason === 'error' && result.diagnostic?.startsWith('Subagent failure (code: TRANSPORT')) {
      throw Error('专岗服务连接失败，本轮专业核对未完成')
    }
    if(result.stopReason!=='completed' || request(agent).user.seq!==turn.user.seq) throw Error('子任务中止或请求已变，不执行后续操作')
    const analysis=result.output.filter(b=>b.type==='text').map(b=>b.text).join('\n').trim()
    if(!analysis) throw Error('未取得业务结果')
    return {role,child:run.childId,analysis,authority:false}
  } finally {
    signal.removeEventListener('abort',cancel)
    await run.dispose()
  }
}
export function apply(ctx) { registerSpecialists(ctx, projectedPreset) }
export function registerSpecialists(ctx, load) {
  for(const [role,label] of Object.entries(roles)) ctx.tools.register({
    name:entry(role),description:`委派${label}子智能体，等待专业结果。传原请求范围、约束和必要证据，禁止传凭据。返回分析或待执行草案，不代表用户授权或已提交。`,
    parameters:{type:'object',properties:{task:{type:'string',minLength:1},receipt:{type:'string',description:'本轮关联取证调用标识，固定流程提供'}},required:['task'],additionalProperties:false},
    output:{schema:{type:'object',additionalProperties:true},render:(_,value)=>[{type:'text',text:JSON.stringify(value)}]},
    execute:(args,exec)=>consult(ctx,exec,role,args,load)
  })
}
