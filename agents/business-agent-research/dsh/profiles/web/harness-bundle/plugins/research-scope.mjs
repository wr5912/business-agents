export const name = 'research-scope'
export const inject = ['tools', 'mcpSessionManager']
export const standaloneProjection = 'native-v1'
const inventory = ['list_soc_asset','get_soc_asset_by_asset_id','get_graph_resolve_ip_host']
const sources = {
  'security-knowledge': {knowledgebase: ['list_knowledge_bases','search_knowledge','list_documents','read_document','wiki_search','wiki_read_page','wiki_index']},
  'security-investigation': {'policy-response':['get_correlate_incident'],'soc-readonly':inventory},
  'security-inspection': {'soc-readonly':[...inventory,'get_admin_baseline_report_latest','get_soc_asset_vulnerabilities'],'inspection-compositions':['get_composition_run','get_composition_details']},
  'threat-analysis': {'threat-compositions':['get_correlate_incident','get_threat_judgement_report']},
  'fault-analysis': {'soc-readonly':[...inventory,'get_soc_asset_vulnerabilities'],'troubleshooting-compositions':['get_composition_run','get_composition_details']},
  'policy-configuration': {},
  'asset-onboarding': {'soc-readonly':inventory},
  'host-command': {'soc-readonly':inventory}, 'host-policy': {'soc-readonly':inventory},
  'incident-response': {},
  'emergency-action': {'policy-response':['get_resp_action_defs','get_resp_actions_executions_by_id']},
  'playbook-impact-assessment': {}
}
export function apply(ctx, {role}) {
  if (!Object.hasOwn(sources,role)) throw Error('未知业务角色')
  const permitted = agent => {
    const header = agent?.session?.header
    if (header?.delegationDepth !== 1 || header.agentPreset !== `research-${role}`) return []
    // 两类范围核对只读委派输入；主会话独立取得资产与研判原始回执。
    if (role === 'incident-response' || role === 'policy-configuration') return []
    const names = role === 'threat-analysis' ? ['skill', 'read'] : ['skill']
    for (const [group, ops] of Object.entries(sources[role])) {
      for (const op of ops) {
        const id = ctx.mcpSessionManager.resolveTool(group,op)
        if (id?.startsWith('mcp__')) names.push(id)
      }
    }
    return names
  }
  ctx.tools.guard(exec => {
    if (!permitted(exec.agent).includes(exec.name)) return '子角色仅允许本领域已登记的只读工具'
    if (exec.name === 'skill' && exec.arguments?.name !== role) return '不能跨领域加载技能'
    if (exec.name === 'read') {
      const args = exec.arguments
      if (args?.file_path !== '/var/lib/dsh/skills/threat-analysis/references/tool-contract.md'
        || Object.keys(args).length !== 1) return '只允许读取威胁研判技能的工具合同'
      const events = exec.agent.session.snapshotEvents()
      const boundary = events.findLast(event => event.type === 'turn/start' || event.type === 'turn/end')
      const skill = boundary?.type === 'turn/start' && events.findLast(event => event.seq > boundary.seq
        && event.type === 'tool/call' && event.data.name === 'skill')
      const receipt = skill && events.find(event => event.seq > skill.seq && event.type === 'tool/result'
        && event.data.message?.toolCallId === skill.data.callId && event.data.message.source?.kind === 'tool'
        && event.data.message.source.callId === skill.data.callId)?.data.message
      if (!receipt || receipt.isError || !receipt.content?.some(part => part.type === 'text' && part.text?.trim()))
        return '请先成功加载威胁研判技能'
    }
  })
  const releases = new WeakMap()
  // 首步在 pre-step 之前已经冻结工具目录，纯分析岗须从子会话创建时就隐藏工具。
  const analysisOnly = role === 'incident-response' || role === 'policy-configuration'
  ctx.on('agent/created', ({agent}) => {
    if (analysisOnly && agent.session.header.agentPreset === `research-${role}`) {
      releases.set(agent, agent.ctx.tools.restrict({ allow: [] }))
    }
  })
  ctx.on('agent/pre-step', ({agent},next) => {
    if (analysisOnly && releases.has(agent)) return next()
    releases.get(agent)?.()
    const allow = permitted(agent).filter(id => ctx.tools.get(id,agent))
    releases.set(agent,agent.ctx.tools.restrict({allow}))
    return next()
  })
  ctx.on('agent/disposed',({agent}) => { releases.get(agent)?.(); releases.delete(agent) })
}
