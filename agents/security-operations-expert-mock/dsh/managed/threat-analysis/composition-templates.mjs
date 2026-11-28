const stages = [
  { stage: 'collect', title: '威胁分析：取证与快判', description: '认领一次事件，采集证据并执行名单快判，冻结完整研判输入。' },
  { stage: 'infer', title: '威胁分析：完整研判', description: '复用冻结证据执行一次模型研判，并保留原契约校验结果。' },
  { stage: 'writeback', title: '威胁分析：结果回写', description: '生成报告 HTML，并将同一运行的完成或失败结果回写 SOC。' },
  { stage: 'report', title: '威胁分析：报告保存与交付', description: '保存已生成的报告，返回实际下载地址及固定交付摘要。' },
]

export const compositionStageContract = {
  input(config, runIdPattern) {
    if (config.kind === 'composite' || config.stage === 'collect') {
      return { key: 'incident_id', description: 'SOC 事件 ID，例如 INC-20261015-000001', pattern: '^INC-\\d{8}-\\d{6}$' }
    }
    return { key: 'run_id', description: '前序阶段返回的运行 ID', pattern: runIdPattern }
  },
  output: {
    properties: {
      run_id: { type: 'string' }, incident_id: { type: 'string' }, status: { type: 'string' }, phase_status: { type: 'string' },
      route: { type: 'string' }, judgement_id: { type: 'string' }, artifacts: { type: 'array', items: { type: 'object' } },
    },
    required: ['run_id', 'incident_id', 'status', 'phase_status', 'artifacts'],
  },
}

/** 生成尚未存在的业务编排草稿，保留目录中的既有条目。 */
export function seedThreatCompositions(connectionId, catalog, bindings) {
  for (const { stage, title, description } of stages) {
    const id = `threat-${stage}`
    if (!catalog.compositions.some(entry => entry.id === id)) catalog.compositions.push({ id, draft: {
      toolName: `threat_${stage}`, title, description, connectionId, kind: 'threat-stage', stage,
      bindings: { socConnectionId: bindings.socConnectionId, reportConnectionId: bindings.reportConnectionId,
        ...(stage === 'infer' && bindings.model ? { model: { ...bindings.model } } : {}) },
    } })
  }
  if (!catalog.compositions.some(entry => entry.id === 'threat-analysis')) {
    const draft = { toolName: 'analyze_threat_incident', title: '威胁分析：组合流程',
      description: '按事件 ID 执行取证快判、必要的完整研判、结果回写和报告交付。', connectionId, kind: 'composite',
      steps: stages.map(({ stage }) => ({ id: stage, compositionId: `threat-${stage}`, versionId: '',
        inputMap: stage === 'collect' ? { incident_id: '$input.incident_id' } : { run_id: '$steps.collect.run_id' },
        when: ({ collect: 'always', infer: 'five_source', writeback: 'claimed', report: 'completed' })[stage] })),
    }
    catalog.compositions.push({ id: 'threat-analysis', draft })
  }
}

/** 由上一阶段的业务回执决定续跑，并阻止同一运行重复派发业务阶段。 */
export const compositionSequencePolicy = {
  conditions: {
    five_source: latest => latest?.route === 'five_source' && latest?.status !== 'claim_failed' && latest?.status !== 'evidence_failed',
    claimed: latest => Boolean(latest?.judgement_id),
    completed: latest => latest?.status === 'completed',
  },
  validate(selected) {
    const stages = selected.filter(item => item.kind === 'threat-stage').map(item => item.stage)
    if (new Set(stages).size !== stages.length) throw new Error('同一威胁分析运行的业务阶段不能重复执行')
  },
}
