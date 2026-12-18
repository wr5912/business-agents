import { ownsLoopRequest } from './runtime-require.mjs'
import { previewTool, confirmTool } from './policy-dispatch-turn.mjs'

export const name = 'policy-preview-failure'
export const inject = ['mcpSessionManager']
const snapshotHeading = 'ACL 快照尚不可用'

function parseJson(value) {
  try { return JSON.parse(value) } catch { return undefined }
}

function blockedPreview(item, error) {
  const decision = item.preview?.submissionDecision
  if (decision?.status === 'REVIEW_REQUIRED' && decision.blocked === false) return undefined
  if (decision?.status === 'INCOMPLETE') {
    const analysis = item.preview.precheck?.unanalyzed
    const unresolved = Array.isArray(analysis) && analysis.find(value =>
      typeof value === 'string' && /^运行规则 @\d{1,10} 未完整分析：端口名称尚未解析：[\w-]{1,64}$/.test(value))
    return {
      title: 'ACL 规则归一或语义数据不完整',
      reason: unresolved
        ? `SOC 预检未完成，${unresolved}`
        : 'SOC 预览回执标为 INCOMPLETE，规则归一或语义分析数据不足，当前不能提交',
    }
  }
  if (!/^601\s/.test(error)) return undefined
  if (error.includes('首条规则缺少受支持的档案声明或当前完整配置与运行快照')) {
    return { title: 'ACL 档案或快照缺失', reason: 'SOC 返回 601，首条规则缺少受支持的档案声明或当前完整配置与运行快照' }
  }
  if (error.includes('当前分析和下发适配器尚未支持该 ACL 的完整结构化条件')) {
    return { title: 'ACL 适配器能力不足', reason: 'SOC 返回 601，当前分析和下发适配器不支持该 ACL 的完整结构化条件' }
  }
  if (/^601\s+首条规则缺少受支持的档案声明(?:[；。\s]|$)/.test(error)) {
    return { title: 'ACL 档案声明不足', reason: 'SOC 返回 601，首条规则缺少受支持的档案声明' }
  }
  if (!/^601\s+ACL 快照不完整/.test(error)) return undefined
  const details = [
    '最新采集尚未完成整批校验', '当前保留上次成功快照',
    '运行规则不属于当前已验证批次', '配置与运行规则不是同源同批次的完整快照',
    '配置与运行规则摘要不一致',
  ].filter(detail => error.includes(detail))
  if (!details.length) return undefined
  return { title: snapshotHeading, reason: `SOC 返回 601「ACL 快照不完整」，${details.join('，')}` }
}

function latestReceipt(events, turn, step, tools) {
  const calls = events.filter(event => event.type === 'tool/call' && event.data.turn === turn && event.data.step === step - 1)
  const last = events.findLast(event => ['tool/result', 'assistant/message', 'user/message'].includes(event.type))
  const call = calls.find(event => event.data.callId === last?.data.message?.source?.callId)?.data
  if (!call) return undefined
  const message = last?.data.message
  if (last?.type !== 'tool/result' || last.data.turn !== turn || last.data.step !== call.step
    || message?.role !== 'tool' || message.source?.kind !== 'tool' || message.source.callId !== call.callId
    || typeof message.isError !== 'boolean') return undefined

  const args = parseJson(call.arguments)
  // The position query may follow the read of address and service objects in the same step.
  if (calls.length !== 1 && (call.name !== tools.positionRules || !tools.entityData
    || !calls.every(({ data }) => data === call || (data.name === tools.entityData
      && parseJson(data.arguments)?.deviceId === args?.deviceId)))) return undefined
  const content = message.content
  if (!Array.isArray(content) || content.length !== 1 || content[0]?.type !== 'text') return undefined
  if (typeof content[0].text !== 'string') return undefined
  const receipt = parseJson(content[0].text.replace(/^Error: /, ''))
  if (!args || !receipt) return undefined
  return { name: call.name, args, receipt, isError: message.isError }
}

function report({ title, reason, status, deviceId, tracking }) {
  const identifiers = Object.entries(tracking).filter(([, value]) =>
    Number.isSafeInteger(value) || (typeof value === 'string' && /^[\w.:+-]{1,128}$/.test(value)))
  return [
    `**设备侧问题 · ${title}**`,
    '',
    status,
    '',
    `执行设备：\`${deviceId}\``,
    `原因：${reason}。`,
    ...(identifiers.length ? [`追踪信息：${identifiers.map(([key, value]) => `${key} \`${value}\``).join('，')}`] : []),
  ].join('\n')
}

function aclDevice(change) {
  return change?.configKind === 'ACL' && /^dev-[\w-]+$/.test(change.deviceId ?? '')
}

function compositionFailure({ args, receipt, isError }) {
  const { result } = receipt
  if (args.aclAdd !== undefined && (args.changes !== undefined || args.taskId !== undefined)) return undefined
  const acl = args.aclAdd ?? args.changes
  const aclObject = acl && typeof acl === 'object' && !Array.isArray(acl)
  if (aclObject && args.taskId !== undefined) return undefined
  const changes = aclObject
    ? [{ deviceId: acl.deviceId, configKind: 'ACL', operation: 'ADD' }]
    : Array.isArray(args.changes) ? args.changes : []
  if (!['preview', 'draft', 'apply'].includes(args.stop)) return undefined
  if (!isError && receipt.ok === true && args.stop === 'apply' && result?.stop === args.stop
    && ['observed', 'execute-unknown'].includes(result.stage) && result.taskId != null
    && (args.taskId != null ? String(args.taskId) === String(result.taskId) : changes.length > 0
      && changes.every(change => aclDevice(change) && change.deviceId === result.detail?.changes?.[0]?.deviceId))) {
    return executionFailure(result.detail, result.taskId, result)
  }
  if (args.taskId != null || changes.length !== 1) return undefined
  const [change] = changes
  if (!aclDevice(change)) return undefined
  const deviceId = change.deviceId
  if (isError && receipt.ok === false && receipt.error?.code === 'workflow_failed'
    && /^依赖工具发现失败；连接=ai-soc-ingest；阶段=discovery；操作=get_ingest_dispatch_dispatchable_devices；MCP调度状态=400；上游原因=fetch failed$/.test(receipt.error.message)) {
    return report({
      title: 'SOC 可下发设备目录查询失败', deviceId,
      status: '本次 ACL 变更停在可下发设备目录查询，未进入预览或下发。',
      reason: 'SOC 设备目录依赖发现返回 MCP 400，连接读取失败（fetch failed）',
      tracking: { requestId: result?.requestId, traceId: result?.traceId, run_id: result?.run_id },
    })
  }
  // Use the stage reached in the receipt even when the caller requested a later stop.
  const item = result?.items?.[0]
  if (isError || receipt.ok !== true || result?.stop !== args.stop || result.stage !== 'preview' || result.proceed !== false
    || result.taskId || result.taskNo || result.items?.length !== 1 || item?.status !== 'blocked'
    || item.change?.deviceId !== change.deviceId || item.change?.configKind !== 'ACL'
    || item.change?.operation !== change.operation) return undefined

  const error = [result.error, item.error].find(value => typeof value === 'string') ?? ''
  const failure = blockedPreview(item, error)
  if (!failure) return undefined
  const baseline = item.preview?.precheck?.baseline
  const stage = failure.title === snapshotHeading ? 'SOC 预览的快照校验环节' : 'SOC 预览阶段'
  return report({
    ...failure, deviceId, status: `本次 ACL 变更在 ${stage}停止，未保存任务、未下发。`,
    tracking: {
      requestId: result.requestId, traceId: result.traceId ?? error.match(/\btraceId=([\w-]+)/)?.[1],
      run_id: result.run_id, batchId: result.batchId ?? baseline?.batchId,
      snapshotAt: result.snapshotAt ?? baseline?.snapshotAt,
    },
  })
}

function positionRulesFailure({ args, receipt, isError }) {
  if (isError || receipt.code !== 601 || receipt.success !== false
    || !/^dev-[\w-]+$/.test(args.deviceId ?? '')
    || !/^参考规则加载失败：归一策略快照未就绪：/.test(receipt.msg)) return undefined
  const details = [
    '本批采集范围未完整成功', '策略没有当前验证成功的完整批次',
    '运行规则快照未完整发布', '配置与运行规则不是同源同批次的完整快照', '缺少完整包过滤运行规则',
  ].filter(detail => receipt.msg.includes(detail))
  if (!details.length) return undefined
  return report({
    title: details[0] === '本批采集范围未完整成功' ? 'ACL 采集不完整' : snapshotHeading,
    deviceId: args.deviceId,
    status: 'ACL 插入位置的参考规则查询失败。这次查询未提交策略或下发设备。',
    reason: `SOC 返回 601，${details.join('，')}`,
    tracking: { traceId: receipt.traceId, batchId: receipt.data?.batchId, snapshotAt: receipt.data?.snapshotAt },
  })
}

function executionFailure(detail, taskId, tracking) {
  const task = detail?.task
  const changes = detail?.changes
  if (task?.status !== 'FAILED' || taskId == null || String(task.id) !== String(taskId)
    || !Array.isArray(changes) || !changes.length || !changes.every(aclDevice)
    || !changes.every(change => change.deviceId === changes[0].deviceId)
    || !Array.isArray(detail.deviceRuns)) return undefined
  const deviceId = changes[0].deviceId
  const identifiers = { requestId: tracking.requestId, traceId: tracking.traceId, run_id: tracking.run_id, taskId, taskNo: task.taskNo }
  if (!detail.deviceRuns.length) {
    return report({
      title: 'SOC 执行结果缺失', deviceId,
      status: 'ACL 原任务已失败，设备写入结果待确认。',
      reason: `SOC 未返回设备执行记录${changes.every(change => change.status === 'RENDERED') ? '，变更记录显示已渲染' : ''}`,
      tracking: identifiers,
    })
  }
  const runs = detail.deviceRuns.filter(run => run?.status === 'FAILED' && run.deviceId === deviceId && String(run.taskId) === String(taskId))
  if (runs.length !== 1) return undefined
  const [run] = runs
  if (changes.some(change => change.status === 'APPLIED') || detail.deviceRuns.some(run => run?.status === 'SUCCESS')) return undefined
  // shortcut: defer transcript formats without a bounded failure line to the skill.
  for (const evidence of [run.errorMsg, ...(typeof run.sshTranscript === 'string' ? run.sshTranscript.split('\n') : [])]) {
    if (typeof evidence !== 'string') continue
    const code = evidence.match(/\bHTTP(?:\/\d\.\d)?\s*[:=]?\s*([45]\d\d)\b/)?.[1]
    const operation = evidence.match(/\b(?:addRule|apply)\b|回读/)?.[0]
    if (!code || !operation) continue
    const stage = { addRule: '写入规则', apply: '应用配置', 回读: '规则回读' }[operation]
    return report({
      title: '设备执行失败', deviceId,
      status: 'ACL 原任务已失败，设备写入结果待确认。',
      reason: `${stage}失败`,
      tracking: identifiers,
    })
  }
}

export function policyFailure(events, turn, step, tools) {
  const call = latestReceipt(events, turn, step, tools)
  if (!call) return undefined
  if (tools.composition && call.name === tools.composition) return compositionFailure(call)
  if (call.name === previewTool) {
    return compositionFailure({ ...call, args: { stop: 'preview', changes: { deviceId: call.args.deviceId } } })
  }
  if (call.name === confirmTool && Object.keys(call.args).length === 0) {
    const { result } = call.receipt
    const changes = result?.requestedChanges
    if (result?.stop !== 'apply' || !Array.isArray(changes) || changes.length !== 1 || !aclDevice(changes[0]) || changes[0].operation !== 'ADD') return
    return compositionFailure({ ...call, args: { stop: 'apply', changes } })
  }
  if (tools.positionRules && call.name === tools.positionRules) return positionRulesFailure(call)
  if (tools.taskDetail && call.name === tools.taskDetail && !call.isError && call.receipt.code === 200 && call.receipt.success === true) {
    return executionFailure(call.receipt.data, call.args.id, call.receipt)
  }
}

export function apply(ctx) {
  const pending = new Map()
  ctx.on('agent/pre-step', async ({ agent, turn, step, signal }, next) => {
    pending.delete(agent.session.id)
    const decision = await next()
    if (signal.aborted || decision.kind !== 'enter' || decision.messages.length
      || (agent.session.header?.delegationDepth ?? 0) !== 0) return decision
    const resolve = operation => ctx.mcpSessionManager.resolveTool('policy-response', operation)
      || ctx.mcpSessionManager.resolveTool('ai-soc-response', operation)
    const text = policyFailure(agent.session.snapshotEvents(), turn, step, {
      composition: ctx.mcpSessionManager.resolveTool('policy-response-acceptance', 'policy_change'),
      positionRules: resolve('get_admin_dispatch_task_position_rules'),
      entityData: resolve('get_admin_entity_data'),
      taskDetail: resolve('get_admin_dispatch_task_by_id'),
    })
    if (text) pending.set(agent.session.id, { text, signal })
    return decision
  })
  ctx.on('llm/stream', (request, next) => {
    const reply = pending.get(request.sessionId)
    if (!reply || !ownsLoopRequest(request, reply.signal)) return next()
    const { text } = reply
    if (text.startsWith(`**设备侧问题 · ${snapshotHeading}**`)
      && request.tools?.some(tool => /(?:^|[_-])snapshot[_-]status$/.test(tool.name))) return next()
    pending.delete(request.sessionId)
    return (async function* () {
      request.signal?.throwIfAborted()
      yield { type: 'block-start', index: 0, blockType: 'text' }
      yield { type: 'text-delta', index: 0, text }
      yield { type: 'block-end', index: 0, block: { type: 'text', text } }
      yield { type: 'finish', reason: { kind: 'stop' } }
    })()
  })
  ctx.on('agent/disposed', ({ agent }) => pending.delete(agent.session.id))
}
