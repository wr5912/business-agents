/** 按诊断剧本选择下一项检查。调用方核对原生目录、权限、Schema 和取消信号。 */
export async function chooseDiagnosticCheck(mappings, input, config, context, operations) {
  const choices = []
  for (const check of input.available_checks ?? []) {
    const entry = mappings[check]
    if (!entry) continue
    const capability = await operations.readonlyCapability(config.connections[entry[0]], entry[1], entry[2])
    if (!capability) continue
    choices.push({ check, operation: entry[1], args: entry[2], inputSchema: capability.inputSchema })
  }
  if (!choices.length) return { check: null, reason: '允许目录内无尚未尝试且已核GET合同/参数的能力' }

  const loop = context.shared.diagnostic_loop
  const attempt = { round: loop.round, status: 'unknown', choices: choices.map(choice => choice.check) }
  loop.proposals ??= []
  loop.proposals.push(attempt)
  context.progress({ status: 'running', result: { kind: 'diagnostic-proposal', attempts: loop.proposals } })
  const budgetMs = Number(loop.proposal_budget_ms ?? 30000)
  let reply
  try {
    reply = await operations.propose({
      choices, candidates: context.shared.causes, facts: Object.values(context.shared.facts),
    }, budgetMs)
  } catch (error) {
    attempt.status = 'timeout'
    attempt.error = String(error?.message ?? error)
    return { check: null, reason: `提议在独立预算 ${budgetMs}ms 内未返回或被中止；本次不继续、不重试，保留已保存事实并收口` }
  }

  Object.assign(attempt, { status: 'returned', model: reply.model, proposal: reply.proposal })
  const proposal = reply.proposal
  const selected = choices.find(choice => choice.check === proposal?.check)
  if (proposal?.check === null) return { check: null, reason: String(proposal.reason ?? '无合规的区分检查') }
  if (!selected || typeof proposal.reason !== 'string' || !proposal.reason.trim() || !operations.matches(selected, proposal.args)) {
    throw new Error('提议超出剧本GET目录、冻结对象/参数或真实Schema')
  }
  return { check: selected.check, reason: proposal.reason }
}
