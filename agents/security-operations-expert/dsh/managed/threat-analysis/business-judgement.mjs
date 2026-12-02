import { createHash, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { setTimeout as delay } from 'node:timers/promises'
import { inferFrozen } from './frozen-inference.mjs'

const GROUP = 'threat-compositions'
const digest = value => createHash('sha256').update(value).digest('hex')

export async function runBusinessJudgement(ctx, exec, occurrence, signal) {
  const { agent } = exec
  const route = [agent.model.current(), agent.options].find(value => value?.provider && value?.model)
  if (!route) throw new Error('业务智能体未配置研判模型')
  const system = await readFile(new URL('./prompts/threat-analysis-system.txt', import.meta.url), 'utf8')
  const url = ctx.mcpSessionManager.groupUrl(GROUP)
  const fetch = ctx.mcpSessionManager.groupFetch(GROUP, agent.session.id)
  if (!url || !fetch) throw new Error('平台签名研判连接不可用')
  const exchange = async params => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: randomUUID(), method: 'hep/workflow/exchange', params })
    const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal })
    if (!response.ok) throw new Error('平台研判连接未返回成功')
    const reply = await response.json()
    if (reply.result?.ok !== true) throw new Error(reply.result?.error?.message ?? '平台研判交接未完成')
    return reply.result.value
  }
  const receipt = await exchange({ action: 'start', ...(occurrence ? { occurrence } : { admission: randomUUID(), input: exec.arguments }) })
  const run_id = receipt.result.run_id
  try {
    for (;;) {
      const state = await exchange({ action: 'read', run_id })
      if (!['accepted', 'queued', 'running'].includes(state.status)) {
        return occurrence ? { ok: state.status === 'completed', result: state.result } : receipt
      }
      const job = state.request
      if (!job) { await delay(500, undefined, { signal }); continue }
      const { id: request_id, incident_id, incident_run_id, input_sha256 } = job
      let output
      try {
        if (!['infer', 'rules'].includes(job.phase) || digest(job.messages[1].content) !== input_sha256) {
          throw new Error('冻结证据摘要不匹配')
        }
        const prompt = job.phase === 'infer' ? system : job.messages[0].content
        const result = await inferFrozen(ctx, route, { ...job, messages: [{ role: 'system', content: prompt }, job.messages[1]] }, signal)
        const content = result.choices[0].message.content
        output = { provider: route.provider, model: result.model, prompt_sha256: digest(prompt), content }
        if (Buffer.byteLength(JSON.stringify(output)) > 48 * 1024) output = { failed: true }
      } catch {
        output = { failed: true }
      }
      await exchange({ action: 'submit', run_id, request_id, incident_id, incident_run_id, input_sha256, output })
    }
  } catch {
    if (occurrence) throw new Error('到期研判回执未知')
    // 已受理的运行仍可查询；连接中断时不得再次认领。
    return receipt
  }
}
