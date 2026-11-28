import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

export const name = 'mock-asset-summary-delivery'
export const inject = ['llm', 'mcpSessionManager']

const source = 'ai-soc-master'
const operation = 'get_soc_asset_by_asset_id'
const fields = new Map([
  ['资产编号', 'assetId'], ['资产ID', 'assetId'], ['主机名', 'hostname'],
  ['是否为模拟数据', 'simulated'], ['是否模拟数据', 'simulated'], ['模拟来源', 'simulated'],
])

function parseRecord(text) {
  if (typeof text !== 'string') return undefined
  try {
    const value = JSON.parse(text)
    return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined
  } catch {
    return undefined
  }
}

function matchesAssetId(value, assetId) {
  return value?.assetId === assetId && Object.keys(value).length === 1
}

function requestedAsset(event, boundTool) {
  const content = event.data?.content
  if (!Array.isArray(content) || content.length !== 1 || content[0]?.type !== 'text') return undefined
  const text = content[0].text
  if (typeof text !== 'string' || text.length > 512) return undefined
  const prompt = text.trim().replace(/。$/, '')
  const identity = /^请?只读查询资产\s*ID\s*(\d+)\s*的详情[，,]\s*(?:请)?(?:告诉我|报告|列出)\s*资产编号(?:和|、|与)\s*主机名$/i.exec(prompt)
  if (identity) {
    const assetId = Number(identity[1])
    return Number.isSafeInteger(assetId) && assetId > 0 ? { assetId, includeSimulated: false } : undefined
  }
  const [query, output, note, ...extra] = prompt.split('。').map(part => part.trim())
  if (extra.length || (note !== undefined && note !== '无需调用其他工具或读取文件')) return undefined
  const lookup = /^请?仅?(?:通过工具\s+(\S+)\s+)?查询一次本地模拟台账中的资产\s*(\d+)(?:[，,]\s*参数为\s*(\{[^\r\n]*\}))?$/.exec(query)
  const requested = /^(?:根据回执\s*)?(?:请)?(?:仅|只)?(?:简短)?(?:回复|报告|列出)\s*(.+)$/.exec(output ?? '')
  if (!lookup || !requested || (lookup[1] && lookup[1] !== boundTool)) return undefined
  const selected = requested[1].split(/[、，,和与及]/)
    .map(label => fields.get(label.trim().replace(/^资产\s*id$/i, '资产ID')))
  if (selected.length !== 3 || selected.includes(undefined) || new Set(selected).size !== 3) return undefined
  const assetId = Number(lookup[2])
  if (!Number.isSafeInteger(assetId) || assetId < 1 || (lookup[3] && !matchesAssetId(parseRecord(lookup[3]), assetId))) return undefined
  return { assetId, includeSimulated: true }
}

export function assetSummary(events, turn, boundTool) {
  if (typeof boundTool !== 'string' || !boundTool.startsWith('mcp__')) return undefined
  const userAt = events.findLastIndex(event => event.type === 'user/message' && event.data?.source?.kind === 'user')
  if (userAt < 0) return undefined
  const requested = requestedAsset(events[userAt], boundTool)
  if (!requested) return undefined
  const { assetId, includeSimulated } = requested
  const current = events.slice(userAt + 1)
  const tools = current.filter(event => event.type === 'tool/call' || event.type === 'tool/result')
  if (tools.length !== 2 || tools[0].type !== 'tool/call' || tools[1].type !== 'tool/result'
    || tools.some(event => event.data?.turn !== turn)) return undefined
  const last = current.findLast(event => ['tool/result', 'assistant/message', 'user/message'].includes(event.type))
  const [call, result] = tools.map(event => event.data)
  const message = result.message
  if (last !== tools[1] || call.name !== boundTool || !call.callId || !Number.isInteger(call.step)
    || call.step !== result.step || message?.role !== 'tool' || message.isError
    || !Array.isArray(message.content) || (message.source?.callId ?? message.toolCallId) !== call.callId
    || !matchesAssetId(parseRecord(call.arguments), assetId)) return undefined
  const block = message.content.find(item => item?.type === 'tool-result')
  const content = block?.content ?? message.content
  if (message.content.length !== 1 || block?.isError || !Array.isArray(content)
    || content.length !== 1 || content[0]?.type !== 'text' || content[0].isError) return undefined
  const receipt = parseRecord(content[0].text)
  const hostname = receipt?.data?.hostname
  if (receipt?.code !== 200 || receipt.simulated !== true || receipt.sideEffect !== false || receipt.data?.assetId !== assetId
    || typeof hostname !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$/.test(hostname)) return undefined
  const summary = `资产编号：${assetId}\n主机名：${hostname}`
  return includeSimulated ? `${summary}\n是否为模拟数据：是` : summary
}

export function apply(ctx) {
  let sessionModule
  registerAssetSummaryDelivery(ctx, async (session, receipt) => {
    sessionModule ??= Promise.resolve().then(() => {
      const resolve = createRequire('/opt/dsh/apps/cli/package.json').resolve
      return import(pathToFileURL(resolve('@deepseek-ai/dsh-session')).href)
    })
    const { appendPluginRecord } = await sessionModule.catch(() => ({}))
    if (typeof appendPluginRecord !== 'function') return false
    appendPluginRecord(session, 'plugin:hep-model-meter/local-output', receipt)
    return true
  })
}

export function registerAssetSummaryDelivery(ctx, recordLocalOutput) {
  const pending = new Map()
  ctx.on('agent/request', async ({ agent, turn, step, signal }, next) => {
    const config = await next()
    pending.delete(agent.id)
    const tool = ctx.mcpSessionManager.resolveTool(source, operation)
    const summary = assetSummary(agent.session.snapshotEvents(), turn, tool)
    if (summary !== undefined && Number.isSafeInteger(step)) pending.set(agent.id, { text: summary, signal, session: agent.session, turn, step })
    return config
  })
  ctx.on('llm/stream', (request, next) => {
    const queued = pending.get(request.sessionId)
    if (!queued || queued.signal !== request.signal) return next()
    pending.delete(request.sessionId)
    const { text } = queued
    return (async function * () {
      request.signal?.throwIfAborted()
      // 固定回复沿原生会话保存；用独立回执证明本 Step 没有向模型发送请求。
      const recorded = await recordLocalOutput(queued.session, {
        turn: queued.turn, step: queued.step, provider: request.provider, model: request.model,
        reply_sha256: createHash('sha256').update(text).digest('hex'),
      })
      if (!recorded) {
        yield* next()
        return
      }
      request.signal?.throwIfAborted()
      yield { type: 'block-start', index: 0, blockType: 'text' }
      yield { type: 'text-delta', index: 0, text }
      yield { type: 'block-end', index: 0, block: { type: 'text', text } }
      yield { type: 'finish', reason: { kind: 'stop' } }
    })()
  })
  ctx.on('agent/disposed', ({ agent }) => pending.delete(agent.id))
}
