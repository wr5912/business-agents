import { constants } from 'node:fs'
import { open, realpath } from 'node:fs/promises'
import { createHash, randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import { isAbsolute, join, resolve } from 'node:path'
import { runtimeRequire } from './runtime-require.mjs'
import { isAuthorizedScheduledThreatSubmission } from './security-operations-guard.mjs'

export const name = 'threat-report-download'
export const inject = ['webServer', 'tools', 'connection']
export const REPORT_ROUTE = '/api/threat-analysis/reports'
export const SESSION_REPORT_ROUTE = '/api/threat-analysis/session-report'
const GROUP = 'threat-compositions'
const SUBMIT = 'submit_threat_judgement'
const HISTORY = 'get_threat_judgement_report'
const ARTIFACT = 'get_composition_artifact'
const RUN_SEGMENTS = ['run', '[0-9a-f]{8}', '[0-9a-f]{4}', '4[0-9a-f]{3}', '[89ab][0-9a-f]{3}', '[0-9a-f]{12}']
const RUN = new RegExp(`^${RUN_SEGMENTS.join('-')}$`)
const PUBLIC_RUN_IDS = new RegExp(RUN_SEGMENTS.join(String.raw`\\?-`), 'giu')
const RUN_LABELS = ['failed_run_id', 'run_id', '运行号', '运行编号', '提交运行', '运行 ID', '运行ID']
const PUBLIC_RUN_LABELS = new RegExp(RUN_LABELS.join('|'), 'giu')
const labelPrefixes = RUN_LABELS.flatMap(label => Array.from({ length: label.length - 1 }, (_, i) => label.slice(0, i + 1)))
const PARTIAL_INTERNAL_ID = new RegExp(String.raw`(?:run\\?-[a-f0-9\\-]{0,40}|run\\|${labelPrefixes.join('|')})$`, 'iu')
const INCIDENT = /^INC-\d{8}-\d{6}$/
const THREAT_REQUEST = /\bINC-\d{8}-\d{6}\b|威胁(?:事件|研判)/iu
const SHA256 = /^[0-9a-f]{64}$/
const JUDGEMENT = /^(?!\.{1,2}$)[^\s\x00-\x1f\x7f/\\?#%]+$/u
const LIMIT = 1024 * 1024
const MIME = 'text/html; charset=utf-8'
const verdicts = new Set(['真实告警', '误报', '可疑', '疑似', '不确定', '证据不足'])
const validationLabels = new Map([['passed', '已通过'], ['passed_with_warnings', '已通过，有提示'], ['failed', '未通过，需人工复核'],
  ['not_applicable_fast_classification', '快速研判不适用']])
const writebackLabels = new Map([['saved', '已确认保存'], ['failed', '保存失败'], ['unknown', '是否保存未知'], ['not_configured', '未配置']])
const MAX_SUMMARY_BYTES = 24 * 1024
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const valid = (pattern, value) => typeof value === 'string' && pattern.test(value) && !value.endsWith('\n')
const fail = () => { throw new Error('ThreatReportUnverified') }

async function boundedFile(path, limit) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const info = await handle.stat()
    if (!info.isFile() || info.size > limit) throw new Error('InvalidReportFile')
    const bytes = Buffer.alloc(limit + 1)
    let total = 0
    while (total < bytes.length) {
      const read = await handle.read(bytes, total, bytes.length - total, null)
      if (!read.bytesRead) break
      total += read.bytesRead
    }
    if (total > limit) throw new Error('ReportSizeExceeded')
    return bytes.subarray(0, total)
  } finally { await handle.close() }
}

export async function readLocalReport(home, runId) {
  if (typeof home !== 'string' || !home || !RUN.test(runId ?? '')) throw new Error('InvalidReportIdentity')
  const root = resolve(home, 'threat-analysis')
  const directory = join(root, runId)
  // DSH_HOME 可能是宿主挂载的符号链接；允许根目录别名，但禁止运行目录被替换到别处。
  const canonicalRoot = await realpath(root)
  const canonicalDirectory = await realpath(directory)
  if (canonicalDirectory !== join(canonicalRoot, runId)) throw new Error('InvalidReportDirectory')
  const record = JSON.parse((await boundedFile(join(directory, 'result.json'), 8 * LIMIT)).toString('utf8'))
  const state = record?.delivery?.storage?.report
  if (record.run_id !== runId || !INCIDENT.test(record.incident_id ?? '') || record.status !== 'completed'
    || state?.status !== 'saved' || state.storage !== 'local' || state.id !== runId
    || state.relative_path !== 'report.html' || state.content_type !== 'text/html'
    || !/^[a-f0-9]{64}$/.test(state.sha256 ?? '') || !Number.isInteger(state.size_bytes)) throw new Error('ReportBindingMismatch')
  const filename = `${record.incident_id}-${runId}.html`
  if (state.file_name !== filename) throw new Error('ReportFilenameMismatch')
  const bytes = await boundedFile(join(directory, 'report.html'), LIMIT)
  if (bytes.length !== state.size_bytes || digest(bytes) !== state.sha256) throw new Error('ReportContentMismatch')
  return { record, directory, bytes, filename }
}

export function createReportHandler(home, rejection = () => undefined) {
  return async (request, response) => {
    const reject = (status, text) => {
      response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store',
        ...(status === 405 ? { allow: 'GET, HEAD' } : {}) })
      response.end(request.method === 'HEAD' ? undefined : text)
    }
    const denied = rejection(request)
    if (denied) return reject(denied, 'Unauthorized')
    if (!['GET', 'HEAD'].includes(request.method)) return reject(405, 'Method not allowed')
    const raw = request.url ?? ''
    if (/[\\%]/.test(raw)) return reject(404, 'Report not found')
    const pathname = new URL(raw, 'http://report.invalid').pathname
    const match = new RegExp(`^${REPORT_ROUTE}/(run-[a-f0-9-]+)/download$`).exec(pathname)
    if (!match || !RUN.test(match[1])) return reject(404, 'Report not found')
    let report
    try { report = await readLocalReport(home, match[1]) }
    catch { return reject(404, 'Report not found') }
    sendReport(request, response, report.filename, report.bytes)
  }
}

function sendReport(request, response, filename, bytes, disposition = 'attachment') {
  response.writeHead(200, {
    'content-type': MIME, 'content-length': String(bytes.length),
    'content-disposition': `${disposition}; filename="${filename}"`,
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    'content-security-policy': "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:",
  })
  response.end(request.method === 'HEAD' ? undefined : bytes)
}

async function findPresentedReport(sessionQuery, sessionId, params) {
  const path = params.get('path')
  if (path !== null) {
    if (!/^\/var\/lib\/dsh\/attachments\/v1\/files\/[a-f0-9]{2}\/[a-f0-9]{64}\/[A-Za-z0-9_-]+\.html$/.test(path)) fail()
    const { events, inheritedEventCount } = await sessionQuery.readSession(sessionId)
    for (let offset = events.length - 1; offset >= inheritedEventCount; offset--) {
      const event = events[offset]
      if (event.type !== 'deliverables/presented') continue
      const file = event.data.files.find(file => file.path === path && file.threatReport)
      if (file) return file
    }
    fail()
  }
  const seq = Number(params.get('seq')), index = Number(params.get('index'))
  if (!/^\d+$/.test(params.get('seq') ?? '') || !Number.isSafeInteger(seq)
    || !/^\d$/.test(params.get('index') ?? '')) fail()
  const { target, inheritedEventCount } = await sessionQuery.readEvent({ sessionId, seq, before: 0, after: 0 })
  if (target.type !== 'deliverables/presented' || seq < inheritedEventCount) fail()
  return target.data.files[index]
}

export function createSessionReportHandler(sessionQuery, attachments) {
  return async (request, response, context) => {
    if (!['GET', 'HEAD'].includes(request.method)) {
      response.writeHead(405, { allow: 'GET, HEAD', 'cache-control': 'no-store' }).end()
      return
    }
    const params = new URL(request.url, 'http://report.invalid').searchParams
    const sessionId = context.scope.sessionId
    try {
      const file = await findPresentedReport(sessionQuery, sessionId, params)
      const ref = file?.threatReport
      if (!ref || !/^sha256:[a-f0-9]{64}$/.test(ref.attachmentId)
        || !/^[A-Za-z0-9_-]+\.html$/.test(ref.name)
        || !Number.isSafeInteger(ref.bytes) || ref.bytes < 1 || ref.bytes > LIMIT
        || attachments.fileHostPath(ref) !== file.path) fail()
      const chunks = []
      let length = 0
      for await (const chunk of attachments.readFileStream(ref)) {
        length += chunk.length
        if (length > ref.bytes) fail()
        chunks.push(chunk)
      }
      const bytes = Buffer.concat(chunks, length)
      if (length !== ref.bytes || `sha256:${digest(bytes)}` !== ref.attachmentId) fail()
      sendReport(request, response, ref.name, bytes, params.get('view') === 'preview' ? 'inline' : 'attachment')
    } catch {
      if (!response.headersSent) response.writeHead(404, { 'cache-control': 'no-store' }).end()
      else response.destroy()
    }
  }
}

function unwrap(value) {
  if (!record(value) || value.isError === true) fail()
  if (record(value.structuredContent)) value = value.structuredContent
  else if (Array.isArray(value.content) && value.content.length === 1 && value.content[0]?.type === 'text') {
    value = JSON.parse(value.content[0].text)
  } else fail()
  if (!record(value) || value.ok !== true || !record(value.result) || value.result.isError === true) fail()
  return value.result
}

function sourceOf(exec, operation) {
  const { agent } = exec, session = agent?.session
  if (!session?.id || session.id !== agent.id || session.header?.id !== session.id
    || session.header.agentPreset !== 'security-operations-expert' || (session.header.delegationDepth ?? 0) !== 0
    || session.header.origin === 'subagent' || exec.parent !== undefined || exec.rootCallId !== exec.callId) fail()
  const events = session.snapshotEvents()
  const start = events.findLast(event => event.type === 'turn/start')
  const end = events.findLast(event => event.type === 'turn/end')
  const step = events.findLast(event => event.type === 'step/start' || event.type === 'step/end')
  const calls = events.filter(event => event.type === 'tool/call' && event.data.callId === exec.callId)
  const call = calls[0]
  if (!start || end?.seq >= start.seq || step?.type !== 'step/start' || step.seq <= start.seq
    || calls.length !== 1 || call.seq <= step.seq || call.data.step !== step.data.step
    || call.data.turn !== start.data.turn || call.data.turn !== step.data.turn || call.data.name !== exec.name) fail()
  const input = events.findLast(event => event.type === 'user/message' && event.seq > start.seq
    && ['user', 'schedule'].includes(event.data.source?.kind))
  if (input?.data.role !== 'user' || input.seq >= call.seq || (input.data.source.kind !== 'user'
    && (operation !== SUBMIT || !isAuthorizedScheduledThreatSubmission(exec, input.data.id)))) fail()
  const assertCurrent = () => {
    exec.signal.throwIfAborted()
    const current = session.snapshotEvents()
    if (agent.session !== session || current.findLast(event => event.type === 'turn/start')?.seq !== start.seq
      || current.findLast(event => event.type === 'turn/end')?.seq >= start.seq
      || current.some(event => event.seq > call.seq && event.type === 'user/message'
        && ['user', 'schedule'].includes(event.data.source?.kind))) fail()
  }
  return { session, call, assertCurrent }
}

function expectHistory(value, args) {
  if (!valid(INCIDENT, args?.incident_id) || !valid(JUDGEMENT, args?.judgement_id) || [...args.judgement_id].length > 256
    || value.incident_id !== args.incident_id || value.judgement_id !== args.judgement_id) fail()
}

function resultRows(value, operation, args, runId) {
  if (!record(value) || value.run_id !== runId) fail()
  if (operation === HISTORY) {
    expectHistory(value, args)
    if (value.status !== 'completed' || value.complete !== true) fail()
    const summary = value.summary
    if (summary?.artifact_id !== 'report' || summary.filename !== 'threat-judgement-report.html'
      || summary.content_type !== MIME || (summary.soc_report_bytes !== undefined && summary.soc_report_bytes !== summary.bytes)) fail()
    return [{ incident_id: value.incident_id, judgement_id: value.judgement_id, status: 'completed', report: { id: summary.artifact_id,
      filename: summary.filename, contentType: summary.content_type, bytes: summary.bytes, sha256: summary.sha256 } }]
  }
  if (!['completed', 'failed', 'partial', 'unknown'].includes(value.status) || value.prepare_run_id !== args.run_id
    || !Array.isArray(value.results) || value.results.length !== 1) fail()
  const [row] = value.results
  if (!record(row) || !valid(INCIDENT, row.incident_id) || typeof row.status !== 'string'
    || !valid(RUN, row.run_id) || row.run_id === runId || row.run_id !== args.run_id
    || !['claimed', 'rejected', 'unknown', 'not_attempted'].includes(row.claim_status)) fail()
  return value.results
}

function reportDescriptor(row, operation) {
  const descriptor = row.report
  if (!record(descriptor)) fail()
  if (operation !== HISTORY && (descriptor.id !== `report-${row.run_id}`
    || descriptor.filename !== `${row.incident_id}-${row.run_id}.html`)) fail()
  if (![MIME, 'text/html'].includes(descriptor.contentType) || !Number.isSafeInteger(descriptor.bytes)
    || descriptor.bytes < 1 || descriptor.bytes > LIMIT || !valid(SHA256, descriptor.sha256)) fail()
  return descriptor
}

function verifiedBytes(value, descriptor, runId) {
  if (value.filename !== descriptor.filename || value.contentType !== descriptor.contentType
    || typeof value.body !== 'string' || !value.body.isWellFormed() || value.body.length > descriptor.bytes
    || !/^\s*(?:<!doctype\s+html|<html)(?=[\s>])/iu.test(value.body)
    || [['run_id', runId], ['id', descriptor.id], ['artifactId', descriptor.id], ['bytes', descriptor.bytes], ['sha256', descriptor.sha256]]
      .some(([key, expected]) => value[key] !== undefined && value[key] !== expected)) fail()
  const data = Buffer.from(value.body, 'utf8')
  if (data.byteLength !== descriptor.bytes || digest(data) !== descriptor.sha256) fail()
  return data
}

function qualifies(row) {
  return row.status === 'completed' && (row.claim_status === undefined || row.claim_status === 'claimed')
}

function rowStatus(row) {
  if (row.claim_status === 'unknown' || row.status === 'unknown') return '结果未知'
  if (row.claim_status === 'not_attempted') return '未尝试研判'
  if (row.status === 'skipped_claim_rejected') return '认领被拒，已跳过'
  if (row.claim_status === 'rejected' || row.status === 'claim_failed') return '认领未通过'
  return qualifies(row) ? '已形成研判结果' : '未完成'
}

function archiveStatus(row, descriptor) {
  if (descriptor) return '原报告已生成，但回读或会话附件未核验，未提供该附件'
  if (row.report_status === 'not_saved') return '未归档可核验的报告，未提供附件'
  if (row.delivery?.storage?.report?.status === 'saved') return '组合报告归档未核验，未提供附件'
  if (row.delivery?.storage?.report?.status === 'failed') return '报告保存失败，未提供附件'
  return '报告状态未知，未提供该附件'
}

function summaryMarkdown(row, limit) {
  const text = row.delivery?.markdown
  // 保留固定流程的中文研判摘要，不传播旧下载入口或原 HTML；超预算时不截取 Markdown 片段。
  if (typeof text !== 'string' || !text.trim() || !text.isWellFormed() || /<!doctype\s+html\b|<\s*\/?html\b/iu.test(text)) return ''
  const body = publicText(text.replace(/^\s*\*\*(?:报告下载|运行 ?ID)：\*\*.*$/gmu, '')
    .replace(/^\s*```soc-threat-report\s*\n[^\n]*\n```\s*$/gmu, '').trim())
  if (Buffer.byteLength(body, 'utf8') > limit) return '编排摘要超过本轮展示预算，请查看正式报告。'
  return body
}

function actionText(value, max) {
  if (typeof value !== 'string' || !value.trim() || value.length > max || !value.isWellFormed()
    || /[\u0000-\u001f\u007f]|<\s*\/?html\b|<!doctype\s+html\b/iu.test(value)) return undefined
  return value.replace(/[&<>`*_[\]\\|]/g, character => `&#${character.charCodeAt(0)};`)
}

function recommendationMarkdown(summary, qualified) {
  const recommendations = summary?.recommended_actions
  if (!qualified || summary?.is_fast !== false || !Array.isArray(recommendations) || !recommendations.length || recommendations.length > 2) return ''
  const lines = recommendations.flatMap(value => {
    const action = actionText(value?.action, 800), reason = actionText(value?.reason, 1200)
    const target = value?.target
    if (!action || !reason || !record(target)) return []
    const ip = typeof target.ip === 'string' && isIP(target.ip) ? target.ip : undefined
    const asset = actionText(target.asset_id, 160), host = actionText(target.host_name, 160)
    if (!ip && !asset) return []
    const port = Number.isSafeInteger(target.port) && target.port >= 1 && target.port <= 65535 ? target.port : undefined
    const priority = ['P1', 'P2', 'P3'].includes(value.priority) ? `（${value.priority}）` : ''
    const scope = [host && `主机 ${host}`, asset && `资产 ID ${asset}`, ip && `IP ${ip}`, port && `端口 ${port}`].filter(Boolean).join('，')
    return `- ${action}${priority}。目标：${scope}。依据：${reason}`
  })
  return lines.length ? `**同次研判的处置建议（未执行，不构成授权）**\n\n${lines.join('\n')}` : ''
}

function validationStatus(row, summary) {
  const values = [row.validation?.status, summary?.validation?.status].filter(value => value !== undefined)
  return values.every(value => value === values[0]) ? values[0] : undefined
}

function businessLabels(row, summary, delivery) {
  const check = validationLabels.get(validationStatus(row, summary))
  const writeback = writebackLabels.get(row.delivery?.storage?.summary?.status)
  return `${check ? `；业务校验：${check}` : qualifies(row) ? '；业务校验状态待核验' : ''}${writeback
    ? `；${qualifies(row) ? '研判结果回写' : '研判失败状态回写'}：${writeback}`
    : qualifies(row) && !/摘要存储：|失败状态回写：/u.test(delivery) ? '；研判结果回写待核验' : ''}`
}

const historyFailure = ({ status, summary } = {}) => {
  if (summary?.connection === 'ai-soc-correlate' && [
    'get_correlate_incident_judgements', 'get_correlate_incident_judgement_report',
  ].includes(summary.operation)) {
    if (summary.dispatch_status === 401 || summary.business_code === '401') return '读取历史记录或原报告时未通过身份校验。'
    if (summary.dispatch_status === 403 || summary.business_code === '403') return '当前权限不允许读取请求的历史记录或原报告。'
    const messages = {
      no_saved_report: '已核对指定研判记录，记录中的报告字节数为零。',
      report_size_mismatch: '取回的 HTML 与指定研判记录的字节数不符，未归档。',
      report_too_large: '历史报告超过可交付的大小上限，未截断。',
      invalid_report_size: '指定研判记录中的报告字节数无效。',
      receipt_truncated: '历史查询回执被截断，不能核验原件。',
      list_incomplete: '没有取得可核验的完整研判记录列表。',
      incident_mismatch: '返回的研判记录与指定事件不一致。',
      connection_changed: '查询期间来源发生变化，未改用其他来源。',
      timeout: '历史报告查询超时，未自动重试。',
    }
    if (typeof summary.code === 'string' && Object.hasOwn(messages, summary.code)) return messages[summary.code]
  }
  return status === 'not_found' ? '可见研判记录未匹配这次指定的研判号。'
    : status === 'blocked' ? '历史报告查询受阻。' : '历史报告查询失败。'
}

const asText = text => [{ type: 'text', text }]
const unknownReport = '本次报告状态未知，未提供附件。请按事件编号核对原研判记录。'

const publicText = text => text.replace(PUBLIC_RUN_IDS, '（内部编号已省略）')
  .replace(PUBLIC_RUN_LABELS, label => label === '提交运行' ? '提交回执' : '回执')

async function* publicAssistantText(stream) {
  const partial = new Map()
  for await (const chunk of stream) {
    if (chunk.type === 'text-delta') {
      const text = publicText((partial.get(chunk.index) ?? '') + chunk.text)
      // 标识可能跨多个模型分片；只保留可能尚未收全的尾部。
      const split = text.search(PARTIAL_INTERNAL_ID)
      partial.set(chunk.index, split < 0 ? '' : text.slice(split))
      const ready = split < 0 ? text : text.slice(0, split)
      if (ready) yield { ...chunk, text: ready }
      continue
    }
    if (chunk.type === 'block-end' && chunk.block.type === 'text') {
      const tail = partial.get(chunk.index)
      if (tail) yield { type: 'text-delta', index: chunk.index, text: tail }
      partial.delete(chunk.index)
      yield { ...chunk, block: { ...chunk.block, text: publicText(chunk.block.text) } }
      continue
    }
    yield chunk
  }
}

function executionFailure(operation, error) {
  const code = error?.info?.code
  if (operation === SUBMIT) {
    if (['THREAT_SUBMISSION_BLOCKED', 'THREAT_OUTCOME_FORMAT', 'THREAT_SUBMIT_INPUT_INVALID'].includes(code)) return error.message
    if (code === 'INVALID_ARGS' || error?.message?.startsWith('组合输入无效：')) {
      return '提交参数校验未通过，尚未启动提交编排。请停止本轮提交，保留原取证记录和已有结论。'
    }
    return '未取得可核对的提交回执。请停止本轮提交，按事件编号核对原研判记录。'
  }
  if (['ABORTED_BEFORE_DISPATCH', 'APPROVAL_REJECTED', 'APPROVAL_CANCELLED', 'APPROVAL_UNAVAILABLE', 'INVALID_ARGS', 'UNKNOWN_TOOL'].includes(code)) {
    return '历史报告查询未发出，未提供附件。'
  }
  return '未取得可核对的历史报告查询回执，未提供附件。'
}

export function apply(ctx) {
  const home = process.env.DSH_HOME
  if (!home) throw new Error('MissingReportHome')
  // 仅兼容历史回执里的既有按钮；新报告不会写入此路由的存储，也不生成下载地址。
  ctx.effect(() => ctx.webServer.register({ kind: 'prefix', path: REPORT_ROUTE,
    handler: createReportHandler(home, request => ctx.connection.requestRejection(request)) }))
  ctx.inject(['businessRuntime', 'sessionQuery', 'attachments'], inner => {
    inner.effect(() => inner.get('businessRuntime').registerSessionApiRoute(SESSION_REPORT_ROUTE,
      createSessionReportHandler(inner.get('sessionQuery'), inner.get('attachments'))))
  })
  ctx.inject(['mcpSessionManager'], inner => registerDelivery(inner))
}

function registerDelivery(ctx) {
  const resolveTool = raw => ctx.mcpSessionManager.resolveTool?.(GROUP, raw)
  const admitted = exec => ctx.tools.get(exec.name, exec.agent, exec.toolSet)
  const actual = (exec, raw) => resolveTool(raw) === exec.name && !!admitted(exec)
  const allowedArtifacts = new Map()
  const pendingFiles = new WeakMap()
  let pipeline
  const operationOf = exec => actual(exec, SUBMIT) ? SUBMIT : actual(exec, HISTORY) ? HISTORY : undefined

  const active = new Map()
  ctx.on('agent/pre-step', ({ agent, turn, signal }, next) => {
    if (agent.session.header.agentPreset === 'security-operations-expert' && !agent.session.header.delegationDepth) {
      active.set(agent.id, { session: agent.session, turn, signal })
    }
    return next()
  })
  ctx.on('agent/disposed', ({ agent }) => active.delete(agent.id))
  ctx.on('llm/stream', (request, next) => {
    const step = active.get(request.sessionId)
    if (!step || request.purpose || step.signal !== request.signal) return next()
    const events = step.session.snapshotEvents()
    const start = events.findLast(event => event.type === 'turn/start')
    if (start?.data.turn !== step.turn) return next()
    const names = new Set(['prepare_threat_evidence', SUBMIT, HISTORY, 'get_composition_run', 'get_composition_details']
      .map(resolveTool).filter(Boolean))
    const inThreatTurn = events.some(event => event.seq > start.seq && (
      (event.type === 'tool/call' && event.data.turn === step.turn && names.has(event.data.name))
      || (event.type === 'user/message' && ['user', 'schedule'].includes(event.data.source?.kind)
        && event.data.content?.some(block => block.type === 'text' && THREAT_REQUEST.test(block.text)))
    ))
    return inThreatTurn ? publicAssistantText(next()) : next()
  })

  // 正文只允许本插件按本次调用核验后的制品 ID 在原生执行管线内取回。普通模型调用（包括程序子调用）不能读正文。
  ctx.tools.guard(exec => {
    if (!actual(exec, ARTIFACT)) return
    const permit = allowedArtifacts.get(exec.callId)
    if (permit && permit.parent === exec.parent && permit.agent === exec.agent && permit.runId === exec.arguments?.run_id
      && permit.artifactId === exec.arguments?.artifactId) return
    return '完整研判报告由原生交付自动提取。请按事件和研判记录查看报告。'
  })

  ctx.on('tools/post-execute', async (exec, result, next) => {
    const decision = await next()
    if (decision.kind !== 'accept' || Object.hasOwn(decision, 'value')) return decision
    if (allowedArtifacts.has(exec.callId)) return { ...decision, content: asText('已处理原研判报告制品读取回执。') }
    const operation = operationOf(exec)
    if (!operation || exec.signal.aborted) return decision
    if (result.isError) return { ...decision, content: asText(executionFailure(operation, result.error)) }
    let runId, source
    try { source = sourceOf(exec, operation) } catch {
      // 调用来源失配时不消费结果、也不暴露原始组回执。
      return { ...decision, content: asText(unknownReport) }
    }
    try {
      const value = unwrap(result.value)
      if (operation === SUBMIT && !value.results) return decision
      if (!valid(RUN, value.run_id)) fail()
      runId = value.run_id
      const groupDigest = () => ctx.mcpSessionManager.currentGroup?.(GROUP, 2)?.targetDigest
      const originalDigest = groupDigest()
      const registered = resolveTool(ARTIFACT)
      const definition = registered && ctx.tools.get(registered, exec.agent, exec.toolSet)
      const assertCurrent = () => {
        source.assertCurrent()
        if (groupDigest() !== originalDigest || operationOf(exec) !== operation) fail()
      }
      const readReport = async artifactId => {
        assertCurrent()
        if (!definition || registered !== resolveTool(ARTIFACT) || definition !== ctx.tools.get(registered, exec.agent, exec.toolSet)) fail()
        const callId = `threat-report:${randomUUID()}`
        const args = { run_id: runId, artifactId }
        const signal = AbortSignal.any([exec.signal, AbortSignal.timeout(30_000)])
        allowedArtifacts.set(callId, { parent: exec.token, agent: exec.agent, runId, artifactId })
        try {
          if (!pipeline) {
            const { ToolExecutionPipeline } = runtimeRequire()('@deepseek-ai/dsh-tools/pipeline')
            pipeline = new ToolExecutionPipeline(ctx)
          }
          const prepared = await pipeline.prepare({ name: registered, arguments: args, callId,
            agent: exec.agent, toolSet: exec.toolSet, rootCallId: exec.rootCallId, parent: exec.token, signal })
          const outcome = prepared.kind === 'dispatch' ? await pipeline.dispatch(prepared.exec) : prepared
          const response = await pipeline.complete(prepared.exec, outcome)
          assertCurrent()
          signal.throwIfAborted()
          if (response.isError || registered !== resolveTool(ARTIFACT) || definition !== ctx.tools.get(registered, exec.agent, exec.toolSet)) fail()
          return unwrap(response.value)
        } finally { allowedArtifacts.delete(callId) }
      }
      const header = operation === HISTORY ? '历史威胁报告' : '本次威胁研判'
      const show = message => ({ ...decision, content: asText(`${header}

${message}`) })
      assertCurrent()
      if (operation === HISTORY) {
        expectHistory(value, exec.arguments)
        if (['not_found', 'blocked', 'failed'].includes(value.status) && value.complete === false) {
          return show(`${value.incident_id}：${historyFailure(value)} 未提供附件，也未发起研判。`)
        }
      }
      const rows = resultRows(value, operation, exec.arguments, runId)
      const store = ctx.get('attachments')
      const files = [], lines = []
      let summaryBudget = MAX_SUMMARY_BYTES
      for (const row of rows) {
        let message = `- ${row.incident_id}：${operation === HISTORY ? '已找到指定历史研判记录' : rowStatus(row)}`
        const judgement = valid(/^[A-Za-z0-9_-]{1,120}$/, row.judgement_id) ? row.judgement_id : undefined
        if (judgement) message += `；SOC 研判记录编号：${judgement}`
        const delivery = operation === HISTORY ? '' : summaryMarkdown(row, summaryBudget)
        summaryBudget = Math.max(0, summaryBudget - Buffer.byteLength(delivery, 'utf8'))
        const summary = row.delivery?.summary
        const matched = summary?.unified_event_id === row.incident_id && summary.run_id === row.run_id ? summary : undefined
        if (operation !== HISTORY) message += businessLabels(row, matched, delivery)
        if (qualifies(row) && matched && !delivery) {
          if (verdicts.has(matched.verdict)) message += `；结论：${matched.verdict}`
          const confidence = matched.confidence_score
          if (Number.isFinite(confidence) && confidence >= 0 && confidence <= 1) message += `；结论置信度：${confidence}`
        }
        const check = validationStatus(row, matched)
        let recommendations = recommendationMarkdown(matched, qualifies(row) && ['passed', 'passed_with_warnings'].includes(check))
        if (Buffer.byteLength(recommendations, 'utf8') > summaryBudget) recommendations = '处置建议超过本轮展示预算，请查看正式报告。'
        summaryBudget = Math.max(0, summaryBudget - Buffer.byteLength(recommendations, 'utf8'))
        if (qualifies(row)) {
          let descriptor
          try {
            assertCurrent()
            descriptor = reportDescriptor(row, operation)
            if (typeof store?.saveFile !== 'function' || typeof store?.fileHostPath !== 'function') fail()
            const artifact = await readReport(descriptor.id)
            const data = verifiedBytes(artifact, descriptor, runId)
            assertCurrent()
            const filename = judgement ? `${row.incident_id}-${judgement}.html` : `${row.incident_id}.html`
            const ref = await store.saveFile({ name: filename, data })
            const path = store.fileHostPath(ref)
            assertCurrent()
            if (ref.name !== filename || ref.bytes !== descriptor.bytes || ref.attachmentId !== `sha256:${descriptor.sha256}`
              || typeof path !== 'string' || !isAbsolute(path)) fail()
            files.push({ path, threatReport: ref, description: `威胁研判原报告 · ${row.incident_id} · ${descriptor.bytes} 字节` })
            message += '；原件已核验，见本轮文件卡片'
          } catch {
            assertCurrent()
            message += `；${archiveStatus(row, descriptor)}`
          }
        } else message += '；未交付新报告'
        lines.push([`${message}。`, delivery, recommendations].filter(Boolean).join('\n\n'))
      }
      assertCurrent()
      if (files.length) pendingFiles.set(exec, { source, files, assertCurrent })
      return show(lines.join('\n\n'))
    } catch {
      return { ...decision, content: asText(unknownReport) }
    }
  }, { prepend: true })

  // 原生文件交付与现有工具回执同一 Session、同一 Turn；没有另一个附件入口或模型可见的路径。
  ctx.on('tools/result', (exec, result) => {
    const delivery = pendingFiles.get(exec)
    pendingFiles.delete(exec)
    if (!delivery || result.isError) return
    const { source, files, assertCurrent } = delivery
    try { assertCurrent() } catch { return }
    source.session.append('deliverables/presented', { turn: source.call.data.turn, callId: exec.callId, files })
  })
}
