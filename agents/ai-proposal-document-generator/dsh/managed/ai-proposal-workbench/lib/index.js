import { createHash, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { basename, join, relative } from 'node:path'

export const name = 'ai-proposal-workbench'
export const inject = ['webServer']

const ROUTE = '/plugins/ai-proposal-workbench/state'
const EVENT_ROUTE = '/plugins/ai-proposal-workbench/event'
const EXPORT_ROUTE = '/plugins/ai-proposal-workbench/export'
const ALLOWED_EVENTS = new Set(['view.change', 'evidence.select', 'ai.optimize', 'review.submit', 'download.request'])
const PROJECT_ROOT = '/work/project'
const FIXED_ROOT = '/work/harness/workspace/references/demo-pack'
const STATE_DIR = '.ai-proposal-workbench'
const SOURCE_EXTENSIONS = /\.(md|markdown|json|jsonl|csv|yml|yaml)$/i
const MAX_SOURCE_FILES = 512

function json(res, status, value) {
  res.statusCode = status
  res.setHeader('content-type', 'application/json; charset=utf-8')
  res.setHeader('cache-control', 'no-store')
  res.end(JSON.stringify(value))
}

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

function asString(value) {
  return typeof value === 'string' ? value.trim() : ''
}

function firstValue(record, names) {
  for (const name of names) {
    const value = record?.[name]
    if (value !== undefined && value !== null && String(value).trim() !== '') return String(value).trim()
  }
  return ''
}

function normalizeStatus(value, fallback = '待验证') {
  const raw = asString(value)
  if (!raw) return fallback
  const lower = raw.toLowerCase()
  if (['covered', 'verified', 'passed', 'complete', 'completed', '已覆盖', '已验证', '通过', '完成'].includes(lower) || ['已覆盖', '已验证', '通过', '完成'].includes(raw)) return 'covered'
  if (['blocked', 'block', 'no-go', '阻断'].includes(lower) || raw === '阻断') return 'blocked'
  if (['evidence_required', 'needs_verification', 'missing', '待核对', '证据不足', '待补充', '待验证'].includes(lower) || ['待核对', '证据不足', '待补充', '待验证'].includes(raw)) return 'needs_verification'
  if (['pending', '待处理', '待确认', '进行中'].includes(lower) || ['待处理', '待确认', '进行中'].includes(raw)) return 'pending'
  if (['planned', 'design', '规划', '计划'].includes(lower) || ['规划', '计划'].includes(raw)) return 'planned'
  return raw
}

function safeObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function parseCsv(text) {
  const rows = []
  let row = []
  let cell = ''
  let quoted = false
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') {
        cell += '"'
        index += 1
      } else if (char === '"') {
        quoted = false
      } else {
        cell += char
      }
    } else if (char === '"' && cell === '') {
      quoted = true
    } else if (char === ',') {
      row.push(cell)
      cell = ''
    } else if (char === '\n') {
      row.push(cell.replace(/\r$/, ''))
      if (row.some(value => value.trim() !== '')) rows.push(row)
      row = []
      cell = ''
    } else {
      cell += char
    }
  }
  if (cell !== '' || row.length > 0) {
    row.push(cell.replace(/\r$/, ''))
    if (row.some(value => value.trim() !== '')) rows.push(row)
  }
  if (rows.length === 0) return []
  const headers = rows[0].map(value => value.trim())
  return rows.slice(1).map(values => Object.fromEntries(headers.map((header, index) => [header, (values[index] ?? '').trim()])))
}

function parseJsonRecords(text) {
  const records = []
  for (const line of text.split(/\r?\n/)) {
    const value = line.trim()
    if (!value || (!value.startsWith('{') && !value.startsWith('['))) continue
    try {
      const parsed = JSON.parse(value)
      if (Array.isArray(parsed)) records.push(...parsed.filter(item => safeObject(item)))
      else if (safeObject(parsed).requirements || safeObject(parsed).evidence || safeObject(parsed).items) {
        const object = safeObject(parsed)
        for (const key of ['requirements', 'evidence', 'items']) if (Array.isArray(object[key])) records.push(...object[key])
      } else if (safeObject(parsed).id || safeObject(parsed).requirement_id || safeObject(parsed).evidence_id) records.push(parsed)
    } catch {
      // JSONL 中的普通文本行不属于结构化记录，交给 Markdown/ID 解析器处理。
    }
  }
  if (records.length > 0) return records
  try {
    const parsed = JSON.parse(text)
    if (Array.isArray(parsed)) return parsed.filter(item => safeObject(item))
    if (safeObject(parsed).requirements) return parsed.requirements.filter(item => safeObject(item))
    if (safeObject(parsed).evidence) return parsed.evidence.filter(item => safeObject(item))
  } catch {}
  return []
}

function explicitId(line, prefix) {
  const match = line.match(new RegExp(`\\b${prefix}-\\d{3}\\b`, 'i'))
  return match ? match[0].toUpperCase() : ''
}

function sourceRef(file, lineNumber, record) {
  const source = firstValue(record, ['source', 'source_file', 'sourceFile', 'source_path', 'sourcePath', 'origin'])
  const location = firstValue(record, ['location', 'locator', 'source_location', 'sourceLocation', 'line', 'page'])
  if (source && location) return `${source}#${location}`
  if (source) return source
  return `${basename(file)}#L${lineNumber}`
}

function recordId(record, prefix) {
  const value = firstValue(record, ['id', `${prefix.toLowerCase()}_id`, `${prefix.toLowerCase()}Id`, 'requirement_id', 'evidence_id'])
  return value.match(new RegExp(`^${prefix}-\\d{3}$`, 'i')) ? value.toUpperCase() : ''
}

function mergeRecord(map, id, record) {
  if (!id) return
  const current = map.get(id) ?? { id }
  for (const [key, value] of Object.entries(record)) {
    if (value === undefined || value === null || String(value).trim() === '') continue
    if (current[key] === undefined || current[key] === '') current[key] = value
  }
  map.set(id, current)
}

function parseRequirements(files) {
  const map = new Map()
  let derivedNumber = 1
  for (const file of files) {
    const text = file.text
    const isRequirementMaterial = /rfp|requirement|需求|submission|scoring|score|matrix/i.test(file.path)
    const jsonRecords = /\.(json|jsonl)$/i.test(file.path) ? parseJsonRecords(text) : []
    jsonRecords.forEach((record, index) => {
      const id = recordId(record, 'REQ') || recordId(record, 'SUB')
      if (!id) return
      mergeRecord(map, id, {
        type: firstValue(record, ['type', 'kind']),
        text: firstValue(record, ['text', 'requirement', 'criterion', 'title', 'name']),
        status: normalizeStatus(firstValue(record, ['status', 'expected_status', 'expectedStatus'])),
        priority: firstValue(record, ['priority', 'severity', 'mandatory']),
        responseSection: firstValue(record, ['response_section', 'responseSection', 'section']),
        verification: firstValue(record, ['verification', 'verification_method', 'verificationMethod']),
        evidenceIds: firstValue(record, ['evidence', 'evidence_id', 'evidenceIds']),
        source: sourceRef(file.path, index + 1, record),
        sourceFile: file.path,
      })
    })
    if (/\.csv$/i.test(file.path)) {
      parseCsv(text).forEach((record, index) => {
        const id = recordId(record, 'REQ') || recordId(record, 'SUB')
        if (!id) return
        mergeRecord(map, id, {
          type: firstValue(record, ['type', 'kind']),
          text: firstValue(record, ['text', 'requirement', 'criterion', 'title', 'name']),
          status: normalizeStatus(firstValue(record, ['status', 'expected_status', 'expectedStatus'])),
          priority: firstValue(record, ['priority', 'severity', 'mandatory', 'weight']),
          responseSection: firstValue(record, ['response_section', 'responseSection', 'section']),
          verification: firstValue(record, ['verification', 'verification_method', 'verificationMethod']),
          evidenceIds: firstValue(record, ['evidence', 'evidence_id', 'evidenceIds']),
          source: sourceRef(file.path, index + 2, record),
          sourceFile: file.path,
        })
      })
    }
    const lines = text.split(/\r?\n/)
    lines.forEach((line, index) => {
      const explicit = explicitId(line, 'REQ') || explicitId(line, 'SUB')
      const numbered = isRequirementMaterial && line.match(/^\s*(\d+)[.)]\s+(.+)/)
      if (!explicit && !numbered) return
      const id = explicit || `REQ-${String(derivedNumber++).padStart(3, '0')}`
      const content = numbered?.[2]?.trim() ?? line.replace(/.*?\b(?:REQ|SUB)-\d{3}\b\s*[:：-]?\s*/i, '').trim()
      mergeRecord(map, id, {
        text: content,
        status: normalizeStatus(explicit ? '' : '待验证'),
        source: `${basename(file.path)}#L${index + 1}`,
        sourceFile: file.path,
      })
    })
  }
  return [...map.values()].map(record => ({
    id: record.id,
    type: record.type || 'requirement',
    text: record.text || '待补充要求原文',
    status: normalizeStatus(record.status),
    priority: record.priority || '待确认',
    responseSection: record.responseSection || '待绑定章节',
    verification: record.verification || '待确认验证方式',
    evidenceIds: record.evidenceIds || '',
    source: record.source || '待核对',
    sourceFile: record.sourceFile || null,
  })).sort((left, right) => left.id.localeCompare(right.id))
}

function parseEvidence(files) {
  const map = new Map()
  for (const file of files) {
    const text = file.text
    const records = /\.csv$/i.test(file.path) ? parseCsv(text) : /\.(json|jsonl)$/i.test(file.path) ? parseJsonRecords(text) : []
    records.forEach((record, index) => {
      const allowed = firstValue(record, ['allowed_evidence', 'allowedEvidence', 'evidence', 'evidence_id', 'evidenceIds'])
      const ids = [...new Set(`${recordId(record, 'E')},${allowed}`.match(/\bE-\d{3}\b/gi) ?? [])].map(value => value.toUpperCase())
      for (const id of ids) {
        mergeRecord(map, id, {
          claimId: firstValue(record, ['claim_id', 'claimId']),
          claim: firstValue(record, ['claim', 'text', 'title', 'name']),
          allowedEvidence: allowed,
          forbiddenInference: firstValue(record, ['forbidden_inference', 'forbiddenInference']),
          status: normalizeStatus(firstValue(record, ['status', 'expected_status', 'expectedStatus'])),
          source: sourceRef(file.path, index + 1, record),
          sourceFile: file.path,
        })
      }
    })
    text.split(/\r?\n/).forEach((line, index) => {
      const ids = [...new Set(line.match(/\bE-\d{3}\b/gi) ?? [])].map(value => value.toUpperCase())
      for (const id of ids) {
        mergeRecord(map, id, {
          claim: line.replace(/.*?\bE-\d{3}\b\s*/i, '').trim(),
          status: normalizeStatus(line.match(/needs_verification|evidence_required|待核对|待补充/i)?.[0] ?? ''),
          source: `${basename(file.path)}#L${index + 1}`,
          sourceFile: file.path,
        })
      }
    })
  }
  return [...map.values()].map(record => ({
    id: record.id,
    claimId: record.claimId || null,
    claim: record.claim || '待补充主张',
    allowedEvidence: record.allowedEvidence || record.id,
    forbiddenInference: record.forbiddenInference || '未提供',
    status: normalizeStatus(record.status, 'needs_verification'),
    source: record.source || '待核对',
    sourceFile: record.sourceFile || null,
  })).sort((left, right) => left.id.localeCompare(right.id))
}

function parseFindings(files) {
  const map = new Map()
  for (const file of files) {
    const lines = file.text.split(/\r?\n/)
    lines.forEach((line, index) => {
      const id = explicitId(line, 'FIND')
      if (!id) return
      const block = [line, ...lines.slice(index + 1, index + 5)]
      const severity = block.map(value => value.match(/severity\s*:\s*([^,]+)/i)?.[1]?.trim()).find(Boolean) ?? '待确认'
      const title = block.map(value => value.match(/title\s*:\s*(.+)$/i)?.[1]?.trim()).find(Boolean) ?? line.replace(/.*?\bFIND-\d{3}\b\s*[:：-]?\s*/i, '').trim()
      map.set(id, { id, severity, title: title || '待补充评审发现', source: `${basename(file.path)}#L${index + 1}`, sourceFile: file.path })
    })
  }
  return [...map.values()].sort((left, right) => left.id.localeCompare(right.id))
}

function discoverFiles(root) {
  const result = []
  function visit(directory) {
    if (result.length >= MAX_SOURCE_FILES) return
    let entries
    try { entries = readdirSync(directory, { withFileTypes: true }).sort((left, right) => left.name.localeCompare(right.name)) } catch { return }
    for (const entry of entries) {
      if (result.length >= MAX_SOURCE_FILES) break
      if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'README.md') continue
      const path = join(directory, entry.name)
      if (entry.isDirectory()) visit(path)
      else if (entry.isFile() && SOURCE_EXTENSIONS.test(entry.name)) {
        const text = readFile(path)
        if (text !== null) result.push({ path, text })
      }
    }
  }
  visit(root)
  return result
}

function readFile(path) {
  try { return readFileSync(path, 'utf8') } catch { return null }
}

function fixedFiles(root) {
  return discoverFiles(root)
}

function atomicWriteJson(path, value) {
  const temp = `${path}.${process.pid}.${randomUUID()}.tmp`
  writeFileSync(temp, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  renameSync(temp, path)
}

export function createWorkbenchStore(projectRoot = PROJECT_ROOT) {
  const directory = join(projectRoot, STATE_DIR)
  const statePath = join(directory, 'state.json')
  const eventsPath = join(directory, 'events.jsonl')
  let metadata = null
  function load() {
    if (metadata) return metadata
    let eventLog = []
    try {
      for (const line of readFileSync(eventsPath, 'utf8').split(/\r?\n/).filter(Boolean)) {
        try {
          const event = JSON.parse(line)
          if (safeObject(event) && Number.isInteger(event.sequence)) eventLog.push(event)
        } catch {
          // 末尾被中断的单行不应遮蔽此前已经落盘的事件。
        }
      }
    } catch {
      eventLog = []
    }
    try {
      const parsed = JSON.parse(readFileSync(statePath, 'utf8'))
      metadata = safeObject(parsed)
    } catch {
      metadata = { schemaVersion: '1.0', eventCount: 0, lastEvent: null, status: existsSync(statePath) ? 'corrupt' : 'empty' }
    }
    const lastEvent = eventLog.at(-1)
    if (lastEvent && Number(lastEvent.sequence) > Number(metadata.eventCount || 0)) {
      metadata = { ...metadata, eventCount: lastEvent.sequence, lastEvent, status: 'recovered-from-event-log' }
    }
    return metadata
  }
  function snapshot() {
    const current = load()
    return {
      status: current.status === 'corrupt' ? 'corrupt' : 'ready',
      stateFile: statePath,
      eventsFile: eventsPath,
      eventCount: Number(current.eventCount || 0),
      lastEventAt: current.lastEvent?.at ?? null,
      lastEvent: current.lastEvent ?? null,
    }
  }
  function persistEvent(name, payload, at = new Date().toISOString()) {
    const current = load()
    const event = {
      schemaVersion: '1.0',
      eventId: randomUUID(),
      sequence: Number(current.eventCount || 0) + 1,
      name,
      payload,
      at,
    }
    try {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      appendFileSync(eventsPath, `${JSON.stringify(event)}\n`, { encoding: 'utf8', mode: 0o600 })
      metadata = { schemaVersion: '1.0', eventCount: event.sequence, lastEvent: event, status: 'ready', updatedAt: at }
      atomicWriteJson(statePath, metadata)
      return { ok: true, event, persistence: snapshot() }
    } catch (error) {
      return { ok: false, event, error: error instanceof Error ? error.message : String(error), persistence: { ...snapshot(), status: 'failed' } }
    }
  }
  return { projectRoot, statePath, eventsPath, load, snapshot, persistEvent }
}

function collectBlockers(requirements, evidence, findings, text) {
  const blockers = []
  for (const row of requirements) {
    if (['blocked', 'needs_verification', 'pending'].includes(row.status)) blockers.push({ code: 'requirement-unverified', id: row.id, severity: row.status === 'blocked' ? 'high' : 'medium', reason: `要求 ${row.id} 尚未形成可核验闭环`, source: row.source })
  }
  for (const row of evidence) {
    if (['blocked', 'needs_verification', 'pending'].includes(row.status)) blockers.push({ code: 'evidence-gap', id: row.id, severity: 'high', reason: `证据 ${row.id} 状态为 ${row.status}`, source: row.source })
  }
  for (const row of findings) {
    if (/^(critical|high|高|阻断)$/i.test(row.severity)) blockers.push({ code: 'review-finding', id: row.id, severity: 'high', reason: row.title, source: row.source })
  }
  if (/旧版技术附件|冲突|NO-GO|不可发布/i.test(text)) blockers.push({ code: 'source-conflict', severity: 'high', reason: '材料中存在未关闭的版本冲突或发布阻断', source: '材料解析' })
  return blockers.filter((item, index, all) => all.findIndex(candidate => candidate.code === item.code && candidate.id === item.id && candidate.reason === item.reason) === index)
}

function xmlEscape(value) {
  return String(value ?? '').replace(/[<>&'\"]/g, char => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '\"': '&quot;' })[char])
}

function markdownFor(state) {
  const lines = [`# ${state.project.name}`, '', `- 状态来源：${state.source}`, `- 状态摘要：${state.sourceSha256}`, `- 文档版本：${state.document.version}`, `- 基线：${state.document.baseline}`, '', '## 要求台账', '', '| ID | 类型 | 要求 | 来源 | 状态 |', '|---|---|---|---|---|']
  for (const row of state.requirements) lines.push(`| ${row.id} | ${row.type} | ${row.text.replace(/\|/g, '\\|')} | ${row.source} | ${row.status} |`)
  lines.push('', '## 证据登记', '', '| ID | 主张 | 来源 | 状态 |', '|---|---|---|---|')
  for (const row of state.evidence) lines.push(`| ${row.id} | ${row.claim.replace(/\|/g, '\\|')} | ${row.source} | ${row.status} |`)
  lines.push('', '## 评审发现', '')
  for (const row of state.review.findings) lines.push(`- ${row.id}（${row.severity}）：${row.title}（${row.source}）`)
  lines.push('', '## 发布门禁', '', `状态：**${state.publish.status}**`, '', `阻断项：${state.publish.blockerCount}`)
  for (const row of state.publish.blockers) lines.push(`- ${row.code} ${row.id ?? ''}：${row.reason}（${row.source}）`)
  return `${lines.join('\n')}\n`
}

function crc32(buffer) {
  let crc = 0xffffffff
  for (const byte of buffer) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0)
  }
  return (crc ^ 0xffffffff) >>> 0
}

function zipStore(entries) {
  const local = [], central = []
  let offset = 0
  for (const [name, content] of entries) {
    const filename = Buffer.from(name)
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')
    const header = Buffer.alloc(30 + filename.length)
    header.writeUInt32LE(0x04034b50, 0); header.writeUInt16LE(20, 4); header.writeUInt16LE(0x800, 6)
    header.writeUInt32LE(crc32(data), 14); header.writeUInt32LE(data.length, 18); header.writeUInt32LE(data.length, 22)
    header.writeUInt16LE(filename.length, 26); filename.copy(header, 30)
    local.push(Buffer.concat([header, data]))
    const record = Buffer.alloc(46 + filename.length)
    record.writeUInt32LE(0x02014b50, 0); record.writeUInt16LE(20, 4); record.writeUInt16LE(20, 6); record.writeUInt16LE(0x800, 8)
    record.writeUInt32LE(crc32(data), 16); record.writeUInt32LE(data.length, 20); record.writeUInt32LE(data.length, 24)
    record.writeUInt16LE(filename.length, 28); record.writeUInt32LE(offset, 42); filename.copy(record, 46)
    central.push(record); offset += header.length + data.length
  }
  const centralData = Buffer.concat(central)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(centralData.length, 12); end.writeUInt32LE(offset, 16)
  return Buffer.concat([...local, centralData, end])
}

function docxFor(markdown) {
  const paragraphs = markdown.split(/\r?\n/).map(line => {
    const text = xmlEscape(line.replace(/^#{1,6}\s*/, '').replace(/^[-|].*$/, line))
    return `<w:p><w:r><w:t xml:space="preserve">${text || ' '}</w:t></w:r></w:p>`
  }).join('')
  const document = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${paragraphs}<w:sectPr/></w:body></w:document>`
  return zipStore([
    ['[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'],
    ['_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'],
    ['word/document.xml', document],
  ])
}

function htmlFor(markdown) {
  const body = markdown.split(/\r?\n/).map(line => {
    const escaped = xmlEscape(line)
    if (line.startsWith('# ')) return `<h1>${escaped.slice(2)}</h1>`
    if (line.startsWith('## ')) return `<h2>${escaped.slice(3)}</h2>`
    return `<p>${escaped || '&nbsp;'}</p>`
  }).join('')
  return `<!doctype html><meta charset="utf-8"><style>body{font-family:Arial,"Noto Sans CJK SC",sans-serif;line-height:1.55;margin:42px}h1{font-size:24px}h2{font-size:18px}p{white-space:pre-wrap}</style>${body}`
}

function pdfFor(markdown, outputPath) {
  const htmlPath = `${outputPath}.html`
  writeFileSync(htmlPath, htmlFor(markdown), { encoding: 'utf8', mode: 0o600 })
  let error
  for (const command of ['google-chrome', 'chromium', 'chromium-browser']) {
    try {
      execFileSync(command, ['--headless', '--no-sandbox', '--disable-gpu', `--print-to-pdf=${outputPath}`, htmlPath], { stdio: 'ignore', timeout: 30000 })
      if (existsSync(outputPath)) {
        const bytes = readFileSync(outputPath)
        unlinkSync(htmlPath)
        return bytes
      }
    } catch (caught) { error = caught }
  }
  try { unlinkSync(htmlPath) } catch {}
  throw new Error(`PDF 导出工具不可用：${error?.message ?? '未找到 Chromium'}`)
}

function exportCapabilities() {
  const formats = ['markdown', 'docx']
  if (['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].some(existsSync)) formats.push('pdf')
  return { status: formats.length === 3 ? 'available' : 'partial', formats, reason: '导出产物绑定当前来源摘要并返回 SHA-256' }
}

function exportArtifact(format, state, projectRoot = PROJECT_ROOT) {
  const markdown = markdownFor(state)
  if (format === 'markdown') return { body: Buffer.from(markdown, 'utf8'), contentType: 'text/markdown; charset=utf-8', extension: 'md' }
  if (format === 'docx') return { body: docxFor(markdown), contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', extension: 'docx' }
  if (format === 'pdf') {
    const outputPath = join(projectRoot, STATE_DIR, `proposal-${state.sourceSha256}.pdf`)
    mkdirSync(join(projectRoot, STATE_DIR), { recursive: true, mode: 0o700 })
    return { body: pdfFor(markdown, outputPath), contentType: 'application/pdf', extension: 'pdf' }
  }
  throw new Error('仅支持 markdown、docx、pdf 导出')
}

export function buildState({ projectRoot = PROJECT_ROOT, fixedRoot = FIXED_ROOT, store = createWorkbenchStore(projectRoot) } = {}) {
  const projectFiles = discoverFiles(projectRoot)
  const live = projectFiles.length > 0
  const files = live ? projectFiles : fixedFiles(fixedRoot)
  const text = files.map(file => file.text).join('\n\n')
  const requirements = parseRequirements(files)
  const evidence = parseEvidence(files)
  const findings = parseFindings(files)
  const evidenceGaps = evidence.filter(row => ['blocked', 'needs_verification', 'pending'].includes(row.status)).map(row => ({ id: row.id, claimId: row.claimId, reason: `证据 ${row.id} 尚未验证`, source: row.source }))
  const blockers = collectBlockers(requirements, evidence, findings, text)
  const title = text.split(/\r?\n/).find(line => line.startsWith('# '))?.replace(/^#\s+/, '').trim() ?? '方案文档生成工作区'
  const version = text.match(/(?:当前版本|版本)\s*[|：:]\s*([^|\n]+)/)?.[1]?.trim() ?? '待验证'
  const baseline = text.match(/基线状态\s*[|：:]\s*([^|\n]+)/)?.[1]?.trim() ?? '待验证'
  const declaredRequirementCount = Number(text.match(/(\d+)\s*条原子要求/)?.[1] ?? 0) || null
  const sourceDigestInput = files.map(file => `${relative(live ? projectRoot : fixedRoot, file.path)}\0${file.text}`).join('\0')
  let asOf = null
  try { asOf = new Date(Math.max(...files.map(file => statSync(file.path).mtimeMs))).toISOString() } catch {}
  const persistence = store.snapshot()
  return {
    schemaVersion: '1.1',
    stateMode: live ? 'live' : 'fixture',
    source: live ? 'project-workspace' : 'fixed-demo-pack',
    sourceFiles: files.map(file => file.path),
    sourceSha256: sha256(sourceDigestInput),
    asOf,
    persistence,
    lastEvent: persistence.lastEvent,
    project: { name: title, workspace: projectRoot },
    document: {
      title,
      version,
      baseline,
      requirementCount: requirements.length,
      declaredRequirementCount,
      requirementCompleteness: declaredRequirementCount === null || declaredRequirementCount === requirements.length,
    },
    requirements,
    evidence,
    evidenceGaps,
    review: { findings, status: findings.length > 0 ? '待处理' : '待验证', findingCount: findings.length },
    publish: {
      status: blockers.length > 0 ? 'blocked' : '待验证',
      blockerCount: blockers.length,
      blockers,
      export: exportCapabilities(),
    },
  }
}

async function readBody(req, limit = 65536) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) return null
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function validPayload(value) {
  if (!safeObject(value)) return {}
  try {
    const serialized = JSON.stringify(value)
    if (serialized.length > 8192) return null
    return JSON.parse(serialized)
  } catch {
    return null
  }
}

const store = createWorkbenchStore(PROJECT_ROOT)

async function handleEvent(req, res, workbenchStore = store) {
  if (req.method !== 'POST') {
    json(res, 405, { ok: false, code: 'method', message: '仅支持 POST' })
    return
  }
  if (!String(req.headers['content-type'] ?? '').toLowerCase().startsWith('application/json')) {
    json(res, 415, { ok: false, code: 'content-type', message: '必须使用 application/json' })
    return
  }
  const raw = await readBody(req)
  if (raw === null) {
    json(res, 413, { ok: false, code: 'too-large', message: '事件超过大小限制' })
    return
  }
  let body
  try { body = JSON.parse(raw) } catch {
    json(res, 400, { ok: false, code: 'invalid-json', message: '事件不是合法 JSON' })
    return
  }
  if (!body || typeof body.name !== 'string' || !ALLOWED_EVENTS.has(body.name)) {
    json(res, 400, { ok: false, code: 'event-name', message: '不支持的工作台事件' })
    return
  }
  const payload = validPayload(body.payload)
  if (payload === null) {
    json(res, 400, { ok: false, code: 'payload', message: '事件 payload 必须是 8KB 以内的 JSON 对象' })
    return
  }
  const current = buildState({ projectRoot: workbenchStore.projectRoot ?? PROJECT_ROOT, store: workbenchStore })
  const outcome = body.name === 'review.submit'
    ? (current.publish.status === 'blocked' ? { status: 'blocked', reason: 'publish-gate', blockerCount: current.publish.blockerCount } : { status: 'pending-human-approval', reason: '发布仍需人工确认' })
    : body.name === 'download.request'
      ? (current.publish.export.formats.includes(payload.format)
        ? { status: current.publish.status === 'blocked' ? 'draft' : 'ready', reason: 'export-route', format: payload.format, publishStatus: current.publish.status, blockerCount: current.publish.blockerCount }
        : { status: 'blocked', reason: 'export-unavailable', formats: current.publish.export.formats })
      : { status: 'observed' }
  const result = workbenchStore.persistEvent(body.name, { ...payload, outcome })
  if (!result.ok) {
    json(res, 503, { ok: false, code: 'persistence', message: '事件无法持久化', persisted: false, event: result.event, persistence: result.persistence, error: result.error })
    return
  }
  json(res, 200, { ok: true, accepted: true, persisted: true, event: result.event, outcome, persistence: result.persistence })
}

function handleExport(req, res, workbenchStore = store) {
  if (req.method !== 'GET') {
    json(res, 405, { ok: false, code: 'method', message: '仅支持 GET' })
    return
  }
  const format = new URL(req.url ?? '', 'http://localhost').searchParams.get('format') ?? 'markdown'
  try {
    const state = buildState({ projectRoot: workbenchStore.projectRoot ?? PROJECT_ROOT, store: workbenchStore })
    const artifact = exportArtifact(format, state, workbenchStore.projectRoot ?? PROJECT_ROOT)
    const digest = createHash('sha256').update(artifact.body).digest('hex')
    res.statusCode = 200
    res.setHeader('content-type', artifact.contentType)
    res.setHeader('content-length', artifact.body.length)
    res.setHeader('content-disposition', `attachment; filename="ai-proposal-${state.sourceSha256.slice(0, 12)}.${artifact.extension}"`)
    res.setHeader('x-artifact-sha256', digest)
    res.setHeader('x-source-sha256', state.sourceSha256)
    res.setHeader('x-publish-status', state.publish.status)
    res.setHeader('x-release-eligible', state.publish.status === 'blocked' ? 'false' : 'true')
    res.setHeader('cache-control', 'no-store')
    res.end(artifact.body)
  } catch (error) {
    json(res, 503, { ok: false, code: 'export-unavailable', message: error instanceof Error ? error.message : String(error) })
  }
}

function handle(req, res, workbenchStore = store) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    json(res, 405, { ok: false, code: 'method', message: '仅支持 GET' })
    return
  }
  json(res, 200, { ok: true, state: buildState({ projectRoot: workbenchStore.projectRoot ?? PROJECT_ROOT, store: workbenchStore }) })
}

export function createWorkbenchHandlers(workbenchStore = store) {
  return {
    handle: (req, res) => handle(req, res, workbenchStore),
    handleEvent: (req, res) => handleEvent(req, res, workbenchStore),
    handleExport: (req, res) => handleExport(req, res, workbenchStore),
  }
}

export function apply(ctx) {
  const handlers = createWorkbenchHandlers(store)
  const disposeState = ctx.webServer.register({ kind: 'exact', path: ROUTE, handler: handlers.handle })
  const disposeEvent = ctx.webServer.register({ kind: 'exact', path: EVENT_ROUTE, handler: handlers.handleEvent })
  const disposeExport = ctx.webServer.register({ kind: 'prefix', path: EXPORT_ROUTE, handler: handlers.handleExport })
  ctx.logger?.info?.(`[ai-proposal-workbench] 状态路由已注册：GET ${ROUTE}；事件路由已注册：POST ${EVENT_ROUTE}；导出路由已注册：GET ${EXPORT_ROUTE}?format=markdown|docx|pdf；事件持久化目录：${store.statePath}`)
  return () => { disposeExport(); disposeEvent(); disposeState() }
}

apply.inject = inject
export default apply
