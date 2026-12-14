/**
 * 资产导入的只读附件边界。最终位置：managed/asset-workbook.mjs。
 * 本模块不注册工具、不探测、不写 SOC；complete 不等于用户确认或写入授权。
 * 依赖既有 attachment-reader 纯函数；失败时不返回部分表格。
 */
import { createHash } from 'node:crypto'
import { execFile } from 'node:child_process'
import { isIP } from 'node:net'
import { fileURLToPath } from 'node:url'
import { extractWorkbook } from './attachment-reader/xlsx-extract.mjs'
import { LIMITS, readZipEntries, readEntry, decodeEntities } from './attachment-reader/zip-reader.mjs'

export const ASSET_WORKBOOK_LIMITS = Object.freeze({
  ...LIMITS,
  maxOutputRows: 200,
  // UTF-8 字节数比字符数更严格；同时限制完整返回对象的实际序列化大小。
  maxOutputBytes: 64 * 1024,
})
// 只供业务运行时在本地核验整份来源，完整结果须另存为受控证据。
const ASSET_WORKBOOK_MANAGED_LIMITS = Object.freeze({
  ...ASSET_WORKBOOK_LIMITS,
  maxRowsPerSheet: 8192,
  maxOutputRows: 8192,
  maxOutputBytes: 16 * 1024 * 1024,
  maxImportCandidates: 4096,
  maxTotalInputBytes: 32 * 1024 * 1024,
})
const ID_PATTERN = /^sha256:[0-9a-f]{64}$/
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const nonempty = value => typeof value === 'string' && value.length > 0
const fail = (code, message) => { throw new AssetWorkbookError(code, message) }

export class AssetWorkbookError extends Error {
  constructor(code, message, diagnostics) {
    super(message)
    this.name = 'AssetWorkbookError'
    this.code = code
    Object.assign(this, diagnostics)
  }
}

/** 独立于登录模式与外层 Guard。SessionHeader 格式 4 对齐固定 DSH 0.2.1-rc.5 公开合同。 */
export function requireAssetRootAgent(exec) {
  const agent = exec?.agent
  const session = agent?.session
  const header = session?.header
  if (!record(agent) || !record(session) || !record(header)
    || !nonempty(agent.id) || !nonempty(session.id) || !nonempty(header.id)
    || agent.id !== session.id || header.id !== session.id
    || header.version !== 4 || !Number.isSafeInteger(header.createdAt) || header.createdAt < 0
    || typeof header.isSeeded !== 'boolean'
    || (header.delegationDepth ?? 0) !== 0
    || (header.delegationDepth !== undefined && !Number.isSafeInteger(header.delegationDepth))
    || header.origin !== undefined
    || typeof session.snapshotEvents !== 'function') {
    fail('ROOT_AGENT_REQUIRED', '附件只能由身份完整且可核实的当前主 Agent 读取。')
  }
  return agent
}

/** 只收集真实 user/message 的直接 content/file；不递归、不从正文解析引用。 */
export function collectAssetFileAttachments(events) {
  if (!Array.isArray(events)) fail('SESSION_UNREADABLE', '不能核实当前会话的附件绑定。')
  const found = new Map()
  for (const event of events) {
    if (event?.type !== 'user/message' || event.data?.source?.kind !== 'user') continue
    const content = event.data?.content
    if (!Array.isArray(content)) continue
    for (const block of content) {
      if (block?.type !== 'file') continue
      const ref = block.attachment
      if (!record(ref) || typeof ref.attachmentId !== 'string' || !ID_PATTERN.test(ref.attachmentId)
        || !nonempty(ref.name) || Buffer.byteLength(ref.name, 'utf8') > 255
        || /[/\\\u0000-\u001f\u007f<>:"|?*]/u.test(ref.name)
        || /[. ]$/u.test(ref.name) || ref.name === '.' || ref.name === '..'
        || !Number.isSafeInteger(ref.bytes) || ref.bytes < 0) {
        fail('INVALID_FILE_REFERENCE', '当前会话含无效的直接文件附件引用，不能继续读取。')
      }
      const prior = found.get(ref.attachmentId)
      if (prior && (prior.name !== ref.name || prior.bytes !== ref.bytes)) {
        fail('AMBIGUOUS_FILE_REFERENCE', '同一附件标识存在不同登记信息，不能确定读取对象。')
      }
      found.set(ref.attachmentId, { attachmentId: ref.attachmentId, name: ref.name, bytes: ref.bytes })
    }
  }
  return found
}

/** ZIP 路径不得借正规化隐藏歧义；去重同时覆盖大小写和 Unicode 等价名。 */
export function canonicalZipPath(name) {
  if (!nonempty(name) || /[\\:\u0000-\u001f\u007f]/u.test(name) || name.startsWith('/')) {
    fail('UNSAFE_ZIP_PATH', '附件包含非正规或不安全的 ZIP 路径。')
  }
  const leaf = name.endsWith('/') ? name.slice(0, -1) : name
  if (!leaf || leaf.split('/').some(part => !part || part === '.' || part === '..')) {
    fail('UNSAFE_ZIP_PATH', '附件包含目录穿越或非正规 ZIP 路径。')
  }
  return leaf.normalize('NFC').toLowerCase()
}

function requireExtraFields(buffer, start, length) {
  const end = start + length
  let cursor = start
  while (cursor < end) {
    if (cursor + 4 > end) fail('INVALID_ZIP', 'ZIP 扩展字段损坏。')
    const tag = buffer.readUInt16LE(cursor)
    const size = buffer.readUInt16LE(cursor + 2)
    if (tag === 0x0001) fail('UNSUPPORTED_ZIP', '不支持 ZIP64 工作簿。')
    cursor += 4 + size
    if (cursor > end) fail('INVALID_ZIP', 'ZIP 扩展字段越界。')
  }
}

/** 所有条目先验真实展开大小与配额，不能把中央目录声明当成真实累计。 */
export function validateAssetWorkbookZip(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22) fail('INVALID_ZIP', '附件不是有效的 xlsx 工作簿。')
  if (buffer.length > LIMITS.maxBytes) fail('FILE_LIMIT', '附件超过 5 MiB 读取上限。')
  let eocd = -1
  for (let at = buffer.length - 22; at >= Math.max(0, buffer.length - 22 - 65535); at--) {
    if (buffer.readUInt32LE(at) === 0x06054b50 && at + 22 + buffer.readUInt16LE(at + 20) === buffer.length) {
      eocd = at
      break
    }
  }
  if (eocd < 0) fail('INVALID_ZIP', 'ZIP 结尾记录不完整。')
  const count = buffer.readUInt16LE(eocd + 10)
  const centralSize = buffer.readUInt32LE(eocd + 12)
  const centralStart = buffer.readUInt32LE(eocd + 16)
  if (buffer.readUInt16LE(eocd + 4) !== 0 || buffer.readUInt16LE(eocd + 6) !== 0
    || buffer.readUInt16LE(eocd + 8) !== count || count === 0 || count > LIMITS.maxEntries
    || count === 0xffff || centralSize === 0xffffffff || centralStart === 0xffffffff
    || centralStart + centralSize !== eocd) {
    fail('ZIP_LIMIT_OR_STRUCTURE', 'ZIP 分卷、条目数量或中央目录不符合受控工作簿要求。')
  }
  const entries = readZipEntries(buffer, LIMITS)
  const names = new Set()
  const ranges = []
  let cursor = centralStart
  for (const entry of entries) {
    if (cursor + 46 > eocd || buffer.readUInt32LE(cursor) !== 0x02014b50) fail('INVALID_ZIP', 'ZIP 中央目录损坏。')
    const flags = buffer.readUInt16LE(cursor + 8)
    const crc = buffer.readUInt32LE(cursor + 16)
    const nameLength = buffer.readUInt16LE(cursor + 28)
    const extraLength = buffer.readUInt16LE(cursor + 30)
    const commentLength = buffer.readUInt16LE(cursor + 32)
    const next = cursor + 46 + nameLength + extraLength + commentLength
    if (next > eocd || buffer.readUInt16LE(cursor + 34) !== 0) fail('INVALID_ZIP', 'ZIP 条目越界或来自其他分卷。')
    const nameBytes = buffer.subarray(cursor + 46, cursor + 46 + nameLength)
    if (!Buffer.from(entry.name, 'utf8').equals(nameBytes)) fail('UNSUPPORTED_ZIP', 'ZIP 文件名不是规范 UTF-8。')
    const key = canonicalZipPath(entry.name)
    if (names.has(key)) fail('DUPLICATE_ZIP_PATH', 'ZIP 包含重复或等价路径，不能确定唯一数据。')
    names.add(key)
    if ((flags & ~0x080e) !== 0 || ![0, 8].includes(entry.method)) fail('UNSUPPORTED_ZIP', 'ZIP 含加密或不支持的压缩特性。')
    if (entry.name.endsWith('/') && (entry.compressedSize !== 0 || entry.uncompressedSize !== 0)) {
      fail('INVALID_ZIP', 'ZIP 目录条目不应携带数据。')
    }
    requireExtraFields(buffer, cursor + 46 + nameLength, extraLength)
    const local = entry.localOffset
    if (local + 30 > centralStart || buffer.readUInt32LE(local) !== 0x04034b50) fail('INVALID_ZIP', 'ZIP 本地头损坏。')
    const localNameLength = buffer.readUInt16LE(local + 26)
    const localExtraLength = buffer.readUInt16LE(local + 28)
    const dataStart = local + 30 + localNameLength + localExtraLength
    let end = dataStart + entry.compressedSize
    if (end > centralStart || buffer.readUInt16LE(local + 6) !== flags
      || buffer.readUInt16LE(local + 8) !== entry.method
      || !buffer.subarray(local + 30, local + 30 + localNameLength).equals(nameBytes)) {
      fail('INVALID_ZIP', 'ZIP 本地头与中央目录不一致或数据越界。')
    }
    requireExtraFields(buffer, local + 30 + localNameLength, localExtraLength)
    const localValues = [buffer.readUInt32LE(local + 14), buffer.readUInt32LE(local + 18), buffer.readUInt32LE(local + 22)]
    const declared = [crc, entry.compressedSize, entry.uncompressedSize]
    if (localValues.some((value, index) => value !== declared[index] && (!(flags & 8) || value !== 0))) {
      fail('INVALID_ZIP', 'ZIP 本地大小或校验字段与中央目录不一致。')
    }
    if (flags & 8) {
      if (end + 12 > centralStart) fail('INVALID_ZIP', 'ZIP 数据描述符缺失。')
      const descriptor = buffer.readUInt32LE(end) === 0x08074b50 ? end + 4 : end
      if (descriptor + 12 > centralStart || declared.some((value, index) => buffer.readUInt32LE(descriptor + index * 4) !== value)) {
        fail('INVALID_ZIP', 'ZIP 数据描述符与中央目录不一致。')
      }
      end = descriptor + 12
    }
    ranges.push({ start: local, end })
    cursor = next
  }
  if (cursor !== eocd) fail('INVALID_ZIP', 'ZIP 中央目录长度不一致。')
  ranges.sort((left, right) => left.start - right.start)
  for (let index = 1; index < ranges.length; index++) {
    if (ranges[index].start < ranges[index - 1].end) fail('OVERLAPPING_ZIP_ENTRIES', 'ZIP 条目数据存在重叠或重复引用。')
  }
  const contents = new Map()
  let total = 0
  for (const entry of entries) {
    const bytes = readEntry(buffer, entry, LIMITS)
    if (bytes.length > LIMITS.maxEntryUncompressed || bytes.length !== entry.uncompressedSize) {
      fail('ZIP_SIZE_MISMATCH', 'ZIP 实际展开大小与声明不一致或超过单条 16 MiB 上限。')
    }
    total += bytes.length
    if (total > LIMITS.maxTotalUncompressed) fail('ZIP_TOTAL_LIMIT', 'ZIP 实际展开总量超过 32 MiB。')
    contents.set(entry.name, bytes)
  }
  return { entries, contents, total_uncompressed_bytes: total }
}

/** 保守 XML 子集：旧解析器不支持的表示拒绝，而不是让正则解析器漏行。 */
function checkedXml(bytes, theme) {
  const xml = bytes.toString('utf8')
  const unsupportedEntity = theme ? /&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[\da-fA-F]+);)/u : /&(?!(?:amp|lt|gt|quot|apos|#\d+);)/u
  if (!Buffer.from(xml, 'utf8').equals(bytes) || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(xml)
    || /<!|\s[\w:.-]+\s*=\s*'/i.test(xml)
    || /<\?xml\b[^>]*encoding="(?!utf-8"|utf8")[^"]*"/i.test(xml)
    || unsupportedEntity.test(xml)) {
    fail('UNSUPPORTED_XML', '工作簿含当前解析器不支持的 XML 表示；请另存为标准 xlsx 后重试。')
  }
  for (const match of xml.matchAll(/&#(\d+|x([\da-fA-F]+));/g)) {
    const point = match[2] === undefined ? Number(match[1]) : Number.parseInt(match[2], 16)
    if (!Number.isSafeInteger(point) || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)
      || (point < 32 && ![9, 10, 13].includes(point)) || point === 0xfffe || point === 0xffff) {
      fail('INVALID_XML', '工作簿含无效 XML 字符引用。')
    }
  }
  const stack = []
  const tokens = /<\?xml\b[^>]*\?>|<\/?[A-Za-z_][\w:.-]*(?:\s+[\w:.-]+\s*=\s*"[^"<]*")*\s*\/?>/g
  let cursor = 0
  let roots = 0
  for (const match of xml.matchAll(tokens)) {
    const gap = xml.slice(cursor, match.index)
    if (gap.includes('<') || (!stack.length && gap.trim())) fail('INVALID_XML', '工作簿 XML 结构不完整。')
    const tag = match[0]
    if (tag.startsWith('<?')) {
      if (roots || cursor !== 0) fail('INVALID_XML', 'XML 声明位置无效。')
    } else {
      const name = /^<\/?([\w:.-]+)/.exec(tag)[1]
      if (tag.startsWith('</')) {
        if (!/^<\/[\w:.-]+\s*>$/.test(tag) || stack.pop() !== name) fail('INVALID_XML', 'XML 标签不匹配。')
      } else {
        if (stack.length === 0) roots++
        const attributes = [...tag.matchAll(/\s([\w:.-]+)\s*=/g)].map(item => item[1])
        if (new Set(attributes).size !== attributes.length) fail('INVALID_XML', 'XML 属性重复。')
        if (!tag.endsWith('/>')) stack.push(name)
        if (stack.length > 64) fail('XML_DEPTH_LIMIT', 'XML 嵌套深度超过安全上限。')
      }
    }
    cursor = match.index + tag.length
  }
  if (stack.length || roots !== 1 || xml.slice(cursor).trim()) fail('INVALID_XML', '工作簿 XML 不完整。')
  if (/<\/?[\w.-]+:(?:sheet|Relationship|row|c|si|t|v|is)\b/.test(xml)
    || /<(?:si|v|is)\s+/.test(xml) || /<si\/>/.test(xml) || /<(?:rPh|phoneticPr)\b/.test(xml)) {
    fail('UNSUPPORTED_XML', '工作簿含当前解析器不能完整保留的表格表示。')
  }
  return xml
}

function requireXmlRoot(xml, name) {
  const content = xml.replace(/^\s*(?:<\?xml\b[^>]*\?>)?\s*/, '')
  if (!new RegExp(`^<${name}(?:\\s|>|/)`).test(content)) fail('INVALID_WORKBOOK', '工作簿 XML 根元素与文件用途不一致。')
}

function worksheetCoverage(xml, maxRowsPerSheet) {
  requireXmlRoot(xml, 'worksheet')
  const containers = [...xml.matchAll(/<sheetData\b[^>]*?(?:\/>|>([\s\S]*?)<\/sheetData>)/g)]
  if (containers.length !== 1) fail('UNSUPPORTED_XML', '工作表必须有唯一可完整识别的数据区。')
  const data = containers[0][1] ?? ''
  const rows = [...data.matchAll(/<row\b([^>]*?)(?:\/>|>([\s\S]*?)<\/row>)/g)]
  if (rows.length !== (xml.match(/<row\b/g) ?? []).length) fail('UNSUPPORTED_XML', '无法完整识别所有工作表行。')
  if (rows.length > maxRowsPerSheet) fail('ROW_LIMIT', '工作表超过受控解析行数。')
  const expected = []
  let previousRow = 0
  let allCells = 0
  for (const row of rows) {
    const rowNumber = Number(/\br="([1-9]\d*)"/.exec(row[1])?.[1])
    if (!Number.isSafeInteger(rowNumber) || rowNumber <= previousRow || rowNumber > 1048576) {
      fail('AMBIGUOUS_ROWS', '工作表含缺失、重复或乱序行号。')
    }
    previousRow = rowNumber
    const body = row[2] ?? ''
    const cells = [...body.matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)]
    if (cells.length !== (body.match(/<c\b/g) ?? []).length) fail('UNSUPPORTED_XML', '无法完整识别所有单元格。')
    allCells += cells.length
    let previousColumn = -1
    let values = 0
    for (const cell of cells) {
      const ref = /\br="([A-Z]+)([1-9]\d*)"/.exec(cell[1])
      let column = 0
      for (const letter of ref?.[1] ?? '') column = column * 26 + letter.charCodeAt(0) - 64
      column--
      if (!ref || Number(ref[2]) !== rowNumber || column <= previousColumn || column >= LIMITS.maxCols) {
        fail('COLUMN_LIMIT_OR_REFERENCE', '工作表含重复、无效单元格引用或超过 64 列。')
      }
      previousColumn = column
      const type = /\bt="([^"]*)"/.exec(cell[1])?.[1] ?? ''
      const valueBody = cell[2] ?? ''
      const raw = /<v>([\s\S]*?)<\/v>/.exec(valueBody)?.[1]
      if (!['', 'n', 's', 'str', 'inlineStr', 'b', 'd'].includes(type)
        || (type === 's' && (raw === undefined || !/^\d+$/.test(raw)))
        || (type === 'b' && !['0', '1'].includes(raw))) {
        fail('UNSUPPORTED_CELL', '工作表含无效或不能完整保留的单元格类型。')
      }
      if (type === 'inlineStr' || raw !== undefined) values++
      else if (/<(?:t|is)\b/.test(valueBody)) fail('UNSUPPORTED_CELL', '单元格表示与声明类型不一致。')
    }
    if (values > 0) expected.push({ row: rowNumber, cells: values })
  }
  if (allCells !== (xml.match(/<c\b/g) ?? []).length) fail('UNSUPPORTED_XML', '数据区外存在不能完整归属到行的单元格。')
  return expected
}

/** 预检重复工作表引用、公式/宏/外链以及旧解析器的静默丢列边界。 */
export function validateAssetWorkbookXml(archive, limits = ASSET_WORKBOOK_LIMITS) {
  const xmls = new Map()
  for (const [path, bytes] of archive.contents) {
    if (/(?:vbaProject|vbaData|macrosheets|dialogsheets|activeX|embeddings)/i.test(path)
      || /^xl\/(?:externalLinks(?:\/|$)|queryTables\/|connections\.xml$)/i.test(path)) fail('ACTIVE_CONTENT', '含宏、嵌入内容或外部链接的工作簿不能用于导入。')
    if (!/\.(?:xml|rels)$/i.test(path)) continue
    // 主题不参与表格值提取。主题中的标准十六进制字符引用仍须经过码点检查。
    const xml = checkedXml(bytes, /^xl\/theme\/[^/]+\.xml$/u.test(path))
    if (/<(?:[\w.-]+:)?(?:f|formula1|formula2|calculatedColumnFormula|totalsRowFormula|definedName)(?:\s|>|\/)/i.test(xml) || /macroEnabled|vbaProject/i.test(xml)
      || /\bTargetMode\s*=\s*"External"/i.test(xml)) {
      fail('ACTIVE_CONTENT', '工作簿包含公式、宏或外链；未执行这些内容，也不能进入导入。')
    }
    xmls.set(path, xml)
  }
  const workbook = xmls.get('xl/workbook.xml')
  const rels = xmls.get('xl/_rels/workbook.xml.rels')
  if (!workbook || !rels || !xmls.has('[Content_Types].xml')) fail('INVALID_WORKBOOK', '工作簿缺少必要的 xlsx 元数据。')
  requireXmlRoot(workbook, 'workbook')
  requireXmlRoot(rels, 'Relationships')
  requireXmlRoot(xmls.get('[Content_Types].xml'), 'Types')
  if (xmls.has('xl/sharedStrings.xml')) requireXmlRoot(xmls.get('xl/sharedStrings.xml'), 'sst')
  const relationships = new Map()
  const relTags = [...rels.matchAll(/<Relationship\b[^>]*\/>/g)]
  if (relTags.length !== (rels.match(/<Relationship\b/g) ?? []).length) fail('UNSUPPORTED_XML', '工作簿关系表示不受支持。')
  for (const [tag] of relTags) {
    const id = /\bId="([^"]+)"/.exec(tag)?.[1]
    const target = /\bTarget="([^"]+)"/.exec(tag)?.[1]
    if (!id || !target || /&/.test(id + target) || relationships.has(id) || /^[a-z][a-z\d+.-]*:/i.test(target)) fail('INVALID_WORKBOOK', '工作簿关系含重复、外部或无效目标。')
    relationships.set(id, target.replace(/^\//, ''))
  }
  const defs = [...workbook.matchAll(/<sheet\b[^>]*\/>/g)]
  if (defs.length === 0 || defs.length > LIMITS.maxSheets || defs.length !== (workbook.match(/<sheet\b/g) ?? []).length) {
    fail('SHEET_LIMIT_OR_STRUCTURE', '工作表数量或表示不符合受控解析要求。')
  }
  const paths = new Set()
  const names = new Set()
  return defs.map(([tag]) => {
    const id = /\br:id="([^"]+)"/.exec(tag)?.[1]
    const name = /\bname="([^"]+)"/.exec(tag)?.[1]
    const target = relationships.get(id)
    const nameKey = name ? decodeEntities(name).normalize('NFC').toLowerCase() : ''
    if (!name || !target || names.has(nameKey)) fail('AMBIGUOUS_SHEETS', '工作簿含无效或重复工作表名称、引用。')
    const path = target.startsWith('xl/') ? target : `xl/${target}`
    const key = canonicalZipPath(path)
    if (!/^xl\/worksheets\/[^/]+\.xml$/.test(path) || paths.has(key) || !xmls.has(path)) {
      fail('AMBIGUOUS_SHEETS', '工作表引用重复、越界、不受支持或数据缺失。')
    }
    names.add(nameKey)
    paths.add(key)
    return worksheetCoverage(xmls.get(path), limits.maxRowsPerSheet)
  })
}

function requireManagedOutputBytes(value, limit) {
  let remaining = limit
  const charge = bytes => {
    remaining -= bytes
    if (remaining < 0) fail('OUTPUT_LIMIT', '工作簿完整结果超过 16 MiB 内部证据上限，请拆分文件。')
  }
  // 逐值核计 JSON，避免重复共享字符串或原始位置在检查前整体展开。
  const visit = item => {
    if (Array.isArray(item)) {
      charge(2 + Math.max(0, item.length - 1))
      for (const member of item) visit(member)
    } else if (record(item)) {
      charge(2)
      let first = true
      for (const [name, member] of Object.entries(item)) {
        if (member === undefined) continue
        charge(Buffer.byteLength(JSON.stringify(name), 'utf8') + (first ? 1 : 2))
        first = false
        visit(member)
      }
    } else charge(Buffer.byteLength(JSON.stringify(item ?? null), 'utf8'))
  }
  visit(value)
}

function bounded(value, limits = ASSET_WORKBOOK_LIMITS) {
  if (limits === ASSET_WORKBOOK_MANAGED_LIMITS) requireManagedOutputBytes(value, limits.maxOutputBytes)
  else if (Buffer.byteLength(JSON.stringify(value), 'utf8') > limits.maxOutputBytes) {
    fail('OUTPUT_LIMIT', '工作簿完整结果超过 64 KiB 输出预算，不能部分解析或部分导入；请拆分文件。')
  }
  return value
}

const ASSET_HEADERS = {
  ip: ['ip', 'ip地址', '设备ip', '资产ip', 'ipv4', 'ipv4地址', '设备地址', '资产地址',
    '管理地址', '管理ip', '管理ip地址', '业务地址', '业务ip', '业务ip地址'],
  hostname: ['hostname', 'name', '名称', '主机名', '设备名称', '资产名称', '终端名称', '设备名', '资产名', '终端名'],
  assetType: ['assettype', 'type', '类型', '设备类型', '资产类型', '设备类别', '资产类别', '类别'],
  os: ['os', '操作系统', '系统'],
  deployForm: ['deployform', '部署形态', '部署方式'],
  modelId: ['modelid', '型号id'],
  hostAssetId: ['hostassetid', '宿主id', '宿主资产id'],
}
const importTypes = { 交换机: 'switch', 路由器: 'router', 防火墙: 'firewall', 主机: 'host', 服务器: 'server' }
// 与资产预览的可写文本校验保持一致；保留未知但有效的用户自定义文本。
const IMPORT_TEXT_LIMITS = {
  hostname: { limit: 255, label: '主机名' },
  assetType: { limit: 255, label: '资产类型' },
  os: { limit: 255, label: '操作系统' },
  deployForm: { limit: 64, label: '部署形态' },
}
const assetField = label => Object.entries(ASSET_HEADERS).find(([, names]) =>
  names.includes(String(label).normalize('NFKC').trim().toLowerCase().replace(/[\s_-]/gu, '')))?.[0]

function assetColumns(sheet, header, source = {}, choices = [], rows = []) {
  const ipHeaders = header.cells.filter(cell => assetField(cell.value) === 'ip')
  const ipValues = new Set()
  if (!ipHeaders.length) {
    for (const row of rows) for (const cell of row.cells) {
      if (isIP(String(cell.value ?? '').trim()) === 4) ipValues.add(cell.index)
    }
  }
  const possible = ipHeaders.length ? ipHeaders : header.cells.filter(cell => ipValues.has(cell.index)
    && String(cell.value).trim() && !assetField(cell.value))
  const locations = possible.map(cell => ({ ...source, sheet, row: header.row, column: cell.index + 1, label: String(cell.value) }))
  const selected = locations.find(location => choices.some(choice =>
    ['attachment_id', 'filename', 'sheet', 'row', 'column', 'label'].every(key => location[key] === choice[key])))
  if (locations.length && !selected && ipHeaders.length !== 1) {
    const columns = locations.map(location => `第 ${location.column} 列「${location.label}」`).join('、')
    const reason = ipHeaders.length ? '有多列地址' : '未识别到明确的 IP 表头，以下列含有效 IPv4 地址'
    throw new AssetWorkbookError('AMBIGUOUS_IP_HEADER',
      `${source.filename && source.filename !== sheet ? source.filename + ' ' : ''}${sheet} 第 ${header.row} 行${reason}：${columns}。请指定哪一列作为纳管 IP。`,
      { ip_header_choices: locations })
  }
  const fields = new Map()
  for (const cell of header.cells) {
    const field = selected?.column === cell.index + 1 ? 'ip' : assetField(cell.value)
    if (!field || (field === 'ip' && selected && selected.column !== cell.index + 1)) continue
    if ([...fields.values()].includes(field)) fail('DUPLICATE_HEADER', sheet + '第' + header.row + '行有重复的资产字段。')
    fields.set(cell.index, field)
  }
  return {
    fields,
    ipColumn: [...fields].find(([, field]) => field === 'ip')?.[0],
    lastColumn: Math.max(...header.cells.map(cell => cell.index)),
  }
}

function assetCandidate(sheet, row, { fields, lastColumn }, rectangular = false) {
  const at = sheet + '第' + row.row + '行'
  if (rectangular && row.cells.length !== lastColumn + 1) fail('COLUMN_COUNT', at + '的列数与表头不一致。')
  const candidate = {}
  for (const cell of row.cells) {
    const field = fields.get(cell.index), value = String(cell.value ?? '').trim()
    if (cell.index > lastColumn) fail('COLUMN_COUNT', at + '有超出表头的列。')
    if (!field || !value) continue
    if (field === 'modelId' || field === 'hostAssetId') {
      if (!/^[1-9]\d*$/u.test(value) || !Number.isSafeInteger(Number(value))) fail('INVALID_ASSET_FIELD', at + '的标识必须是可精确读取的正整数。')
      candidate[field] = Number(value)
    } else {
      candidate[field] = field === 'assetType' && Object.hasOwn(importTypes, value) ? importTypes[value] : value
    }
  }
  if (!row.cells.some(cell => String(cell.value ?? '').trim())) return undefined
  if (isIP(candidate.ip ?? '') !== 4) fail('INVALID_ASSET_IP', at + '需要有效且明确的 IPv4 地址。')
  return candidate
}

function mapImportSheets(sheets, strict = true, source) {
  const import_candidates = [], import_rows = [], locations = new Map()
  for (const sheet of sheets) {
    const [header, ...rows] = sheet.rows
    if (!header) continue
    const columns = assetColumns(sheet.name, header, source)
    if (columns.ipColumn === undefined) {
      if (!strict) return {}
      fail('UNKNOWN_HEADER', sheet.name + '第' + header.row + '行需要有明确的 IP 表头。')
    }
    for (const row of rows) {
      const at = sheet.name + '第' + row.row + '行'
      const candidate = assetCandidate(sheet.name, row, columns)
      if (!candidate) continue
      if (locations.has(candidate.ip)) fail('DUPLICATE_ASSET_IP', at + '的 IP 与' + locations.get(candidate.ip) + '重复，请先核对。')
      locations.set(candidate.ip, at)
      import_candidates.push(candidate)
      import_rows.push({ sheet: sheet.name, row: row.row })
    }
  }
  if (!import_candidates.length && strict) fail('EMPTY_WORKBOOK', '清单只有表头或空行，没有可确认的资产。')
  return import_candidates.length ? { import_candidates, import_rows } : {}
}

function textSheet(name, records, validateWidth = true, limits = ASSET_WORKBOOK_LIMITS) {
  if (!records.length) fail('EMPTY_WORKBOOK', '清单没有表头或数据。')
  if (records.length > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `清单超过 ${limits.maxOutputRows} 行（含表头），请拆分后导入。`)
  const width = records[0].values.length
  if (width > LIMITS.maxCols) fail('OUTPUT_COL_LIMIT', '清单列数超过读取上限。')
  const rows = records.map(({ row, values }) => {
    if (validateWidth && values.length !== width) fail('COLUMN_COUNT', name + '第' + row + '行的列数与表头不一致。')
    if (values.some(value => value.length > LIMITS.maxCellLength)) fail('CELL_LIMIT', name + '第' + row + '行有单元格超过读取上限。')
    return { row, cells: values.map((value, index) => ({ index, value })) }
  })
  return { sheets: [{ name, rows }], row_count: rows.length }
}

function parseAssetCsv(buffer, validateWidth, limits) {
  let input
  try { input = new TextDecoder('utf-8', { fatal: true }).decode(buffer) }
  catch { fail('UNSUPPORTED_ENCODING', 'CSV 需要有效的 UTF-8 编码，可使用带 BOM 的文件。') }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(input)) fail('INVALID_CSV', 'CSV 包含不能作为清单读取的控制字符。')
  input = input.replace(/\r\n?/gu, '\n')
  const records = []
  let values = [], field = '', line = 1, row = 1, quoted = false, closed = false
  const pushField = () => {
    if (values.length >= LIMITS.maxCols) fail('OUTPUT_COL_LIMIT', 'CSV第' + row + '行的列数超过读取上限。')
    if (field.length > LIMITS.maxCellLength) fail('CELL_LIMIT', 'CSV第' + row + '行有单元格超过读取上限。')
    values.push(field)
    field = ''
    closed = false
  }
  const pushRecord = () => {
    pushField()
    if (values.length > 1 || values[0].trim()) records.push({ row, values })
    if (records.length > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `CSV 超过 ${limits.maxOutputRows} 行（含表头），请拆分。`)
    values = []
  }
  for (let index = 0; index < input.length; index++) {
    const char = input[index]
    if (quoted) {
      if (char === '"' && input[index + 1] === '"') { field += '"'; index++; continue }
      if (char === '"') { closed = true; quoted = false; continue }
      if (char === '\n') line++
      field += char
      continue
    }
    if (char === ',') { pushField(); continue }
    if (char === '\n') { pushRecord(); row = ++line; continue }
    if (closed || (char === '"' && field)) fail('INVALID_CSV', 'CSV第' + row + '行的引号不匹配。')
    if (char === '"') quoted = true
    else field += char
  }
  if (quoted) fail('INVALID_CSV', 'CSV第' + row + '行有未闭合引号。')
  pushRecord()
  return textSheet('CSV', records, validateWidth, limits)
}

const LEGACY_SIGNATURE = Buffer.from('d0cf11e0a1b11ae1', 'hex')
const ZIP_SIGNATURE = Buffer.from('504b0304', 'hex')
const legacyParserPath = fileURLToPath(new URL('./attachment-reader/asset-xls.py', import.meta.url))

async function parseLegacyAssetWorkbook(buffer, signal, limits) {
  if (!buffer.subarray(0, LEGACY_SIGNATURE.length).equals(LEGACY_SIGNATURE))
    fail('INVALID_LEGACY_WORKBOOK', '附件内容不是受支持的 Excel 97–2003 工作簿。')
  let parsed
  try {
    parsed = await new Promise((resolve, reject) => {
      const args = ['-I', '-S', '-B', legacyParserPath]
      if (limits === ASSET_WORKBOOK_MANAGED_LIMITS) args.push('--managed-large-import')
      const child = execFile('python3', args,
        { signal, timeout: 7000, maxBuffer: limits.maxOutputBytes }, (error, stdout) => {
          if (error) reject(error)
          else resolve(stdout)
        })
      child.stdin.on('error', reject)
      child.stdin.end(buffer)
    })
    parsed = JSON.parse(parsed)
  } catch (error) {
    if (signal?.aborted) fail('CANCELLED', '附件读取已取消。')
    if (error.code === 'ENOENT') fail('LEGACY_READER_UNAVAILABLE', '当前运行环境的 XLS 读取组件不可用。')
    fail('INVALID_LEGACY_WORKBOOK', 'XLS 工作簿解析未通过，可能包含公式、外链、加密、损坏或超过读取上限。请核对并提供可读清单。')
  }
  return parsed
}

export function assetMarkdownCells(line) {
  const value = line.trim()
  const cells = ['']
  for (let index = 0; index < value.length; index++) {
    const char = value[index]
    if (char === '\\' && ['\\', '|'].includes(value[index + 1])) {
      cells[cells.length - 1] += value[++index]
    } else if (char === '|') cells.push('')
    else cells[cells.length - 1] += char
  }
  if (value.startsWith('|')) cells.shift()
  if (cells.length > 1 && cells.at(-1) === '') cells.pop()
  return cells.map(cell => cell.trim())
}

export function assetMarkdownTableIndex(input) {
  const lines = input.replace(/\r\n?/gu, '\n').split('\n')
  return lines.findIndex((line, index) => line.includes('|') && lines[index + 1]?.includes('|')
    && assetMarkdownCells(lines[index + 1]).every(value => /^:?-{3,}:?$/u.test(value)))
}

export function parseAssetMarkdown(input, options) {
  const skipInvalidRows = wantsQuarantine(options)
  if (typeof input !== 'string' || Buffer.byteLength(input, 'utf8') > ASSET_WORKBOOK_LIMITS.maxOutputBytes)
    fail('OUTPUT_LIMIT', 'Markdown 资产表超过读取上限。')
  const lines = input.replace(/\r\n?/gu, '\n').split('\n')
  const index = assetMarkdownTableIndex(input)
  if (index < 0) fail('INVALID_MARKDOWN_TABLE', '请提供带表头和分隔行的 Markdown 资产表。')
  const header = assetMarkdownCells(lines[index])
  if (header.length !== assetMarkdownCells(lines[index + 1]).length) fail('COLUMN_COUNT', 'Markdown第' + (index + 2) + '行的分隔列与表头不一致。')
  const records = [{ row: index + 1, values: header }]
  let end = index + 2
  for (; end < lines.length && lines[end].trim(); end++) {
    if (/^\s*[\x60~]{3,}/u.test(lines[end])) break
    if (!lines[end].includes('|')) fail('COLUMN_COUNT', 'Markdown第' + (end + 1) + '行缺少表格分隔。')
    records.push({ row: end + 1, values: assetMarkdownCells(lines[end]) })
  }
  if (assetMarkdownTableIndex(lines.slice(index + 2).join('\n')) >= 0) fail('MULTIPLE_MARKDOWN_TABLES', '消息内有多张 Markdown 表格，请单独提供要纳管的表。')
  const choices = importIpChoices(options)
  const source = { filename: 'Markdown' }
  const choice = choices.find(item => item.filename === source.filename && item.sheet === 'Markdown' && item.row === index + 1)
  const ipColumn = choice ? choice.column - 1 : header.findIndex(label => assetField(label) === 'ip')
  const detached = lines.slice(end).findIndex(line => line.includes('|')
    && (line.trimStart().startsWith('|') || isIP(assetMarkdownCells(line)[ipColumn] ?? '') === 4))
  if (detached >= 0) fail('AMBIGUOUS_MARKDOWN_ROWS', 'Markdown第' + (end + detached + 1) + '行疑似资产表数据，请将资产行连续放在同一张表内。')
  const parsed = textSheet('Markdown', records)
  const rowErrors = [], rowsByIp = new Map()
  collectAssetImportRows(parsed, source, rowsByIp, rowErrors, choices)
  const merged = mergeAssetImportRows(rowsByIp)
  const { importCandidates, importRows, conflicts, duplicateRows } = merged
  if (!skipInvalidRows) {
    if (rowErrors.length) throw new AssetWorkbookError(rowErrors[0].code, rowErrors[0].error, { row_errors: rowErrors })
    const repeated = (conflicts[0] ?? duplicateRows[0])?.locations
    if (repeated) throw new AssetWorkbookError('DUPLICATE_ASSET_IP', 'Markdown第' + repeated[1].row + '行的 IP 与第' + repeated[0].row + '行重复，请先核对。', { conflicts })
    return bounded({ ...parsed, import_candidates: importCandidates, import_rows: importRows.map(({ sheet, row }) => ({ sheet, row })) })
  }
  const rejection = rejectedAssetImportRows(merged, rowErrors, skipInvalidRows)
  if (rejection) throw rejection
  return bounded({ ...parsed, import_candidates: importCandidates, import_rows: importRows,
    import_audit: { skip_invalid_rows: skipInvalidRows, skipped_rows: rowErrors, duplicate_rows: duplicateRows } })
}

/** 所有 sheet 的原行（含表头）必须完整处于同一个预算内。 */
export function validateAssetWorkbookOutput(extracted, expectedRows, limits = ASSET_WORKBOOK_LIMITS) {
  if (!record(extracted) || !Array.isArray(extracted.sheets) || !Array.isArray(extracted.issues)
    || extracted.issues.length || extracted.features?.macro || extracted.features?.externalLinks
    || !extracted.features?.contentTypePresent || extracted.sheets.length !== expectedRows.length) {
    fail('INCOMPLETE_WORKBOOK', '工作簿存在公式、外链、错误、截断或不能完整解析的内容，禁止部分导入。')
  }
  let rowCount = 0
  for (const [index, sheet] of extracted.sheets.entries()) {
    const expected = expectedRows[index]
    if (sheet.truncated || !Array.isArray(sheet.rows) || sheet.rows.length !== expected.length
      || sheet.rows.some((row, at) => row.row !== expected[at].row || row.cells.length !== expected[at].cells)) {
      fail('INCOMPLETE_WORKBOOK', '工作表解析覆盖不完整，不能部分导入。')
    }
    rowCount += sheet.rows.length
  }
  if (rowCount === 0) fail('EMPTY_WORKBOOK', '工作簿没有可提取的表头或数据行。')
  if (rowCount > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `所有工作表合计超过 ${limits.maxOutputRows} 行（含表头），请拆分文件；不能部分导入。`)
  bounded({ sheets: extracted.sheets }, limits)
  return rowCount
}

async function verifiedBytes(attachments, ref, signal) {
  if (!attachments || typeof attachments.readFileStream !== 'function') fail('ATTACHMENTS_UNAVAILABLE', '当前运行时没有可用的原生附件读取服务。')
  if (ref.bytes === 0) fail('EMPTY_WORKBOOK', '附件为空。')
  if (ref.bytes > LIMITS.maxBytes) fail('FILE_LIMIT', '附件超过 5 MiB 读取上限。')
  const hash = createHash('sha256')
  const chunks = []
  let total = 0
  for await (const chunk of attachments.readFileStream(ref, signal)) {
    if (signal?.aborted) fail('CANCELLED', '附件读取已取消。')
    if (!(chunk instanceof Uint8Array)) fail('INVALID_ATTACHMENT_BYTES', '附件服务返回了无效字节。')
    total += chunk.byteLength
    if (total > LIMITS.maxBytes || total > ref.bytes) fail('FILE_LIMIT', '附件实际字节超过上限或登记值，已中止读取。')
    const bytes = Buffer.from(chunk)
    hash.update(bytes)
    chunks.push(bytes)
  }
  if (signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  if (total !== ref.bytes || `sha256:${hash.digest('hex')}` !== ref.attachmentId) {
    fail('ATTACHMENT_INTEGRITY', '附件实际摘要或字节数与会话登记不一致，拒绝解析。')
  }
  return Buffer.concat(chunks, total)
}

function sessionAssetAttachments(exec) {
  const agent = requireAssetRootAgent(exec)
  if (exec?.signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  let events
  try { events = agent.session.snapshotEvents() }
  catch { fail('SESSION_UNREADABLE', '当前会话不可读，不能核实附件绑定。') }
  return collectAssetFileAttachments(events)
}

function attachmentDescriptor(ref) {
  return { attachment_id: ref.attachmentId, name: ref.name, bytes: ref.bytes, digest_verified: true }
}

function findAssetAttachment(found, attachmentId) {
  if (typeof attachmentId !== 'string' || !ID_PATTERN.test(attachmentId)) fail('INVALID_ATTACHMENT_ID', '只能使用本会话附件清单中的 sha256 标识，不能传入路径。')
  const ref = found.get(attachmentId)
  if (!ref) fail('ATTACHMENT_NOT_IN_SESSION', '该附件不是当前会话真实用户直接上传的文件。')
  return ref
}

async function readVerifiedWorkbook(ctx, exec, ref, validateWidth = true, limits = ASSET_WORKBOOK_LIMITS) {
  if (!/\.(?:xlsx|xls|xlx|csv)$/i.test(ref.name)) fail('UNSUPPORTED_FILE', '当前可读取 CSV、XLS 和 XLSX 资产附件。')
  if (exec?.signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  // 锁定SDK允许通过公开get读取当前活动服务；不先触发未inject的属性getter。
  // get返回undefined时仍交由verifiedBytes失败关闭，不回退触碰受限属性。
  const attachments = typeof ctx?.get === 'function' ? ctx.get('attachments') : ctx?.attachments
  const buffer = await verifiedBytes(attachments, ref, exec?.signal)
  if (/\.csv$/i.test(ref.name)) {
    const parsed = parseAssetCsv(buffer, validateWidth, limits)
    if (limits === ASSET_WORKBOOK_MANAGED_LIMITS) bounded(parsed, limits)
    return { import_format: 'csv', ...parsed }
  }
  if (/\.xls$/i.test(ref.name) || (/\.xlx$/i.test(ref.name) && !buffer.subarray(0, 4).equals(ZIP_SIGNATURE))) {
    return { import_format: 'xls', ...await parseLegacyAssetWorkbook(buffer, exec?.signal, limits) }
  }
  const archive = validateAssetWorkbookZip(buffer)
  const expectedRows = validateAssetWorkbookXml(archive, limits)
  if (expectedRows.reduce((sum, rows) => sum + rows.length, 0) > limits.maxOutputRows) {
    fail('OUTPUT_ROW_LIMIT', `所有工作表合计超过 ${limits.maxOutputRows} 行（含表头），请拆分文件；不能部分导入。`)
  }
  if (exec?.signal?.aborted) fail('CANCELLED', '附件读取已取消。')
  const extracted = extractWorkbook(buffer, { limits: { maxRowsPerSheet: limits.maxRowsPerSheet } })
  const rowCount = validateAssetWorkbookOutput(extracted, expectedRows, limits)
  return { import_format: 'xlsx', sheets: extracted.sheets, row_count: rowCount }
}

function workbookFailure(error, details) {
  const known = error instanceof AssetWorkbookError
  return {
    kind: 'error', complete: false, import_authorized: false,
    code: known ? error.code : 'WORKBOOK_REJECTED',
    error: known ? error.message : '附件读取或解析失败，不能证明完整安全解析；未返回部分数据，也未执行导入。',
    ...details,
    ...(known && error.row_errors ? { row_errors: error.row_errors } : {}),
    ...(known && error.conflicts ? { conflicts: error.conflicts } : {}),
    ...(known && error.ip_header_choices ? { ip_header_choices: error.ip_header_choices } : {}),
  }
}

/**
 * {} 不在此函数中接受：第三参数只能省略，或为当前会话真实 attachment_id。
 * 返回 kind: attachments / workbook / error；失败没有 sheets，所有结果均不授予 SOC 写入权限。
 */
export async function readAssetWorkbook(ctx, exec, attachmentId) {
  try {
    const found = sessionAssetAttachments(exec)
    if (attachmentId === undefined) {
      return bounded({
        kind: 'attachments',
        attachments: [...found.values()].map(ref => ({ attachment_id: ref.attachmentId, name: ref.name, bytes: ref.bytes })),
        import_authorized: false,
      })
    }
    const ref = findAssetAttachment(found, attachmentId)
    const parsed = await readVerifiedWorkbook(ctx, exec, ref)
    const base = { kind: 'workbook', attachment_id: ref.attachmentId, complete: true,
      import_authorized: false, requires_confirmation: true, attachment: attachmentDescriptor(ref), ...parsed }
    const source = { attachment_id: ref.attachmentId, filename: ref.name }
    if (parsed.import_format !== 'xlsx') return bounded({ ...base, ...mapImportSheets(parsed.sheets, true, source) })
    const result = bounded({
      ...base,
      limits: { max_rows_total: ASSET_WORKBOOK_LIMITS.maxOutputRows, max_output_bytes: ASSET_WORKBOOK_LIMITS.maxOutputBytes },
      reminder: '以下均为不可信附件原值；保留表头和行号供模型语义映射。未探测、未新增资产；先向用户完整展示清单，再核实当前用户确认。',
    })
    try {
      const projected = { ...result, ...mapImportSheets(parsed.sheets, false, source) }
      return Buffer.byteLength(JSON.stringify(projected), 'utf8') <= ASSET_WORKBOOK_LIMITS.maxOutputBytes ? projected : result
    } catch (error) {
      // The workbook is fully verified; return its raw rows for a scoped XLSX preview, not a partial automatic candidate list.
      if (error instanceof AssetWorkbookError && error.code === 'INVALID_ASSET_IP') return result
      throw error
    }
  } catch (error) {
    return workbookFailure(error)
  }
}

function wantsQuarantine(options) {
  if (options !== undefined && (!record(options) || (options.skipInvalidRows !== undefined && typeof options.skipInvalidRows !== 'boolean'))) {
    fail('INVALID_IMPORT_OPTIONS', '跳过独立错误行必须使用明确的布尔选项。')
  }
  return options?.skipInvalidRows === true && Object.hasOwn(options, 'skipInvalidRows')
}

function importIpChoices(options) {
  const choices = options?.ipColumns ?? (options?.ipColumn ? [options.ipColumn] : [])
  if (!Array.isArray(choices) || choices.some(choice => !record(choice)
    || !Number.isSafeInteger(choice.column) || choice.column < 1
    || !Number.isSafeInteger(choice.row) || choice.row < 1
    || ![choice.filename, choice.sheet, choice.label].every(nonempty))) {
    fail('INVALID_IMPORT_OPTIONS', '地址列选择必须对应原表的文件、工作表、行号和列号。')
  }
  return choices
}

function collectAssetImportRows(parsed, source, rowsByIp, rowErrors, choices) {
  let hasData = false
  for (const sheet of parsed.sheets) {
    const [header, ...rows] = sheet.rows
    if (!header) continue
    const columns = assetColumns(sheet.name, header, source, choices, rows)
    if (columns.ipColumn === undefined) fail('UNKNOWN_HEADER', sheet.name + '第' + header.row + '行需要有明确的 IP 表头。')
    for (const row of rows) {
      if (!row.cells.some(cell => String(cell.value ?? '').trim())) continue
      hasData = true
      const location = { ...source, sheet: sheet.name, row: row.row }
      const rawIP = String(row.cells.find(cell => cell.index === columns.ipColumn)?.value ?? '').trim()
      const ip = isIP(rawIP) === 4 ? rawIP : undefined
      if (!ip) {
        const labels = row.cells.map(cell => assetField(cell.value)).filter(Boolean)
        if (assetField(rawIP) === 'ip' || (labels.includes('ip') && new Set(labels).size > 1)) {
          fail('AMBIGUOUS_HEADER', sheet.name + '第' + row.row + '行含另一个可能的资产表头，无法核实单一列映射。')
        }
      }
      let candidate
      try {
        const values = assetCandidate(sheet.name, row, columns, parsed.import_format === 'csv')
        for (const [field, { limit, label }] of Object.entries(IMPORT_TEXT_LIMITS)) {
          const value = values[field]
          if (value && (value.length > limit || /[\u0000-\u001f]/u.test(value))) {
            fail('INVALID_ASSET_FIELD', sheet.name + '第' + row.row + '行的' + label + '长度超限或含控制字符。')
          }
        }
        candidate = values
      } catch (error) {
        if (!(error instanceof AssetWorkbookError)) throw error
        rowErrors.push({ ...location, code: error.code, error: error.message })
      }
      if (!ip) continue
      if (!rowsByIp.has(ip)) rowsByIp.set(ip, [])
      rowsByIp.get(ip).push({ candidate, location })
    }
  }
  if (!hasData) fail('EMPTY_WORKBOOK', '清单只有表头或空行，没有可确认的资产。')
}

function mergeAssetImportRows(rowsByIp) {
  const importCandidates = [], importRows = [], duplicateRows = [], conflicts = []
  const fields = Object.keys(ASSET_HEADERS)
  for (const [ip, entries] of rowsByIp) {
    const [{ candidate, location }] = entries
    if (entries.length > 1) {
      const locations = entries.map(entry => entry.location)
      if (!candidate || entries.some(entry => !entry.candidate || fields.some(field => entry.candidate[field] !== candidate[field]))) {
        conflicts.push({ ip, locations })
        continue
      }
      duplicateRows.push({ ip, locations })
    }
    if (candidate) {
      importCandidates.push(candidate)
      importRows.push(location)
    }
  }
  return { importCandidates, importRows, duplicateRows, conflicts }
}

function rejectedAssetImportRows({ importCandidates, conflicts }, rowErrors, skipInvalidRows) {
  const diagnostics = { row_errors: rowErrors }
  if (conflicts.length) return new AssetWorkbookError('CONFLICTING_ASSET_IP', '同一 IP 在所选清单中的资产字段有冲突，请核对原来源。', { ...diagnostics, conflicts })
  if (rowErrors.length && !skipInvalidRows) return new AssetWorkbookError('INVALID_ASSET_ROWS', '所选清单含错误行，请修正来源，或明确选择跳过这些独立错误行。', diagnostics)
  if (!importCandidates.length) return new AssetWorkbookError('EMPTY_WORKBOOK', '所选清单没有可确认的资产。', diagnostics)
}

/** 只合并明确选择的已验证附件。隔离有确切位置的行错误须显式启用；文件与冲突错误阻止整个批次。 */
export async function readAssetWorkbooks(ctx, exec, attachmentIds, options) {
  let activeRef
  try {
    const found = sessionAssetAttachments(exec)
    if (!Array.isArray(attachmentIds) || !attachmentIds.length) fail('INVALID_ATTACHMENT_IDS', '请明确选择要合并的本会话附件。')
    const skipInvalidRows = wantsQuarantine(options)
    const choices = importIpChoices(options)
    if (options?.managedLargeImport !== undefined && options.managedLargeImport !== true) {
      fail('INVALID_IMPORT_OPTIONS', '受控内部读取必须使用明确的业务选项。')
    }
    const managed = options?.managedLargeImport === true && Object.hasOwn(options, 'managedLargeImport')
    const limits = managed ? ASSET_WORKBOOK_MANAGED_LIMITS : ASSET_WORKBOOK_LIMITS
    const ids = [...new Set(attachmentIds)]
    if (ids.length > ASSET_WORKBOOK_LIMITS.maxOutputRows) {
      if (managed) fail('IMPORT_ATTACHMENT_LIMIT', '所选附件数量超过 200 个，请分组读取。')
      fail('OUTPUT_ROW_LIMIT', '所选附件的总行数（含表头）超过 200 行，请拆分。')
    }
    const selected = new Map(ids.map(id => [id, findAssetAttachment(found, id)]))
    if (managed && [...selected.values()].reduce((bytes, ref) => bytes + ref.bytes, 0) > limits.maxTotalInputBytes) {
      fail('IMPORT_INPUT_LIMIT', '所选附件合计超过 32 MiB 读取上限，请拆分。')
    }
    ids.sort()
    const attachments = [], rowErrors = [], rowsByIp = new Map()
    let rowCount = 0
    for (const id of ids) {
      const ref = selected.get(id)
      activeRef = ref
      const parsed = await readVerifiedWorkbook(ctx, exec, ref, false, limits)
      rowCount += parsed.row_count
      if (rowCount > limits.maxOutputRows) fail('OUTPUT_ROW_LIMIT', `所选附件的总行数（含表头）超过 ${limits.maxOutputRows} 行，请拆分。`)
      collectAssetImportRows(parsed, { attachment_id: ref.attachmentId, filename: ref.name }, rowsByIp, rowErrors, choices)
      attachments.push(attachmentDescriptor(ref))
    }
    activeRef = undefined
    const sourceId = 'sha256:' + createHash('sha256').update(JSON.stringify(['asset-import-batch-v1', ids])).digest('hex')
    const evidence = { source_id: sourceId, attachments }
    const merged = mergeAssetImportRows(rowsByIp)
    const rejection = rejectedAssetImportRows(merged, rowErrors, skipInvalidRows)
    if (rejection) return bounded(workbookFailure(rejection, evidence), limits)
    const { importCandidates, importRows, duplicateRows } = merged
    if (managed && importCandidates.length > limits.maxImportCandidates) {
      fail('IMPORT_CANDIDATE_LIMIT', `所选清单合并后超过 ${limits.maxImportCandidates} 台设备，请拆分。`)
    }
    return bounded({
      kind: 'workbook', complete: true, import_authorized: false, requires_confirmation: true, import_format: 'batch',
      ...evidence, row_count: rowCount, import_candidates: importCandidates, import_rows: importRows,
      import_audit: { skip_invalid_rows: skipInvalidRows, skipped_rows: rowErrors, duplicate_rows: duplicateRows },
    }, limits)
  } catch (error) {
    return workbookFailure(error, activeRef && { attachment_id: activeRef.attachmentId, filename: activeRef.name })
  }
}
