import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import * as workbook from '../dsh-home/profiles/web/harness-bundle/plugins/asset-workbook.mjs'

function source(name, bytes) {
  const result = sources([[name, bytes]])
  return { ...result, attachmentId: result.attachmentIds[0] }
}

function sources(files) {
  const data = new Map()
  const id = 'session-import'
  const content = files.map(([name, bytes]) => {
    const attachmentId = 'sha256:' + createHash('sha256').update(bytes).digest('hex')
    data.set(attachmentId, bytes)
    return { type: 'file', attachment: { attachmentId, name, bytes: bytes.length } }
  })
  const user = { id: 'original-message', source: { kind: 'user' }, content }
  const events = [{ type: 'user/message', data: user }]
  const exec = { agent: { id, session: { id, header: { id, version: 4, createdAt: 0, isSeeded: false },
    snapshotEvents: () => events } } }
  const ctx = { attachments: { async *readFileStream(ref) { yield data.get(ref.attachmentId) } } }
  return { ctx, exec, attachmentIds: [...data.keys()], user, data }
}

function managedAssetRows(count) {
  return Array.from({ length: count }, (_, index) => [
    `192.0.${Math.floor(index / 256)}.${index % 256}`, `设备${index + 1}`,
  ])
}

function assetXlsx(sheets, relationshipConflict = false) {
  return execFileSync('python3', ['-I', '-S', '-B', '-c', `
import io, json, sys, zipfile
from xml.sax.saxutils import escape
sheets, relationship_conflict = json.load(sys.stdin)
out = io.BytesIO()
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as archive:
    archive.writestr('[Content_Types].xml', '<Types/>')
    tabs = ''.join(f'<sheet name="{name}" r:id="rId{index}"/>' for index, (name, _) in enumerate(sheets))
    archive.writestr('xl/workbook.xml', f'<workbook><sheets>{tabs}</sheets></workbook>')
    rels = ''.join(f'<Relationship Id="rId{index}" Target="worksheets/sheet{index}.xml"/>' for index in range(len(sheets)))
    if relationship_conflict:
        rels += '<Relationship Id="rId0" Target="worksheets/sheet1.xml"/>'
    archive.writestr('xl/_rels/workbook.xml.rels', f'<Relationships>{rels}</Relationships>')
    for index, (_, values) in enumerate(sheets):
        rows = []
        for row_no, row in enumerate(values, 1):
            cells = ''.join(f'<c r="{letter}{row_no}" t="inlineStr"><is><t>{escape(value)}</t></is></c>' for letter, value in zip('AB', row))
            rows.append(f'<row r="{row_no}">{cells}</row>')
        archive.writestr(f'xl/worksheets/sheet{index}.xml', '<worksheet><sheetData>' + ''.join(rows) + '</sheetData></worksheet>')
sys.stdout.buffer.write(out.getvalue())
`], { input: JSON.stringify([sheets, relationshipConflict]) })
}

test('工作表关系有冲突时拒绝生成纳管候选', async () => {
  const fixture = source('资产清单.xlsx', assetXlsx([
    ['一号表', [['IP', '名称'], ['192.0.2.1', '原记录']]],
    ['二号表', [['IP', '名称'], ['192.0.2.2', '另一条记录']]],
  ], true))
  const result = await workbook.readAssetWorkbook(fixture.ctx, fixture.exec, fixture.attachmentId)
  assert.equal(result.kind, 'error')
  assert.equal(result.code, 'INVALID_WORKBOOK')
  assert.match(result.error, /工作簿关系含重复/u)
  assert.equal(result.sheets, undefined)
})

function assetXlsWithNumericModel(template, value) {
  const bytes = Buffer.from(template)
  const header = bytes.indexOf(Buffer.from('设备类型', 'utf16le'))
  assert.ok(header >= 0)
  Buffer.from('型号ID', 'utf16le').copy(bytes, header)

  // Replace the fixture's C2 LABELSST with a NUMBER. Use the following
  // drawing record's space so the compound stream's size and offsets stay fixed.
  const labelSst = Buffer.from('fd000a0001000200150005000000', 'hex')
  const cell = bytes.indexOf(labelSst)
  assert.ok(cell >= 0)
  assert.equal(bytes.readUInt16LE(cell + labelSst.length), 0x00ec)
  const numeric = Buffer.alloc(18)
  numeric.writeUInt16LE(0x0203)
  numeric.writeUInt16LE(14, 2)
  labelSst.copy(numeric, 4, 4, 10)
  numeric.writeDoubleLE(value, 10)
  replaceXlsRecords(bytes, cell, labelSst.length, numeric)
  return bytes
}

function replaceXlsRecords(bytes, offset, prefixSize, replacement) {
  const drawing = offset + prefixSize
  assert.ok([0x00eb, 0x00ec].includes(bytes.readUInt16LE(drawing)))
  const end = drawing + 4 + bytes.readUInt16LE(drawing + 2)
  replacement.copy(bytes, offset)
  const padding = offset + replacement.length
  bytes.writeUInt16LE(0x00d7, padding) // DBCELL, ignored by the value reader
  bytes.writeUInt16LE(end - padding - 4, padding + 2)
  bytes.fill(0, padding + 4, end)
}

test('CSV uses literal field values, maps a real header, and preserves source rows', async () => {
  const { ctx, exec, attachmentId } = source('设备.csv', Buffer.from('\uFEFFIP,名称,设备类型,备注\r\n192.0.2.1,"机房, 汇聚",交换机,"第一行\n第二行"\r\n'))
  const result = await workbook.readAssetWorkbook(ctx, exec, attachmentId)
  assert.equal(result.kind, 'workbook', JSON.stringify(result))
  assert.deepEqual(result.import_candidates, [{ ip: '192.0.2.1', hostname: '机房, 汇聚', assetType: 'switch' }])
  assert.equal(result.import_rows[0].row, 2)
  assert.equal(result.import_authorized, false)
})

test('资产表可用管理地址、乱序及额外字段，双地址请明确选择', async () => {
  const csv = Buffer.from('负责人,设备名,管理地址,类别,备注\n值班组,汇聚,192.0.2.1,主机,原值')
  const { ctx, exec, attachmentId } = source('设备.csv', csv)
  const workbookResult = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId])
  assert.equal(workbookResult.kind, 'workbook', JSON.stringify(workbookResult))
  assert.deepEqual(workbookResult.import_candidates, [{ ip: '192.0.2.1', hostname: '汇聚', assetType: 'host' }])
  const table = '| 业务 IP | 管理地址 | 设备名称 | 备注 |\n| --- | --- | --- | --- |\n| 192.0.2.11 | 192.0.2.22 | 交换机 | 不写入 |'
  assert.throws(() => workbook.parseAssetMarkdown(table), error => {
    assert.equal(error.code, 'AMBIGUOUS_IP_HEADER')
    assert.deepEqual(error.ip_header_choices.map(option => [option.label, option.column]), [['业务 IP', 1], ['管理地址', 2]])
    return true
  })
  assert.deepEqual(workbook.parseAssetMarkdown(table, {
    ipColumn: { filename: 'Markdown', sheet: 'Markdown', row: 1, column: 2, label: '管理地址' },
  }).import_candidates, [{ ip: '192.0.2.22', hostname: '交换机' }])
  const localTable = table.replace('业务 IP | 管理地址', '资产自编号 | 机房地址单')
    .replace('192.0.2.11', 'A-24')
  assert.throws(() => workbook.parseAssetMarkdown(localTable), error => {
    assert.deepEqual(error.ip_header_choices.map(option => option.label), ['机房地址单'])
    return true
  })
  assert.equal(workbook.parseAssetMarkdown(localTable, {
    ipColumn: { filename: 'Markdown', sheet: 'Markdown', row: 1, column: 2, label: '机房地址单' },
  }).import_candidates[0].ip, '192.0.2.22')
})

test('CSV refuses shifted columns and keeps the exact bad source row', async () => {
  const { ctx, exec, attachmentId } = source('设备.csv', Buffer.from('IP,名称\n192.0.2.1,交换,错列'))
  const result = await workbook.readAssetWorkbook(ctx, exec, attachmentId)
  assert.equal(result.code, 'COLUMN_COUNT')
  assert.match(result.error, /第2行/)
  assert.equal(result.import_candidates, undefined)
})

test('Markdown preserves escaped pipes and rejects extra or missing cells', () => {
  const valid = '| IP | 名称 | 设备类型 |\n| --- | --- | --- |\n| 192.0.2.1 | 核心\\|机房 | 交换机 |'
  const result = workbook.parseAssetMarkdown(valid)
  assert.deepEqual(result.import_candidates, [{ ip: '192.0.2.1', hostname: '核心|机房', assetType: 'switch' }])
  assert.throws(() => workbook.parseAssetMarkdown(valid + '\n| 192.0.2.2 | 缺列 |'), /第4行/)
  assert.throws(() => workbook.parseAssetMarkdown(valid + '\n| 192.0.2.2 | 名称 | 路由器 | 多余 |'), /第4行/)
})

test('Markdown quarantines a semantic row only by explicit opt-in and rejects a shifted table', () => {
  const input = '待纳管清单\n\n| IP | 名称 | 型号ID |\n| --- | --- | --- |\n| 地址错误 | 未知 | 3 |\n| 192.0.2.5 | 正常 | 7 |'
  assert.throws(() => workbook.parseAssetMarkdown(input), error => {
    assert.deepEqual(error.row_errors.map(({ filename, sheet, row, code }) => ({ filename, sheet, row, code })), [
      { filename: 'Markdown', sheet: 'Markdown', row: 5, code: 'INVALID_ASSET_IP' },
    ])
    return true
  })
  const result = workbook.parseAssetMarkdown(input, { skipInvalidRows: true })
  assert.deepEqual(result.import_candidates, [{ ip: '192.0.2.5', hostname: '正常', modelId: 7 }])
  assert.deepEqual(result.import_rows, [{ filename: 'Markdown', sheet: 'Markdown', row: 6 }])
  assert.equal(result.import_audit.skipped_rows[0].row, 5)
  assert.throws(() => workbook.parseAssetMarkdown(input + '\n| 192.0.2.6 | 错位 |', { skipInvalidRows: true }), { code: 'COLUMN_COUNT' })
})

test('Markdown rejects detached table rows and permits ordinary prose after a closing fence', () => {
  const table = '| IP | 名称 |\n| --- | --- |\n| 192.0.2.1 | 已定位 |'
  for (const tail of ['\n\n| 192.0.2.2 | 被漏掉 |', '\n```\n192.0.2.2 | 被漏掉']) {
    for (const skipInvalidRows of [false, true]) {
      assert.throws(() => workbook.parseAssetMarkdown(table + tail, { skipInvalidRows }), error =>
        error.code === 'AMBIGUOUS_MARKDOWN_ROWS' && /第5行/u.test(error.message))
    }
  }
  const valid = '```markdown\n' + table + '\n```\n\n备注 A | B'
  assert.deepEqual(workbook.parseAssetMarkdown(valid).import_candidates, [{ ip: '192.0.2.1', hostname: '已定位' }])
})

test('real BIFF8 XLS and its verified XLX alias produce the same source-bound candidates', async () => {
  const bytes = await readFile(new URL('./fixtures/assets/import-biff8.xls', import.meta.url))
  for (const extension of ['xls', 'xlx']) {
    const { ctx, exec, attachmentId } = source('设备.' + extension, bytes)
    const result = await workbook.readAssetWorkbook(ctx, exec, attachmentId)
    assert.equal(result.kind, 'workbook', JSON.stringify(result))
    assert.equal(result.import_format, 'xls')
    assert.deepEqual(result.import_candidates, [{ ip: '192.0.2.1', hostname: '机房汇聚', assetType: 'switch' }])
    assert.equal(result.import_rows[0].row, 2)
  }
  const fake = source('设备.xlx', Buffer.from('IP,名称\n192.0.2.1,假扩展名'))
  assert.equal((await workbook.readAssetWorkbook(fake.ctx, fake.exec, fake.attachmentId)).code, 'INVALID_LEGACY_WORKBOOK')
})

test('BIFF8 model IDs preserve exact safe integers and cannot round fractions to valid IDs', async () => {
  const template = await readFile(new URL('./fixtures/assets/import-biff8.xls', import.meta.url))
  const fractional = source('型号.xls', assetXlsWithNumericModel(template, 123456789012345.25))
  const rejected = await workbook.readAssetWorkbooks(fractional.ctx, fractional.exec, [fractional.attachmentId])
  assert.equal(rejected.code, 'INVALID_ASSET_ROWS')
  assert.equal(rejected.row_errors[0].code, 'INVALID_ASSET_FIELD')
  assert.equal(rejected.import_candidates, undefined)

  const integral = source('型号.xls', assetXlsWithNumericModel(template, 4503599627370495))
  const accepted = await workbook.readAssetWorkbooks(integral.ctx, integral.exec, [integral.attachmentId])
  assert.equal(accepted.kind, 'workbook', accepted.error)
  assert.equal(accepted.import_candidates[0].modelId, 4503599627370495)
})

test('BIFF8 rejects two worksheet descriptors for the same source stream', async () => {
  const bytes = await readFile(new URL('./fixtures/assets/import-biff8.xls', import.meta.url))
  const reusedSheet = Buffer.from('85000e00ee04000000000600636c6f6e6564', 'hex')
  replaceXlsRecords(bytes, 3106, 0, reusedSheet)
  const { ctx, exec, attachmentId } = source('相同工作表流.xls', bytes)
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { skipInvalidRows: true })
  assert.equal(result.code, 'INVALID_LEGACY_WORKBOOK')
  assert.equal(result.import_candidates, undefined)
})

test('BIFF8 rejects duplicate values at the same row and cell without substituting the last value', async () => {
  const bytes = await readFile(new URL('./fixtures/assets/import-biff8.xls', import.meta.url))
  const conflictingLabel = Buffer.from('fd000a0001000200150004000000', 'hex')
  replaceXlsRecords(bytes, 3773, 0, conflictingLabel)
  const { ctx, exec, attachmentId } = source('重复单元格.xls', bytes)
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { skipInvalidRows: true })
  assert.equal(result.code, 'INVALID_LEGACY_WORKBOOK')
  assert.equal(result.import_candidates, undefined)
})

test('the four supported input formats produce an equivalent initial clear-text candidate', async () => {
  const samples = [
    ['设备.csv', Buffer.from('IP,名称,设备类型\n192.0.2.1,机房汇聚,交换机\n')],
    ['设备.xls', await readFile(new URL('./fixtures/assets/import-biff8.xls', import.meta.url))],
    ['设备.xlsx', await readFile(new URL('./fixtures/assets/import-xlsx.xlsx', import.meta.url))],
  ]
  const expected = [{ ip: '192.0.2.1', hostname: '机房汇聚', assetType: 'switch' }]
  for (const [name, bytes] of samples) {
    const { ctx, exec, attachmentId } = source(name, bytes)
    const result = await workbook.readAssetWorkbook(ctx, exec, attachmentId)
    assert.deepEqual(result.import_candidates, expected, JSON.stringify(result))
  }
  assert.deepEqual(workbook.parseAssetMarkdown('| IP | 名称 | 设备类型 |\n| --- | --- | --- |\n| 192.0.2.1 | 机房汇聚 | 交换机 |').import_candidates, expected)
})

test('imports alternate terminal name and reordered address columns in XLSX', async () => {
  const bytes = assetXlsx([['台账', [['终端名称', '设备IP'], ['运维工作站', '192.0.2.11']]]])
  const { ctx, exec, attachmentId } = source('台账.xlsx', bytes)
  const result = await workbook.readAssetWorkbook(ctx, exec, attachmentId)
  assert.deepEqual(result.import_candidates, [{ ip: '192.0.2.11', hostname: '运维工作站' }])
})

test('merges verified sources deterministically and records both locations of identical assets', async () => {
  const xlsx = await readFile(new URL('./fixtures/assets/import-xlsx.xlsx', import.meta.url))
  const { ctx, exec, attachmentIds } = sources([
    ['设备.xlsx', xlsx],
    ['补录.csv', Buffer.from('IP,名称,设备类型\n\n192.0.2.1,机房汇聚,交换机\n192.0.2.9,备用设备,路由器\n')],
  ])
  const result = await workbook.readAssetWorkbooks(ctx, exec, attachmentIds)
  assert.equal(result.kind, 'workbook')
  assert.equal(result.import_authorized, false)
  assert.equal(result.requires_confirmation, true)
  assert.deepEqual(result.attachments.map(ref => ref.attachment_id), [...attachmentIds].sort())
  assert.ok(result.attachments.every(ref => ref.digest_verified))
  assert.match(result.source_id, /^sha256:[a-f0-9]{64}$/u)
  assert.deepEqual(result, await workbook.readAssetWorkbooks(ctx, exec, [attachmentIds[1], attachmentIds[0], attachmentIds[0]]))
  assert.deepEqual(result.import_candidates, [
    { ip: '192.0.2.1', hostname: '机房汇聚', assetType: 'switch' },
    { ip: '192.0.2.9', hostname: '备用设备', assetType: 'router' },
  ])
  const [xlsxLocation, csvLocation] = [
    { attachment_id: attachmentIds[0], filename: '设备.xlsx', sheet: 'assets', row: 2 },
    { attachment_id: attachmentIds[1], filename: '补录.csv', sheet: 'CSV', row: 3 },
  ].sort((left, right) => left.attachment_id.localeCompare(right.attachment_id))
  assert.deepEqual(result.import_rows, [xlsxLocation, { attachment_id: attachmentIds[1], filename: '补录.csv', sheet: 'CSV', row: 4 }])
  assert.deepEqual(result.import_audit.duplicate_rows, [{ ip: '192.0.2.1', locations: [xlsxLocation, csvLocation] }])
})

test('conflicting rows for one IP report every location and block the whole batch even with opt-in', async () => {
  const { ctx, exec, attachmentIds } = sources([
    ['设备.csv', Buffer.from('IP,名称\n192.0.2.1,主交换\n192.0.2.2,备用\n')],
    ['补录.csv', Buffer.from('IP,名称\n192.0.2.1,不同名称\n192.0.2.1,不同名称\n')],
  ])
  const result = await workbook.readAssetWorkbooks(ctx, exec, attachmentIds, { skipInvalidRows: true })
  assert.equal(result.kind, 'error')
  assert.equal(result.code, 'CONFLICTING_ASSET_IP')
  assert.equal(result.import_candidates, undefined)
  assert.equal(result.import_authorized, false)
  assert.equal(result.complete, false)
  assert.deepEqual(result.conflicts, [{ ip: '192.0.2.1', locations: [
    { attachment_id: attachmentIds[0], filename: '设备.csv', sheet: 'CSV', row: 2 },
    { attachment_id: attachmentIds[1], filename: '补录.csv', sheet: 'CSV', row: 2 },
    { attachment_id: attachmentIds[1], filename: '补录.csv', sheet: 'CSV', row: 3 },
  ].sort((left, right) => left.attachment_id.localeCompare(right.attachment_id) || left.row - right.row) }])
})

test('withholds an otherwise valid batch until the caller explicitly allows isolated row errors', async () => {
  const { ctx, exec, attachmentId } = source('设备.csv', Buffer.from(
    'IP,名称,型号ID,备注\r\n192.0.2.3,交换机,1,"第一行\n第二行"\r\n错误地址,交换机,2,\r\n192.0.2.5,错位\r\n192.0.2.6,不精确,9007199254740992,\r\n192.0.2.7,备用,2,\r\n'))
  const before = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId])
  assert.equal(before.kind, 'error')
  assert.equal(before.import_candidates, undefined)
  assert.deepEqual(before.row_errors.map(({ filename, sheet, row, code }) => ({ filename, sheet, row, code })), [
    { filename: '设备.csv', sheet: 'CSV', row: 4, code: 'INVALID_ASSET_IP' },
    { filename: '设备.csv', sheet: 'CSV', row: 5, code: 'COLUMN_COUNT' },
    { filename: '设备.csv', sheet: 'CSV', row: 6, code: 'INVALID_ASSET_FIELD' },
  ])
  const after = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { skipInvalidRows: true })
  assert.equal(after.kind, 'workbook')
  assert.equal(after.source_id, before.source_id)
  assert.equal(after.import_audit.skip_invalid_rows, true)
  assert.deepEqual(after.import_audit.skipped_rows, before.row_errors)
  assert.deepEqual(after.import_candidates, [
    { ip: '192.0.2.3', hostname: '交换机', modelId: 1 },
    { ip: '192.0.2.7', hostname: '备用', modelId: 2 },
  ])
  assert.deepEqual(after.import_rows.map(({ row }) => row), [2, 7])
})

test('quarantines source values that the asset preview would reject', async () => {
  const { ctx, exec, attachmentId } = source('设备.csv', Buffer.from(
    'IP,名称,部署形态\n192.0.2.1,"不能\n写入",物理设备\n192.0.2.2,备用,' + '长'.repeat(65) + '\n192.0.2.3,汇聚,自定义形态\n'))
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { skipInvalidRows: true })
  assert.equal(result.kind, 'workbook')
  assert.deepEqual(result.import_candidates, [{ ip: '192.0.2.3', hostname: '汇聚', deployForm: '自定义形态' }])
  assert.deepEqual(result.import_audit.skipped_rows.map(({ row, code }) => ({ row, code })), [
    { row: 2, code: 'INVALID_ASSET_FIELD' }, { row: 4, code: 'INVALID_ASSET_FIELD' },
  ])
})

test('an invalid row sharing a verified IP with another row cannot be isolated', async () => {
  const { ctx, exec, attachmentId } = source('设备.csv', Buffer.from(
    'IP,名称,型号ID\n192.0.2.1,汇聚,7\n192.0.2.1,汇聚,无法读取\n192.0.2.3,备用,8\n'))
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { skipInvalidRows: true })
  assert.equal(result.code, 'CONFLICTING_ASSET_IP')
  assert.deepEqual(result.conflicts[0].locations.map(({ row }) => row), [2, 3])
  assert.equal(result.import_candidates, undefined)
})

test('an unverified or structurally ambiguous selected source blocks all candidates despite row opt-in', async () => {
  for (const [contents, code] of [
    ['IP,名称\n192.0.2.1,"未闭合', 'INVALID_CSV'],
    ['IP,IP地址\n192.0.2.1,192.0.2.2', 'AMBIGUOUS_IP_HEADER'],
    ['名称\n交换机', 'UNKNOWN_HEADER'],
    ['IP,名称\n', 'EMPTY_WORKBOOK'],
    ['IP,名称\n192.0.2.1, 交换机\n名称,IP\n路由器,192.0.2.2', 'AMBIGUOUS_HEADER'],
  ]) {
    const { ctx, exec, attachmentIds } = sources([
      ['可读.csv', Buffer.from('IP,名称\n192.0.2.4,路由器\n')],
      ['待核对.csv', Buffer.from(contents)],
    ])
    const result = await workbook.readAssetWorkbooks(ctx, exec, attachmentIds, { skipInvalidRows: true })
    assert.equal(result.code, code)
    assert.equal(result.filename, '待核对.csv')
    assert.equal(result.import_candidates, undefined)
  }
  const { ctx, exec, attachmentIds, data, user } = sources([
    ['可读.csv', Buffer.from('IP,名称\n192.0.2.4,路由器\n')],
    ['登记.csv', Buffer.from('IP,名称\n192.0.2.2,交换机\n')],
  ])
  data.set(attachmentIds[1], Buffer.from('IP,名称\n192.0.2.3,交换机\n'))
  const altered = await workbook.readAssetWorkbooks(ctx, exec, attachmentIds, { skipInvalidRows: true })
  assert.equal(altered.code, 'ATTACHMENT_INTEGRITY')
  assert.equal(altered.import_candidates, undefined)
  user.content.pop()
  const missing = await workbook.readAssetWorkbooks(ctx, exec, attachmentIds, { skipInvalidRows: true })
  assert.equal(missing.code, 'ATTACHMENT_NOT_IN_SESSION')
  assert.equal(missing.import_candidates, undefined)
})

test('managed CSV admission reaches 4096 effective candidates without widening default admission', async () => {
  const rows = [['IP', '名称'], ...managedAssetRows(4096), ['192.0.0.0', '设备1']]
  const { ctx, exec, attachmentId } = source('大清单.csv', Buffer.from(rows.map(row => row.join(',')).join('\n')))
  assert.equal((await workbook.readAssetWorkbook(ctx, exec, attachmentId)).code, 'OUTPUT_ROW_LIMIT')
  assert.equal((await workbook.readAssetWorkbooks(ctx, exec, [attachmentId])).code, 'OUTPUT_ROW_LIMIT')
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { managedLargeImport: true })
  assert.equal(result.kind, 'workbook', result.error)
  assert.equal(result.row_count, 4098)
  assert.equal(result.import_candidates.length, 4096)
  assert.deepEqual(result.import_candidates.at(-1), { ip: '192.0.15.255', hostname: '设备4096' })
  assert.equal(result.import_rows.at(-1).row, 4097)
  assert.deepEqual(result.import_audit.duplicate_rows[0].locations.map(({ row }) => row), [2, 4098])
  assert.equal(result.import_authorized, false)
  const over = source('超限.csv', Buffer.from([...rows, ['192.0.16.0', '额外']].map(row => row.join(',')).join('\n')))
  const rejected = await workbook.readAssetWorkbooks(over.ctx, over.exec, [over.attachmentId], { managedLargeImport: true })
  assert.equal(rejected.code, 'IMPORT_CANDIDATE_LIMIT')
  assert.equal(rejected.import_candidates, undefined)
})

test('managed XLSX deduplicates between a large sheet and a later sheet before returning candidates', async () => {
  const rows = [['IP', '名称'], ...managedAssetRows(4095)]
  const bytes = assetXlsx([['设备', rows], ['补录', [rows[0], rows[1], ['198.51.100.8', '另一个']]]])
  const { ctx, exec, attachmentId } = source('设备.xlsx', bytes)
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { managedLargeImport: true })
  assert.equal(result.kind, 'workbook', result.error)
  assert.equal(result.import_candidates.length, 4096)
  assert.deepEqual(result.import_audit.duplicate_rows, [{ ip: '192.0.0.0', locations: [
    { attachment_id: attachmentId, filename: '设备.xlsx', sheet: '设备', row: 2 },
    { attachment_id: attachmentId, filename: '设备.xlsx', sheet: '补录', row: 2 },
  ] }])
  assert.equal(result.import_rows[4094].row, 4096)
  assert.deepEqual(result.import_candidates.at(-1), { ip: '198.51.100.8', hostname: '另一个' })
})

test('a conflicting late row or unreadable late record withholds the entire oversized CSV', async () => {
  const csv = [['IP', '名称'], ...managedAssetRows(220)].map(row => row.join(',')).join('\n')
  for (const [last, code] of [['192.0.0.0,冲突', 'CONFLICTING_ASSET_IP'], ['198.51.100.8,"不闭合', 'INVALID_CSV']]) {
    const { ctx, exec, attachmentId } = source('设备.csv', Buffer.from(csv + '\n' + last))
    const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { managedLargeImport: true, skipInvalidRows: true })
    assert.equal(result.code, code)
    assert.equal(result.import_candidates, undefined)
    if (code === 'CONFLICTING_ASSET_IP') assert.deepEqual(result.conflicts[0].locations.map(({ row }) => row), [2, 222])
  }
})

test('managed admission rejects a source beyond the raw-row budget even when rows are identical', async () => {
  const { ctx, exec, attachmentId } = source('重复.csv', Buffer.from('IP,名称\n' + '192.0.2.1,汇聚\n'.repeat(8192)))
  const result = await workbook.readAssetWorkbooks(ctx, exec, [attachmentId], { managedLargeImport: true })
  assert.equal(result.code, 'OUTPUT_ROW_LIMIT')
  assert.equal(result.complete, false)
  assert.equal(result.import_candidates, undefined)
})
