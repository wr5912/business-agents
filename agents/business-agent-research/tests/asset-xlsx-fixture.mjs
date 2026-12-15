import {Buffer} from 'node:buffer'
import {crc32} from 'node:zlib'

// Inert OOXML fixture: no targets other than RFC 5737 documentation addresses.
export function assetWorkbookBytes({formula = false, layout} = {}) {
  const main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
  const document = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
  const types = 'application/vnd.openxmlformats-officedocument.spreadsheetml'
  const rels = body => `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${body}</Relationships>`
  const relationship = (i, type, target) => `<Relationship Id="rId${i}" Type="${document}/${type}" Target="${target}"/>`
  const sheet = (ip, name, type, withFormula, override) => `<worksheet xmlns="${main}"><sheetData>${(override ?? [
    ['设备地址', '设备名称', '设备类型'], [ip, name, type],
  ]).map((cells, row) => `<row r="${row + 1}">${cells.map((value, col) => {
    const ref = `${'ABCD'[col]}${row + 1}`
    return withFormula && ref === 'B2' ? `<c r="${ref}"><f>1+1</f><v>2</v></c>` : `<c r="${ref}" t="inlineStr"><is><t>${value}</t></is></c>`
  }).join('')}</row>`).join('')}</sheetData></worksheet>`
  const entries = {
    '[Content_Types].xml': `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="${types}.sheet.main+xml"/>${[1, 2].map(i => `<Override PartName="/xl/worksheets/sheet${i}.xml" ContentType="${types}.worksheet+xml"/>`).join('')}</Types>`,
    '_rels/.rels': rels(relationship(1, 'officeDocument', 'xl/workbook.xml')),
    'xl/workbook.xml': `<workbook xmlns="${main}" xmlns:r="${document}"><sheets><sheet name="交换设备" sheetId="1" r:id="rId1"/><sheet name="主机" sheetId="2" r:id="rId2"/></sheets></workbook>`,
    'xl/_rels/workbook.xml.rels': rels([1, 2].map(i => relationship(i, 'worksheet', `worksheets/sheet${i}.xml`)).join('')),
    'xl/worksheets/sheet1.xml': sheet('192.0.2.1', '合成设备甲', 'switch', false, layout?.[0]),
    'xl/worksheets/sheet2.xml': sheet('192.0.2.2', '合成设备乙', 'host', formula, layout?.[1]),
  }
  const local = [], directory = []
  let offset = 0
  for (const [name, payload] of Object.entries(entries)) {
    const file = Buffer.from(name), bytes = Buffer.from(payload), crc = crc32(bytes)
    const fileHead = Buffer.alloc(30), central = Buffer.alloc(46)
    fileHead.writeUInt32LE(0x04034b50, 0); fileHead.writeUInt16LE(20, 4)
    fileHead.writeUInt32LE(crc, 14); fileHead.writeUInt32LE(bytes.length, 18); fileHead.writeUInt32LE(bytes.length, 22)
    fileHead.writeUInt16LE(file.length, 26)
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6)
    central.writeUInt32LE(crc, 16); central.writeUInt32LE(bytes.length, 20); central.writeUInt32LE(bytes.length, 24)
    central.writeUInt16LE(file.length, 28); central.writeUInt32LE(offset, 42)
    local.push(fileHead, file, bytes); directory.push(central, file)
    offset += fileHead.length + file.length + bytes.length
  }
  const table = Buffer.concat(directory), end = Buffer.alloc(22), size = Object.keys(entries).length
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(size, 8); end.writeUInt16LE(size, 10)
  end.writeUInt32LE(table.length, 12); end.writeUInt32LE(offset, 16)
  return Buffer.concat([...local, table, end])
}
