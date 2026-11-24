import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const pkg = new URL('../dsh/managed/threat-analysis/', import.meta.url)
const hash = bytes => createHash('sha256').update(bytes).digest('hex')

test('公开的 v1 研判制品可独立复原原算法文件与摘要', async () => {
  const { exports } = JSON.parse(await readFile(new URL('package.json', pkg), 'utf8'))
  const bytes = await readFile(new URL(exports['./composition-source-v1'], pkg))
  assert.ok(bytes.length <= 1024 * 1024)
  const asset = JSON.parse(bytes)
  assert.equal(asset.schemaVersion, 1)
  assert.equal(asset.commit, 'c903724269be0ef249182e2fd7024325c7124629')
  assert.match(asset.origin.programCommit, /^[a-f0-9]{40}$/)
  assert.equal(Object.keys(asset.files).length, 27)
  const tree = createHash('sha256')
  // 空字符只作路径分段排序键，使目录先于同名文件后缀。
  const order = new Map(Object.keys(asset.files).map(path => [path.replaceAll('/', '\0'), path]))
  for (const key of [...order.keys()].sort()) {
    const path = order.get(key), file = asset.files[path]
    const content = Buffer.from(file.content, 'base64')
    assert.equal(content.toString('base64'), file.content)
    assert.equal(content.length, file.bytes)
    assert.equal(hash(content), file.sha256)
    tree.update(path).update('\0').update(content)
  }
  assert.equal(tree.digest('hex'), asset.digest)
  assert.equal(asset.digest, '9c6535307da2e6ac1c9e6fa71cf717d3a3a96b7f09b55d85e50264fe76251919')
})
