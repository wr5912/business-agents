import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

test('新部署不再配置废弃的独立报告存储连接', async () => {
  const seed = await readFile(new URL('../dsh-home/profiles/web/cordis.patch.yml', import.meta.url), 'utf8')
  assert.doesNotMatch(seed, /report[-_]write|save_persistence_result|get_persistence_result/)
  assert.doesNotMatch(seed, /\/mcp\/persistence/)
  assert.match(seed, /id: threat-compositions\n/)
  assert.doesNotMatch(seed, /id: threat-analysis-runtime\n/)
})
