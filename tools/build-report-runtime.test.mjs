import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

test('报告构建检查报告缺失源码和过期产物', t => {
  const root = mkdtempSync(join(tmpdir(), 'hep-report-check-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const script = join(root, 'tools/build-report-runtime.mjs')
  mkdirSync(dirname(script))
  mkdirSync(join(root, 'node_modules'))
  const compiler = dirname(fileURLToPath(import.meta.resolve('typescript/package.json')))
  symlinkSync(compiler, join(root, 'node_modules/typescript'), 'dir')
  copyFileSync(new URL('./build-report-runtime.mjs', import.meta.url), script)
  const run = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' })
  const main = join(root, 'agents/security-operations-expert/dsh-home/profiles/web/harness-bundle/plugins')
  const missing = run('--check')
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /security-operations-expert 缺少报告运行源码/)
  mkdirSync(main, { recursive: true })
  for (const name of ['security-report-runtime', 'inspection-preparation-runtime']) {
    writeFileSync(join(main, name + '.ts'), 'export const entry: string = "fixture"\n')
  }
  const research = join(root, 'agents/business-agent-research/dsh-home/profiles/web/harness-bundle/plugins')
  assert.match(run().stderr, /business-agent-research 缺少报告运行源码/)
  mkdirSync(research, { recursive: true })
  for (const name of ['security-report-runtime', 'inspection-preparation-runtime']) {
    copyFileSync(join(main, name + '.ts'), join(research, name + '.ts'))
  }
  assert.equal(run().status, 0)
  assert.equal(run('--check').status, 0)
  const output = join(main, 'security-report-runtime.mjs')
  const changed = 'export const entry = "stale";\n'
  writeFileSync(output, changed)
  const result = run('--check')
  assert.equal(result.status, 1)
  assert.match(result.stderr, /security-operations-expert 的 security-report-runtime\.mjs 缺失或已过期/)
  assert.equal(readFileSync(output, 'utf8'), changed)
})
