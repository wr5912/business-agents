import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

test('主版本正常时，仍能发现仅 Mock 报告产物的漂移', t => {
  const root = mkdtempSync(join(tmpdir(), 'hep-report-check-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const script = join(root, 'tools/build-report-runtime.mjs')
  mkdirSync(dirname(script))
  mkdirSync(join(root, 'node_modules'))
  const compiler = dirname(fileURLToPath(import.meta.resolve('typescript/package.json')))
  symlinkSync(compiler, join(root, 'node_modules/typescript'), 'dir')
  copyFileSync(new URL('../tools/build-report-runtime.mjs', import.meta.url), script)
  const run = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' })
  const main = join(root, 'agents/security-operations-expert/dsh/managed')
  const mock = join(root, 'agents/security-operations-expert-mock/dsh/managed')
  const writeSources = directory => {
    mkdirSync(directory, { recursive: true })
    for (const name of ['security-report-runtime', 'inspection-preparation-runtime']) {
      writeFileSync(join(directory, name + '.ts'), 'export const entry: string = "fixture"\n')
    }
  }
  writeSources(main)
  mkdirSync(mock, { recursive: true })
  assert.equal(run().status, 0)
  assert.equal(run('--check').status, 0)
  writeFileSync(join(mock, 'security-operations-guard.mjs'), 'import "./inspection-preparation-runtime.mjs"\n')
  const missing = run('--check')
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /security-operations-expert-mock 缺少报告运行源码/)
  writeSources(mock)
  assert.equal(run().status, 0)
  assert.equal(run('--check').status, 0)
  const name = 'security-report-runtime.mjs'
  const original = readFileSync(join(main, name), 'utf8')
  const changed = 'export const entry = "stale";\n'
  writeFileSync(join(mock, name), changed)
  const result = run('--check')
  assert.equal(result.status, 1)
  assert.match(result.stderr, /security-operations-expert-mock 的 security-report-runtime\.mjs 缺失或已过期/)
  assert.equal(readFileSync(join(main, name), 'utf8'), original)
  assert.equal(readFileSync(join(mock, name), 'utf8'), changed)
})
