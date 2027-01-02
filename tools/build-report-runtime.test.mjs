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
  for (const name of ['typescript', 'js-yaml']) {
    const library = dirname(fileURLToPath(import.meta.resolve(name + '/package.json')))
    symlinkSync(library, join(root, 'node_modules', name), 'dir')
  }
  copyFileSync(new URL('./build-report-runtime.mjs', import.meta.url), script)
  const run = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' })
  const reports = ['security-report-runtime', 'inspection-preparation-runtime']
  const setup = (id, status, variant = '') => {
    const candidate = join(root, 'agents', id, variant)
    const profile = join(candidate, 'dsh-home/profiles/web')
    const home = join(profile, 'harness-bundle')
    const plugins = join(home, 'plugins')
    mkdirSync(plugins, { recursive: true })
    writeFileSync(join(candidate, 'harness.yaml'), "schema_version: '3.0'\nloadable_assets: { home: dsh-home, profile: web }\n")
    writeFileSync(join(profile, 'cordis.patch.yml'), '[]\n')
    writeFileSync(join(home, 'cordis.patch.yml'), JSON.stringify([
      ...reports.map(name => ({ id: name, name: `./plugins/${name}.mjs` })),
      { id: 'security-report-runtime', name: './plugins/disabled.mjs', disabled: true },
    ]))
    return { plugins, row: { agent_id: id, path: 'agents/' + id, status } }
  }
  const first = setup('example-active', 'active'), second = setup('new-active', 'active'), disabled = setup('inactive-agent', 'inactive')
  const variant = setup('example-active', 'active', 'variants/VAR-low')
  writeFileSync(join(root, 'manifest.yaml'), JSON.stringify({ agents: [first.row, second.row, disabled.row] }))
  const missing = run('--check')
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /example-active 缺少报告运行源码/)
  for (const { plugins } of [first, second, variant]) {
    for (const name of reports) writeFileSync(join(plugins, name + '.ts'), 'export const entry: string = "fixture"\n')
  }
  const built = run()
  assert.equal(built.status, 0, built.stderr)
  assert.equal(run('--check').status, 0)
  assert.equal(JSON.parse(run('--list').stdout).length, 6)
  writeFileSync(join(second.plugins, 'security-report-runtime.ts'), 'export const entry: string = "changed fixture"\n')
  assert.match(run('--check').stderr, /new-active.*security-report-runtime\.mjs 缺失或已过期/)
  assert.equal(run().status, 0)
  const output = join(first.plugins, 'security-report-runtime.mjs')
  const changed = 'export const entry = "stale";\n'
  writeFileSync(output, changed)
  const result = run('--check')
  assert.equal(result.status, 1)
  assert.match(result.stderr, /example-active.*security-report-runtime\.mjs 缺失或已过期/)
  assert.equal(readFileSync(output, 'utf8'), changed)
})
