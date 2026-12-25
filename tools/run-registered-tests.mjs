import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { globSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

const root = dirname(import.meta.dirname)
const registry = JSON.parse(readFileSync(join(root, '.hep/checks.json'), 'utf8'))
const paths = globSync(registry.test_suites.node, { cwd: root }).sort()
const build = 'tools/build-report-runtime.test.mjs'
const nodeTests = paths.filter(path => path.endsWith('.mjs') && path !== build)
const pythonTests = paths.filter(path => path.endsWith('.py'))
assert.ok(paths.includes(build) && nodeTests.length && pythonTests.length, '业务测试登记缺少构建、Node 或 Python 用例')

const options = { cwd: root, stdio: 'inherit' }

for (const path of nodeTests.filter(path => path.endsWith('/security-operations-ui/ui.test.mjs'))) {
  const cwd = join(root, dirname(path))
  execFileSync('npm', ['ci', '--prefer-offline', '--no-audit', '--no-fund'], { ...options, cwd })
  execFileSync('npm', ['run', 'build'], { ...options, cwd })
}
execFileSync(process.execPath, ['--test', build], options)
execFileSync(process.execPath, ['--test', ...nodeTests], options)
execFileSync(process.env.HEP_PYTHON || 'python3',
  ['-B', '-m', 'pytest', '-q', '--import-mode=importlib', ...pythonTests, ...process.argv.slice(2)],
  { ...options, env: { ...process.env, PYTHONPATH: join(root, 'tools') } })
