import { mkdtemp, rm, symlink } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after } from 'node:test'
import { pathToFileURL } from 'node:url'

const programRoot = process.env.HARNESS_PROGRAM_ROOT
export const platformIntegration = { skip: !programRoot && '需设置 HARNESS_PROGRAM_ROOT 并安装平台依赖' }
export let platform, platformRequire
if (programRoot) {
  const pluginRoot = join(programRoot, 'platform/plugin')
  platformRequire = createRequire(join(pluginRoot, 'package.json'))
  const { build } = platformRequire('esbuild')
  const { managerSources } = await import(pathToFileURL(join(pluginRoot, 'build.mjs')))
  const directory = await mkdtemp(join(tmpdir(), 'business-test-mcp-'))
  after(() => rm(directory, { recursive: true, force: true }))
  await symlink(join(pluginRoot, 'node_modules'), join(directory, 'node_modules'), 'dir')
  const managerFile = join(directory, 'manager.mjs')
  const contents = `
    export * from 'harness-mcp-manager-server'
    export * as openapi from 'harness-mcp-manager-openapi'
    export { apply as applyClient } from 'harness-mcp-manager-core'
  `
  await build({ stdin: { contents, resolveDir: pluginRoot, loader: 'ts' }, outfile: managerFile,
    bundle: true, platform: 'node', format: 'esm', packages: 'external', plugins: [managerSources] })
  platform = await import(pathToFileURL(managerFile))
}
