import { createRequire } from 'node:module'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const programRoot = process.env.HARNESS_PROGRAM_ROOT
export const platformIntegration = { skip: !programRoot && '需设置 HARNESS_PROGRAM_ROOT 并构建平台插件' }
export let platform, platformRequire
if (programRoot) {
  platformRequire = createRequire(join(programRoot, 'packages/tooling/hep-deploy/platform-support/plugin/package.json'))
  const mcp = entry => import(pathToFileURL(platformRequire.resolve('@harness-engineering-platform/hep-mcp/' + entry)))
  const [gateway, openapi, client] = await Promise.all([mcp('platform-gateway'), mcp('openapi-manager'), mcp('client-core')])
  platform = { ...gateway, openapi, applyClient: client.apply }
}
