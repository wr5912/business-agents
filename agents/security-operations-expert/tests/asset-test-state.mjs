import fs from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, mock } from 'node:test'

const stateRoot = '/var/lib/dsh/asset-onboarding'

export async function isolateAssetState() {
  const state = await fs.mkdtemp(join(tmpdir(), 'asset-onboarding-test-'))
  for (const name of ['mkdir', 'readFile', 'writeFile']) {
    const original = fs[name]
    mock.method(fs, name, (path, ...args) => original(
      typeof path === 'string' && path.startsWith(stateRoot + '/') ? state + path.slice(stateRoot.length) : path, ...args))
  }
  syncBuiltinESMExports()
  after(async () => {
    mock.restoreAll()
    syncBuiltinESMExports()
    await fs.rm(state, { recursive: true, force: true })
  })
  return state
}
