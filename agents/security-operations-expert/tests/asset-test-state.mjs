import fs from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, mock } from 'node:test'

const stateRoot = '/var/lib/dsh/asset-onboarding'

export async function isolateAssetState() {
  const state = await fs.mkdtemp(join(tmpdir(), 'asset-onboarding-test-'))
  const mapped = path => typeof path === 'string' && path.startsWith(stateRoot + '/') ? state + path.slice(stateRoot.length) : path
  for (const name of ['mkdir', 'readFile', 'writeFile', 'unlink']) {
    const original = fs[name]
    mock.method(fs, name, (path, ...args) => original(mapped(path), ...args))
  }
  const originalRename = fs.rename
  mock.method(fs, 'rename', (from, to) => originalRename(mapped(from), mapped(to)))
  syncBuiltinESMExports()
  after(async () => {
    mock.restoreAll()
    syncBuiltinESMExports()
    await fs.rm(state, { recursive: true, force: true })
  })
  return state
}
