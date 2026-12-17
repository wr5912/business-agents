import assert from 'node:assert/strict'
import test from 'node:test'
import { createSecurityOperationsGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'
import { createGuard as createEmergencyGuard } from '../dsh-home/profiles/web/harness-bundle/plugins/emergency-action-guard.mjs'
import { canWriteWorkspace, isWorkspacePath, resolveWorkspacePath, workspacePermission, workspaceRoot } from '../dsh-home/profiles/web/harness-bundle/plugins/workspace-boundary.mjs'

function withEnvironment(t, values) {
  const previous = Object.fromEntries(Object.keys(values).map(key => [key, process.env[key]]))
  Object.assign(process.env, values)
  t.after(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  })
}

test('工作区边界只接受受信容器路径和显式可写权限', t => {
  withEnvironment(t, { DSH_WORKSPACE_PATH: '/work/project', DSH_PERMISSION_MODE: 'workspace-write' })
  assert.equal(workspaceRoot(), '/work/project')
  assert.equal(workspacePermission(), 'workspace-write')
  assert.equal(canWriteWorkspace(), true)
  assert.equal(isWorkspacePath('/work/project/report.md'), true)
  assert.equal(isWorkspacePath('/work/project/../harness/workspace/report.md'), false)
  assert.equal(isWorkspacePath('folder/../report.md'), false)
  assert.deepEqual(resolveWorkspacePath('/work/harness/workspace/report.md').inside, false)
})

test('安全运营与应急角色复用同一容器工作区边界', t => {
  withEnvironment(t, { DSH_WORKSPACE_PATH: '/work/project', DSH_PERMISSION_MODE: 'workspace-write' })
  const agent = { session: { header: { delegationDepth: 0 } } }
  const guard = createSecurityOperationsGuard()
  const emergency = createEmergencyGuard()
  assert.equal(guard.decide({ agent, name: 'read', arguments: { path: 'report.md' } }), undefined)
  assert.match(guard.decide({ agent, name: 'read', arguments: { path: '/work/harness/workspace/report.md' } }), /当前 Candidate workspace/)
  assert.equal(emergency.decide({ agent, name: 'read', arguments: { path: 'report.md' } }), undefined)
  assert.match(emergency.decide({ agent, name: 'read', arguments: { path: '/work/harness/workspace/report.md' } }), /文件读取仅限工作区/)
})

test('验证模式即使工作区路径为项目目录也不获得写权限', t => {
  withEnvironment(t, { DSH_WORKSPACE_PATH: '/work/project', DSH_PERMISSION_MODE: 'read-only' })
  assert.equal(canWriteWorkspace(), false)
  const agent = { session: { header: { delegationDepth: 0 } } }
  const guard = createSecurityOperationsGuard()
  const emergency = createEmergencyGuard()
  assert.equal(guard.decide({ agent, name: 'read', arguments: { path: 'report.md' } }), undefined)
  assert.equal(emergency.decide({ agent, name: 'read', arguments: { path: 'report.md' } }), undefined)
})
