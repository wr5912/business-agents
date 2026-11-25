import assert from 'node:assert/strict'
import test from 'node:test'
import { createSecurityOperationsGuard, visibleToolsForDepth } from '../dsh/managed/security-operations-guard.mjs'

test('开发实例的受信项目工作区允许写入，验证工作区和受保护路径仍拒绝', () => {
  const agent = { session: { header: { delegationDepth: 0 } } }
  const guard = createSecurityOperationsGuard({ environment: {
    DSH_WORKSPACE_PATH: '/work/project', DSH_PERMISSION_MODE: 'workspace-write',
  } })
  const decide = (name, path) => guard.decide({ agent, name, arguments: { path } })
  assert.equal(decide('write', '/work/project/report.md'), undefined)
  assert.equal(decide('edit', 'report.md'), undefined)
  assert.match(decide('write', '/work/harness/workspace/report.md'), /当前 Candidate workspace/)
  assert.match(decide('write', '/work/project/../harness/workspace/report.md'), /当前 Candidate workspace/)
  assert.match(decide('write', '/work/project/.env'), /不得访问 DSH 数据、凭据/)
  assert.match(decide('write', '/opt/dsh-managed/guard.mjs'), /不得访问 DSH 数据、凭据/)
})

test('默认验证工作区保持只读，不能把运行模式改成 authoring 绕过受信权限', () => {
  const agent = { session: { header: { delegationDepth: 0 } } }
  const guard = createSecurityOperationsGuard({ environment: {
    DSH_WORKSPACE_PATH: '/work/harness/workspace', DSH_PERMISSION_MODE: 'read-only', DSH_HARNESS_MODE: 'authoring',
  } })
  assert.match(guard.decide({ agent, name: 'write', arguments: { path: 'report.md' } }), /当前运行工作区为只读/)
  assert.equal(guard.decide({ agent, name: 'read', arguments: { path: 'report.md' } }), undefined)
})

test('主会话的 Skill 切换不阻断已注册 MCP、定时任务及用户后续问题', () => {
  const registered = new Set(['mcp__inspection__list_executable_inspections', 'mcp__new-service__query'])
  const guard = createSecurityOperationsGuard({ registeredMcp: exec => registered.has(exec.name) })
  const agent = { session: { header: { delegationDepth: 0 } } }
  const decide = (name, args = {}) => guard.decide({ agent, name, arguments: args })
  guard.beginTurn(agent, '巡检后统计事件')
  assert.equal(decide('skill', { name: 'security-inspection' }), undefined)
  assert.equal(decide('mcp__inspection__list_executable_inspections'), undefined)
  assert.equal(decide('skill', { name: 'policy-configuration' }), undefined)
  assert.equal(decide('mcp__new-service__query'), undefined)
  for (const name of ['schedule_create', 'schedule_list', 'schedule_view', 'schedule_edit']) {
    assert.equal(decide(name), undefined, name)
    assert.ok(visibleToolsForDepth(0).includes(name), name)
    assert.ok(!visibleToolsForDepth(1).includes(name), name)
  }
  for (const action of ['update', 'delete']) assert.equal(decide('schedule_edit', { id: 'schedule-task', action }), undefined)
  assert.ok(decide('schedule_update'))
  assert.ok(decide('schedule_delete'))
  assert.equal(decide('analyze_pending_threat_incidents'), undefined)
  assert.ok(decide('mcp__unknown__write'))
})

test('注册目录不能越过永久禁用与专用子角色边界', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const root = { session: { header: { delegationDepth: 0 } } }
  const child = { session: { header: { delegationDepth: 1 } } }
  assert.match(guard.decide({ agent: root, name: 'mcp__policy-configuration__confirm_policy_configuration' }), /永久禁用/)
  assert.match(guard.decide({ agent: root, name: 'analyze_threat_incident' }), /专用子 Agent/)
  assert.equal(guard.decide({ agent: child, name: 'analyze_threat_incident' }), undefined)
  for (const name of ['schedule_create', 'schedule_list', 'schedule_view', 'schedule_edit']) {
    assert.match(guard.decide({ agent: child, name }), /主 Agent/)
  }
  assert.match(guard.decide({ agent: child, name: 'mcp__new-service__write' }), /当前子角色/)
  assert.ok(visibleToolsForDepth(0).includes('schedule_create'))
  assert.ok(!visibleToolsForDepth(1).includes('schedule_create'))
})
