import assert from 'node:assert/strict'
import test from 'node:test'
import { apply } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-child-guard.mjs'

function fixture(role) {
  let guard
  apply({
    on() {},
    tools: { get: () => undefined, guard: hook => { guard = hook } },
    mcpSessionManager: { resolveTool: (source, operation) => `mcp__${source}__${operation}` },
  }, { role })
  return name => guard({ name, agent: { session: { id: `${role}-session` } } })
}

test('历史威胁研判角色不能发起本地研判、原生编排或定时任务', () => {
  const decide = fixture('threat')
  for (const name of ['analyze_threat_incident', 'mcp__threat-compositions__analyze_threat_incident',
    'mcp__threat-compositions__get_composition_run', 'schedule_edit', 'read_mcp_resource']) {
    assert.match(decide(name), /未授权此工具/u)
  }
})

test('故障与响应规划角色保留原有只读与零工具边界', () => {
  const fault = fixture('fault'), response = fixture('response')
  assert.equal(fault('mcp__sec-ops__get_event_by_id'), undefined)
  assert.equal(fault('read_mcp_resource'), undefined)
  assert.match(fault('analyze_threat_incident'), /未授权此工具/u)
  assert.match(fault('mcp__threat-compositions__analyze_threat_incident'), /未授权此工具/u)
  assert.match(response('read_mcp_resource'), /未授权此工具/u)
})
