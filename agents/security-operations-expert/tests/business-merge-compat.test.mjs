import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import vm from 'node:vm'
import { createSecurityOperationsGuard, apply } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

test('业务HTML和设备状态入口仅向主助手开放，原角色限制继续生效', () => {
  const guard = createSecurityOperationsGuard()
  for (const name of ['show_ui', 'inspect_device_status']) {
    assert.equal(guard.decide({ name, agent: { session: { header: { delegationDepth: 0 } } } }), undefined)
    assert.ok(guard.decide({ name, agent: { session: { header: { delegationDepth: 1 } } } }))
  }
  assert.ok(guard.decide({ name: 'unknown_business_tool', agent: { session: { header: { delegationDepth: 0 } } } }))
  assert.ok(guard.decide({ name: 'analyze_threat_incident', agent: { session: { header: { delegationDepth: 0 } } } }))
})

function faultEvents(change = {}) {
  const conclusion = { kind: 'business-access', unified_conclusion: { kind: 'business-access', runId: 'run-own', rootCause: { statusCode: 'UNKNOWN', status: 'UNKNOWN', title: '尚未确诊' }, impactScope: { objects: { source: '192.0.2.1', target: '192.0.2.2', port: 443, protocol: 'tcp' } } } }
  const meta = { kind: 'fault', schema_version: 'security-report/v1', session_id: 'session-own', source: { run_id: 'run-own' }, status: 'static', html: '<main>同Run已核验报告</main>', file_path: '/report.html', bytes: 123, sha256: 'a'.repeat(64), presentation: { schema: 'fault-chat/v1', renderer: 'dsh-ui-html', readonly: true, run_id: 'run-own' }, resources: { report: { session_id: 'session-own', file_path: '/report.html', bytes: 123, sha256: 'a'.repeat(64) } }, ...change }
  return [
    { seq: 1, type: 'user/message', data: { source: { kind: 'user' } } },
    { seq: 2, type: 'tool/result', data: { message: { content: [{ type: 'text', text: JSON.stringify(conclusion) }] } } },
    { seq: 3, type: 'tool/call', data: { name: 'export_security_report', callId: 'export-own' } },
    { seq: 4, type: 'tool/result', data: { meta, message: { role: 'tool', toolCallId: 'export-own', source: { kind: 'tool', callId: 'export-own' }, content: [] } } },
    { seq: 5, type: 'assistant/message', data: { message: { content: [{ type: 'text', text: '[report.html](/report.html)' }] } } },
  ]
}

async function corrections(events) {
  const hooks = new Map(), steers = []
  apply({ tools: { guard: () => {}, get: () => undefined }, mcpSessionManager: {}, on: (name, fn) => hooks.set(name, fn) })
  const agent = { id: 'session-own', session: { id: 'session-own', header: { delegationDepth: 0 }, snapshotEvents: () => events }, steer: value => steers.push(value) }
  await hooks.get('agent/turn-stopping')({ agent, turn: 1 })
  return steers
}

test('同会话同Run的已核验原生HTML交付不再强制补写重复故障摘要', async () => {
  assert.equal((await corrections(faultEvents())).length, 0)
})

test('没有匹配原生报告时仍执行故障文字回显校验', async () => {
  for (const change of [{ session_id: 'foreign' }, { source: { run_id: 'run-older' } }, { presentation: undefined }, { resources: undefined }]) {
    assert.equal((await corrections(faultEvents(change))).length, 1)
  }
  const forged = faultEvents(); forged[2].data.name = 'other_tool'
  assert.equal((await corrections(forged)).length, 1)
  const older = faultEvents(); older.splice(4, 0, { seq: 4.5, type: 'user/message', data: { source: { kind: 'user' } } })
  assert.equal((await corrections(older)).length, 1)
})

test('巡检模板按 DSH HOME 装载', async () => {
  const { renderInspectionDocument } = await import(process.env.INSPECTION_TEMPLATE_MODULE || new URL('../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/template.mjs', import.meta.url).href)
  const directory = await mkdtemp(join(tmpdir(), 'inspection-template-'))
  const previous = process.env.DSH_HOME
  const data = { kind: 'routine', run_id: 'run-own', checks: {} }
  try {
    process.env.DSH_HOME = directory
    const templates = join(directory, 'skills/security-inspection/assets')
    await mkdir(templates, { recursive: true })
    await writeFile(join(templates, 'security-inspection.html'), '<main data-home="fixture"><script type="application/json">__SECURITY_INSPECTION_DATA__</script></main>')
    const html = renderInspectionDocument(data)
    assert.match(html, /data-home="fixture"/)
    assert.deepEqual(JSON.parse(html.match(/<script[^>]*>([\s\S]*?)<\/script>/)[1]), { data, mode: 'chat' })
  } finally {
    if (previous === undefined) delete process.env.DSH_HOME; else process.env.DSH_HOME = previous
    await rm(directory, { recursive: true, force: true })
  }
})

test('巡检入口源码保留原生同Run报告去重，后续构建不会恢复重复摘要', async () => {
  const model = await import('../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/model.mjs')
  const advice = await import('../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/advice.mjs')
  const source = (await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/client.entry.js', import.meta.url), 'utf8')).replace(/^import .+$/gm, '')
  let registration, display = 'block'
  const card = { getAttribute: () => 'run-own', style: { getPropertyValue: () => display, getPropertyPriority: () => '', setProperty: (_key, value) => { display = value } } }
  vm.runInNewContext(source, { ...model, ...advice, window: { __ModuleLoader__: { load: value => { registration = value } } }, document: { body: {}, querySelectorAll: selector => selector === '[data-presentation-ref]' ? [{ getAttribute: () => 'run-own' }] : [card] }, MutationObserver: class { observe() {} disconnect() {} }, console, Map, Set })
  registration.factory(() => ({})).apply({ effect: fn => fn(), slots: { inject: (_name, fn) => fn(), register: () => () => {} } })
  assert.equal(display, 'none')
})
