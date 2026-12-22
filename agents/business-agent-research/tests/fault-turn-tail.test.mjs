import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import vm from 'node:vm'
import test from 'node:test'

async function client(relative) {
  const slots = [], definitions = []
  let plugin
  const noop = () => () => {}
  const React = { createElement: (type, props, ...children) => ({ type, props, children }),
    useMemo: run => run(), useRef: current => ({ current }), useEffect: noop, useState: initial => [initial, noop] }
  const SettledCard = () => null
  const window = { addEventListener: noop, removeEventListener: noop,
    __ModuleLoader__: { load(definition) { plugin = definition.factory(name =>
      name === '@eaglezlee/dsh-ui-html' ? { SettledCard } : React) } } }
  vm.runInNewContext(await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/' + relative, import.meta.url), 'utf8'), {
    window, document: { addEventListener: noop, removeEventListener: noop }, Map, Set, WeakSet,
  }, { filename: relative })
  plugin.apply({ effect: callback => callback(), locale: { register: noop }, inject: noop,
    slots: { inject: (_name, callback) => callback(), register: (options, component) => { slots.push({ options, component }); return noop() } },
    get: () => ({ events: { register: definition => { definitions.push(definition); return noop() } } }),
  })
  const definition = definitions[0]
  const cards = slots.find(slot => slot.options.name === 'conversation.chat.turnTail' && slot.options.id !== 'security-threat-report-download')
  return { select: cards.options.select, definition, slots, SettledCard }
}

const meta = kind => ({ schema_version: 'security-report/v1', kind, session_id: 'session-fixture',
  file_path: '/fixture/report.html', filename: 'report.html', content_type: 'text/html; charset=utf-8', bytes: 16,
  sha256: 'a'.repeat(64), attachment_id: 'sha256:' + 'a'.repeat(64), source: { run_id: 'run-fixture' },
  v: 1, status: 'static', html: '<!doctype html><html><body>fixed report</body></html>',
  presentation: { schema: kind + '-chat/v1', readonly: true, renderer: 'dsh-ui-html', run_id: 'run-fixture' } })

test('资产预览在没有文字回复的轮次尾部显示一次', async () => {
  const { select, definition } = await client('dsh-ui-html/lib/client.js')
  const start = { seq: 1, type: 'turn/start', data: { turn: 1 } }
  const result = { seq: 4, type: 'tool/result', data: {
    turn: 1, meta: { status: 'presented', html: '<main>资产清单</main>', presentation: { schema: 'asset-preview/v1' } },
    message: { source: { kind: 'tool', callId: 'asset-preview' } },
  } }
  let state = definition.start({}, { event: start })
  const append = event => { state = definition.update({ state }, { event }) }
  const selectAt = seq => select({ seq, turn: { data: new Map([[definition.kind, state]]) } })
  append(result)
  assert.equal(selectAt(3), null)
  append({ seq: 5, type: 'turn/end', data: { turn: 1 } })
  assert.deepEqual(Array.from(selectAt(3) ?? [], card => card.callId), ['asset-preview'])
  assert.deepEqual(Array.from(selectAt(6), card => card.callId), ['asset-preview'])
})

for (const path of ['dsh-ui-html/lib/client.js', 'security-report-download/client.js']) test(path + '：工具交付即结束时，故障面板在原生轮次尾部显示一次', async () => {
  const { select, definition } = await client(path)
  const replay = kind => {
    const start = { seq: 1, type: 'turn/start', data: { turn: 1 } }
    let state = definition.start({}, { event: start })
    const append = event => { if (definition.match(event)) state = definition.update({ state }, { event }) }
    append({ seq: 68, type: 'tool/call', data: { turn: 1, callId: 'report-call', name: 'export_security_report' } })
    const result = { seq: 70, type: 'tool/result', data: { turn: 1, step: 10, meta: meta(kind), message: {
      role: 'tool', toolCallId: 'report-call', source: { kind: 'tool', callId: 'report-call' }, content: [],
    } } }
    append(result)
    const owner = seq => ({ seq, turn: { data: new Map([[definition.kind, definition.buildLocationData({ state }, 'turn').value]]) } })
    assert.equal(select(owner(68)), null, '运行中不把未来工具结果放到当前消息前')
    append({ seq: 72, type: 'turn/end', data: { turn: 1 } })
    return { owner, selected: select(owner(68)), select }
  }
  const fault = replay('fault')
  assert.equal(fault.selected?.length, 1)
  assert.equal(fault.selected[0].callId, 'report-call')
  if (path === 'security-report-download/client.js') assert.equal(fault.selected[0].step, 10, '报告来源步骤用于区分过程说明与报告后的真实答复')
  assert.equal(fault.select(fault.owner(75)).length, 1)
  const inspection = replay('inspection')
  assert.equal(inspection.selected, null, '巡检继续保留原来的消息序号条件')
  assert.equal(inspection.select(inspection.owner(75)).length, 1)
})

test('新旧内联故障报告都只在面板中显示入口，资源不匹配时保留独立入口', async () => {
  const { slots, SettledCard } = await client('security-report-download/client.js')
  const tool = slots.find(slot => slot.options.name === 'tool.call.toolview').component
  const receipt = meta('fault')
  const resource = { session_id: receipt.session_id, file_path: receipt.file_path, sha256: receipt.sha256, bytes: receipt.bytes }
  const render = (html, report = resource, presentation = receipt.presentation) => tool({
    toolName: 'export_security_report', phase: 'result', callId: 'report',
    block: { kind: 'tool-result', name: 'export_security_report', callId: 'report', isError: false,
      meta: { ...receipt, html, presentation, resources: { report } } },
    t: key => key, inConversationBody: true, sessionId: receipt.session_id,
    useSession: select => select({ sessionId: receipt.session_id, removed: false }),
  })
  const old = '<main data-fault-report-actions="embedded-v1">旧版</main>'
  const current = '<meta name="fault-report-layout" content="2026-12-01"><main>新版</main>'
  assert.equal(render(old), null)
  assert.equal(render(current), null)
  assert.equal(render(current, { ...resource, bytes: 1 }).props['data-security-report'], 'fault')
  assert.equal(render('<main>无预览入口</main>').props['data-security-report'], 'fault')
  assert.equal(render(current, resource, { ...receipt.presentation, run_id: 'other-run' }).props['data-security-report'], 'fault')
  const archivedHtml = '<main>归档报告原文</main>'
  const archived = render('', resource, { ...receipt.presentation, renderer: undefined, html: archivedHtml })
  assert.equal(archived.children[1].type, SettledCard)
  assert.equal(archived.children[1].props.meta.html, archivedHtml)
})
