import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import vm from 'node:vm'
import { apply } from '../../security-report-runtime.ts'

// Only React's host rendering boundary is replaced; execute the real client
// registration, payload parser and component with native-shaped tool blocks.
async function components() {
  let registration
  const entries = new Map(), effects = [], hooks = []
  const React = {
    createElement: (type, props, ...children) => typeof type === 'function' ? type(props || {}) : ({ type, props: props || {}, children }),
    useMemo(fn) { hooks.push('memo'); return fn() },
    useState(value) { hooks.push('state'); return [value, () => {}] },
    useRef(value) { hooks.push('ref'); return { current: value } },
    useEffect(fn) { hooks.push('effect'); effects.push(fn) },
  }
  const bundle = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  vm.runInNewContext(bundle, {
    window: { __ModuleLoader__: { load: value => { registration = value } } },
    document: { getElementById: () => ({}), querySelectorAll: () => [], body: {} },
    MutationObserver: class { observe() {} disconnect() {} },
  })
  registration.factory(() => React).apply({
    effect: fn => fn(), slots: {
      inject: (_slot, fn) => fn(), register: (options, component) => { entries.set(options.key || options.id, component); return () => {} },
    },
  })
  return { entries, effects, hooks }
}
const nodes = tree => tree && typeof tree === 'object' ? [tree, ...(tree.children || []).flat(Infinity).flatMap(nodes)] : []
const text = tree => typeof tree === 'string' ? tree : (tree?.props?.dangerouslySetInnerHTML?.__html || '').replace(/<[^>]*>/g, '') + (tree?.children || []).flat(Infinity).map(text).join('')
function render(entries, name, status, extra = {}) {
  const value = { ok: true, result: { engine: 'workflow', run_id: 'run-original', composition_id: 'inspection-routine', status, scope: { count: 121 }, artifacts: [] } }
  return entries.get(name)({ toolName: name, phase: 'result', block: { kind: 'tool-result', name, callId: 'original-call', isError: false, content: [{ type: 'text', text: JSON.stringify(value) }], ...extra } })
}

test('routine and deep accepted receipts remain compact without old report controls or automatic unfolding', async () => {
  const { entries, effects } = await components()
  for (const name of ['inspection_routine', 'inspection_deep', 'mcp__inspection-compositions__inspection_routine', 'mcp__inspection-compositions__inspection_deep']) {
    const tree = render(entries, name, 'accepted')
    assert.match(text(tree), /accepted（已受理）/)
    assert.ok(!nodes(tree).some(node => node.props.className === 'dsh-inspection-card'), 'an accepted tool receipt must not become the old full report card')
    assert.ok(!nodes(tree).some(node => ['button', 'iframe'].includes(node.type) || node.props.dangerouslySetInnerHTML), 'no old metrics, report actions or independent HTML')
  }
  assert.equal(effects.length, 0, 'compact receipts must not force open the native execution trace')
})

test('full inspection receipts preserve running, completion, failure and cancellation without inventing metrics', async () => {
  const { entries } = await components()
  for (const [status, expected] of [['running', /running/], ['completed', /completed（已完成）/], ['failed', /failed/], ['cancelled', /cancelled/], ['unknown-state', /unknown-state/]]) {
    const tree = render(entries, 'mcp__inspection-compositions__inspection_routine', status)
    assert.match(text(tree), expected)
    assert.ok(!nodes(tree).some(node => node.props.dangerouslySetInnerHTML || node.type === 'button'))
    assert.doesNotMatch(text(tree), /30秒|设备离线|真实执行缺口|下载.*报告/)
  }
  assert.doesNotMatch(text(render(entries, 'inspection_routine', undefined)), /completed|已完成/)
  assert.match(text(render(entries, 'inspection_routine', 'accepted', { isError: true })), /失败/)
})

test('existing individual baseline tool reports retain their original detail view', async () => {
  const { entries } = await components()
  const tree = render(entries, 'inspection_baseline', 'completed')
  assert.ok(nodes(tree).some(node => node.props.className === 'dsh-inspection-card'))
})

test('单项巡检从执行中切换到结果时保持 React Hook 顺序', async () => {
  const { entries, hooks } = await components()
  const toolName = 'inspection_baseline'
  const pending = entries.get(toolName)({ toolName, phase: 'call' })
  assert.match(text(pending), /正在执行巡检/)
  const pendingHooks = hooks.splice(0)
  const completed = render(entries, toolName, 'completed')
  assert.ok(nodes(completed).some(node => node.props['data-run-id'] === 'run-original'))
  assert.ok(pendingHooks.length > 0)
  assert.deepEqual(hooks, pendingHooks)
})

test('fault native-card delivery guidance avoids an additional introduction outside the report', () => {
  let definition
  apply({ on() {}, tools: { register: value => { if (value.name === 'export_security_report') definition = value } } })
  const value = { kind: 'fault', presentation: { schema: 'fault-chat/v1', run_id: 'run-original', html: '<p>original facts</p>' } }
  const output = JSON.parse(definition.output.render({}, value)[0].text)
  assert.equal(output.presentation.native_card, true)
  assert.doesNotMatch(output.message, /排查结果如下/)
  assert.match(output.message, /只保留.*真实.*文件/)
  assert.equal(output.presentation.html, undefined)
})
