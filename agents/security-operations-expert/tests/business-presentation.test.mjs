import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import vm from 'node:vm'
import test from 'node:test'

async function client() {
  let plugin
  const React = {createElement: (type, props, ...children) => ({type, props: props ?? {}, children}),
    useRef: current => ({current}), useEffect: () => {}, useMemo: callback => callback(),
    useCallback: callback => callback,
    useState: initial => [typeof initial === 'function' ? initial() : initial === 140 ? 2600 : initial, () => {}]}
  vm.runInNewContext(await readFile(new URL('../dsh/managed/dsh-ui-html/lib/client.js', import.meta.url), 'utf8'), {
    window: {__ModuleLoader__: {load: ({factory}) => {plugin = factory(() => React)}}}, Map, Set, URL,
  })
  return plugin
}
const html = '<!doctype html><html><head><meta name="dsh-ui-presentation" content="embedded"><style>body{font-size:11px}</style></head><body><p>真实结果，不改内容</p></body></html>'
const find = (node, predicate) => predicate(node) ? node : node?.children?.flat(Infinity).map(child => find(child, predicate)).find(Boolean)
const render = (plugin, schema) => plugin.SettledCard({callId: 'fixture', meta: {
  status: schema === 'asset-preview/v1' ? 'presented' : 'static', html,
  presentation: {schema, readonly: schema !== 'asset-preview/v1'},
}})

for (const schema of ['inspection-chat/v1', 'fault-chat/v1']) test(schema + ' follows the full report height so the chat owns vertical scrolling', async () => {
  const tree = render(await client(), schema)
  assert.equal(find(tree, node => node?.props?.className === 'dsh-ui-html-frame').props.style.height, '2600px')
})

test('only the three business schemas receive the common chat skin, after the original styles', async () => {
  const plugin = await client()
  for (const schema of ['inspection-chat/v1', 'fault-chat/v1', 'asset-preview/v1']) {
    const document = find(render(plugin, schema), node => node?.type === 'iframe').props.srcDoc
    assert.match(document, /data-dsh-business=/)
    assert.ok(document.indexOf('data-dsh-business-style') > document.indexOf('body{font-size:11px}'))
    assert.ok(document.includes('<p>真实结果，不改内容</p>'))
  }
  const generic = render(plugin, 'other-widget/v1')
  assert.doesNotMatch(find(generic, node => node?.type === 'iframe').props.srcDoc, /data-dsh-business=/)
  assert.equal(find(generic, node => node?.props?.className === 'dsh-ui-html-frame').props.style.height, '900px')
})

test('asset editing keeps the bounded data area instead of expanding the whole interactive form', async () => {
  const tree = render(await client(), 'asset-preview/v1')
  assert.equal(find(tree, node => node?.props?.className === 'dsh-ui-html-frame').props.style.height, '900px')
})
