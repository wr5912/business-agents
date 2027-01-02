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
  vm.runInNewContext(await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/dsh-ui-html/lib/client.js', import.meta.url), 'utf8'), {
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

test('asset previews follow their full height so the pending list can scroll with the chat', async () => {
  const tree = render(await client(), 'asset-preview/v1')
  assert.equal(find(tree, node => node?.props?.className === 'dsh-ui-html-frame').props.style.height, '2600px')
})

test('report chapters use shallow decimal numbering without rewriting the saved artifact or other numbers', async () => {
  const plugin = await client()
  for (const schema of ['inspection-chat/v1', 'fault-chat/v1']) {
    const document = find(render(plugin, schema), node => node?.type === 'iframe').props.srcDoc
    const script = document.match(/<script data-dsh-business-headings>([\s\S]*?)<\/script>/)?.[1]
    assert.ok(script, 'the chat view must format report chapters')
    const nodes = ['01', '02', '03', '04', '05', '一、', '二、', '1', '2.1', '121', 'constructor'].map(textContent => ({textContent}))
    vm.runInNewContext(script, {document: {querySelectorAll: selector => {
      assert.equal(selector, 'main h2 > .section-number')
      return nodes
    }}})
    assert.deepEqual(nodes.map(node => node.textContent.trim()), ['1', '2', '3', '4', '5', '1', '2', '1', '2.1', '121', 'constructor'])
    assert.ok(document.includes('<p>真实结果，不改内容</p>'))
  }
  const asset = find(render(plugin, 'asset-preview/v1'), node => node?.type === 'iframe').props.srcDoc
  assert.doesNotMatch(asset, /data-dsh-business-headings/)
})
