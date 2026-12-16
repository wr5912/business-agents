import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import vm from 'node:vm'

const source = await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/dsh-ui-html/lib/client.js', import.meta.url), 'utf8')
const marker = '<meta name="dsh-ui-presentation" content="embedded">'
const card = { callId: 'layout-fixture', meta: { status: 'static', html: `<head>${marker}</head>`, presentation: { schema: 'fault-chat/v1' } } }
const plain = value => JSON.parse(JSON.stringify(value))
class Box extends EventTarget {
  constructor(x, y, width, height, css) {
    super()
    this.clientTop = 0
    this.css = { overflowY: 'visible', position: 'static', visibility: 'visible', ...css }
    this.rect = { top: y, bottom: y + height, left: x, right: x + width, width, height }
  }
  get clientHeight() { return this.rect.height - this.clientTop * 2 }
  getBoundingClientRect() { return this.rect }
}

function load(window, document, react, ResizeObserver) {
  let plugin
  window.__ModuleLoader__ = { load: ({ factory }) => { plugin = factory(() => react) } }
  vm.runInNewContext(source, { window, document, ResizeObserver }, { filename: 'dsh-ui-html/lib/client.js' })
  return plugin
}

function fixture() {
  const sent = [], effects = [], frames = new Map(), watched = new Map()
  const body = new Box(0, 0, 1440, 950)
  const flow = new Box(320, 72, 700, 3000)
  const clip = new Box(270, 60, 800, 750, { overflowY: 'hidden' })
  const chat = new Box(270, 56, 800, 712, { overflowY: 'auto' })
  chat.clientTop = 2
  const composer = new Box(275, 620, 790, 148, { position: 'sticky' })
  const frame = new Box(320, -80, 700, 2700)
  Object.assign(frame, { parentElement: flow, contentWindow: { postMessage: data => sent.push(plain(data)) },
    closest: selector => ({ '[data-conversation-scroll]': chat, '[data-chat-flow]': flow })[selector] })
  flow.parentElement = clip
  clip.parentElement = chat
  chat.parentElement = body
  chat.querySelector = selector => selector === ':scope > [data-composer-seat]' ? composer : null
  const visualViewport = Object.assign(new EventTarget(), { height: 768, offsetTop: 0 })
  let id = 0
  const window = Object.assign(new EventTarget(), { visualViewport, innerHeight: 768, getComputedStyle: element => element.css,
    requestAnimationFrame(callback) { frames.set(++id, callback); return id }, cancelAnimationFrame: handle => frames.delete(handle) })
  class ResizeObserver {
    constructor(callback) { this.callback = callback }
    observe(element) { watched.set(element, this.callback) }
    disconnect() { watched.clear() }
  }
  const react = { createElement: (type, props, ...children) => ({ type, props, children }),
    useState: value => [typeof value === 'function' ? value() : value, () => {}],
    useRef: value => ({ current: value === null ? frame : value }), useEffect: effect => effects.push(effect),
    useMemo: fn => fn(), useCallback: fn => fn }
  const plugin = load(window, { body }, react, ResizeObserver)
  plugin.SettledCard(card)
  const cleanup = effects[1]() // Only run useFrameLayout; the other effects deal with session resources.
  const flush = () => { const callbacks = [...frames.values()]; frames.clear(); callbacks.forEach(fn => fn()) }
  return { chat, clip, composer, frame, visualViewport, window, sent, cleanup, flush, frames, watched }
}

test('host sends the frame-local intersection and reacts to outer scroll, resize and the composer', () => {
  const { chat, clip, composer, frame, visualViewport, window, sent, cleanup, flush, frames, watched } = fixture()
  assert.deepEqual(sent, [{ __dshUiHost: 1, v: 1, layout: { maxHeight: 614, width: 700, visibleTop: 140, visibleBottom: 700 } }])
  assert.ok(watched.has(composer))
  frame.rect.top = -180
  chat.dispatchEvent(new Event('scroll'))
  clip.dispatchEvent(new Event('scroll'))
  assert.equal(frames.size, 1, 'layout reads coalesce in the same frame')
  flush()
  assert.deepEqual(sent.at(-1).layout, { maxHeight: 614, width: 700, visibleTop: 240, visibleBottom: 800 })
  composer.rect.top = 558
  watched.get(composer)()
  flush()
  assert.equal(sent.at(-1).layout.visibleBottom, 738)
  visualViewport.height = 400
  visualViewport.offsetTop = 80
  visualViewport.dispatchEvent(new Event('resize'))
  flush()
  assert.deepEqual(sent.at(-1).layout, { maxHeight: 320, width: 700, visibleTop: 260, visibleBottom: 660 })
  visualViewport.offsetTop = 92
  visualViewport.dispatchEvent(new Event('scroll'))
  flush()
  assert.deepEqual(sent.at(-1).layout, { maxHeight: 320, width: 700, visibleTop: 272, visibleBottom: 672 })
  window.dispatchEvent(new Event('resize'))
  flush()
  assert.equal(sent.length, 5, 'an unchanged layout does not send another message')
  chat.dispatchEvent(new Event('scroll'))
  cleanup()
  assert.equal(frames.size, 0)
  assert.equal(watched.size, 0)
  chat.dispatchEvent(new Event('scroll'))
  visualViewport.dispatchEvent(new Event('resize'))
  assert.equal(frames.size, 0)
})

test('host clips to the chat without a floating input, and reports an empty interval outside it', () => {
  const { chat, frame, composer, window, sent, flush } = fixture()
  composer.css.position = 'static'
  window.dispatchEvent(new Event('resize'))
  flush()
  assert.equal(sent.at(-1).layout.visibleBottom, 846)
  frame.rect.top = 802
  chat.dispatchEvent(new Event('scroll'))
  flush()
  assert.deepEqual(sent.at(-1).layout, { maxHeight: 614, width: 700, visibleTop: 0, visibleBottom: 0 })
})

test('sandbox bridge validates and retains the coordinate pair without changing the height budget', () => {
  const react = { createElement: (type, props, ...children) => ({ type, props, children }), useEffect: () => {}, useRef: current => ({ current }),
    useState: initial => [typeof initial === 'function' ? initial() : initial, () => {}], useMemo: fn => fn(), useCallback: fn => fn }
  const plugin = load({}, {}, react)
  const iframe = plugin.SettledCard(card).children.flat().find(child => child?.props?.className === 'dsh-ui-html-frame').children[0]
  const script = iframe.props.srcDoc.match(/<script>([\s\S]+?)<\/script>/)[1]
  const dispatched = [], vars = [], messages = []
  const parent = { postMessage: value => messages.push(value) }
  const window = new EventTarget()
  for (const type of ['dsh:layout', 'dsh:state']) window.addEventListener(type, event => dispatched.push(event))
  const document = { documentElement: { style: { setProperty: (...args) => vars.push(args) } } }
  vm.runInNewContext(script, { window, parent, document, CustomEvent, setTimeout: () => {} })
  const receive = (layout, origin = parent) => window.dispatchEvent(Object.assign(new Event('message'), {
    source: origin, data: { __dshUiHost: 1, v: 1, layout },
  }))
  const legacy = { maxHeight: 600, width: 700 }, visible = { ...legacy, visibleTop: 1024.5, visibleBottom: 1542 }
  receive(visible, {})
  assert.deepEqual(plain(window.dsh.layout), {})
  receive(legacy)
  receive(visible)
  assert.equal(dispatched.length, 2)
  receive(visible)
  receive({ ...visible, maxHeight: 901 })
  assert.equal(dispatched.length, 2, 'duplicates and invalid budgets do not dispatch')
  assert.deepEqual(plain(window.dsh.layout), visible)
  for (const change of [{ visibleTop: -1 }, { visibleBottom: NaN }, { visibleBottom: 1024 }, { visibleBottom: undefined }, { visibleBottom: '1542' }]) {
    receive(visible)
    const before = dispatched.length
    receive({ ...visible, ...change })
    assert.equal(dispatched.length, before + 1)
    assert.deepEqual(plain(window.dsh.layout), legacy)
  }
  const empty = { ...legacy, visibleTop: 2700, visibleBottom: 2700 }
  receive(empty)
  assert.deepEqual(plain(window.dsh.layout), empty)
  assert.ok(dispatched.every(event => event.type === 'dsh:layout'))
  assert.deepEqual(plain(dispatched.at(-1).detail), empty)
  assert.deepEqual(vars, [['--dsh-ui-max-height', '600px']])
  assert.equal(messages.filter(value => value.__dshUiSize === 1).length, 1)
})
