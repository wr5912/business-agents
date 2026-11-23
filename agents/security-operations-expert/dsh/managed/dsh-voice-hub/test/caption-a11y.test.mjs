// 通过宿主配置、客户端引导和实际字幕 slot 验证档位与可访问性。
import assert from 'node:assert/strict'
import { readFileSync, statSync } from 'node:fs'
import { test } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { audioFrame, mountClient } from './voice-client-fixture.mjs'
import { Config, createVoiceSettingsSchema, mountHost } from './voice-host-fixture.mjs'

const clientSource = new URL('../src/client.tsx', import.meta.url)
const clientArtifact = new URL('../lib/client.js', import.meta.url)

test('宿主设置公开明确的字幕档位、默认值与宽度说明', () => {
  const schema = createVoiceSettingsSchema()
  for (const settings of [schema, Config]) {
    const defaults = settings({})
    assert.equal(defaults.captionFontSize, 0)
    assert.equal(defaults.captionMaxWidth, 1)
    for (const font of [0, 1, 2, 3]) assert.equal(settings({ captionFontSize: font }).captionFontSize, font)
    for (const width of [0, 1, 2]) assert.equal(settings({ captionMaxWidth: width }).captionMaxWidth, width)
    assert.throws(() => settings({ captionFontSize: 4 }), /captionFontSize/)
    assert.throws(() => settings({ captionMaxWidth: 3 }), /captionMaxWidth/)
  }
  assert.match(schema.dict.captionFontSize.meta.description, /默认\s*0\s*与现状/)
  const width = schema.dict.captionMaxWidth.meta.description
  assert.match(width, /<686px\s*时\s*窄于/)
  assert.match(width, /≈686px\s*时\s*接近/)
  assert.match(width, />686px\s*时\s*宽于/)
  assert.doesNotMatch(width, />686px\s*时(?:略)?窄于/)
})

function assertCaption(client, expected) {
  const { props, children } = client.render('voice-mode-overlay')
  assert.equal(props.role, 'status')
  assert.equal(props['aria-live'], 'polite')
  const { fontSize, maxWidth, maxHeight, overflow } = props.style
  assert.deepEqual({ fontSize, maxWidth }, expected)
  assert.equal(maxHeight, '30vh')
  assert.equal(overflow, 'hidden')
  const caption = children.find(child => child.type === 'span' && child.props.className === 'dshvm-caption')
  assert.deepEqual(caption.children, ['例行提醒'])
  const { whiteSpace, overflowWrap, wordBreak } = caption.props.style
  assert.deepEqual({ whiteSpace, overflowWrap, wordBreak }, { whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word' })
  const skip = children.find(child => child.type === 'button')
  assert.equal(skip.props['aria-label'], '跳过当前朗读')
  skip.props.onClick()
  assert.deepEqual(client.render('voice-mode-overlay').children, [])
}

for (const [index, fontSize, widthIndex, maxWidth] of [
  [0, 12, 1, '70vw'],
  [1, 14, 0, '50vw'],
  [2, 18, 2, '90vw'],
  [3, 24, 1, '70vw'],
]) {
  test(`宿主引导将字幕档位 ${index}/${widthIndex} 用于实际浮层`, async t => {
    const overrides = index === 0 ? {} : { captionFontSize: index, captionMaxWidth: widthIndex }
    const host = mountHost(t, overrides)
    const response = await host.fetch(new URL('http://127.0.0.1/voice-mode/config'))
    assert.equal(response.status, 200)
    const settings = await response.json()
    assert.equal(settings.captionFontSize, index)
    assert.equal(settings.captionMaxWidth, widthIndex)
    const fetch = t.mock.fn(host.fetch)
    const client = await mountClient(t, { fetch })
    assert.equal(client.bus.ui.boot.captionFontSize, 0)
    assert.equal(client.bus.ui.boot.captionMaxWidth, 1)
    client.render('conversation.input.activity', true)
    await setImmediate()
    assert.equal(fetch.mock.callCount(), 1)
    assert.equal(client.bus.ui.boot.captionFontSize, index)
    assert.equal(client.bus.ui.boot.captionMaxWidth, widthIndex)
    await client.send(audioFrame(1, 0))
    assertCaption(client, { fontSize, maxWidth })
  })
}

test('客户端收到未知字幕档位时使用默认值', async t => {
  const fetch = async () => Response.json({ captionFontSize: 4, captionMaxWidth: 3 })
  const client = await mountClient(t, { fetch })
  client.render('conversation.input.activity', true)
  await setImmediate()
  assert.equal(client.bus.ui.boot.captionFontSize, 0)
  assert.equal(client.bus.ui.boot.captionMaxWidth, 1)
  await client.send(audioFrame(1, 0))
  assertCaption(client, { fontSize: 12, maxWidth: '70vw' })
})

test('检入的浏览器模块装载后实际渲染字幕并注入换行样式', async t => {
  const host = mountHost(t, { captionFontSize: 3, captionMaxWidth: 2 })
  const client = await mountClient(t, { fetch: host.fetch, artifact: readFileSync(clientArtifact, 'utf8') })
  client.render('conversation.input.activity', true)
  await setImmediate()
  await client.send(audioFrame(1, 0))
  assertCaption(client, { fontSize: 24, maxWidth: '90vw' })
  const [style] = client.styleSheets
  assert.equal(style.tagName, 'style')
  assert.match(style.textContent, /\.dshvm-caption\s*\{\s*word-break:\s*break-word;\s*overflow-wrap:\s*anywhere;/)
  assert.ok(statSync(clientArtifact).mtimeMs >= statSync(clientSource).mtimeMs - 500, '需重新构建浏览器模块')
})

test('客户端类型与组件本地引导默认值保持明确的字幕档位', () => {
  const clientSrc = readFileSync(new URL('../src/client.tsx', import.meta.url), 'utf8')
  assert.match(clientSrc, /captionFontSize:\s*0\s*\|\s*1\s*\|\s*2\s*\|\s*3/)
  assert.match(clientSrc, /captionMaxWidth:\s*0\s*\|\s*1\s*\|\s*2/)
  assert.match(clientSrc, /const bootNow[\s\S]*?captionFontSize:\s*0,\s*captionMaxWidth:\s*1/)
})
