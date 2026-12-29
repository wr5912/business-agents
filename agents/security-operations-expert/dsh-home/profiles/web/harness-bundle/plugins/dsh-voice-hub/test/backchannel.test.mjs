/** 验证短应答词表、归一化及整段匹配。让位收帧由 hold-clear.test.mjs 驱动打包客户端验证。 */
import assert from 'node:assert/strict'
import { build } from 'esbuild'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
const tmp = mkdtempSync(join(tmpdir(), 'dsh-vm-bc-'))
const out = join(tmp, 'asr.mjs')

// bundle + platform neutral：asr.ts 顶层 matchBackchannel 是纯函数，可独立提取
await build({
  entryPoints: [join(here, '..', 'src', 'asr.ts')],
  outfile: out,
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  // 屏蔽 native 模块（sherpa-onnx 等）：matchBackchannel 不依赖它们
  external: ['sherpa-onnx'],
  logLevel: 'silent',
})
const { matchBackchannel } = await import(pathToFileURL(out).href)

let passed = 0
const t = (name, fn) => {
  fn()
  passed++
  console.log(`  ✓ ${name}`)
}

console.log('matchBackchannel 词表正例')
t('"嗯" ✓', () => assert.equal(matchBackchannel('嗯'), true))
t('"嗯嗯" ✓（双字）', () => assert.equal(matchBackchannel('嗯嗯'), true))
t('"哎" ✓', () => assert.equal(matchBackchannel('哎'), true))
t('"呃" ✓', () => assert.equal(matchBackchannel('呃'), true))
t('"哦" ✓', () => assert.equal(matchBackchannel('哦'), true))
t('"噢" ✓', () => assert.equal(matchBackchannel('噢'), true))
t('"对" ✓', () => assert.equal(matchBackchannel('对'), true))
t('"好" ✓', () => assert.equal(matchBackchannel('好'), true))
t('"行" ✓', () => assert.equal(matchBackchannel('行'), true))
t('"是" ✓', () => assert.equal(matchBackchannel('是'), true))
t('"好好" ✓（双字）', () => assert.equal(matchBackchannel('好好'), true))
t('英文 "so/um/uh/yeah/ok" ✓（right=5 字符超 §10 R4b ≤4 上限——plan §7.2/§10 内部冲突，按 §10 严格执行，right 被滤）', () => {
  for (const w of ['so', 'um', 'uh', 'yeah', 'ok']) {
    assert.equal(matchBackchannel(w), true, `"${w}" 应命中`)
  }
  assert.equal(matchBackchannel('right'), false, 'right=5 字符超 ≤4 上限（plan §10 R4b 边界保护）')
})

console.log('matchBackchannel 词表负例')
t('"嗯你好小D" ✗（那是 wake 不是 backchannel；整段匹配非前缀）', () => {
  assert.equal(matchBackchannel('嗯你好小D'), false)
})
t('"好的没问题" ✗（长度 >4 归一化字符）', () => {
  assert.equal(matchBackchannel('好的没问题'), false, '5 字符（好的没问题）超过 ≤4 上限')
})
t('"今天天气不错" ✗（普通短句）', () => {
  assert.equal(matchBackchannel('今天天气不错'), false)
})
t('"嗯啊哦" ✗（3 字但不在词表）', () => {
  assert.equal(matchBackchannel('嗯啊哦'), false)
})
t('空串 ✗', () => assert.equal(matchBackchannel(''), false))
t('纯标点 ✗', () => assert.equal(matchBackchannel('。。'), false))

console.log('matchBackchannel 归一化与边界')
t('"嗯。" ✓（尾随标点被剥）', () => assert.equal(matchBackchannel('嗯。'), true))
t('"  嗯  " ✓（空白被剥）', () => assert.equal(matchBackchannel('  嗯  '), true))
t('"嗯嗯嗯" ✗（3 字连「嗯」不在词表：词表只含「嗯」「嗯嗯」两种）', () => {
  assert.equal(matchBackchannel('嗯嗯嗯'), false)
})
t('大小写不敏感（英文）', () => assert.equal(matchBackchannel('OK'), true))
t('"好呀" ✗（2 字符但「好呀」不是词表词）', () => assert.equal(matchBackchannel('好呀'), false))
t('长度 ≤4 边界：4 字符 "对对对对" 不在词表', () => {
  assert.equal(matchBackchannel('对对对对'), false)
})

console.log('matchBackchannel 与 wakeWord 的本质区别（整段 vs 前缀）')
t('backchannel: 整段匹配——"嗯" 命中（仅 1 字符）', () => {
  assert.equal(matchBackchannel('嗯'), true)
})
t('backchannel: 整段匹配——"嗯你好" 长度 3 但不在词表 → 不命中', () => {
  assert.equal(matchBackchannel('嗯你好'), false)
})

console.log(`\nbackchannel：${passed} 项通过`)
rmSync(tmp, { recursive: true, force: true })
