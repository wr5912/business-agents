import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { createFaultReportArtifacts } from '../dsh/managed/fault-report-artifacts.mjs'

// Uses the same optional Playwright module as business-presentation.browser.mjs.
assert.ok(process.env.SECOPS_PLAYWRIGHT_MODULE, 'Set SECOPS_PLAYWRIGHT_MODULE to playwright-core/index.mjs')
const { chromium } = await import(pathToFileURL(process.env.SECOPS_PLAYWRIGHT_MODULE).href)
const template = await readFile(new URL('../dsh/workspace/.agents/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')
const runId = 'run-preview-browser-fixture'
const evidence = { id: 'service-check', run_id: runId, check: 'portEvidence', execution_status: 'completed',
  raw_receipt_refs: [{ run_id: runId, receipt_id: 'service-receipt' }] }
const recommendation = { evidenceRefs: [evidence.id], completionCriteria: '确认目标主机的监听状态、观测时刻与采集来源。' }
const fixture = {
  kind: 'business-access', run_id: runId,
  scope: { source: { ip: '192.0.2.10' }, target: { ip: '198.51.100.20' }, protocol: 'tcp', port: 8080 },
  causes: [{ id: 'source-abnormal' }, { id: 'target-offline' }, { id: 'policy-block', title: '策略阻断' },
    { id: 'link-abnormal' }, { id: 'service-not-listening' }, { id: 'authentication' }],
  items: [evidence],
  unified_conclusion: {
    primaryRecommendation: { ...recommendation, title: '核对服务监听进程' },
    followupRecommendations: [
      { ...recommendation, title: '核对服务进程状态' },
      { ...recommendation, title: '核对目标端口的已有观测' },
    ],
  },
  raw_receipts: [{ id: 'service-receipt', raw: { records: Array(35).fill('本地浏览器验收回执') } }],
}
const sha256 = data => createHash('sha256').update(data).digest('hex')
const faultReportArtifacts = createFaultReportArtifacts(template, {
  commit: 'eba2bb38701a606525e7e45cd8f51e64b33095fe',
  sha256: sha256(template),
  rendererSha256: sha256(template.match(/<script data-fault-renderer>([\s\S]*?)<\/script>/u)[1]),
})
const bridge = `<script>
  let layout = {};
  window.dsh = {
    get layout() { return layout; },
    requestResource(action, key) {
      parent.postMessage({action, key}, '*');
      return Promise.resolve();
    }
  };
  addEventListener('message', event => {
    if (event.source !== parent || event.data?.__dshUiHost !== 1 || event.data.v !== 1) return;
    layout = event.data.layout;
    dispatchEvent(new CustomEvent('dsh:layout', {detail: layout}));
  });
</script>`
const document = faultReportArtifacts(fixture).find(artifact => artifact.id === 'chat').body
  .replace('</head>', bridge + '</head>')

const browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox'] })
try {
  for (const { width, height } of [{ width: 1280, height: 768 }, { width: 1440, height: 950 }, { width: 800, height: 640 }]) {
    const page = await browser.newPage({ viewport: { width, height } })
    page.setDefaultTimeout(8000)
    await page.setContent(`<style>
      #chat { position:fixed; inset:78px 0 0; width:min(680px,70vw); margin:auto; overflow:auto; }
      #composer { position:fixed; inset:auto 0 0; height:130px; background:white; }
      iframe { display:block; width:100%; border:0; }
    </style>
    <div id="chat"><div style="height:300px"></div><iframe sandbox="allow-scripts allow-modals"></iframe><div style="height:175px"></div></div>
    <div id="composer">输入区</div>`)
    await page.evaluate(report => {
      const frame = window.document.querySelector('iframe')
      const chat = window.document.querySelector('#chat')
      const composer = window.document.querySelector('#composer')
      const update = () => {
        const rect = frame.getBoundingClientRect()
        const top = Math.max(0, Math.min(rect.height, chat.getBoundingClientRect().top - rect.top))
        const bottom = Math.max(top, Math.min(rect.height, composer.getBoundingClientRect().top - rect.top))
        frame.contentWindow.postMessage({ __dshUiHost: 1, v: 1, layout: {
          maxHeight: Math.floor(innerHeight * .8), width: frame.clientWidth, visibleTop: top, visibleBottom: bottom,
        } }, '*')
      }
      window.fileActions = []
      chat.addEventListener('scroll', update)
      addEventListener('resize', update)
      new ResizeObserver(update).observe(composer)
      addEventListener('message', event => {
        if (event.source !== frame.contentWindow) return
        if (event.data?.action) window.fileActions.push(event.data)
        if (event.data?.__dshUiReady === 1) update()
        if (event.data?.__dshUiSize === 1) {
          const next = event.data.height + 'px'
          if (frame.style.height !== next) {
            frame.style.height = next
            update()
          }
        }
      })
      frame.srcdoc = report
    }, document)
    const frame = page.frameLocator('iframe')
    const chat = page.locator('#chat')
    const composer = page.locator('#composer')
    const open = frame.getByRole('button', { name: '预览报告', exact: true })
    const preview = frame.getByRole('dialog', { name: '报告预览' })
    await open.scrollIntoViewIfNeeded()
    await chat.evaluate(el => { el.scrollTop = el.scrollHeight })
    await open.click()
    await preview.waitFor()

    const settle = () => frame.locator('dialog.preview-dialog').evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    const assertPreviewFits = async () => {
      await settle()
      const box = await preview.boundingBox()
      const input = await composer.boundingBox()
      assert.ok(box && box.y >= 77 && box.y + box.height <= input.y + 1, '预览应完整处于会话标题与输入区之间')
      return box
    }
    await assertPreviewFits()
    const before = await chat.evaluate(el => el.scrollTop)
    await preview.getByRole('link', { name: '2 逐项排查与依据' }).click()
    const toolbar = await preview.locator('.preview-toolbar').boundingBox()
    const heading = await preview.getByRole('heading', { name: '2 逐项排查与依据' }).boundingBox()
    assert.ok(heading.y >= toolbar.y + toolbar.height - 1, '目录跳转后的标题应完整显示在工具栏下方')
    assert.equal(await chat.evaluate(el => el.scrollTop), before, '目录跳转保持会话位置')

    await preview.locator('.preview-content').evaluate(el => { el.scrollTop = el.scrollHeight })
    const box = await assertPreviewFits()
    const tail = await preview.locator('.recovery-note').boundingBox()
    const body = await preview.locator('.preview-content').boundingBox()
    assert.ok(tail.y >= body.y && tail.y + tail.height <= box.y + box.height, '滚至末尾能看到完整的恢复复验')
    await preview.locator('.next-item [data-evidence-ref]').last().click()
    const panel = frame.locator('.evidence-panel')
    await panel.getByRole('button', { name: '展开原始证据' }).click()
    await composer.evaluate(el => { el.style.height = '180px' })
    const smaller = await assertPreviewFits()
    const evidenceBox = await panel.boundingBox()
    assert.ok(evidenceBox.y >= smaller.y && evidenceBox.y + evidenceBox.height <= smaller.y + smaller.height + 1, '展开的证据可在缩小的预览内阅读')
    await panel.getByRole('button', { name: '关闭', exact: true }).click()
    await preview.getByRole('button', { name: '下载', exact: true }).click()
    await preview.getByRole('button', { name: '打印', exact: true }).click()
    assert.deepEqual(await page.evaluate(() => window.fileActions.map(({ action, key }) => [action, key])),
      [['download', 'report'], ['print', 'report']])

    await composer.evaluate(el => { el.style.height = '100vh' })
    await frame.locator('dialog.preview-dialog[open]').waitFor({ state: 'detached', timeout: 4000 })
    await composer.evaluate(el => { el.style.height = '130px' })
    await settle()
    await open.click()
    await assertPreviewFits()
    await page.close()
    console.log(`排故预览回归通过 ${width}×${height}`)
  }
} finally {
  await browser.close()
}
