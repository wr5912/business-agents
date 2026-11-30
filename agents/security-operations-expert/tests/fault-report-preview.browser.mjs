import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { mergeAccessChecks } from '../dsh/managed/fault-field-verification.mjs'
import { createFaultReportArtifacts } from '../dsh/managed/fault-report-artifacts.mjs'

// Uses the same optional Playwright module as business-presentation.browser.mjs.
assert.ok(process.env.SECOPS_PLAYWRIGHT_MODULE, 'Set SECOPS_PLAYWRIGHT_MODULE to playwright-core/index.mjs')
const { chromium } = await import(pathToFileURL(process.env.SECOPS_PLAYWRIGHT_MODULE).href)
const template = await readFile(new URL('../dsh/workspace/.agents/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')
const runId = 'run-preview-browser-fixture'
const evidence = { id: 'service-check', run_id: runId, check: 'portEvidence', execution_status: 'completed',
  raw_receipt_refs: [{ run_id: runId, receipt_id: 'service-receipt' }] }
const recommendation = { evidenceRefs: [evidence.id], completionCriteria: '确认目标主机的监听状态、观测时刻与采集来源。' }
const observer = { nodeIp: '192.0.2.30' }
const fixture = {
  kind: 'business-access', run_id: runId,
  scope: { source: { ip: '192.0.2.10' }, target: { ip: '198.51.100.20' }, protocol: 'tcp', port: 8080 },
  causes: [{ id: 'source-abnormal', status: 'confirmed' }, { id: 'target-offline' }, { id: 'policy-block', title: '策略阻断' },
    { id: 'link-abnormal' }, { id: 'service-not-listening' }, { id: 'authentication' }],
  items: [evidence, {
    id: 'path-check', run_id: runId, check: 'configuration-path', status: 'partial', execution_status: 'failed',
    business_path: { complete: true, nodes: [...'ABCDE'].map(name => ({ id: `device-${name}`, name })) },
    link_checks: [
      { object: 'B → C', status: 'unknown' },
      { object: 'C → D', status: 'abnormal', interface: 'GE1/0/7', message: 'SOC记录接口链路异常' },
    ],
    request_attempts: [{ name: 'get_graph_path_query', status: 'failed', http_status: 504, error: '查询路径超时' }],
  }, {
    id: 'route-check', run_id: runId, check: 'routeEvidence', execution_status: 'failed',
    request_attempts: [{ name: 'get_reachability_route_candidates', status: 'failed', http_status: 403, error: '路由接口拒绝读取' }],
  }, {
    id: 'flow-check', run_id: runId, check: 'policyEvidence', execution_status: 'completed',
    flow_summary: { count: 0, passed_count: 0, failed_count: 0 },
  }],
  field_checks: [
    { check: 'source-reachability', tool: 'instance-icmp', observation: { outcome: 'reply', target: '192.0.2.10', observer } },
    { check: 'target-reachability', tool: 'instance-icmp', observation: { outcome: 'reply', target: '198.51.100.20', observer } },
    { check: 'instance-tcp', tool: 'instance-tcp', observation: { outcome: 'connected', target: '198.51.100.20', port: 8080, observer } },
  ],
  unified_conclusion: {
    rootCause: { statusCode: 'UNKNOWN' },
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
const artifacts = faultReportArtifacts(fixture)
const delivery = mergeAccessChecks(artifacts.find(artifact => artifact.id === 'report').body,
  { html: artifacts.find(artifact => artifact.id === 'chat').body }, runId, fixture.field_checks)
const hostClient = await readFile(new URL('../dsh/managed/dsh-ui-html/lib/client.js', import.meta.url), 'utf8')
const hostStyle = hostClient.match(/const BUSINESS_CSS = `([\s\S]*?)`/u)[1]
const document = delivery.chat.html
  .replace('<html lang="zh-CN">', '<html lang="zh-CN" data-dsh-business="fault">')
  .replace('</head>', '<style>' + hostStyle + '</style>' + bridge + '</head>')
const verdictColors = element => {
  const verdicts = [...element.querySelectorAll('.judgement-lead,.check-state')]
  return Object.fromEntries(['地址可达', '从当前节点未复现 TCP 建连失败', '端口可连接，业务状态待核查', '本次未检查应用登录'].map(label => [
    label, verdicts.filter(row => row.textContent === label).map(row => getComputedStyle(row).color),
  ]))
}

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
    if (width === 1280) {
      const standalone = await browser.newPage()
      await standalone.setContent(delivery.html)
      for (const surface of [frame.locator('main.fault-answer > .report-content'), preview.locator('.preview-content'),
        standalone.locator('main.fault-answer > .report-content')]) {
        const text = await surface.innerText()
        assert.match(text, /从当前节点未复现 TCP 建连失败[\s\S]*端口可连接，业务状态待核查/u)
        assert.match(text, /从192\.0\.2\.30探测到源、目的地址均有响应/u)
        assert.doesNotMatch(text, /安全运营实例/u)
        assert.match(text, /SOC 业务路径查询失败（get_graph_path_query）：HTTP 504，查询路径超时/u)
        assert.match(text, /SOC 候选路由查询失败（get_reachability_route_candidates）：HTTP 403，路由接口拒绝读取/u)
        assert.match(text, /SOC 策略流量查询成功，所查范围内无匹配记录/u)
        assert.equal(await surface.locator('.overview-facts .path-chain').innerText(), 'A → B → C → D → E')
        assert.match(await surface.locator('.overview-facts .path-alert').innerText(), /C → D（接口 GE1\/0\/7）.*接口链路异常/u)
      }
      for (const [colorScheme, expected] of [
        ['light', ['rgb(40, 107, 84)', 'rgb(136, 92, 30)', 'rgb(82, 97, 109)']],
        ['dark', ['rgb(154, 213, 170)', 'rgb(229, 189, 126)', 'rgb(176, 186, 197)']],
      ]) {
        await page.emulateMedia({ colorScheme })
        await standalone.emulateMedia({ colorScheme })
        const colors = await frame.locator('main.fault-answer > .report-content').evaluate(verdictColors)
        assert.deepEqual(Object.values(colors), [[expected[0], expected[0]], [expected[1]], [expected[1]], [expected[2]]])
        assert.deepEqual(await preview.locator('.preview-content').evaluate(verdictColors), colors)
        assert.deepEqual(await standalone.locator('main.fault-answer > .report-content').evaluate(verdictColors), colors)
        const danger = colorScheme === 'light' ? 'rgb(174, 64, 54)' : 'rgb(240, 162, 153)'
        for (const surface of [frame.locator('main.fault-answer > .report-content'), preview.locator('.preview-content'),
          standalone.locator('main.fault-answer > .report-content')]) {
          const red = await surface.locator('.overview-facts :is(.path-arrow,.path-alert)')
            .evaluateAll(elements => elements.map(element => getComputedStyle(element).color))
          assert.deepEqual(red, [danger, danger])
        }
      }
      await standalone.close()
      await page.emulateMedia({ colorScheme: 'light' })
    }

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
    await page.waitForFunction(() => window.fileActions.length >= 2)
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
