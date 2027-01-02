import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { createFaultReportArtifacts, describeFaultReportTemplate } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-report-artifacts.mjs'
import { mergeAccessChecks } from '../dsh-home/profiles/web/harness-bundle/plugins/fault-field-verification.mjs'

assert.ok(process.env.SECOPS_PLAYWRIGHT_MODULE, 'Set SECOPS_PLAYWRIGHT_MODULE to playwright-core/index.mjs')
const { chromium } = await import(pathToFileURL(process.env.SECOPS_PLAYWRIGHT_MODULE).href)
const template = await readFile(new URL('../dsh-home/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')
const client = await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/dsh-ui-html/lib/client.js', import.meta.url), 'utf8')
const createArtifacts = createFaultReportArtifacts(template, describeFaultReportTemplate(template, 'a'.repeat(40)))
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const runId = 'run-preview-browser-fixture'
const observed = '2026-12-01T14:36:19Z'
const source = { name: '业务终端', ip: '192.0.2.24' }
const target = { name: '业务服务', ip: '198.51.100.18' }
const gateway = { name: '接入交换机', ip: '192.0.2.1', assetType: 'switch' }
const firewall = { name: '防火墙', ip: '192.0.2.2', assetType: 'firewall' }
const path = { complete: true, nodes: [source, gateway, firewall, target] }
const fact = (id, check, values) => ({ id, check, run_id: runId, execution_status: 'completed', observed_at: observed, ...values })
const access = outcome => ({ check: 'source-access', tool: 'endpoint-observation', reason: '核对源设备访问业务的情况',
  observation: { outcome, observed_at: observed, provider: 'SOC', device_ip: source.ip, target_ip: target.ip, target_port: 443 } })
const flow = fact('f1', 'policyEvidence', {
  flow_summary: { count: 0 }, raw_receipt_refs: [{ run_id: runId, receipt_id: 'flow' }],
})
const statements = {
  confirmed: '防火墙规则 R-318 拒绝了本次访问',
  segment: '查到接口链路异常，故障连接的经过路径待查',
  conflict: '排查证据有冲突，故障位置待核实',
  'not-reproduced': '复验完成，故障未复现',
}
function fixture(type, { auxiliary = false, hasPath = true } = {}) {
  const segment = type === 'segment' || type === 'conflict'
  const record = fact('f2', 'configuration-path', {
    business_path: path,
    link_checks: [
      { object: '业务终端（192.0.2.24） → 接入交换机（192.0.2.1）', status: 'normal' },
      { object: '接入交换机（192.0.2.1） → 防火墙（192.0.2.2）', status: segment ? 'abnormal' : 'unknown', interface: 'GE1/0/7' },
    ],
  })
  const businessOK = fact('response', 'business-auth', { response_verified: true, message: '应用返回了预期响应。' })
  const result = {
    kind: 'business-access', run_id: runId, generated_at: observed,
    scope: { source, target, protocol: 'tcp', port: 443 },
    items: [...(hasPath ? [record] : []), flow, ...(type === 'not-reproduced' ? [businessOK] : [])],
    raw_receipts: [{ id: 'flow', operation: 'get_reachability_policy_flow_evidence', started_at: observed,
      arguments: { srcIp: source.ip, dstIp: target.ip, port: 443 },
      raw: { count: 0, data: { status: 'AVAILABLE', exact: [] }, observed_at: observed, response: '浏览器夹具原始流量回执',
        records: Array.from({ length: 100 }, (_, index) => `回执行 ${index}`), token: 'test-secret' } }],
    unified_conclusion: {
      rootCause: { statusCode: type === 'conflict' ? 'CONFLICT' : 'UNKNOWN' },
      primaryRecommendation: { title: '核对受影响接口的配置及运行状态。', owner: '网络维护方' },
    },
  }
  const [report, , chat] = createArtifacts(result)
  const review = type === 'confirmed' ? { state: 'confirmed', origin: 'original',
    event: { observer: firewall.ip, rule: 'R-318', observed_at: observed } } : undefined
  const observer = { nodeIp: '192.0.2.200' }
  const checks = auxiliary ? [
    { check: 'source-reachability', tool: 'instance-icmp', observation: { observer, outcome: 'reply', target: source.ip, observedAt: observed } },
    { check: 'target-reachability', tool: 'instance-icmp', observation: { observer, outcome: 'reply', target: target.ip, observedAt: observed } },
    { check: 'instance-tcp', tool: 'instance-tcp', observation: { observer, outcome: 'connected', target: target.ip, port: 443, observedAt: observed } },
  ] : type === 'not-reproduced' ? [access('connected')] : [access('refused')]
  return mergeAccessChecks(report.body, { html: chat.body }, runId, checks, { review })
}

// Mount the real client and resource handler with a minimal React test double.
async function mount(page, delivery, { mismatch = false } = {}) {
  await page.setContent('<div class="dsh-ui-html-frame"><iframe class="dsh-ui-html-iframe" sandbox="allow-scripts"></iframe></div>')
  await page.evaluate(({ client, delivery, mismatch }) => {
    const callbacks = []
    const React = {
      createElement: (type, props, ...children) => ({ type, props, children }),
      useRef: current => ({ current }),
      useEffect: run => callbacks.push(run),
      useMemo: run => run(),
      useCallback: run => run,
      useState: initial => [typeof initial === 'function' ? initial() : initial, () => {}],
    }
    let plugin
    window.__ModuleLoader__ = { load: ({ factory }) => { plugin = factory(() => React) } }
    new Function(client)()
    const filename = 'business-access-report.html'
    const file_path = '/' + filename
    const resource = { session_id: 'fixture-session', file_path, filename, bytes: delivery.bytes,
      sha256: mismatch ? '0'.repeat(64) : delivery.sha256 }
    const card = plugin.SettledCard({
      meta: { status: 'static', html: delivery.chat.html, presentation: { schema: 'fault-chat/v1', run_id: 'run-preview-browser-fixture' },
        resources: { report: resource } },
      resourceSessionId: resource.session_id,
      readResource: async (session, path) => {
        if (session !== resource.session_id || path !== file_path) throw Error('Wrong session or path')
        return { ok: true, value: { data: new TextEncoder().encode(delivery.html), offset: 0, eof: true, absolutePath: path } }
      },
      openFile: () => { throw Error('Expected complete report view') },
    })
    const findFrame = node => node?.type === 'iframe' ? node : node?.children?.map(findFrame).find(Boolean)
    const frame = document.querySelector('.dsh-ui-html-iframe')
    const { props } = findFrame(card)
    const css = document.createElement('style')
    css.textContent = card.children.find(node => node?.type === 'style').children[0]
    document.head.append(css)
    props.ref.current = frame
    callbacks.find(run => run.toString().includes('const resourceAction'))()
    addEventListener('message', event => {
      if (event.source === frame.contentWindow && event.data?.__dshUiSize === 1)
        frame.style.height = event.data.height + 'px'
    })
    frame.srcdoc = props.srcDoc
  }, { client, delivery, mismatch })
  return page.frameLocator('.dsh-ui-html-iframe')
}

const browser = await chromium.launch({ executablePath: '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox'] })
const chapters = ['1. 排查概况', '2. 排查记录', '3. 处置建议']
try {
  for (const width of [1280, 768, 360]) {
    for (const [type, finding] of Object.entries(statements)) {
      const delivery = fixture(type)
      const context = await browser.newContext({ viewport: { width, height: 950 }, acceptDownloads: true })
      const page = await context.newPage()
      const errors = []
      page.on('pageerror', error => errors.push(error.message))
      const chat = await mount(page, delivery)
      assert.equal(await chat.locator('#finding-title').textContent(), finding)
      assert.deepEqual(await chat.locator('main h2').allTextContents(), chapters)
      assert.equal(await chat.locator('dialog').count(), 0)
      assert.equal(await chat.locator('.records .evidence-panel:visible').count(), 0)
      assert.equal(await chat.locator('body').evaluate(el => el.scrollWidth <= innerWidth), true)
      assert.deepEqual(await chat.locator('.graph .device-icon .glyph').evaluateAll(
        icons => icons.map(icon => [icon.className, getComputedStyle(icon, '::before').content])
      ), [['glyph screen', '""'], ['glyph switch', '""'], ['glyph wall', '""'], ['glyph server', '""']])
      const rawStep = chat.locator('.step').filter({ has: chat.locator('.raw-label', { hasText: 'SOC 流量查询' }) })
      await rawStep.locator('button.evidence-link').click()
      const flow = rawStep.locator('.raw-evidence').filter({ has: chat.locator('.raw-label', { hasText: 'SOC 流量查询' }) })
      const packet = flow.locator('.log')
      assert.equal(await flow.locator('.raw-label').innerText(), 'SOC 流量查询')
      assert.equal(await flow.locator('.raw-context').innerText(), '192.0.2.24 → 198.51.100.18:443 · 2026-12-01 14:36:19')
      const highlights = ['"status": "AVAILABLE"', '"exact": []']
      assert.deepEqual(await packet.locator('.raw-highlight').allTextContents(), highlights)
      assert.equal(await packet.locator('.raw-highlight').first().evaluate(el => getComputedStyle(el).fontWeight), '750')
      const dimensions = await packet.evaluate(el => ({ height: el.clientHeight, full: el.scrollHeight, overflow: getComputedStyle(el).overflowY }))
      assert.equal(dimensions.overflow, 'auto')
      assert.ok(dimensions.height <= 18 * 16 && dimensions.height < dimensions.full)
      await packet.focus()
      assert.equal(await packet.evaluate(el => el === document.activeElement), true)
      await rawStep.locator('button.evidence-link').click()
      const preview = chat.getByRole('button', { name: '预览报告', exact: true })
      const section = await chat.locator('#overview-title').boundingBox()
      assert.ok(Math.abs(section.y - (await preview.boundingBox()).y) < 8)
      assert.equal(await chat.locator('.wire:has-text("接口状态正常")').getAttribute('class'), 'wire clear')
      const segment = chat.locator(type === 'confirmed' ? '.device.root'
        : type === 'segment' ? '.wire.fault' : type === 'conflict' ? '.wire.conflict' : '.wire.clear')
      const key = await segment.getAttribute('data-evidence')
      const id = 'evidence-' + key
      const reference = chat.locator(`.step > [aria-controls="${id}"]`)
      const mapTop = await chat.locator('.graph').evaluate(el => el.offsetTop)
      await segment.click()
      assert.equal(await reference.getAttribute('aria-expanded'), 'true')
      assert.equal(await chat.locator('#' + id).isVisible(), true)
      assert.equal(await chat.locator('.graph').evaluate(el => el.offsetTop), mapTop)
      await reference.click()
      assert.equal(await segment.getAttribute('aria-expanded'), 'false')
      assert.equal(await chat.locator('#' + id).isVisible(), false)
      assert.equal(await chat.locator('#advice-panel').isVisible(), true)
      await chat.getByRole('button', { name: '收起', exact: true }).click()
      assert.equal(await chat.locator('#advice-panel').isVisible(), false)
      await chat.getByRole('button', { name: '展开', exact: true }).click()
      assert.equal(await chat.locator('#advice-panel .advice-list li').count(), 1)
      const chatUrl = page.url()
      await preview.click()
      const dialog = page.getByRole('dialog', { name: '报告预览', exact: true })
      await dialog.waitFor({ timeout: 4000 })
      assert.deepEqual(await dialog.evaluate(el => {
        const bounds = el.getBoundingClientRect()
        return [bounds.x, bounds.y, bounds.width, bounds.height, innerWidth, innerHeight]
      }), [0, 0, width, 950, width, 950])
      assert.equal(context.pages().length, 1)
      assert.equal(page.url(), chatUrl)
      const report = dialog.frameLocator('iframe')
      await report.getByRole('heading', { name: '故障排查报告' }).waitFor()
      assert.deepEqual(await report.locator('.report-tools button:visible').allTextContents(), ['下载', '打印', '关闭预览'])
      assert.equal(await report.getByRole('heading', { name: '报告预览', exact: true }).count(), 1)
      assert.equal(await report.getByRole('button', { name: '返回排故结果', exact: true }).count(), 0)
      assert.equal(await report.locator('body').evaluate(el => el.scrollWidth <= innerWidth), true)
      assert.equal(await report.locator('main').evaluate(el => el.clientWidth === document.documentElement.clientWidth), true)
      assert.equal(await report.locator('.report-finding').textContent(), finding)
      assert.deepEqual(await report.locator('main h2').allTextContents(), chapters)
      assert.match(await report.locator('main').innerText(), /2026-12-01 14:36:19/u)
      assert.equal(await report.locator('.evidence-panel[hidden], dialog').count(), 0)
      const reportFlow = report.locator('.raw-evidence').filter({ has: report.locator('.raw-label', { hasText: 'SOC 流量查询' }) })
      assert.match(await reportFlow.locator('.json-key').first().textContent(), /"count":/u)
      assert.equal(await reportFlow.locator('.raw-label').innerText(), 'SOC 流量查询')
      assert.deepEqual(await reportFlow.locator('.raw-highlight').allTextContents(), highlights)
      assert.match(await reportFlow.innerText(), /浏览器夹具原始流量回执/u)
      assert.doesNotMatch(await reportFlow.innerText(), /test-secret/u)
      if (width === 1280) {
        const download = page.waitForEvent('download')
        await report.getByRole('button', { name: '下载', exact: true }).click()
        const saved = await download
        const bytes = await readFile(await saved.path())
        assert.equal(saved.suggestedFilename(), 'business-access-report.html')
        assert.equal(hash(bytes), delivery.sha256)
        const offline = await page.context().newPage()
        await offline.setContent(bytes.toString('utf8'))
        assert.equal(await offline.locator('main').innerText(), await report.locator('main').innerText())
        assert.deepEqual(await offline.locator('.raw-highlight').allTextContents(), await report.locator('.raw-highlight').allTextContents())
        await offline.close()
        const popup = page.waitForEvent('popup', { timeout: 4000 })
        await report.getByRole('button', { name: '打印', exact: true }).click()
        const tab = await popup
        const print = tab.frameLocator('iframe')
        const checkbox = print.getByRole('checkbox', { name: '含原始证据' })
        const printButton = print.getByRole('button', { name: '打印', exact: true })
        await checkbox.waitFor()
        assert.equal(await checkbox.isChecked(), false)
        assert.equal(await print.locator('.raw-evidence:visible').count(), 0)
        assert.ok(await print.locator('.evidence-panel:visible').count() > 0)
        await checkbox.check()
        assert.ok(await print.locator('.raw-evidence:visible').count() > 0)
        assert.equal(await print.locator('.raw-label:visible', { hasText: 'SOC 流量查询' }).innerText(), 'SOC 流量查询')
        const printPacket = print.locator('.log').filter({ hasText: '回执行 99' }).first()
        assert.match(await printPacket.innerText(), /回执行 99/u)
        await tab.emulateMedia({ media: 'print' })
        assert.deepEqual(await print.locator('.raw-highlight:visible').allTextContents(), await report.locator('.raw-highlight').allTextContents())
        assert.equal(await checkbox.isVisible(), false)
        assert.equal(await printButton.isVisible(), false)
        assert.equal(await printPacket.evaluate(el => getComputedStyle(el).maxBlockSize), 'none')
        assert.equal(await print.locator('.report-recommendation').isVisible(), true)
        await tab.emulateMedia({ media: 'screen' })
        await checkbox.uncheck()
        assert.equal(await print.locator('.raw-evidence:visible').count(), 0)
        await print.locator('html').evaluate(() => { window.print = () => { document.documentElement.dataset.printed = 'yes' } })
        await printButton.click()
        assert.equal(await print.locator('html').getAttribute('data-printed'), 'yes')
        await tab.close()
        assert.equal(await dialog.isVisible(), true)
      }
      if (width === 360 && type === 'confirmed') {
        await report.getByRole('button', { name: '打印', exact: true }).focus()
        await page.keyboard.press('Escape')
      } else {
        await report.getByRole('button', { name: '关闭预览', exact: true }).click()
      }
      await dialog.waitFor({ state: 'detached', timeout: 4000 })
      assert.equal(context.pages().length, 1)
      assert.equal(await chat.locator('#advice-panel').isVisible(), true)
      await chat.locator('[data-report-preview]:focus').waitFor({ timeout: 4000 })
      assert.deepEqual(errors, [])
      await page.context().close()
    }
  }
  for (const width of [1280, 360]) {
    for (const hasPath of [false, true]) {
      const page = await browser.newPage({ viewport: { width, height: 950 } })
      const chat = await mount(page, fixture('segment', { auxiliary: true, hasPath }))
      const graph = chat.locator('.topology[data-layout="ready"]')
      await graph.waitFor()
      assert.equal(await graph.count(), 1)
      assert.equal(await graph.locator('[data-topology-node]').count(), hasPath ? 5 : 3)
      assert.equal(await graph.locator('g[data-route-type="business"]').count(), hasPath ? 3 : 1)
      assert.equal(await graph.locator('g[data-route-type="probe"]').count(), 2)
      assert.equal(await graph.locator('g[data-link-status="fault"]').count(), hasPath ? 1 : 0)
      const styles = await graph.locator('.device').evaluateAll(nodes => nodes.map(node => {
        const style = getComputedStyle(node)
        return [style.borderTopWidth, style.backgroundColor, style.boxShadow]
      }))
      assert.ok(styles.every(([border, background, shadow]) => border === '0px' && background === 'rgba(0, 0, 0, 0)' && shadow === 'none'))
      if (!hasPath) {
        const original = graph.locator('g[data-route-type="business"][data-link-status="pending"] path')
        assert.match(await original.getAttribute('d'), /^M[^ ]+ L[^ ]+$/u)
        assert.equal(await original.getAttribute('marker-end'), 'url(#fault-arrow-pending)')
        assert.equal(await original.evaluate(path => getComputedStyle(path).strokeDasharray), '5px, 4px')
        assert.equal(await graph.locator('.topology-route-label[data-route-type="business"]').innerText(), '实际访问路径待核实')
      }
      const probeLines = await graph.locator('g[data-route-type="probe"] .topology-route-line').evaluateAll(paths => paths.map(path => {
        const node = path.closest('.topology').querySelector(`[data-topology-node="${path.parentElement.dataset.from}"]`)
        const target = path.closest('.topology').querySelector(`[data-topology-node="${path.parentElement.dataset.to}"]`)
        const tip = path.parentElement.querySelector('.topology-probe-tip')
        const icon = target.querySelector('.device-icon').getBoundingClientRect()
        const topology = path.closest('.topology')
        const index = [...topology.querySelectorAll('.topology-route')].indexOf(path.parentElement)
        const label = topology.querySelector(`[data-route-label="${index}"]`).getBoundingClientRect()
        const canvas = topology.getBoundingClientRect()
        const end = tip.getPointAtLength(tip.getTotalLength())
        return { d: path.getAttribute('d'), dash: getComputedStyle(path).strokeDasharray,
          marker: tip.getAttribute('marker-end'), solid: getComputedStyle(tip).strokeDasharray === 'none',
          upward: node.offsetTop > target.offsetTop, labelClear: label.top >= target.getBoundingClientRect().bottom + 2,
          nearIcon: Math.min(Math.abs(end.x - icon.left + canvas.left), Math.abs(end.x - icon.right + canvas.left)) <= 4
            && end.y + canvas.top > icon.top && end.y + canvas.top < icon.bottom }
      }))
      assert.ok(probeLines.every(line => line.d && line.dash === '6px, 4px' && line.marker && line.solid && line.upward && line.nearIcon && line.labelClear))
      assert.equal(await graph.locator('#fault-arrow-probe').getAttribute('markerWidth'), '13')
      const labelBounds = await graph.locator('.topology-route-label[data-route-type="probe"]').evaluateAll(labels => labels
        .map(label => label.getBoundingClientRect()).map(box => [box.left, box.right]).sort((a, b) => a[0] - b[0]))
      assert.ok(labelBounds[0][1] < labelBounds[1][0])
      const button = graph.getByRole('button', { name: /TCP\/443 可连接/ })
      await button.click()
      const evidence = chat.locator('#' + await button.getAttribute('aria-controls'))
      await evidence.getByText('探测发起点').waitFor()
      assert.equal(await evidence.locator('.raw-label').innerText(), 'TCP 建连探测')
      assert.ok((await evidence.locator('.raw-highlight').allTextContents()).includes('"outcome": "connected"'))
      const frameUrl = await evidence.evaluate(() => location.href)
      const pageUrl = page.url()
      const viewEvidence = chat.locator('.graph').getByRole('button', { name: '查看已展开的依据' })
      if (width === 360) {
        await viewEvidence.focus()
        await page.keyboard.press('Enter')
      } else {
        await viewEvidence.click()
      }
      await evidence.getByText('探测发起点').waitFor()
      const observation = evidence.locator('#observation-' + await button.getAttribute('data-observation'))
      assert.equal(await observation.evaluate(el => el === document.activeElement && location.href === 'about:srcdoc'), true)
      assert.equal(await evidence.evaluate(() => location.href), frameUrl)
      assert.equal(page.url(), pageUrl)
      const location = await observation.boundingBox()
      assert.ok(location && location.y >= -2 && location.y < 950)
      await chat.getByRole('button', { name: '预览报告', exact: true }).click()
      const preview = page.getByRole('dialog', { name: '报告预览', exact: true }).frameLocator('iframe')
      await preview.locator('.topology[data-layout="ready"]').waitFor()
      assert.equal(await preview.locator('.topology [data-topology-node]').count(), hasPath ? 5 : 3)
      assert.equal(await preview.locator('body').evaluate(el => el.scrollWidth <= innerWidth), true)
      await page.close()
    }
  }
  const page = await browser.newPage()
  const chat = await mount(page, fixture('confirmed'), { mismatch: true })
  await chat.getByRole('button', { name: '预览报告', exact: true }).click()
  await chat.getByRole('status').waitFor()
  assert.match(await chat.getByRole('status').textContent(), /SHA-256不一致/u)
  assert.equal(page.context().pages().length, 1)
  assert.equal(await page.getByRole('dialog', { name: '报告预览', exact: true }).count(), 0)
  console.log('Four fault cases at three viewport widths, in-chat preview, original-byte download, print, and digest rejection passed.')
} finally {
  await browser.close()
}
