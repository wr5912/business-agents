import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { after, before, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import vm from 'node:vm'
import { renderAssetPreview } from '../dsh-home/profiles/web/harness-bundle/plugins/asset-onboarding-presentation.mjs'
import { renderInspectionDocument } from '../dsh-home/profiles/web/harness-bundle/plugins/inspection-report-card/template.mjs'
import { injectJsonData } from '../dsh-home/profiles/web/harness-bundle/plugins/business-html.mjs'

const playwright = process.env.SECOPS_PLAYWRIGHT_MODULE
assert.ok(playwright, 'Set SECOPS_PLAYWRIGHT_MODULE to playwright-core/index.mjs')
const { chromium } = await import(pathToFileURL(playwright).href)
const runId = 'run-report-presentation-test'
const rawTime = '2026-11-28T06:20:43.307Z'
const readableTime = '2026-11-28 06:20:43'
const inspection = {
  kind: 'routine', run_id: runId, complete: false,
  scope: { count: 3, assetIds: [10, 11, 12], frozen_at: rawTime },
  checks: {
    status: { items: [{ assetId: 10, ip: '192.0.2.10', facts: { online: 'online' }, observed_at: rawTime }] },
    baseline: { items: [] },
    reachability: { items: [{
      ruleId: 12, ruleName: '核心区隔离规则', status: 'abnormal', ruleType: 'FORBIDDEN',
      srcIp: '192.0.2.10', dstIp: '192.0.2.20', message: '规则要求隔离，已有记录判定不符合。',
    }] },
  },
}
let browser
before(async () => {
  browser = await chromium.launch({
    executablePath: process.env.SECOPS_CHROME || '/usr/bin/google-chrome',
    headless: true, args: ['--no-sandbox'],
  })
})
after(async () => { await browser?.close() })

async function inspect(html, run) {
  const page = await browser.newPage({ viewport: { width: 760, height: 920 } })
  page.setDefaultTimeout(2200)
  try {
    await page.setContent(html)
    await run(page)
  } finally { await page.close() }
}

test('资产卡片显示连续的章号并保持紧凑字体间距', async () => {
  const preview = {
    preview_digest: 'a'.repeat(64), session_id: 'session-asset-presentation',
    table: { columns: [], rows: [] },
    summary: { pending: 0 },
  }
  for (const skipped of [[], [{ ip: '192.0.2.20', name: '主机', assetId: 20 }]]) {
    const html = renderAssetPreview({ ...preview, skipped }, [['扫描范围', '本次清单'], ['台账核对时间', rawTime]])
    await inspect(html, async page => {
      const headings = page.locator('.preview-heading:visible')
      const numbers = await headings.locator('.section-number').allTextContents()
      assert.deepEqual(numbers, skipped.length ? ['1', '2', '3'] : ['1', '2'])
      const left = await headings.evaluateAll(rows => rows.map(row => {
        const [number, title] = row.children
        const range = document.createRange()
        range.selectNodeContents(number)
        return { x: Math.round(range.getBoundingClientRect().left), gap: Math.round(title.getBoundingClientRect().left - range.getBoundingClientRect().right) }
      }))
      assert.equal(new Set(left.map(row => row.x)).size, 1)
      assert.equal(await page.locator('h1').innerText(), '资产纳管核对结果')
      const visible = await page.locator('#overview-facts').innerText()
      assert.ok(visible.includes(readableTime) && !visible.includes(rawTime))
      assert.equal(await page.locator('.table-wrap').isVisible(), false)
      assert.equal(await page.locator('#hint').innerText(), '没有待纳管设备。')
      assert.equal(await page.locator('.toolbar').isVisible(), false)
      assert.ok(left.every(row => row.gap >= 5 && row.gap <= 21))
    })
  }
})

test('巡检从本 Run 区分范围、核实设备与规则异常，并直接显示支撑信息', async () => {
  await inspect(renderInspectionDocument(inspection), async page => {
    assert.match(await page.locator('.result-intro').innerText(), /本次范围\s*3 台设备.*已核实在线状态\s*1 台，2 台待核实/)
    const scope = await page.locator('.source-copy').innerText()
    assert.ok(scope.includes(readableTime) && !scope.includes(rawTime))
    const first = page.locator('.priority-item').first()
    assert.deepEqual(await first.locator('dt').allTextContents(), ['相关对象', '判断依据', '处理建议', '验证方式'])
    assert.match(await first.innerText(), /核心区隔离规则.*192\.0\.2\.10\s*→\s*192\.0\.2\.20/)
    assert.match(await page.locator('[data-summary-dimension=reachability]').innerText(), /不符合要求\s*1\s*条/)
    assert.match(await page.locator('[data-result-dimension=reachability] .check-conclusion').innerText(), /不符合规则 1 条/)
    const entry = first.getByRole('button', { name: /查看不符合要求的规则/ })
    await entry.scrollIntoViewIfNeeded()
    const originalTop = await page.evaluate(() => scrollY)
    await entry.click()
    const results = page.getByRole('dialog')
    assert.equal(await results.locator('select').inputValue(), 'abnormal')
    assert.match(await results.locator('.evidence-row').innerText(), /核心区隔离规则/)
    assert.equal(await page.evaluate(() => scrollY), originalTop)
    await results.getByRole('button', { name: '关闭', exact: true }).click()
    assert.equal(await page.evaluate(() => scrollY), originalTop)
    assert.ok(await entry.evaluate(node => node === document.activeElement))
    await page.locator('[data-result-dimension=status]').getByRole('button', { name: /查看明细/ }).click()
    assert.equal(await page.getByRole('dialog').locator('select').inputValue(), 'all')
    assert.equal(await page.getByRole('dialog').locator('.table-count').isVisible(), false)
    const dialog = page.getByRole('dialog')
    assert.equal(await dialog.locator('.time-value').innerText(), readableTime)
    await dialog.getByRole('button', {name:'查看详情',exact:true}).first().click()
    assert.ok((await dialog.locator('.evidence-grid').innerText()).includes(readableTime))
    assert.ok((await dialog.locator('pre').textContent()).includes(rawTime))
    await page.keyboard.press('Escape')
    assert.equal(await results.isVisible(), false)
  })
})

test('聊天嵌入窗口打开巡检明细保持滚动位置，输入区上方可见', async () => {
  const page = await browser.newPage({ viewport: { width: 900, height: 680 } })
  try {
    await page.setContent('<style>#chat{height:480px;overflow:auto;width:660px;margin:56px auto}iframe{width:100%;border:0;display:block}</style>'
      + '<div id="chat"><div style="height:320px"></div><iframe height="1500"></iframe></div>')
    const frame = await (await page.locator('iframe').elementHandle()).contentFrame()
    await frame.setContent(renderInspectionDocument(inspection))
    const entry = frame.getByRole('button', { name: /查看不符合要求的规则/ })
    await entry.scrollIntoViewIfNeeded()
    const before = await page.evaluate(() => {
      const chat = document.querySelector('#chat')
      const frame = chat.querySelector('iframe')
      const clip = chat.getBoundingClientRect(), bounds = frame.getBoundingClientRect()
      frame.contentWindow.dsh = { layout: { visibleTop: clip.top - bounds.top, visibleBottom: clip.bottom - bounds.top, maxHeight: clip.height } }
      return chat.scrollTop
    })
    await entry.click()
    const results = frame.getByRole('dialog', { name: /不符合要求的规则/ })
    const bounds = await results.boundingBox(), clip = await page.locator('#chat').boundingBox()
    assert.ok(bounds && bounds.y >= clip.y && bounds.y + bounds.height <= clip.y + clip.height)
    assert.equal(await page.locator('#chat').evaluate(n => n.scrollTop), before)
    await results.getByRole('button', { name: '关闭', exact: true }).click()
    assert.equal(await page.locator('#chat').evaluate(n => n.scrollTop), before)
  } finally { await page.close() }
})

test('巡检报告预览下载原始文件，打印请求同次巡检的打印文件', async () => {
  const bridge = '<script>window.calls=[];window.dsh={requestResource:(action,key)=>{calls.push([action,key]);return Promise.resolve()}};</script>'
  await inspect(renderInspectionDocument(inspection).replace('</head>', bridge + '</head>'), async page => {
    assert.deepEqual(await page.locator('.report-actions button').allTextContents(), ['完整证据目录', '预览报告'])
    await page.getByRole('button', { name: '完整证据目录' }).click()
    await page.getByRole('dialog', { name: '完整证据目录' }).getByRole('button', { name: /业务互联可达性/ }).click()
    const results = page.getByRole('dialog', { name: '业务互联可达性' })
    await results.waitFor()
    assert.equal(await results.locator('tbody .device-row').count(), 1)
    await results.getByRole('button', { name: '关闭', exact: true }).click()
    await page.getByRole('button', { name: '预览报告' }).click()
    const dialog = page.getByRole('dialog', { name: '报告预览' })
    assert.match(await dialog.innerText(), new RegExp('范围冻结时间 ' + readableTime + '(?![.\\d])'))
    assert.doesNotMatch(await dialog.innerText(), /\d{2}:\d{2}:\d{2}\.\d+|\d{2}:\d{2}:\d{2} UTC/u)
    await dialog.getByRole('button', { name: '下载', exact: true }).click()
    await dialog.getByRole('button', { name: '打印', exact: true }).click()
    assert.deepEqual(await page.evaluate(() => window.calls), [['download', 'report'], ['print', 'print']])
  })
})

test('巡检各章正文和展开面板在宽窄窗口都以第 2 章正文为准', async () => {
  await inspect(renderInspectionDocument(inspection), async page => {
    const results = page.locator('[data-result-dimension=status]')
    assert.match(await page.locator('.report-heading p').innerText(), /本次检查.*设备在线状态.*设备基线.*业务互联/)
    assert.equal(await page.locator('.report-heading nav a').count(), 4)
    assert.equal(await page.locator('.report-heading .report-id').count(), 0)
    assert.equal(await page.locator('.report-footer .report-id').innerText(), runId)
    const scopeNote = page.locator('.report-basis .source-copy > p:last-child')
    assert.match(await scopeNote.innerText(), /本次未执行扫描/)
    assert.ok(await scopeNote.evaluate(n => n.compareDocumentPosition(n.closest('.report-basis').querySelector('footer')) & Node.DOCUMENT_POSITION_FOLLOWING))
    for (const width of [520, 680, 960]) {
      await page.setViewportSize({ width, height: 920 })
      const left = await page.locator([
        '.priority-item .issue-fields dt', '.operator-overview > .overall-verdict',
        '.operator-overview > .result-intro', '.operator-overview > .dimension-summaries',
        '[data-result-dimension=status] .check-conclusion',
        '[data-result-dimension=status] .inspection-details-link', '.report-basis .source-copy',
        '[data-result-dimension=status] h3 .heading-title', '.operator-overview h2 .heading-title',
      ].join(', ')).evaluateAll(nodes => nodes.map(node => Math.round(node.getBoundingClientRect().left)))
      assert.ok(left.length >= 9)
      assert.equal(new Set(left).size, 1, `正文左边界在 ${width}px 宽度应一致，实测 ${left}`)
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
    }
    assert.deepEqual(await page.locator('.section-number').allTextContents(), ['1', '2', '3', '4'])
  })
})

test('巡检基线按原回执区分失败接口，保留已读取报告及每台追踪编号', async () => {
  const firstTrace = 'a'.repeat(32), secondTrace = 'b'.repeat(32)
  const report = { run: { id: 17, templateId: 4 }, findings: [] }
  const readinessFailure = traceId => ({ error: 'ai-soc-ingest/get_admin_baseline_readiness assetId=10：上游 MCP 工具执行失败：'
    + JSON.stringify({ code: 500, msg: '系统繁忙，请稍后重试', timestamp: 1795664770696, traceId })
    + '\n调用上游接口失败：HTTP 500 （GET http://example.invalid/admin/baseline/readiness?assetId=10）' })
  const baseline = { items: [
    { assetId: 10, hostname: '接入设备甲', status: 'failed', reasonCode: 'BASELINE_READ_FAILED', facts: { readiness: readinessFailure(firstTrace), report } },
    { assetId: 11, hostname: '接入设备乙', status: 'failed', facts: { readiness: readinessFailure(secondTrace), report } },
    { assetId: 12, hostname: '接入设备丙', status: 'failed', facts: { report: { error: '调用上游接口失败：HTTP 403 （GET http://example.invalid/admin/baseline/report/latest）' } } },
    { assetId: 13, hostname: '旧版设备记录', status: 'failed', message: '保存的旧版读取失败记录' },
  ] }
  const data = { ...inspection, checks: { ...inspection.checks, baseline } }
  await inspect(renderInspectionDocument(data), async page => {
    const section = page.locator('[data-result-dimension=baseline]')
    const note = await section.locator('.check-note').innerText()
    assert.match(note, /4 台无法判定基线符合性/)
    assert.match(note, /2 台设备的 SOC 基线就绪接口返回 HTTP 500（系统繁忙，请稍后重试）/)
    assert.match(note, /1 台设备的 SOC 最新基线报告接口返回 HTTP 403/)
    assert.match(note, /1 台设备的回执未提供具体失败信息/)
    assert.match(note, /其中 2 台的最新基线报告已读取/)
    assert.equal(note.split('HTTP 500').length - 1, 1)
    await section.getByRole('button', { name: /查看明细/ }).click()
    const results = page.getByRole('dialog')
    assert.match(await results.locator('[data-asset-id="10"]').innerText(), /HTTP 500/)
    await results.locator('[data-asset-id="10"]').getByRole('button', { name: '查看详情' }).click()
    const evidence = results.locator('.evidence-row .evidence-grid')
    assert.match(await evidence.innerText(), /最新基线报告已读取/)
    assert.match(await evidence.innerText(), /GET \/admin\/baseline\/readiness/)
    assert.match(await evidence.innerText(), /2026-11-26 03:46:10/)
    assert.match(await evidence.innerText(), new RegExp(firstTrace))
    assert.doesNotMatch(await evidence.innerText(), /example\.invalid/)
    await results.locator('[data-asset-id="11"]').getByRole('button', { name: '查看详情' }).click()
    assert.match(await evidence.innerText(), new RegExp(secondTrace))
    assert.doesNotMatch(await evidence.innerText(), new RegExp(firstTrace))
    await results.locator('[data-asset-id="13"]').getByRole('button', { name: '查看详情' }).click()
    assert.match(await evidence.innerText(), /保存的旧版读取失败记录/)
    assert.doesNotMatch(await evidence.innerText(), /HTTP|追踪编号/)
  })
})

test('巡检打印报告默认只含摘要与明细，可勾选原始证据', async () => {
  const print = renderInspectionDocument(inspection, { mode: 'report' })
    .replace('<html lang="zh-CN">', '<html lang="zh-CN" data-dsh-file-action="print">')
  await inspect(print, async page => {
    const checkbox = page.getByRole('checkbox', { name: '含原始证据' })
    await checkbox.waitFor()
    assert.equal(await checkbox.isChecked(), false)
    assert.equal(await page.locator('#print-source').isVisible(), false)
    assert.equal(await page.locator('main button, main a, main summary').count(), 0)
    assert.match(await page.locator('[data-print-kind=status]').innerText(), /192\.0\.2\.10/)
    await checkbox.check()
    assert.match(await page.locator('#print-source:visible').innerText(), new RegExp(runId))
    await checkbox.uncheck()
    assert.equal(await page.locator('#print-source').isVisible(), false)
  })
})

test('排故复验使用单列列表，作用不同的复验方式仍随所属操作显示', async () => {
  const template = await readFile(new URL('../dsh-home/skills/fault-analysis/assets/fault-diagnosis.html', import.meta.url), 'utf8')
  const first = { title: '查看监听', owner: '主机管理人员', authorization: '只读核查', completionCriteria: '取得监听记录', verificationMethod: '复核目标端口', evidenceRefs: ['port'] }
  const second = { title: '查看链路', owner: '网络管理人员', authorization: '只读核查', completionCriteria: '取得路径记录', verificationMethod: '复核回程' }
  const report = {
    run_id: runId, kind: 'business-access',
    items: [{ id: 'port', check: 'portEvidence', run_id: runId, execution_status: 'completed', evidence: { status: 'NO_RECORD' } }],
    unified_conclusion: { primaryRecommendation: first, followupRecommendations: [second] },
  }
  const html = injectJsonData(template, '__FAULT_PRESENTATION_DATA__', { report, receipts: [] })
    .replace('{{TITLE}}', '排故回归').replace('{{EVIDENCE_DATA}}', '[]')
  await inspect(html, async page => {
    const next = page.locator('#next-section')
    assert.equal(await next.locator('.next-list').evaluate(list => getComputedStyle(list).display), 'block')
    assert.equal(await next.locator('.next-item').count(), 2)
    assert.equal((await next.innerText()).split('只读核查').length - 1, 1)
    assert.match(await next.locator('.next-item').nth(0).innerText(), /复核目标端口/)
    assert.match(await next.locator('.next-item').nth(1).innerText(), /复核回程/)
    assert.equal(await next.locator('.next-fields dd').first().evaluate(n => getComputedStyle(n).fontSize), '14px')
    assert.equal(await page.locator('.report-footer .report-id').innerText(), runId)
    assert.equal(await page.getByText('具体缺口与未执行检查', { exact: true }).count(), 0)
    const basis = next.locator('.next-evidence')
    assert.equal(await basis.locator('[data-evidence-ref="F1"]').isVisible(), true)
    await page.evaluate(() => { document.documentElement.dataset.dshFileAction = 'print' })
    for (const media of ['screen', 'print']) {
      await page.emulateMedia({ media })
      assert.match(await basis.innerText(), /还没查到这个端口的监听记录/)
      assert.equal(await basis.locator('[data-evidence-ref="F1"]').isVisible(), false)
      assert.equal(await basis.locator('.print-reference').isVisible(), true)
      assert.equal(await basis.locator('.print-reference').innerText(), '[F1]')
    }
  })
})

test('纳管清单可以补齐当前路线必填字段，附件缺部署形态仍可提交', async () => {
  const bridge = '<script>window.dsh={ready:true,emit:()=>Promise.resolve()};</script>'
  for (const route of ['manual', 'adopt', undefined]) {
    const preview = { route, preview_digest: 'a'.repeat(64), session_id: 'asset-required-fields',
      table: { columns: ['序号', 'IP', '名称', '设备类型', '操作系统', '部署形态', '状态'],
        rows: [['1', '192.0.2.11', '', '交换机', '', '', '待补全']] }, summary: { pending: 1 } }
    await inspect(renderAssetPreview(preview, []).replace('</head>', bridge + '</head>'), async page => {
      const confirm = page.locator('#confirm')
      const name = page.getByRole('textbox', { name: '第1行 资产名称' })
      const deploy = page.getByRole('combobox', { name: '第1行 部署形态' })
      assert.equal(await confirm.isDisabled(), true)
      await name.fill('样例交换机')
      assert.equal(await confirm.isEnabled(), route === 'manual')
      if (route !== 'manual') {
        await deploy.fill('物理设备')
        assert.equal(await confirm.isEnabled(), true)
      }
      assert.equal(await page.locator('#body .pill').last().innerText(), '可提交')
    })
  }
})

test('已纳管标题、数量和待纳管章号持续显示，只切换设备表', async () => {
  const preview = {
    preview_digest: 'a'.repeat(64), session_id: 'asset-managed-fold',
    table: { columns: [], rows: [] }, summary: { pending: 0 },
    skipped: [{ ip: '192.0.2.20', name: '主机 A', assetId: 20 }, { ip: '192.0.2.21', name: '主机 B', assetId: 21 }],
  }
  await inspect(renderAssetPreview(preview, [['扫描范围', '本次清单']]), async page => {
    const toggle = page.locator('#managed > summary')
    const brief = page.locator('#managed-brief')
    const table = page.getByRole('table', { name: '已纳管清单', includeHidden: true })
    const direction = () => toggle.evaluate(el => getComputedStyle(el, '::after').transform)
    assert.match(await brief.innerText(), /清单中有 2 台设备已在 SOC 登记/)
    assert.equal(await table.isVisible(), false)
    const left = await page.locator('#managed > summary,.pending-heading').evaluateAll(items =>
      items.map(el => [...el.children].slice(0,2).map(child => Math.round(child.getBoundingClientRect().left))))
    assert.deepEqual(left[0], left[1])
    assert.match(await direction(), /^matrix\(0\.707107, -0\.707107,/)
    await toggle.locator('#managed-title').click()
    assert.equal(await table.locator('tbody tr:visible').count(), 2)
    assert.match(await direction(), /^matrix\(0\.707107, 0\.707107,/)
    await toggle.press('Enter')
    assert.equal(await table.isVisible(), false)
    assert.equal(await brief.isVisible(), true)
    assert.equal(await page.locator('.pending-heading .section-number').innerText(), '3')
  })
})

test('展开 12 条已纳管记录后，待纳管输入项和按钮仍能从对话滚动到达', async () => {
  const preview = {
    preview_digest: 'b'.repeat(64), session_id: 'asset-expanded-layout', route: 'manual',
    table: { columns: ['序号', 'IP', '名称', '设备类型', '操作系统', '部署形态', '状态'],
      rows: [['1', '192.0.2.21', '设备甲', '主机', '', '', '待纳管'], ['2', '192.0.2.22', '设备乙', '主机', '', '', '待纳管']] },
    summary: { candidates: 14, already_managed: 12, pending: 2 },
    skipped: Array.from({ length: 12 }, (_, i) => ({ ip: '192.0.2.' + (i + 1), name: '已登记设备', assetId: i + 1 })),
  }
  const html = renderAssetPreview(preview, [
    ['扫描范围', '192.0.2.1-192.0.2.22'], ['扫描状态', '已完成'], ['地址概况', '范围内 22 个地址'],
    ['发现结果', '本次发现 2 台设备'], ['纳管概要', '已纳管 12 台，待纳管 2 台。尚未新增资产。'],
  ])
  const React = {
    createElement: (type, props, ...children) => ({ type, props, children }),
    useRef: current => ({ current }), useEffect: () => {}, useMemo: callback => callback(),
    useCallback: callback => callback, useState: initial => [typeof initial === 'function' ? initial() : initial, () => {}],
  }
  let plugin
  const client = await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/dsh-ui-html/lib/client.js', import.meta.url), 'utf8')
  vm.runInNewContext(client, { window: { __ModuleLoader__: { load: ({ factory }) => { plugin = factory(() => React) } } } })
  const card = plugin.SettledCard({ callId: 'fixture', meta: { status: 'presented', html, presentation: { schema: 'asset-preview/v1' } } })
  const document = card.children.find(node => node?.props?.className === 'dsh-ui-html-frame').children[0].props.srcDoc
  const page = await browser.newPage({ viewport: { width: 800, height: 560 } })
  try {
    await page.setContent('<iframe sandbox="allow-scripts" style="display:block;width:100%;border:0"></iframe>')
    await page.evaluate(srcdoc => {
      const frame = window.document.querySelector('iframe')
      addEventListener('message', ({ source, data }) => {
        if (source !== frame.contentWindow) return
        if (data?.__dshUiReady === 1) source.postMessage({ __dshUiHost: 1, v: 1, ready: true, layout: { maxHeight: 400 } }, '*')
        if (data?.__dshUiSize === 1) frame.style.height = Math.max(140, data.height) + 'px'
      })
      frame.srcdoc = srcdoc
    }, document)
    const frame = page.frameLocator('iframe')
    const managed = frame.locator('#managed .managed-scroll')
    const confirm = frame.locator('#confirm')
    await frame.locator('#managed > summary').click()
    const figures = await managed.evaluate(element => ({
      managed: element.clientHeight, pending: document.querySelector('.table-wrap').clientHeight,
    }))
    assert.ok(figures.managed >= 300, JSON.stringify(figures))
    assert.ok(figures.pending >= 120, JSON.stringify(figures))
    for (const width of [800, 390]) {
      await page.setViewportSize({ width, height: 560 })
      const name = frame.getByRole('textbox', { name: '第2行 资产名称' })
      await name.fill('设备乙已编辑')
      assert.equal(await name.inputValue(), '设备乙已编辑')
      await confirm.scrollIntoViewIfNeeded()
      const bounds = await confirm.boundingBox()
      assert.ok(bounds.y >= 0 && bounds.y + bounds.height <= 561)
      assert.equal(await confirm.isEnabled(), true)
      assert.ok(await page.evaluate(() => window.scrollY > 0))
    }
  } finally {
    await page.close()
  }
})
