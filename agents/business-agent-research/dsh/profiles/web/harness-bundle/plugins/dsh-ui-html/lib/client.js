/**
 * dsh-ui-html — browser half.
 *
 * Registers the keyed `tool.call.toolview` view for the `show_ui` wire tool
 * name. The view is the only place untrusted HTML ever meets the page, and it
 * does so inside a `sandbox="allow-scripts"` iframe (an opaque origin with no
 * access to the host document), pinned by a generated Content-Security-Policy
 * and driven by a strictly validated `postMessage` bridge.
 *
 * The host half owns the policy: this bundle fetches one read-only description
 * (`/plugins/dsh-ui-html/status`) and applies exactly what the host advertises.
 *
 * @module dsh-ui-html/client
 */

window.__ModuleLoader__.load({
  id: '@eaglezlee/dsh-ui-html',
  factory: (require) => {
    const React = require('react')
    const h = React.createElement

    /** Dictionary namespace owned by this plugin. */
    const NS = 'ui-html'

    /** Simplified Chinese dictionary (the key-set source of truth). */
    const zh = {
      'row.title': '交互式 HTML 界面',
      'row.preparing': '正在准备界面',
      'row.running': '等待你的操作',
      'row.submitted': '已提交',
      'row.sending': '正在发送…',
      'row.settled': '已结束',
      'row.timeout': '等待超时',
      'row.cancelled': '已取消',
      'row.unsupported': '仅展示',
      'row.presented': '已展示',
      'row.static': '只读展示',
      'row.expand': '放大',
      'row.collapse': '缩小',
      'row.inspect': '查看',
      'row.reconnect': '重新连接交互通道',
      'hint.submitted': '交互已回传，模型会接着处理。',
      'hint.settled': '本次交互已结束，继续修改可直接用自然语言说明。',
      'hint.readonly': '本次界面已结束，仅作展示。',
      'err.bridgeOff': '本部署未开启交互回传，界面只能展示；请用自然语言说明你的选择。',
      'err.bridgeDown': '无法连接交互通道，请重新连接；未提交任何操作。',
      'err.forbidden': '交互被宿主拒绝（来源校验未通过）。',
      'err.stale': '该界面已提交过，重复事件被忽略。',
      'err.legacy': '这是旧版清单，请重新生成待纳管清单后编辑。',
      'err.unknown': '该界面已不在等待交互（可能已结束或插件已重载）。',
      'err.noAgent': '所属会话当前不在运行，交互未送达；请在该会话里发言后重试。',
      'err.tooLarge': '交互内容过大，已阻止发送。',
      'err.network': '交互发送失败，请重试。',
      'err.empty': '界面没有可显示的内容。',
    }

    /** English dictionary, checked complete against the zh key set. */
    const en = {
      'row.title': 'Interactive HTML',
      'row.preparing': 'Preparing interface',
      'row.running': 'Waiting for your input',
      'row.submitted': 'Submitted',
      'row.sending': 'Sending…',
      'row.settled': 'Finished',
      'row.timeout': 'Timed out',
      'row.cancelled': 'Cancelled',
      'row.unsupported': 'View only',
      'row.presented': 'Presented',
      'row.expand': 'Expand',
      'row.collapse': 'Shrink',
      'row.inspect': 'Inspect',
      'row.reconnect': 'Reconnect interaction channel',
      'hint.submitted': 'Your interaction was sent back; the model continues from it.',
      'hint.settled': 'This interaction is over. To change the interface, describe it in natural language.',
      'hint.readonly': 'This interface is finished and shown read-only.',
      'err.bridgeOff': 'This deployment disabled interaction return; the interface is view-only. Describe your choice in text instead.',
      'err.bridgeDown': 'Cannot connect to the interaction channel. Reconnect to retry; no action was submitted.',
      'err.forbidden': 'The host rejected the interaction (origin check failed).',
      'err.stale': 'This interface already submitted; the duplicate was ignored.',
      'err.legacy': 'This is an older asset list. Generate a new list before editing.',
      'err.unknown': 'This interface is no longer waiting (finished or the plugin reloaded).',
      'err.noAgent': 'The owning session is not running; the interaction was not delivered. Post a message there and retry.',
      'err.tooLarge': 'The interaction is too large and was not sent.',
      'err.network': 'Sending the interaction failed; please retry.',
      'err.empty': 'The interface has nothing to display.',
    }

    /** Theme tokens the host injects into the widget document. */
    const THEME_TOKENS = [
      '--dsw-alias-bg-base',
      '--dsw-alias-bg-layer-1',
      '--dsw-alias-bg-layer-2',
      '--dsw-alias-bg-overlay',
      '--dsw-alias-border-l1',
      '--dsw-alias-border-l2',
      '--dsw-alias-brand-primary',
      '--dsw-alias-label-primary',
      '--dsw-alias-label-secondary',
      '--dsw-alias-state-error-primary',
      '--dsw-alias-state-idle-primary',
      '--dsw-alias-state-success-primary',
      '--dsw-alias-state-warn-primary',
      '--dsw-specific-sidebar-fill',
    ]

    /** Widget viewport height bounds, in CSS pixels. */
    const MIN_HEIGHT = 140
    const MAX_HEIGHT = 900

    /** Event-name shape the host accepts; mirrored here to fail fast. */
    const EVENT_NAME_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/

    /** Last event each UI instance submitted, so a settled card keeps its detail without a reload. */
    const submittedByUi = new Map()

    /** One in-flight read of the host bridge description per page. */
    let bridgeStatePromise

    /**
     * Resolve the host bridge once per page.
     *
     * Two prefixes are tried: the root-absolute form used by a root-mounted GUI
     * and the document-relative form used by a sub-path mount. The prefix that
     * answered the status read also addresses the event route, so host and
     * browser cannot drift.
     *
     * @returns {Promise<{info: object, prefix: string} | null>} description plus the working prefix.
     */
    function loadBridgeInfo(refresh = false) {
      if (refresh) bridgeStatePromise = undefined
      if (bridgeStatePromise === undefined) {
        // 根路径可能由网关返回 403，子路径才是业务实际挂载；成功才缓存。
        // 两个候选都瞬时失败时不缓存 null，后续点击/提交仍可重试。
        bridgeStatePromise = (async () => {
          const localPrefix = new URL('plugins/dsh-ui-html', window.location.href).pathname.replace(/\/$/, '')
          const managedPrefix = new URL('api/dsh-ui-html', window.location.href).pathname.replace(/\/$/, '')
          const prefixes = [...new Set([managedPrefix, '/api/dsh-ui-html', localPrefix, '/plugins/dsh-ui-html'])]
          for (const prefix of prefixes) {
            try {
              const url = `${prefix}/status`
              const response = await fetch(url, {
                headers: { accept: 'application/json' },
                credentials: 'same-origin',
              })
              if (!response.ok) continue
              const body = await response.json()
              if (body && typeof body === 'object' && body.ok === true) return { info: body, prefix }
            } catch {
              /* try the next candidate */
            }
          }
          return null
        })().then(result => {
          if (result === null) bridgeStatePromise = undefined
          return result
        })
      }
      return bridgeStatePromise
    }

    /**
     * Parse a raw argument string without throwing.
     *
     * @param {string} raw - raw JSON text.
     * @returns {Record<string, unknown>} the parsed object, or an empty object.
     */
    function parseObject(raw) {
      if (typeof raw !== 'string' || raw === '') return {}
      try {
        const value = JSON.parse(raw)
        return typeof value === 'object' && value !== null && !Array.isArray(value) ? value : {}
      } catch {
        return {}
      }
    }

    /**
     * Read the current host theme as token values plus a dark/light flag.
     *
     * @returns {{vars: Record<string, string>, dark: boolean}} the theme snapshot.
     */
    function readTheme() {
      const vars = {}
      let dark = false
      try {
        const root = document.documentElement
        const computed = getComputedStyle(root)
        for (const token of THEME_TOKENS) {
          const value = computed.getPropertyValue(token)
          if (typeof value === 'string' && value.trim() !== '') vars[token] = value.trim()
        }
        const scheme = computed.colorScheme || ''
        dark =
          scheme.includes('dark') ||
          root.classList.contains('dark') ||
          root.getAttribute('data-theme') === 'dark' ||
          (typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches)
      } catch {
        dark = false
      }
      return { vars, dark }
    }

    /**
     * Build the isolated widget document: the model's HTML wrapped so that the
     * CSP meta and the bridge are always in place before any widget script runs.
     *
     * @param {string} userHtml - untrusted model-authored HTML.
     * @param {string} csp - host-authored Content-Security-Policy.
     * @returns {string} the srcdoc document.
     */
    function buildDocument(userHtml, csp, business = '') {
      const head =
        `<meta charset="utf-8">` +
        `<meta http-equiv="Content-Security-Policy" content="${escapeAttribute(csp)}">` +
        `<meta name="viewport" content="width=device-width, initial-scale=1">` +
        `<style>${BASE_CSS}</style>`
      const bridge = `<script>${BRIDGE_SCRIPT}<\/script>` +
        (business === 'inspection' || business === 'fault'
          ? `<script data-dsh-business-headings>${BUSINESS_HEADINGS_SCRIPT}<\/script>` : '')
      let html = typeof userHtml === 'string' ? userHtml : ''
      if (business) {
        html = html.replace(/<html\b/i, `<html data-dsh-business="${business}"`)
        const skin = `<style data-dsh-business-style>${BUSINESS_CSS}</style>`
        html = html.replace(/<\/head\s*>/i, skin + '</head>')
      }

      // The policy meta is only honoured inside <head>, so every branch places
      // it there before any widget markup or script can run.
      if (/<head[^>]*>/i.test(html)) {
        return appendBridge(html.replace(/<head[^>]*>/i, (match) => match + head), bridge)
      }
      if (/<html[^>]*>/i.test(html)) {
        return appendBridge(html.replace(/<html[^>]*>/i, (match) => `${match}<head>${head}</head>`), bridge)
      }
      return `<!doctype html><html><head>${head}</head><body>${appendBridge(html, bridge)}</body></html>`
    }

    /**
     * Place the bridge script last in the document so widget markup exists
     * before it runs, appending it when there is no closing body tag.
     *
     * @param {string} html - document text.
     * @param {string} bridge - the bridge script element.
     * @returns {string} the document with the bridge in place.
     */
    function appendBridge(html, bridge) {
      // Business templates may build a print document inside a script string.
      // Its literal closing tag is not the outer document insertion point.
      const body = [...html.matchAll(/<\/body\s*>/gi)].at(-1)
      if (body) return html.slice(0, body.index) + bridge + html.slice(body.index)
      const root = [...html.matchAll(/<\/html\s*>/gi)].at(-1)
      if (root) return html.slice(0, root.index) + bridge + html.slice(root.index)
      return html + bridge
    }

    /**
     * Escape a string for a double-quoted HTML attribute.
     *
     * @param {string} value - raw text.
     * @returns {string} escaped text.
     */
    function escapeAttribute(value) {
      return String(value).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')
    }

    /** Baseline CSS injected into every widget, expressed in host theme tokens. */
    const BASE_CSS = [
      ':root{color-scheme:light dark;',
      'font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;',
      'font-size:14px;line-height:1.5;',
      'color:var(--dsh-ui-label,var(--dsw-alias-label-primary,#111));',
      'background:transparent}',
      'body{margin:0;padding:12px;background:transparent}',
      '*,*::before,*::after{box-sizing:border-box}',
      'h1,h2,h3{margin:0 0 8px;font-weight:600;line-height:1.3}',
      'h1{font-size:18px}h2{font-size:16px}h3{font-size:15px}',
      'p{margin:0 0 8px}ul,ol{margin:0 0 8px;padding-left:20px}',
      'a{color:var(--dsw-alias-brand-primary,#247bbf)}',
      'button{font:inherit;cursor:pointer;border-radius:6px;border:1px solid var(--dsh-ui-border,var(--dsw-alias-border-l2,#d0d5dd));',
      'background:var(--dsh-ui-surface,var(--dsw-alias-bg-layer-1,#fff));color:inherit;padding:6px 12px}',
      'button:hover{border-color:var(--dsw-alias-brand-primary,#247bbf)}',
      'button[data-primary]{background:var(--dsw-alias-brand-primary,#247bbf);color:#fff;border-color:transparent}',
      'input,select,textarea{font:inherit;color:inherit;padding:6px 8px;border-radius:6px;',
      'border:1px solid var(--dsh-ui-border,var(--dsw-alias-border-l2,#d0d5dd));',
      'background:var(--dsh-ui-surface,var(--dsw-alias-bg-layer-1,#fff));max-width:100%}',
      'table{border-collapse:collapse;width:100%}th,td{padding:6px 8px;text-align:left;',
      'border-bottom:1px solid var(--dsh-ui-border,var(--dsw-alias-border-l1,#e5e7eb))}',
      'code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}',
      '::-webkit-scrollbar{width:10px;height:10px}',
      '::-webkit-scrollbar-thumb{background:var(--dsw-alias-border-l2,#d0d5dd);border-radius:5px}',
    ].join('')

    // One chat-only skin for the three business schemas. Saved artifacts and
    // generic show_ui documents retain their own bytes and presentation.
    const BUSINESS_CSS = `
html[data-dsh-business]{--business-font:ui-sans-serif,system-ui,-apple-system,"Segoe UI","Noto Sans CJK SC","PingFang SC","Microsoft YaHei",sans-serif;--ink:light-dark(#202e25,#e7efe9);--muted:light-dark(#69766d,#a4b1a7);--line:light-dark(#e0e6e0,#354239);--soft:light-dark(#f5f8f4,#252e28);--paper:light-dark(#fff,#1c241f);--business-danger:light-dark(#ae4036,#f0a299);--business-warning:light-dark(#885c1e,#e5bd7e);--business-good:light-dark(#286b54,#9ad5aa);--business-info:light-dark(#386b91,#a3c5de);--green:var(--business-good);--report-risk:var(--business-danger);--report-warning:var(--business-warning);--report-good:var(--business-good);--report-muted:var(--muted);--report-navy:var(--ink);color:var(--ink);font:14px/1.65 var(--business-font);scrollbar-gutter:auto}
html[data-dsh-business] body{margin:0;padding:0;color:var(--ink);background:var(--paper);font:14px/1.65 var(--business-font)}
html[data-dsh-business] :is(main.answer,main.fault-answer){padding:0;margin:0;max-width:none;width:100%;font:14px/1.65 var(--business-font)}
html[data-dsh-business] :is(.report-heading h1,.report-header h1,h1){font:700 21px/1.45 var(--business-font);color:var(--ink);margin:0 0 8px;letter-spacing:0;overflow-wrap:anywhere}
html[data-dsh-business] :is(main.answer .section-heading,main .reply-section-title){display:grid;grid-template-columns:38px minmax(0,1fr);align-items:baseline;font:700 19px/28px var(--business-font);color:var(--ink);margin:0 0 12px;gap:0}
html[data-dsh-business] main .section-number{display:block;min-width:0;height:auto;padding:0;border:0;border-radius:0;background:none;color:inherit;font:inherit;letter-spacing:0}
html[data-dsh-business] :is(main.answer .priority-heading,main.answer .check-heading,.fault-answer .check-heading,.fault-answer .next-heading){display:grid;grid-template-columns:38px minmax(0,1fr);align-items:baseline;gap:0;margin:0 0 8px;font:600 16px/1.65 var(--business-font);color:var(--ink)}
html[data-dsh-business] main.fault-answer .check-heading{grid-template-columns:38px minmax(0,1fr) auto;column-gap:0}
html[data-dsh-business] :is(.heading-title,.check-heading h3,.next-heading h3){min-width:0;overflow-wrap:anywhere}
html[data-dsh-business] :is(.priority-heading h4,.check-heading h3,.next-heading h3){font:600 16px/1.65 var(--business-font);color:var(--ink);margin:0;padding:0;border:0}
html[data-dsh-business] .check-heading .check-state{margin-left:8px}
html[data-dsh-business] :is(main.answer .issue-fact,main.answer .issue-advice){margin-left:38px!important}
html[data-dsh-business] main.answer .issue-advice{padding-left:0;border-left:0}
html[data-dsh-business] :is(.issue-followup,.check-body,.next-objects,.next-basis,.next-owner,.next-details){margin-left:38px}
html[data-dsh-business] .check-section>:is(.check-conclusion,.check-note){margin-left:38px}
html[data-dsh-business] .check-section>:is(.full-results,.vulnerability-records)>summary{margin-left:38px}
html[data-dsh-business] :is(.check-body,.check-conclusion){font-size:14px;line-height:1.65}
html[data-dsh-business] main .report-heading{padding:0 0 16px;margin:0 0 24px;border-bottom:1px solid var(--line)}
html[data-dsh-business] :is(.answer-section,.priority-section,.complete-section,.report-basis){margin-top:28px}
html[data-dsh-business] #overview-section{margin-top:0}
html[data-dsh-business] :is(strong,b){font-weight:600}
html[data-dsh-business] :is(.summary-name,.summary-label,.check-state,summary){font-weight:600}
html[data-dsh-business] .summary-name{font-size:14px}
html[data-dsh-business] :is(.report-id,.report-identity,.report-heading p,.report-header p,.section-note,.result-intro,.table-count,.hint,.status-line,.resource-status){font-size:12px;line-height:1.65;color:var(--muted)}
html[data-dsh-business] :is(.summary-line,.summary-value,.check-observation,.check-judgment,.check-line,.check-lines,.next-item p,.current-judgment p){font-size:14px;line-height:1.65}
html[data-dsh-business] :is(.issue-advice,.issue-advice strong,.issue-followup>summary){color:var(--ink);font-size:14px;line-height:1.65}
html[data-dsh-business] :is(.issue-fact,.issue-followup,.check-note){font-size:12px;line-height:1.65}
html[data-dsh-business] :is(.section-index,.item-number,.priority-number){font-size:12px;color:var(--muted);font-weight:400;min-width:0;white-space:nowrap}
html:is([data-dsh-business=inspection],[data-dsh-business=fault]) :is(.priority-heading,.check-heading,.next-heading)>:is(.item-number,.priority-number){font:inherit;color:inherit}
html[data-dsh-business] :is(.metric-risk,.state-offline,.state-abnormal,.state-failed,.severity-critical,.check-state[data-state=confirmed]){color:var(--business-danger);font-weight:600}
html[data-dsh-business] :is(.metric-warning,.state-warning,.state-conflict,.state-incomplete,.state-has_records,.severity-high,.severity-medium,.check-state[data-state=pending],.evidence-state[data-tone=partial]){color:var(--business-warning);font-weight:600}
html[data-dsh-business] :is(.metric-good,.state-online,.state-normal,.state-passed,.check-state[data-state=refuted]){color:var(--business-good);font-weight:600}
html[data-dsh-business] :is(.metric-neutral,.state-unknown,.state-missing,.state-empty,.state-no_data,.state-no_template,.state-not_applicable,.check-state[data-state=uncovered],.line-label,.receipt-badge,.metric-separator){color:var(--muted)}
html[data-dsh-business] .progress-counts b{color:var(--muted)}
html[data-dsh-business] .progress-counts span:first-child b{color:var(--business-good)}
html[data-dsh-business] .progress-counts span:nth-child(2) b{color:var(--business-warning)}
html[data-dsh-business] :is(.disclosure>summary,.issue-followup>summary,.full-results>summary,.vulnerability-records>summary,.next-details>summary,.raw-source>summary){font:600 12px/1.65 var(--business-font);color:var(--ink);min-height:36px;padding:6px 0;cursor:pointer}
html[data-dsh-business] :is(.time-value,td small){font-size:12px}
html[data-dsh-business] main .prototype-footnote{font-size:12px!important;color:var(--muted);line-height:1.65}
html[data-dsh-business] .source-facts dd{color:var(--ink)}
html[data-dsh-business] :is(.overall-verdict>strong,.pill){font-size:12px;font-weight:600;line-height:1.65;border-radius:4px}
html[data-dsh-business] .overall-verdict>strong{color:var(--business-warning);background:light-dark(#fff6e6,#3d3221);border-color:light-dark(#ead4ae,#725e3d)}
html[data-dsh-business] .p-green{color:var(--business-good);background:light-dark(#eaf4ec,#263d2d)}
html[data-dsh-business] .p-yellow{color:var(--business-warning);background:light-dark(#fff6e6,#3d3221)}
html[data-dsh-business] .p-red{color:var(--business-danger);background:light-dark(#fff0ee,#3e2928)}
html[data-dsh-business] .p-blue{color:var(--business-info);background:light-dark(#eef5fa,#263440)}
html[data-dsh-business] .p-gray{color:var(--muted);background:var(--soft)}
html[data-dsh-business] table{font:400 13px/1.6 var(--business-font)}
html[data-dsh-business] td{font-size:13px;line-height:1.6}
html[data-dsh-business] th{font:600 12px/1.6 var(--business-font);color:var(--muted);background:var(--soft)}
html[data-dsh-business] :is(button,input,select,textarea){font-family:var(--business-font);border-radius:6px}
html[data-dsh-business] button{font-size:12px;font-weight:600}
html[data-dsh-business] :is(input,select){font-size:13px}
html[data-dsh-business] :is(.ip,.idx){font-size:12px}
html[data-dsh-business] :is(button,input,select,summary):focus-visible{outline:2px solid var(--dsw-alias-brand-primary,#247343);outline-offset:2px}
html[data-dsh-business] :is(.report-actions,.resource-actions){display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:12px 0 0}
html[data-dsh-business] :is(.report-actions,.resource-actions) :is(button,a){box-sizing:border-box;min-height:36px;padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:transparent;color:var(--ink);font:600 12px/1.65 var(--business-font);text-decoration:none;cursor:pointer}
html[data-dsh-business] :is(.report-actions,.resource-actions) :is(button,a):hover{background:var(--soft)}
html[data-dsh-business] :is(pre,.receipt-code,.raw-source){font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;max-height:240px;overflow:auto}
html[data-dsh-business] :is(.table-scroll,.receipt-code,.raw-source,pre,.table-wrap){scrollbar-width:thin;scrollbar-color:var(--line) transparent}
html[data-dsh-business] .table-scroll{max-height:405px;overflow:auto;overscroll-behavior:contain}
html[data-dsh-business] ::-webkit-scrollbar{width:8px;height:8px}
html[data-dsh-business] ::-webkit-scrollbar-thumb{background:var(--line);border-radius:4px}
html[data-dsh-business] ::-webkit-scrollbar-thumb:hover{background:var(--muted)}
html[data-dsh-business="asset"] body{font-size:13px}
html[data-dsh-business="asset"] .simple-list{max-height:none}
html[data-dsh-business="asset"] .managed-scroll{max-height:320px}
html[data-dsh-business="asset"] .table-wrap{max-height:440px;flex-shrink:0}
html[data-dsh-business="asset"] :is(.managed-scroll,.table-wrap){overscroll-behavior:auto}
html[data-dsh-business="inspection"],html[data-dsh-business="fault"],html[data-dsh-business="inspection"] body,html[data-dsh-business="fault"] body{height:auto;min-height:0;max-height:none;overflow:visible;scrollbar-gutter:auto}
html[data-dsh-business="inspection"] body,html[data-dsh-business="fault"] body{display:flow-root}
`

    // Display-only numbering: the original saved HTML and structured receipt
    // remain intact, as do subsection numbers and every business value.
    const BUSINESS_HEADINGS_SCRIPT = `(function(){
var labels={"01":"1","02":"2","03":"3","04":"4","05":"5","一、":"1","二、":"2","三、":"3","四、":"4","五、":"5"};
document.querySelectorAll('main h2 > .section-number').forEach(function(node){
var key=node.textContent.trim();if(Object.hasOwn(labels,key))node.textContent=labels[key]+' ';else if(/^[1-5]$/.test(key))node.textContent=key+' ';
});
})();`

    function businessKind(meta) {
      const kinds = { 'asset-preview/v1': 'asset', 'inspection-chat/v1': 'inspection', 'fault-chat/v1': 'fault' }
      return Object.hasOwn(kinds, meta?.presentation?.schema) ? kinds[meta.presentation.schema] : ''
    }

    /**
     * The widget-side bridge. Runs inside the sandboxed document: it can only
     * post a validated, size-capped message to its parent and receive theme
     * data back. It has no network, storage, or host access of its own.
     */
    const BRIDGE_SCRIPT = [
      '(function(){',
      '"use strict";',
      'var settled=false,ready=false,sending=false,error=null,seq=0,theme={},layout={},draft=null;',
      'function state(next){if(next){if(next.settled)settled=true;if(typeof next.ready==="boolean")ready=next.ready;if(typeof next.sending==="boolean")sending=next.sending;if(next.error===null||typeof next.error==="string")error=next.error}if(settled){ready=false;sending=false}try{window.dispatchEvent(new CustomEvent("dsh:state",{detail:{ready:ready&&!settled&&!sending,sending:sending,settled:settled,error:error}}))}catch(e){}}',
      'function safe(value){try{return JSON.parse(JSON.stringify(value===undefined?null:value))}catch(e){return null}}',
      'function publishDraft(id){if(draft)parent.postMessage({__dshUiDraft:1,v:1,requestId:id||null,payload:safe(draft)},"*")}',
      'function emit(name,payload,options){',
      'if(settled||!ready||sending)return false;',
      'var n=typeof name==="string"?name.slice(0,64):"";',
      'var message={__dshUiEvent:1,v:1,name:n,payload:safe(payload),seq:++seq};',
      'var text;try{text=JSON.stringify(message)}catch(e){return false}',
      'if(text.length>((options&&options.maxBytes)||1048576))return false;',
      'state({sending:true,error:null});',
      'try{parent.postMessage(message,"*")}catch(e){state({sending:false,error:"delivery-failed"});return false}',
      'return true}',
      'function reportSize(){try{var b=document.body;',
      'var rect=b&&b.getBoundingClientRect?b.getBoundingClientRect():null;',
      'var height=Math.ceil(rect?rect.height:(b?b.scrollHeight:0));',
      'if(!(height>0))height=80;',
      'parent.postMessage({__dshUiSize:1,v:1,height:height,width:rect?rect.width:0},"*")}catch(e){}}',
      'function applyTheme(next){if(!next)return;theme=next;var vars=next.vars||{};',
      'for(var key in vars){try{document.documentElement.style.setProperty(key,vars[key])}catch(e){}}',
      'try{if(typeof window.dsh.onTheme==="function")window.dsh.onTheme(next)}catch(e){}}',
      'function applyLayout(next){if(!next||!Number.isFinite(next.maxHeight)||next.maxHeight<140||next.maxHeight>900)return;',
      'var top=next.visibleTop,bottom=next.visibleBottom;',
      'if(!Number.isFinite(top)||!Number.isFinite(bottom)||top<0||bottom<top){top=undefined;bottom=undefined}',
      'if(layout.maxHeight===next.maxHeight&&layout.width===next.width&&layout.visibleTop===top&&layout.visibleBottom===bottom)return;',
      'var heightChanged=layout.maxHeight!==next.maxHeight,sizeChanged=heightChanged||layout.width!==next.width;',
      'layout={maxHeight:next.maxHeight,width:next.width};',
      'if(top!==undefined){layout.visibleTop=top;layout.visibleBottom=bottom}',
      'if(heightChanged)document.documentElement.style.setProperty("--dsh-ui-max-height",next.maxHeight+"px");',
      'try{window.dispatchEvent(new CustomEvent("dsh:layout",{detail:layout}))}catch(e){}if(sizeChanged)reportSize()}',
      'var resourcePending=new Map();function requestResource(action,key){return new Promise(function(resolve,reject){if(["preview","download","print"].indexOf(action)<0||typeof key!=="string")return reject(new Error("文件操作无效"));var id=++seq;var timer=setTimeout(function(){resourcePending.delete(id);reject(new Error("文件读取超时，请使用原生文件入口。"))},30000);resourcePending.set(id,{resolve:resolve,reject:reject,timer:timer});parent.postMessage({__dshUiResource:1,v:1,id:id,action:action,key:key},"*")})}',
      'window.dsh={version:1,emit:emit,submit:emit,requestResource:requestResource,setDraft:function(value){if(!settled){draft=safe(value);publishDraft()}},resize:reportSize,get ready(){return ready&&!settled&&!sending},get theme(){return theme},get layout(){return layout},onTheme:null};',
      'window.addEventListener("message",function(event){',
      'if(event.source!==parent)return;var data=event.data;',
      'if(data&&data.__dshFaultPreviewClosed===1){var trigger=document.querySelector("[data-report-preview]");if(trigger)trigger.focus({preventScroll:true});return}',
      'if(data&&data.__dshUiResourceReply===1){var pending=resourcePending.get(data.id);if(pending){clearTimeout(pending.timer);resourcePending.delete(data.id);data.ok?pending.resolve():pending.reject(new Error(data.message||"文件操作失败"))}return}',
      'if(!data||data.__dshUiHost!==1||data.v!==1)return;',
      'if(data.theme)applyTheme(data.theme);if(data.layout)applyLayout(data.layout);',
      'if(data.theme||"ready" in data||"sending" in data||"settled" in data||"error" in data)state(data);if(data.requestDraft)publishDraft(data.requestDraft)});',
      'window.addEventListener("load",reportSize);',
      'window.addEventListener("resize",reportSize);',
      'if(typeof ResizeObserver!=="undefined"){try{new ResizeObserver(reportSize).observe(document.documentElement)}catch(e){}}',
      'if(typeof MutationObserver!=="undefined"){try{new MutationObserver(reportSize).observe(document.documentElement,{childList:true,subtree:true,attributes:true})}catch(e){}}',
      'setTimeout(reportSize,0);setTimeout(reportSize,120);',
      'try{parent.postMessage({__dshUiReady:1,v:1},"*")}catch(e){}',
      '})();',
    ].join('')

    /**
     * Format the model-facing status as one short chrome label.
     *
     * @param {string} status - the result status.
     * @param {(key: string) => string} t - bound translator.
     * @returns {string} the label.
     */
    function statusLabel(status, t) {
      switch (status) {
        case 'interaction':
          return t('row.submitted')
        case 'timeout':
          return t('row.timeout')
        case 'cancelled':
          return t('row.cancelled')
        case 'unsupported':
          return t('row.unsupported')
        case 'presented':
          return t('row.presented')
        case 'static':
          return t('row.static')
        default:
          return t('row.settled')
      }
    }

    /**
     * Render one `show_ui` call as an isolated interactive document.
     *
     * @param {object} props - keyed toolview payload (`ToolCallOwnerProps`) plus the bound translator.
     * @returns {import('react').ReactElement} the tool card.
     */
    // Generic opt-in for HTML that already supplies its own inline controls.
    function embeddedPresentation(html) {
      return (html.match(/<meta\b[^>]*>/gi) || []).some(tag =>
        /\sname\s*=\s*["']dsh-ui-presentation["']/i.test(tag) && /\scontent\s*=\s*["']embedded["']/i.test(tag),
      )
    }

    function useFrameLayout(frameRef, enabled, frameVersion) {
      const [maxHeight, setMaxHeight] = React.useState(MAX_HEIGHT)
      const layout = React.useRef({ maxHeight: MAX_HEIGHT, width: 0 })
      React.useEffect(() => {
        const frame = frameRef.current
        if (!enabled || !frame) return undefined
        const chat = frame.closest('[data-conversation-scroll]')
        const composer = chat?.querySelector(':scope > [data-composer-seat]')
        const clips = []
        let scroller
        for (let node = frame.parentElement; node && node !== document.body; node = node.parentElement) {
          const overflow = window.getComputedStyle(node).overflowY
          if (/^(auto|scroll|hidden|clip)$/.test(overflow)) clips.push(node)
          if (!scroller && /^(auto|scroll)$/.test(overflow)) scroller = node
        }
        const visualViewport = window.visualViewport
        const toFrame = (y, frameRect) => Math.max(0, Math.min(frameRect.height, y - frameRect.top))
        let pending = null
        const measure = () => {
          pending = null
          // Keep the existing height budget independent of the iframe's own height.
          const viewport = visualViewport?.height || window.innerHeight || MAX_HEIGHT
          const available = scroller?.clientHeight > 0 ? Math.min(viewport, scroller.clientHeight) : viewport
          const rect = frame.getBoundingClientRect()
          const width = Math.round(rect.width)
          const minimum = width > 0 && width < 600 ? 400 : 260
          const maxHeight = Math.max(minimum, Math.min(MAX_HEIGHT, Math.floor(Math.min(available, viewport * .8))))
          let top = visualViewport?.offsetTop ?? 0
          let bottom = top + viewport
          for (const node of clips) {
            const clipTop = node.getBoundingClientRect().top + node.clientTop
            top = Math.max(top, clipTop)
            bottom = Math.min(bottom, clipTop + node.clientHeight)
          }
          if (composer) {
            const style = window.getComputedStyle(composer)
            const input = composer.getBoundingClientRect()
            if (/^(sticky|fixed|absolute)$/.test(style.position) && style.visibility === 'visible'
              && input.bottom > top && input.top < bottom && input.height > 0
              && input.right > rect.left && input.left < rect.right) bottom = input.top
          }
          // Report coordinates are relative to the borderless iframe, not the
          // host viewport. An empty intersection has equal endpoints.
          const visibleTop = toFrame(top, rect)
          const visibleBottom = Math.max(visibleTop, toFrame(bottom, rect))
          const old = layout.current
          if (old.maxHeight === maxHeight && old.width === width
            && old.visibleTop === visibleTop && old.visibleBottom === visibleBottom) return
          layout.current = { maxHeight, width, visibleTop, visibleBottom }
          if (old.maxHeight !== maxHeight) setMaxHeight(maxHeight)
          // Geometry updates must not rebind interaction/resource handlers or
          // resend theme/state on each outer scroll. Load/ready also push a snapshot.
          frame.contentWindow?.postMessage({ __dshUiHost: 1, v: 1, layout: layout.current }, '*')
        }
        const schedule = () => { if (pending === null) pending = window.requestAnimationFrame(measure) }
        measure()
        const observer = typeof ResizeObserver === 'function' ? new ResizeObserver(schedule) : null
        for (const node of new Set([frame, frame.closest('[data-chat-flow]'), ...clips, composer])) {
          if (node) observer?.observe(node)
        }
        const scrollTargets = [...clips, window, visualViewport].filter(Boolean)
        for (const target of scrollTargets) target.addEventListener('scroll', schedule, { passive: true })
        window.addEventListener('resize', schedule)
        visualViewport?.addEventListener('resize', schedule)
        return () => {
          observer?.disconnect()
          if (pending !== null) window.cancelAnimationFrame(pending)
          for (const target of scrollTargets) target.removeEventListener('scroll', schedule)
          window.removeEventListener('resize', schedule)
          visualViewport?.removeEventListener('resize', schedule)
        }
      }, [enabled, frameRef, frameVersion])
      return { maxHeight, layout }
    }

    function UiHtmlRow(props) {
      const t = typeof props.t === 'function' ? props.t : (key) => key
      const phase = props.phase
      const block = props.block
      const settled = phase === 'result'
      const preparing = phase === 'preparing'

      const argsRaw = settled
        ? (block && block.call && typeof block.call.argsRaw === 'string' ? block.call.argsRaw : '')
        : block && typeof block.argsRaw === 'string'
          ? block.argsRaw
          : ''

      const args = React.useMemo(() => parseObject(argsRaw), [argsRaw])
      const meta =
        settled && block && typeof block.meta === 'object' && block.meta !== null && !Array.isArray(block.meta)
          ? block.meta
          : null

      const [bridge, setBridge] = React.useState(null)
      const [bridgeChecked, setBridgeChecked] = React.useState(false)
      const [bridgeAttempt, setBridgeAttempt] = React.useState(0)
      const [height, setHeight] = React.useState(MIN_HEIGHT)
      const [expanded, setExpanded] = React.useState(false)
      const [sending, setSending] = React.useState(false)
      const [error, setError] = React.useState(null)
      const [bridgeClosed, setBridgeClosed] = React.useState(false)
      const [submitted, setSubmitted] = React.useState(() => submittedByUi.get(props.callId) ?? null)

      const frameRef = React.useRef(null)
      // React 状态更新前也必须拒绝同一 iframe 的重复投递。
      const deliveryRef = React.useRef(false)

      React.useEffect(() => {
        let alive = true
        setBridgeChecked(false)
        loadBridgeInfo(bridgeAttempt > 0).then((state) => {
          if (!alive) return
          setBridge(state)
          setBridgeChecked(true)
        })
        return () => {
          alive = false
        }
      }, [bridgeAttempt])

      const html = typeof args.html === 'string' ? args.html : ''
      const embedded = embeddedPresentation(html)
      const { maxHeight, layout } = useFrameLayout(frameRef, embedded)
      const title = typeof args.title === 'string' && args.title.trim() !== '' ? args.title.trim() : ''
      const description = typeof args.description === 'string' ? args.description.trim() : ''
      const hint = typeof args.interaction_hint === 'string' ? args.interaction_hint.trim() : ''
      const waits = args.wait_for_interaction === true

      const bridgeEnabled = bridge !== null && bridge.info?.bridgeEnabled === true
      const csp =
        typeof bridge?.info?.csp === 'string'
          ? bridge.info.csp
          : "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'"

      const doc = React.useMemo(() => buildDocument(html, csp), [html, csp])

      /** Push the current host theme (and settle state) into the widget. */
      const pushTheme = React.useCallback(() => {
        const frame = frameRef.current
        if (frame === null || frame.contentWindow === null) return
        const theme = readTheme()
        try {
          frame.contentWindow.postMessage({ __dshUiHost: 1, v: 1, theme, layout: embedded ? layout.current : undefined, ready: bridgeEnabled && !settled && submitted === null && !bridgeClosed, sending, error, settled: settled || submitted !== null || bridgeClosed }, '*')
        } catch {
          /* the frame may have been torn down */
        }
      }, [settled, submitted, bridgeEnabled, bridgeClosed, sending, error, embedded, layout])

      React.useEffect(() => {
        pushTheme()
        const media = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-color-scheme: dark)') : null
        if (media === null) return undefined
        const listener = () => pushTheme()
        if (typeof media.addEventListener === 'function') media.addEventListener('change', listener)
        else if (typeof media.addListener === 'function') media.addListener(listener)
        return () => {
          if (typeof media.removeEventListener === 'function') media.removeEventListener('change', listener)
          else if (typeof media.removeListener === 'function') media.removeListener(listener)
        }
      }, [pushTheme, doc])

      /** Forward one validated widget event to the host bridge. */
      const sendToHost = React.useCallback(
        async (message) => {
          const uiId = typeof props.callId === 'string' ? props.callId : ''
          if (uiId === '') {
            setError(t('err.bridgeDown'))
            return
          }
          const body = { v: 1, uiId, name: message.name, payload: message.payload ?? null }
          let text
          try {
            text = JSON.stringify(body)
          } catch {
            setError(t('err.tooLarge'))
            return
          }
          const maxEventBytes = Number(bridge?.info?.maxEventBytes) || 0
          if (maxEventBytes > 0 && text.length > maxEventBytes) {
            setError(t('err.tooLarge'))
            return
          }
          if (deliveryRef.current) return
          deliveryRef.current = true
          const eventUrl = `${bridge?.prefix ?? '/plugins/dsh-ui-html'}/event`
          setSending(true)
          setError(null)
          let closed = false
          try {
            const response = await fetch(eventUrl, {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'content-type': 'application/json', 'x-dsh-ui-html': '1' },
              body: text,
            })
            const parsed = await response.json().catch(() => null)
            if (response.ok && parsed !== null && parsed.ok === true) {
              closed = true
              const record = { name: body.name, payload: body.payload }
              submittedByUi.set(uiId, record)
              setSubmitted(record)
              return
            }
            const code = parsed !== null && typeof parsed.code === 'string' ? parsed.code : ''
            if (code === 'already-settled') { closed = true; setBridgeClosed(true); setError(t('err.stale')) }
            else if (code === 'no-agent') setError(t('err.noAgent'))
            else if (code === 'legacy-edit') { closed = true; setBridgeClosed(true); setError(t('err.legacy')) }
            else if (code === 'unknown-ui') { closed = true; setBridgeClosed(true); setError(t('err.unknown')) }
            else if (code === 'forbidden') setError(t('err.forbidden'))
            else if (code === 'too-large' || code === 'invalid') setError(t('err.tooLarge'))
            else setError(t('err.network'))
          } catch {
            setError(t('err.network'))
          } finally {
            deliveryRef.current = closed
            setSending(false)
          }
        },
        [bridge, props.callId, t],
      )

      React.useEffect(() => {
        const frame = frameRef.current
        if (frame === null) return undefined
        const onMessage = (event) => {
          if (frame.contentWindow === null || event.source !== frame.contentWindow) return
          const data = event.data
          if (typeof data !== 'object' || data === null) return

          if (data.__dshUiReady === 1) {
            pushTheme()
            return
          }
          if (data.__dshUiSize === 1) {
            const next = Number(data.height)
            if (Number.isFinite(next) && next > 0) {
              setHeight(Math.min(MAX_HEIGHT, Math.max(MIN_HEIGHT, Math.ceil(next))))
            }
            return
          }
          if (data.__dshUiEvent !== 1) return
          if (data.v !== 1) return
          if (submitted !== null || settled || bridgeClosed || !bridgeEnabled || sending) return
          const name = typeof data.name === 'string' ? data.name : ''
          if (!EVENT_NAME_PATTERN.test(name)) return
          const payload = data.payload === undefined ? null : data.payload
          void sendToHost({ name, payload })
        }
        window.addEventListener('message', onMessage)
        return () => window.removeEventListener('message', onMessage)
      }, [pushTheme, sendToHost, submitted, settled, bridgeClosed, bridgeEnabled, sending])

      const status = settled
        ? typeof meta?.status === 'string'
          ? meta.status
          : 'settled'
        : submitted !== null
          ? 'interaction'
          : 'running'

      const summary = preparing
        ? t('row.preparing')
        : statusLabel(status, t)

      const settledRecord =
        submitted ??
        (meta !== null && meta.status === 'interaction' && meta.payload !== null
          ? { name: typeof meta.eventName === 'string' ? meta.eventName : '', payload: meta.payload }
          : null)

      const fallbackLines = []
      if (description !== '') fallbackLines.push(description)
      if (preparing) fallbackLines.push(t('row.preparing'))
      else if (html.trim() === '') fallbackLines.push(t('err.empty'))
      if (settledRecord !== null) {
        fallbackLines.push(`${t('row.submitted')}：${safeText(settledRecord.name)}`)
        fallbackLines.push(safeText(JSON.stringify(settledRecord.payload)))
      }
      if (settled && typeof meta?.note === 'string' && meta.note !== '') fallbackLines.push(meta.note)

      const frameHeight = embedded ? `${Math.min(height, maxHeight)}px` : expanded ? `min(78vh, ${MAX_HEIGHT}px)` : `${height}px`

      return h(
        'div',
        { className: `dsh-ui-html-card${embedded ? ' dsh-ui-html-embedded' : ''}`, 'data-tool': 'show_ui', 'data-state': status, 'data-ui-id': props.callId },
        h('style', { key: 'style' }, CHROME_CSS),
        !embedded && h(
          'div',
          { className: 'dsh-ui-html-head' },
          h('span', { className: 'dsh-ui-html-title' }, title === '' ? t('row.title') : title),
          h('span', { className: 'dsh-ui-html-dot', 'data-state': status, 'aria-hidden': true }),
          h('span', { className: 'dsh-ui-html-summary' }, summary),
          sending ? h('span', { className: 'dsh-ui-html-pending' }, '…') : null,
          h(
            'button',
            {
              type: 'button',
              className: 'dsh-ui-html-toggle',
              onClick: () => setExpanded((value) => !value),
              'aria-expanded': expanded,
            },
            expanded ? t('row.collapse') : t('row.expand'),
          ),
          typeof props.inspect === 'function'
            ? h(
                'button',
                { type: 'button', className: 'dsh-ui-html-toggle', onClick: props.inspect },
                t('row.inspect'),
              )
            : null,
        ),
        !embedded && description !== '' ? h('div', { className: 'dsh-ui-html-desc' }, description) : null,
        !embedded && hint !== '' && !settled ? h('div', { className: 'dsh-ui-html-hint' }, hint) : null,
        h(
          'div',
          { className: 'dsh-ui-html-frame', style: { height: frameHeight } },
          html.trim() === ''
            ? h('div', { className: 'dsh-ui-html-fallback' }, t('err.empty'))
            : h('iframe', {
                ref: frameRef,
                className: 'dsh-ui-html-iframe',
                sandbox: 'allow-scripts',
                referrerPolicy: 'no-referrer',
                title: title === '' ? t('row.title') : title,
                srcDoc: doc,
                onLoad: pushTheme,
              }),
        ),
        !embedded && settledRecord !== null
          ? h(
              'div',
              { className: 'dsh-ui-html-note' },
              `${t('row.submitted')}：${safeText(settledRecord.name)}\n${safeText(JSON.stringify(settledRecord.payload))}`,
            )
          : null,
        !embedded && settled && settledRecord === null
          ? h('div', { className: 'dsh-ui-html-note' }, t('hint.readonly'))
          : null,
        !embedded && !settled && submitted !== null
          ? h('div', { className: 'dsh-ui-html-note' }, t('hint.submitted'))
          : null,
        !settled && bridgeChecked && !bridgeEnabled
          ? h('div', { className: 'dsh-ui-html-note' }, t(bridge === null ? 'err.bridgeDown' : 'err.bridgeOff'),
              h('button', { type: 'button', onClick: () => setBridgeAttempt(value => value + 1) }, t('row.reconnect')))
          : null,
        !preparing && !settled && waits && bridgeChecked && !bridgeEnabled
          ? h('div', { className: 'dsh-ui-html-fallback' }, fallbackLines.join('\n'))
          : null,
        error !== null ? h('div', { className: 'dsh-ui-html-error' }, `${error}\n${fallbackLines.join('\n')}`) : null,
      )
    }

    /**
     * Serialize a value to text for the fallback body without throwing.
     *
     * @param {unknown} value - value to render.
     * @returns {string} text.
     */
    function safeText(value) {
      if (typeof value === 'string') return value
      try {
        const text = JSON.stringify(value)
        return typeof text === 'string' ? text : String(value)
      } catch {
        return String(value)
      }
    }

    /** Chrome styles, kept on host theme tokens so the card matches the host. */
    const CHROME_CSS = [
      '.dsh-ui-html-card{display:flex;flex-direction:column;gap:6px;',
      'border:1px solid var(--dsw-alias-border-l1);border-radius:8px;padding:8px;',
      'background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);min-width:0}',
      '.dsh-ui-html-head{display:flex;align-items:center;gap:6px;min-width:0;flex-wrap:wrap}',
      '.dsh-ui-html-card.dsh-ui-html-embedded{border:0;padding:0;background:transparent;gap:0}',
      '.dsh-ui-html-embedded>.dsh-ui-html-frame{border-radius:0}',
      '.dsh-ui-html-title{font-weight:600;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
      '.dsh-ui-html-summary{color:var(--dsw-alias-label-secondary);font-size:12px;margin-left:auto}',
      '.dsh-ui-html-dot{width:8px;height:8px;border-radius:50%;flex:none;background:var(--dsw-alias-state-idle-primary)}',
      '.dsh-ui-html-dot[data-state=interaction]{background:var(--dsw-alias-state-success-primary)}',
      '.dsh-ui-html-dot[data-state=running]{background:var(--dsw-alias-brand-primary)}',
      '.dsh-ui-html-dot[data-state=timeout],.dsh-ui-html-dot[data-state=unsupported]{background:var(--dsw-alias-state-warn-primary)}',
      '.dsh-ui-html-dot[data-state=cancelled]{background:var(--dsw-alias-state-error-primary)}',
      '.dsh-ui-html-toggle{font:inherit;font-size:12px;padding:2px 8px;border-radius:6px;cursor:pointer;',
      'border:1px solid var(--dsw-alias-border-l2);background:transparent;color:var(--dsw-alias-label-secondary)}',
      '.dsh-ui-html-toggle:hover{color:var(--dsw-alias-label-primary);border-color:var(--dsw-alias-brand-primary)}',
      '.dsh-ui-html-desc{font-size:12px;color:var(--dsw-alias-label-secondary);white-space:pre-wrap}',
      '.dsh-ui-html-hint{font-size:12px;color:var(--dsw-alias-brand-primary)}',
      '.dsh-ui-html-frame{position:relative;overflow:hidden;border-radius:6px;background:var(--dsw-alias-bg-base);min-height:0}',
      '.dsh-ui-html-iframe{width:100%;height:100%;border:0;display:block;background:transparent}',
      '.dsh-fault-report-preview{box-sizing:border-box;position:fixed;inset:0;width:100%;height:100%;',
      'max-width:none;max-height:none;margin:0;padding:0;overflow:hidden;border:0;',
      'background:var(--dsw-alias-bg-base,#fff)}',
      '.dsh-fault-report-preview>iframe{display:block;width:100%;height:100%;border:0}',
      '.dsh-ui-html-fallback,.dsh-ui-html-error,.dsh-ui-html-note{font-size:12px;white-space:pre-wrap;',
      'color:var(--dsw-alias-label-secondary);border:1px dashed var(--dsw-alias-border-l2);border-radius:6px;padding:8px}',
      '.dsh-ui-html-error{color:var(--dsw-alias-state-error-primary);border-style:solid}',
      '.dsh-ui-html-pending{font-size:12px;color:var(--dsw-alias-label-secondary)}',
    ].join('')

    function sha256Fallback(data) {
      const k = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
      ];
      const state = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
      const padded = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64);
      padded.set(data); padded[data.length] = 0x80;
      const view = new DataView(padded.buffer), words = new Uint32Array(64);
      view.setUint32(padded.length - 8, Math.floor(data.length / 0x20000000));
      view.setUint32(padded.length - 4, (data.length * 8) >>> 0);
      const rotate = (value, bits) => (value >>> bits) | (value << (32 - bits));
      for (let offset = 0; offset < padded.length; offset += 64) {
        for (let i = 0; i < 16; i++) words[i] = view.getUint32(offset + i * 4);
        for (let i = 16; i < 64; i++) {
          const x = words[i - 15], y = words[i - 2];
          words[i] = (words[i - 16] + (rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3))
            + words[i - 7] + (rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10))) >>> 0;
        }
        let [a,b,c,d,e,f,g,j] = state;
        for (let i = 0; i < 64; i++) {
          const first = (j + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + words[i]) >>> 0;
          const second = ((rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
          j = g; g = f; f = e; e = (d + first) >>> 0; d = c; c = b; b = a; a = (first + second) >>> 0;
        }
        const values = [a,b,c,d,e,f,g,j];
        for (let i = 0; i < 8; i++) state[i] = (state[i] + values[i]) >>> 0;
      }
      return Array.from(state, value => value.toString(16).padStart(8, '0')).join('');
    }

    async function digest(data) {
      if (!globalThis.crypto?.subtle) return sha256Fallback(data);
      const hash = await globalThis.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(hash), value => value.toString(16).padStart(2, '0')).join('');
    }

    // A resource is declared by trusted tool metadata, never by widget paths.
    async function readVerifiedResource(read, sessionId, resource, signal) {
      if (!sessionId || resource?.session_id !== sessionId || typeof resource.file_path !== 'string'
        || !resource.file_path.startsWith('/') || /[\u0000-\u001f\u007f]/.test(resource.file_path)
        || resource.file_path.split('/').includes('..') || !/^[^/\\\u0000-\u001f]+\.html$/i.test(resource.filename || '')
        || !Number.isSafeInteger(resource.bytes) || resource.bytes <= 0 || resource.bytes > 32 * 1024 * 1024
        || !/^[a-f0-9]{64}$/.test(resource.sha256 || '') || typeof read !== 'function') throw Error('文件不属于当前界面或回执无效。')
      const response = await read(sessionId, resource.file_path, {}, signal)
      if (response?.ok !== true) throw Error('报告文件读取失败。')
      const file = response.value
      if (!(file?.data instanceof Uint8Array) || file.offset !== 0 || file.eof !== true
        || file.absolutePath !== resource.file_path || file.data.byteLength !== resource.bytes
        || file.bytes !== undefined && file.bytes !== resource.bytes) throw Error('报告文件不完整或路径不一致。')
      if (await digest(file.data) !== resource.sha256) throw Error('报告文件SHA-256不一致，已停止交付。')
      signal?.throwIfAborted()
      return file.data
    }

    const faultReportLayout = '<meta name="fault-report-layout" content="2026-12-01">'

    function downloadResource(document, bytes, filename) {
      const url = URL.createObjectURL(new Blob([bytes], { type: 'text/html; charset=utf-8' }))
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      link.hidden = true
      document.body.appendChild(link)
      link.click()
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 60000)
    }

    // Apply the host preview and print controls to verified report bytes.
    const faultReportActionScript = `(() => {
  const toolbar = document.querySelector(".report-preview-bar .toolbar-inner")
  const tools = toolbar.querySelector(".report-tools")
  const title = document.createElement("h2")
  const root = document.documentElement
  const print = tools.querySelector("[data-report-print]")
  const printView = root.dataset.dshFileAction === "print"
  title.textContent = printView ? "打印预览" : "报告预览"
  toolbar.prepend(title)
  if (printView) {
    if (document.querySelector(".raw-evidence")) {
      const label = document.createElement("label")
      const checkbox = document.createElement("input")
      checkbox.type = "checkbox"
      label.className = "fault-print-option"
      label.append(checkbox, "含原始证据")
      tools.prepend(label)
      checkbox.addEventListener("change", () => root.toggleAttribute("data-print-raw", checkbox.checked))
    }
    return
  }
  const close = toolbar.querySelector("[data-preview-back]")
  close.textContent = "关闭预览"
  close.className = "report-action"
  tools.append(close)
  const send = action => parent.postMessage({ __dshFaultPreview: 1, action }, "*")
  print.addEventListener("click", event => {
    event.stopImmediatePropagation()
    send("print")
  }, true)
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") send("back")
  })
  const status = document.createElement("p")
  status.setAttribute("role", "status")
  status.className = "fault-preview-status"
  status.hidden = true
  toolbar.parentElement.append(status)
  addEventListener("message", event => {
    if (event.source !== parent || event.data?.__dshFaultPreviewStatus !== 1) return
    status.textContent = event.data.message
    status.hidden = !status.textContent
  })
})()`
    const faultReportActionHash = 'sha256-rGGc6urM7wdWIse0dtx1UhWvYATxlqBAsTs3V7Xo0+0='

    const faultReportActionStyles = [
      '.report-preview-bar .toolbar-inner{min-height:0;padding:8px 11px;flex-wrap:wrap;gap:6px 9px}',
      '.report-preview-bar h2{margin:0;font-size:14px}',
      '.report-preview-bar .report-tools{flex-wrap:wrap;gap:5px}',
      '.report-preview-bar .report-tools button{min-height:36px;padding:4px 10px;border:1px solid var(--line);',
      'border-radius:6px;background:var(--paper);color:var(--ink);font-size:12px;font-weight:500;white-space:nowrap}',
      '.report-preview-bar .report-tools button:hover{background:var(--page)}',
      '.fault-print-option{display:flex;align-items:center;gap:5px;padding:0 6px;font-size:12px;cursor:pointer}',
      '.fault-preview-status{margin:0;padding:4px 11px;color:var(--fault);font-size:12px}',
      'html[data-dsh-file-action="print"]:not([data-print-raw]) .raw-evidence{display:none}',
      '@media screen{html[data-dsh-file-action="preview"] .report-preview-bar .toolbar-inner{max-width:none}',
      'html[data-dsh-file-action="preview"] .report-document{width:100%;margin:0;border:0;border-radius:0;box-shadow:none}}',
    ].join('')

    function faultReportDocument(html, action) {
      if (!html.includes(faultReportLayout) || !html.includes('data-fault-view="report"')) {
        throw Error('当前报告与排故结果的预览版本不一致。')
      }
      const scriptPolicy = /(<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src )/u
      if (!scriptPolicy.test(html)) throw Error('当前报告缺少预览所需的安全策略。')
      return html.replace(/<html\b/i, `<html data-dsh-file-action="${action}"`)
        .replace(scriptPolicy, `$1'${faultReportActionHash}' `)
        .replace('</head>', `<style>${faultReportActionStyles}</style></head>`)
        .replace('</body>', `<script>${faultReportActionScript}<\/script></body>`)
    }

    function openReportPrintTab() {
      const tab = window.open('', '_blank')
      if (!tab) throw Error('打印预览被浏览器阻止，请允许此页面打开窗口。')
      tab.opener = null
      tab.document.title = '全量打印预览'
      tab.document.body.textContent = '正在核对报告文件…'
      return tab
    }

    function showReportPrintTab(tab, bytes, fault) {
      const document = tab.document
      const preview = document.createElement('iframe')
      preview.setAttribute('sandbox', 'allow-scripts allow-modals')
      preview.title = '全量打印预览'
      preview.style.cssText = 'display:block;border:0;width:100%;height:100vh'
      const html = new TextDecoder().decode(bytes)
      preview.srcdoc = fault ? faultReportDocument(html, 'print') : buildDocument(
        html.replace(/<html\b/i, '<html data-dsh-file-action="print"'),
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'",
      )
      document.body.style.margin = '0'
      document.body.replaceChildren(preview)
    }

    function showFaultReportPreview(anchor, bytes, filename, onClose) {
      const document = anchor.ownerDocument
      const dialog = document.createElement('dialog')
      dialog.className = 'dsh-fault-report-preview'
      dialog.setAttribute('aria-label', '报告预览')
      const preview = document.createElement('iframe')
      preview.setAttribute('sandbox', 'allow-scripts allow-modals')
      preview.referrerPolicy = 'no-referrer'
      preview.title = '故障排查报告'
      preview.srcdoc = faultReportDocument(new TextDecoder().decode(bytes), 'preview')

      const host = document.defaultView
      const onMessage = event => {
        if (!dialog.open || event.source !== preview.contentWindow || event.data?.__dshFaultPreview !== 1) return
        if (event.data.action === 'back') dialog.close()
        if (event.data.action === 'download') downloadResource(document, bytes, filename)
        if (event.data.action === 'print') {
          let tab
          let message = ''
          try {
            tab = openReportPrintTab()
            showReportPrintTab(tab, bytes, true)
          } catch (error) {
            tab?.close()
            message = error.message || '无法打开打印预览。'
          }
          preview.contentWindow.postMessage({ __dshFaultPreviewStatus: 1, message }, '*')
        }
      }
      const detach = () => {
        host.removeEventListener('message', onMessage)
        dialog.remove()
        onClose()
      }
      const closed = () => {
        detach()
        anchor.contentWindow?.postMessage({ __dshFaultPreviewClosed: 1 }, '*')
      }
      dialog.addEventListener('close', closed, { once: true })
      dialog.append(preview)
      anchor.after(dialog)
      try {
        dialog.showModal()
        host.addEventListener('message', onMessage)
      } catch (error) {
        detach()
        throw error
      }
      return () => {
        dialog.removeEventListener('close', closed)
        dialog.close()
        detach()
      }
    }

    /** Required Client services: shared rendering and native file resources. */
    const inject = ['slots', 'locale', 'remote', 'remote.workspaceFiles']

    /** Definition kind and Turn data key; namespaced by package to stay unique. */
    const TURN_CARDS_KEY = 'dsh-ui-html'

    /**
     * Turn-local accumulator for settled `show_ui` results, mirroring the
     * `conversation.chat.turnTail` pattern used by the official deliverables and
     * by dsh-visualize: it folds each successful `show_ui` into Turn data so the
     * conversation body can render a settled card without scanning the raw tool
     * arguments. The HTML travels in the persisted presentation meta.
     *
     * @type {object} a conversation event definition.
     */
    const turnCardsDefinition = {
      kind: TURN_CARDS_KEY,
      match: (event) => {
        if (event.type === 'turn/start') {
          return { id: String(event.data.turn), role: 'start' }
        }
        if (event.type === 'turn/end') return { id: String(event.data.turn), role: 'update' }
        if (event.type !== 'tool/result') return null
        const meta = event.data && typeof event.data === 'object' ? event.data.meta : null
        if (
          typeof meta !== 'object' ||
          meta === null ||
          typeof meta.html !== 'string' ||
          meta.html.trim() === ''
        ) {
          return null
        }
        return { id: String(event.data.turn), role: 'update' }
      },
      start: (context, match) => {
        if (match.event.type !== 'turn/start') {
          throw new Error('dsh-ui-html: turn cards start requires turn/start')
        }
        return { turn: match.event.data.turn, cards: [], ended: false }
      },
      update: (context, match) => {
        if (match.event.type === 'turn/end') return { ...context.state, ended: true }
        if (match.event.type !== 'tool/result') return context.state
        const meta = match.event.data && typeof match.event.data === 'object' ? match.event.data.meta : null
        if (typeof meta !== 'object' || meta === null || typeof meta.html !== 'string' || meta.html.trim() === '') {
          return context.state
        }
        const card = {
          callId: String(
            match.event.data && typeof match.event.data.message === 'object' && match.event.data.message !== null
              ? match.event.data.message.source?.callId ?? ''
              : '',
          ),
          seq: match.event.seq,
          meta,
        }
        if (card.callId === '') return context.state
        if (context.state.cards.some((existing) => existing.callId === card.callId)) return context.state
        return {
          ...context.state,
          cards: [...context.state.cards, card],
        }
      },
      buildLocationData: (context, scope, previous) => {
        if (scope !== 'turn' || context.state === undefined) return null
        const { turn, cards, ended } = context.state
        if (
          previous?.kind === 'turn' &&
          previous.turn === turn &&
          previous.key === TURN_CARDS_KEY &&
          previous.value?.cards === cards && previous.value?.ended === ended
        ) {
          return previous
        }
        return { kind: 'turn', turn, key: TURN_CARDS_KEY, value: { cards, ended } }
      },
    }

    /** Cards settled before the turn's closing reply. */
    function cardsBefore(turn, seq) {
      const state = turn?.data?.get?.(TURN_CARDS_KEY)
      const cards = state?.cards ?? []
      // Asset previews and fault reports can finish the turn with their card.
      return (Array.isArray(cards) ? cards : []).filter((card) =>
        (card.seq < seq || state.ended === true && (
          card.meta?.presentation?.schema === 'asset-preview/v1' && card.meta.status === 'presented'
          || card.meta?.kind === 'fault' && card.meta.presentation?.schema === 'fault-chat/v1' && card.meta.status === 'static'))
        && (!card.meta?.deviceStatus && !card.meta?.deferUntilTurnEnd || state.ended === true))
    }

    /** List turn-tail selector: hand the turn's cards to the host, or decline. */
    function selectTurnCards(owner) {
      const cards = cardsBefore(owner.turn, owner.seq)
      return cards.length === 0 ? null : cards
    }

    const turnListStyle = { display: 'grid', gap: 12, margin: '8px 0 4px' }

    /**
     * Render one `show_ui` result as a body card in the conversation turn tail,
     * mirroring how dsh-visualize surfaces charts. A card whose result is still
     * `presented` stays interactive: the user's submission is posted to the
     * bridge and comes back as a fresh user message, so the conversation
     * continues in the body. Every other status is a stable read-only record.
     *
     * @param {object} props - card descriptor `{ meta, callId, uiId, t }`.
     * @returns {import('react').ReactElement} the card, or null.
     */
    function SettledCard(props) {
      const { meta, callId, uiId, t: tProp } = props
      const t = typeof tProp === 'function' ? tProp : (key) => key
      const cardUiId = typeof uiId === 'string' && uiId !== '' ? uiId : typeof callId === 'string' ? callId : ''
      const awaiting = meta !== null && meta !== undefined && meta.status === 'presented'
      const readonly = meta?.status === 'static'

      const [bridge, setBridge] = React.useState(null)
      const [bridgeChecked, setBridgeChecked] = React.useState(false)
      const [bridgeAttempt, setBridgeAttempt] = React.useState(0)
      const [height, setHeight] = React.useState(MIN_HEIGHT)
      const [frameVersion, setFrameVersion] = React.useState(0)
      const [expanded, setExpanded] = React.useState(false)
      const [submitted, setSubmitted] = React.useState(() =>
        cardUiId === '' ? null : submittedByUi.get(cardUiId) ?? null,
      )
      const [sending, setSending] = React.useState(false)
      const [error, setError] = React.useState(null)
      const [bridgeClosed, setBridgeClosed] = React.useState(false)
      const frameRef = React.useRef(null)
      const closeFaultPreview = React.useRef(null)
      const recoveredFrame = React.useRef(false)
      // React 状态更新前也必须拒绝同一 iframe 的重复投递。
      const deliveryRef = React.useRef(false)

      /** The widget may emit only while its submission has not been delivered. */
      const live = awaiting && submitted === null && !bridgeClosed

      React.useEffect(() => {
        let alive = true
        setBridgeChecked(false)
        loadBridgeInfo(bridgeAttempt > 0).then((state) => {
          if (!alive) return
          setBridge(state)
          setBridgeChecked(true)
        })
        return () => {
          alive = false
        }
      }, [bridgeAttempt])

      const title = typeof meta?.title === 'string' && meta.title.trim() !== '' ? meta.title.trim() : ''
      const description = typeof meta?.description === 'string' ? meta.description.trim() : ''
      const html = typeof meta?.html === 'string' ? meta.html : ''
      const embedded = embeddedPresentation(html)
      const business = embedded ? businessKind(meta) : ''
      const faultPreview = business === 'fault' && html.includes(faultReportLayout)
      const flowWithChat = business === 'asset' || readonly && (business === 'inspection' || business === 'fault')
      const { maxHeight, layout } = useFrameLayout(frameRef, embedded, frameVersion)
      const csp =
        typeof bridge?.info?.csp === 'string'
          ? bridge.info.csp
          : "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'"
      const doc = React.useMemo(() => buildDocument(html, csp, faultPreview ? '' : business), [html, csp, business, faultPreview])
      const frameHeight = flowWithChat ? `${height}px` : embedded ? `${Math.min(height, maxHeight)}px` : expanded ? `min(78vh, ${MAX_HEIGHT}px)` : `${height}px`

      React.useEffect(() => () => closeFaultPreview.current?.(),
        [cardUiId, props.resourceSessionId, meta?.resources?.report?.sha256, frameVersion])

      const pushTheme = React.useCallback(() => {
        const frame = frameRef.current
        if (frame === null || frame.contentWindow === null) return
        const theme = readTheme()
        try {
          frame.contentWindow.postMessage({ __dshUiHost: 1, v: 1, theme, layout: embedded ? layout.current : undefined, ready: bridge?.info?.bridgeEnabled === true && live, sending, error, settled: !live }, '*')
        } catch {
          /* the frame may have been torn down */
        }
      }, [live, bridge, sending, error, embedded, layout])

      /** Forward one validated widget event to the host bridge. */
      const sendToHost = React.useCallback(
        async (message) => {
          if (cardUiId === '') {
            setError(t('err.bridgeDown'))
            return
          }
          const body = { v: 1, uiId: cardUiId, name: message.name, payload: message.payload ?? null }
          let text
          try {
            text = JSON.stringify(body)
          } catch {
            setError(t('err.tooLarge'))
            return
          }
          const maxEventBytes = Number(bridge?.info?.maxEventBytes) || 0
          if (maxEventBytes > 0 && text.length > maxEventBytes) {
            setError(t('err.tooLarge'))
            return
          }
          if (deliveryRef.current) return
          deliveryRef.current = true
          const eventUrl = `${bridge?.prefix ?? '/plugins/dsh-ui-html'}/event`
          setSending(true)
          setError(null)
          let closed = false
          try {
            const response = await fetch(eventUrl, {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'content-type': 'application/json', 'x-dsh-ui-html': '1' },
              body: text,
            })
            const parsed = await response.json().catch(() => null)
            if (response.ok && parsed !== null && parsed.ok === true) {
              closed = true
              const record = { name: body.name, payload: body.payload }
              submittedByUi.set(cardUiId, record)
              setSubmitted(record)
              return
            }
            const code = parsed !== null && typeof parsed.code === 'string' ? parsed.code : ''
            if (code === 'already-settled') { closed = true; setBridgeClosed(true); setError(t('err.stale')) }
            else if (code === 'no-agent') setError(t('err.noAgent'))
            else if (code === 'legacy-edit') { closed = true; setBridgeClosed(true); setError(t('err.legacy')) }
            else if (code === 'unknown-ui') { closed = true; setBridgeClosed(true); setError(t('err.unknown')) }
            else if (code === 'forbidden') setError(t('err.forbidden'))
            else setError(t('err.network'))
          } catch {
            setError(t('err.network'))
          } finally {
            deliveryRef.current = closed
            setSending(false)
          }
        },
        [bridge, cardUiId, t],
      )

      React.useEffect(() => {
        pushTheme()
      }, [pushTheme, doc])

      React.useEffect(() => {
        const frame = frameRef.current
        if (frame === null) return undefined
        const controller = new AbortController()
        let disposed = false, resourceBusy = false
        const resourceAction = async data => {
          const reply = (ok, message) => { if (!disposed) frame.contentWindow?.postMessage({ __dshUiResourceReply: 1, id: data.id, ok, message }, '*') }
          if (resourceBusy) { reply(false, '已有文件操作正在执行。'); return }
          if (!readonly || !['preview', 'download', 'print'].includes(data.action) || !Object.hasOwn(meta?.resources || {}, data.key)) { reply(false, '当前界面没有该文件能力。'); return }
          resourceBusy = true
          let popup
          try {
            const openFaultPreview = data.action === 'preview' && faultPreview && data.key === 'report'
            if (data.action === 'print') popup = openReportPrintTab()
            const resource = meta.resources[data.key]
            const bytes = await readVerifiedResource(props.readResource, props.resourceSessionId, resource, controller.signal)
            if (disposed) { popup?.close(); return }
            if (openFaultPreview) {
              closeFaultPreview.current?.()
              closeFaultPreview.current = showFaultReportPreview(frame, bytes, resource.filename, () => {
                closeFaultPreview.current = null
              })
            } else if (data.action === 'preview') {
              if (typeof props.openFile !== 'function') throw Error('当前无法打开原生文件预览。')
              props.openFile(resource.file_path)
            } else if (data.action === 'download') {
              downloadResource(document, bytes, resource.filename)
            } else {
              showReportPrintTab(popup, bytes, faultPreview && data.key === 'report')
            }
            reply(true)
          } catch (error) { popup?.close(); reply(false, error.message || '文件操作失败。') }
          finally { resourceBusy = false }
        }
        const onMessage = (event) => {
          if (frame.contentWindow === null || event.source !== frame.contentWindow) return
          const data = event.data
          if (typeof data !== 'object' || data === null) return
          if (data.__dshUiResource === 1 && data.v === 1) { void resourceAction(data); return }
          if (data.__dshUiReady === 1) {
            pushTheme()
            return
          }
          if (data.__dshUiSize === 1) {
            // Chromium can retain a zero-layout document after a host moves
            // an iframe. Recreate only an initial read-only document once;
            // never reload an editable form or lose its draft.
            if (embedded && readonly && data.width === 0 && frame.clientWidth > 0 && !recoveredFrame.current) {
              recoveredFrame.current = true
              setTimeout(() => { if (!disposed) setFrameVersion(value => value + 1) }, 250)
            }
            const next = Number(data.height)
            if (Number.isFinite(next) && next > 0) {
              setHeight(flowWithChat ? Math.max(MIN_HEIGHT, Math.ceil(next)) : Math.min(MAX_HEIGHT, Math.max(MIN_HEIGHT, Math.ceil(next))))
            }
            return
          }
          if (!live || bridge?.info?.bridgeEnabled !== true || sending) return
          if (data.__dshUiEvent !== 1) return
          if (data.v !== 1) return
          if (submitted !== null) return
          const name = typeof data.name === 'string' ? data.name : ''
          if (!EVENT_NAME_PATTERN.test(name)) return
          const payload = data.payload === undefined ? null : data.payload
          void sendToHost({ name, payload })
        }
        window.addEventListener('message', onMessage)
        return () => { disposed = true; controller.abort(); window.removeEventListener('message', onMessage) }
      }, [pushTheme, sendToHost, live, submitted, bridge, sending, props.resourceSessionId, props.readResource, props.openFile, meta?.resources, frameVersion, flowWithChat, faultPreview])

      const status = readonly ? 'static' : live ? 'running' : 'settled'
      const summary = readonly ? t('row.static') : live ? t('row.running') : submitted !== null ? t('row.submitted') : t('row.settled')

      return h(
        'div',
        { className: `dsh-ui-html-card${embedded ? ' dsh-ui-html-embedded' : ''}`, 'data-tool': 'show_ui', 'data-state': status, 'data-ui-id': cardUiId, 'data-presentation-ref': readonly && typeof meta?.presentation?.run_id === 'string' ? meta.presentation.run_id : undefined },
        h('style', { key: 'style' }, CHROME_CSS),
        !embedded && h(
          'div',
          { className: 'dsh-ui-html-head' },
          h('span', { className: 'dsh-ui-html-title' }, title === '' ? t('row.title') : title),
          h('span', { className: 'dsh-ui-html-dot', 'data-state': status, 'aria-hidden': true }),
          h('span', { className: 'dsh-ui-html-summary' }, summary),
          h(
            'button',
            {
              type: 'button',
              className: 'dsh-ui-html-toggle',
              onClick: () => setExpanded((value) => !value),
              'aria-expanded': expanded,
            },
            expanded ? t('row.collapse') : t('row.expand'),
          ),
        ),
        !embedded && description !== '' ? h('div', { className: 'dsh-ui-html-desc' }, description) : null,
        h(
          'div',
          { className: 'dsh-ui-html-frame', style: { height: frameHeight } },
          html.trim() === ''
            ? h('div', { className: 'dsh-ui-html-fallback' }, t('err.empty'))
            : h('iframe', {
                key: frameVersion,
                ref: frameRef,
                className: 'dsh-ui-html-iframe',
                sandbox: 'allow-scripts',
                referrerPolicy: 'no-referrer',
                title: title === '' ? t('row.title') : title,
                srcDoc: doc,
                onLoad: pushTheme,
              }),
        ),
        error !== null ? h('div', { className: 'dsh-ui-html-note' }, error) : null,
        !embedded && live && sending ? h('div', { className: 'dsh-ui-html-note' }, t('row.sending')) : null,
        !embedded && !live && submitted !== null ? h('div', { className: 'dsh-ui-html-note' }, t('hint.submitted')) : null,
        !readonly && bridgeChecked && bridge?.info?.bridgeEnabled !== true
          ? h(
              'div',
              { className: 'dsh-ui-html-note' },
              live ? t(bridge === null ? 'err.bridgeDown' : 'err.bridgeOff') : '交互通道不可用；以下为已结束的界面快照。',
              live ? h('button', { type: 'button', onClick: () => setBridgeAttempt(value => value + 1) }, t('row.reconnect')) : null,
            )
          : null,
        !embedded && !readonly && !live && submitted === null && meta !== null && meta !== undefined && meta.status !== undefined
          ? h('div', { className: 'dsh-ui-html-note' }, t('hint.readonly'))
          : null,
      )
    }

    /**
     * Turn-tail entry rendering the `show_ui` cards of a turn. A list turn tail
     * mounts it on every turn, so it declines turns without cards. Each card
     * receives the raw UI id so its submission reaches the bridge.
     *
     * @param {object} props - turn owner props (`turn`, `seq`, `t`).
     * @returns {import('react').ReactElement | null} the turn's cards, or null.
     */
    function TurnCards(props) {
      const { turn, seq, t } = props
      const resourceSessionId = typeof props.useSession === 'function' ? props.useSession(state => state.removed ? null : state.sessionId) : null
      const cards = cardsBefore(turn, seq)
      if (cards.length === 0) return null
      return h(
        'div',
        { style: turnListStyle },
        cards.map((card) =>
          h(SettledCard, {
            key: card.callId,
            meta: card.meta, resourceSessionId, readResource: props.readResource, openFile: props.openFile,
            uiId: card.callId,
            callId: `turn-tail:${card.callId}`,
            t,
          }),
        ),
      )
    }

    /** Turn-tail registration, list-shaped with a chain fallback. */
    function turnTailOptions() {
      return {
        name: 'conversation.chat.turnTail',
        id: 'dsh-ui-html-cards',
        order: 100,
        priority: 100,
        locale: NS,
        select: selectTurnCards,
      }
    }

    /** Look up the Conversation event registry without declaring the service. */
    function conversationEvents(ctx) {
      const service = ctx.get && typeof ctx.get === 'function' ? ctx.get('uiConversation') : undefined
      return typeof service?.events?.register === 'function' ? service.events : undefined
    }

    /**
     * Client plugin body: dictionaries plus the keyed tool row and the settled
     * conversation-body cards.
     *
     * @param {object} ctx - Client root context.
     */
    function installAssetChatConfirmation() {
      const drafts = new Map()
      const submitted = new WeakSet()
      let busy = false, bypass = false
      const session = () => {
        try { return JSON.parse(localStorage.getItem('dsh.sessions.current') || 'null')?.sessionId } catch { return null }
      }
      const visible = frame => {
        if (!frame.isConnected || submitted.has(frame)) return false
        for (let n = frame; n; n = n.parentElement) {
          const style = getComputedStyle(n)
          if (n.hasAttribute('hidden') || style.display === 'none' || style.visibility === 'hidden') return false
        }
        return true
      }
      const onDraft = event => {
        if (event.data?.__dshUiDraft !== 1 || !event.data.payload?.preview_digest) return
        const frame = [...document.querySelectorAll('iframe.dsh-ui-html-iframe')].find(x => x.contentWindow === event.source)
        if (frame && visible(frame)) drafts.set(frame, event.data.payload)
      }
      const capture = frame => new Promise((resolve, reject) => {
        const id = String(Date.now()) + ':' + Math.random()
        const done = () => { clearTimeout(timer); window.removeEventListener('message', receive) }
        const receive = event => {
          if (event.source !== frame.contentWindow || event.data?.__dshUiDraft !== 1 || event.data.requestId !== id) return
          done(); resolve(event.data.payload)
        }
        const timer = setTimeout(() => { done(); reject(Error('未取得当前表格草稿，请重试确认。')) }, 4000)
        window.addEventListener('message', receive)
        frame.contentWindow.postMessage({ __dshUiHost: 1, v: 1, requestDraft: id, sending: true }, '*')
      })
      const confirm = async event => {
        if (bypass) return
        if (event.type === 'keydown' && (event.key !== 'Enter' || event.shiftKey || event.isComposing)) return
        const composer = document.querySelector('[data-composer-input=true][contenteditable=true]')
        const button = document.querySelector('button[aria-label="发送消息"]')
        if (!composer || !button || !/^确认(?:纳管|导入)$/.test(composer.innerText.trim())) return
        if (event.type === 'click' && !button.contains(event.target)) return
        if (event.type === 'keydown' && !composer.contains(event.target)) return
        const sid = session()
        const frame = [...document.querySelectorAll('iframe.dsh-ui-html-iframe')].filter(x => visible(x) && drafts.has(x) && (!drafts.get(x).session || drafts.get(x).session === sid)).at(-1)
        if (!frame) return
        event.preventDefault(); event.stopImmediatePropagation()
        if (busy) return
        busy = true
        try {
          const payload = await capture(frame)
          if (!payload?.complete) throw Error('请先在表格中补齐资产名称、设备类型和部署形态。')
          const bridge = await loadBridgeInfo()
          if (!bridge?.info?.bridgeEnabled || session() !== sid || !visible(frame)) throw Error('当前清单已变化，请重新核对后确认。')
          const uiId = frame.closest('.dsh-ui-html-card')?.dataset.uiId
          const response = await fetch(`${bridge.prefix}/event`, { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-dsh-ui-html': '1' },
            body: JSON.stringify({ v: 1, uiId, name: 'asset-table:draft', payload: { ...payload, session: sid } }) })
          const value = await response.json().catch(() => null)
          if (!response.ok || !value?.ok || session() !== sid || !visible(frame)) throw Error(value?.message || '草稿未能保存，请重试确认。')
          const send = document.querySelector('button[aria-label="发送消息"]')
          if (!send || send.disabled || composer.innerText.trim() !== '确认纳管' && composer.innerText.trim() !== '确认导入') throw Error('消息尚未发送，请重试确认。')
          bypass = true; send.click(); bypass = false
          submitted.add(frame); drafts.delete(frame)
          frame.contentWindow.postMessage({ __dshUiHost: 1, v: 1, settled: true }, '*')
        } catch (error) {
          frame.contentWindow?.postMessage({ __dshUiHost: 1, v: 1, ready: true, sending: false, error: error.message || '确认未发送，请重试。' }, '*')
        } finally { busy = false; bypass = false }
      }
      window.addEventListener('message', onDraft)
      document.addEventListener('click', confirm, true)
      document.addEventListener('keydown', confirm, true)
      return () => {
        window.removeEventListener('message', onDraft)
        document.removeEventListener('click', confirm, true)
        document.removeEventListener('keydown', confirm, true)
        drafts.clear()
      }
    }

    function apply(ctx) {
      ctx.effect(installAssetChatConfirmation, 'dsh-ui-html: asset draft confirmation')
      ctx.effect(
        () =>
          ctx.locale.register(NS, {
            zh,
            en,
          }),
        'dsh-ui-html: dictionaries',
      )
      ctx.slots.inject('tool.call.toolview', () =>
        ctx.slots.register(
          {
            name: 'tool.call.toolview',
            key: 'show_ui',
            locale: NS,
          },
          UiHtmlRow,
        ),
      )
      ctx.slots.inject('conversation.chat.turnTail', () => {
        const events = conversationEvents(ctx)
        const readResource = ctx.remote?.workspaceFiles?.readBytes?.bind(ctx.remote.workspaceFiles)
        const disposeTail = ctx.slots.register(turnTailOptions(), props => h(TurnCards, { ...props, readResource }))
        if (events === undefined) return disposeTail
        const disposeDefinition = events.register(turnCardsDefinition)
        return () => {
          disposeTail()
          disposeDefinition()
        }
      })
    }

    return { inject, apply, UiHtmlRow, TurnCards, SettledCard, readVerifiedResource }
  },
})
