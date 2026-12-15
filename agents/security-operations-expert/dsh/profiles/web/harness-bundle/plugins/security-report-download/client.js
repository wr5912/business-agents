window.__ModuleLoader__.load({
  id: 'dsh-security-report-download',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const UiHtml = require('@eaglezlee/dsh-ui-html');
    const TOOL = 'export_security_report';
    const NS = 'securityReportDownload';
    const REPORT_TAB = 'security-threat-report';
    const SESSION_REPORT_ROUTE = 'api/threat-analysis/session-report';
    const MIME = 'text/html; charset=utf-8';
    const FIELDS = ['schema_version', 'kind', 'session_id', 'file_path', 'filename', 'content_type', 'bytes', 'sha256', 'attachment_id'];
    const dictionaries = {
      zh: {
        inspection: '巡检报告', fault: '故障排查报告', preview: '预览HTML', download: '下载HTML',
        preparing: '正在导出安全报告…', failed: '报告导出失败，未提供预览或下载。',
        invalid: '报告回执不完整，未提供预览或下载。', foreign: '报告不属于此调用会话，已拒绝读取。',
        checking: '正在读取文件并校验完整性…', opened: '已打开原生文件预览。',
        downloadStarted: '已发起HTML下载；请核对浏览器下载结果。',
        readFailed: '报告文件读取失败，请查看调用记录后重试。',
        incomplete: '报告字节不完整或长度不一致，已停止交付。',
        wrongPath: '实际文件路径与报告回执不一致，已停止交付。',
        digestMismatch: '报告SHA-256校验失败，已停止交付。',
        previewFailed: '原生文件预览暂不可用。', downloadFailed: '浏览器下载未能发起，请重试。',
        inspect: '查看调用记录', bytes: '{count} 字节',
        fullReport: '完整报告', previewReport: '预览报告', downloadReport: '下载报告',
        threatReportAddress: '报告下载地址', threatDownloadOriginal: '下载原报告',
        fileDetails: '文件详情', fileName: '文件名', fileSize: '文件大小',
        threatDownload: '下载 HTML 报告 · {incident}', threatDownloading: '正在下载报告…',
        threatUnavailable: '报告不可用或当前无权读取。', threatRetry: '报告未能下载，请重试。',
        threatUnsupported: '请在该实例的 Web 页面下载研判报告。',
      },
      en: {
        inspection: 'Inspection report', fault: 'Fault analysis report', preview: 'Preview HTML', download: 'Download HTML',
        preparing: 'Exporting security report…', failed: 'Report export failed. Preview and download are unavailable.',
        invalid: 'The report receipt is incomplete. Preview and download are unavailable.', foreign: 'This report belongs to another calling session. Reading was refused.',
        checking: 'Reading and verifying the complete report…', opened: 'Opened the native file preview.',
        downloadStarted: 'HTML download initiated. Check your browser downloads.',
        readFailed: 'Could not read the report. Inspect the call before retrying.',
        incomplete: 'Report bytes are incomplete or the byte count differs. Delivery stopped.',
        wrongPath: 'The actual file path differs from the report receipt. Delivery stopped.',
        digestMismatch: 'The report SHA-256 does not match. Delivery stopped.',
        previewFailed: 'The native file preview is unavailable.', downloadFailed: 'The browser download could not start. Please retry.',
        inspect: 'Inspect call', bytes: '{count} bytes',
        fullReport: 'Complete report', previewReport: 'Preview report', downloadReport: 'Download report',
        threatReportAddress: 'Report download address', threatDownloadOriginal: 'Download original report',
        fileDetails: 'File details', fileName: 'Filename', fileSize: 'File size',
        threatDownload: 'Download HTML report · {incident}', threatDownloading: 'Downloading report…',
        threatUnavailable: 'The report is unavailable or access was denied.', threatRetry: 'Could not download the report. Try again.',
        threatUnsupported: 'Open this instance in a browser to download the threat report.',
      },
    };

    function threatReportIds(code) {
      return /^(INC-\d{8}-\d{6}) (run-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})$/.exec(code?.trim())?.slice(1);
    }

    function reportAddress(address) {
      return /^dsh-resource:\/\/file\/session\/([A-Za-z0-9_-]+)\/(\/var\/lib\/dsh\/attachments\/v1\/files\/[a-f0-9]{2}\/[a-f0-9]{64}\/([A-Za-z0-9_-]+\.html))$/.exec(address)?.slice(1);
    }

    function ThreatReportTab({ useTabInfo, t }) {
      const { tab } = useTabInfo();
      const report = reportAddress(tab.contentId);
      if (!report) return null;
      const [sessionId, path, filename] = report;
      const query = new URLSearchParams({ sessionId, path });
      const download = `${SESSION_REPORT_ROUTE}?${query}`;
      return h('section', { style: { height: '100%', display: 'flex', flexDirection: 'column' } },
        h('a', { href: download, download: filename, style: { padding: 8 } }, t('downloadReport')),
        h('iframe', { src: `${download}&view=preview`, title: filename, sandbox: '',
          style: { flex: 1, width: '100%', border: 0 } }));
    }

    async function fetchThreatReport(incident, run, base, origin, signal, request = fetch) {
      const url = new URL(`api/threat-analysis/reports/${run}/download`, base);
      if (!['https:', 'http:'].includes(url.protocol) || url.origin !== origin) throw Error('threatUnsupported');
      const response = await request(url, { credentials: 'same-origin', redirect: 'error', signal });
      if ([401, 403, 404].includes(response.status)) throw Error('threatUnavailable');
      const filename = `${incident}-${run}.html`;
      if (!response.ok || !/^text\/html(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')
        || response.headers.get('content-disposition') !== `attachment; filename="${filename}"`) throw Error('threatRetry');
      const length = response.headers.get('content-length');
      if (length !== null && (!/^\d+$/.test(length) || Number(length) < 1 || Number(length) > 1048576)) throw Error('threatRetry');
      const blob = await response.blob();
      if (!blob.size || blob.size > 1048576
        || length !== null && !response.headers.get('content-encoding') && blob.size !== Number(length)) throw Error('threatRetry');
      return { blob, filename };
    }

    function ThreatReportAction({ code, streaming, t, children }) {
      const ids = threatReportIds(code);
      if (streaming) return null;
      if (!ids) return children;
      return h(ThreatReportButton, { key: ids[1], incident: ids[0], run: ids[1], t });
    }

    function ThreatReportButton({ incident, run, t }) {
      const active = React.useRef(null);
      const [state, setState] = React.useState(null);
      React.useEffect(() => () => active.current?.abort(), []);
      const supported = ['http:', 'https:'].includes(window.location.protocol);
      async function download() {
        if (active.current) return;
        const controller = new AbortController();
        active.current = controller;
        setState('threatDownloading');
        try {
          const { blob, filename } = await fetchThreatReport(incident, run, document.baseURI, window.location.origin, controller.signal);
          if (controller.signal.aborted) return;
          const url = URL.createObjectURL(blob);
          try {
            const link = document.createElement('a');
            link.href = url;
            link.download = filename;
            link.click();
            setState('downloadStarted');
          } finally { setTimeout(() => URL.revokeObjectURL(url), 60000); }
        } catch (error) {
          if (!controller.signal.aborted) setState(['threatUnavailable', 'threatUnsupported'].includes(error?.message) ? error.message : 'threatRetry');
        } finally { if (active.current === controller) active.current = null; }
      }
      return h('div', null,
        h('button', { type: 'button', style: buttonStyle, disabled: !supported || state === 'threatDownloading', onClick: download }, t('threatDownload', { incident })),
        h('span', { role: 'status', style: { marginInlineStart: 8 } }, !supported ? t('threatUnsupported') : state && t(state)));
    }

    function canonical(value) {
      if (!value || typeof value !== 'object' || Array.isArray(value)
        || value.schema_version !== 'security-report/v1'
        || !['inspection', 'fault'].includes(value.kind)
        || typeof value.session_id !== 'string' || !value.session_id
        || typeof value.file_path !== 'string' || !value.file_path.startsWith('/')
        || /[\u0000-\u001f\u007f]/.test(value.file_path) || value.file_path.split('/').some(part => part === '..')
        || typeof value.filename !== 'string' || !/^[^/\\\u0000-\u001f\u007f]+\.html$/.test(value.filename)
        || value.content_type !== MIME || !Number.isSafeInteger(value.bytes) || value.bytes <= 0
        || typeof value.sha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(value.sha256)
        || value.attachment_id !== `sha256:${value.sha256.toLowerCase()}`
        || !value.source || typeof value.source !== 'object' || Array.isArray(value.source)) return null;
      return { ...value, sha256: value.sha256.toLowerCase() };
    }

    function receiptOf(props) {
      const block = props.block;
      if (props.toolName !== TOOL || props.phase !== 'result' || block?.kind !== 'tool-result'
        || block.name !== TOOL || block.callId !== props.callId || block.isError !== false || block.error) return null;
      let text = null;
      if (block.content?.length === 1 && block.content[0].type === 'text') {
        try { text = canonical(JSON.parse(block.content[0].text)); } catch { /* 非JSON结果不升级为报告回执。 */ }
      }
      if (block.meta !== undefined && block.meta !== null) {
        const meta = canonical(block.meta);
        if (!meta || text && FIELDS.some(key => meta[key] !== text[key])) return null;
        return meta;
      }
      return text;
    }

    // Apply the current chat layout to archived same-Run HTML without changing
    // its saved report, diagnostic facts, or original receipt payloads.
    // HTTP局域网页面没有WebCrypto时仍校验SHA-256；不依赖下载服务或外部脚本。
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

    const sessionIdentity = snapshot => snapshot.sessionId;
    const sessionRemoved = snapshot => snapshot.removed;
    const buttonStyle = {
      padding: '4px 10px', border: '0.5px solid var(--dsw-alias-border-l2)', borderRadius: 8,
      background: 'var(--dsw-alias-bg-base)', color: 'inherit', font: 'inherit', cursor: 'pointer',
    };
    const FAULT_ACTIONS_CSS = `
.dsh-fault-report-actions{container-type:inline-size;background:#fff;color:#32465d;font:13px/1.8 "Noto Sans CJK SC","Source Han Sans SC","PingFang SC","Microsoft YaHei",sans-serif}
/* Match the shared frame's 12px body inset and 10px scrollbar gutter. */
.dsh-fault-report-footer{box-sizing:border-box;max-width:794px;margin:0 auto;padding:0 50px 20px 40px}
.dsh-fault-report-actions[data-panel-ready="false"]>.dsh-fault-report-footer{display:none}
.dsh-fault-report-toolbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 16px;border-top:1px solid #dfe7ef;padding:14px 0 4px}
.dsh-fault-report-toolbar>strong{color:#203e60;font-size:13px;font-weight:600}
.dsh-fault-report-controls{display:flex;align-items:center;gap:16px}
.dsh-fault-report-controls button{border:0;background:transparent;color:#315f8a;padding:6px 0;font:inherit;font-size:12px;cursor:pointer}
.dsh-fault-report-controls button:hover{text-decoration:underline}
.dsh-fault-report-controls button:disabled{opacity:.55;cursor:wait}
.dsh-fault-report-actions :is(button,summary):focus-visible{outline:2px solid #315f8a;outline-offset:3px}
.dsh-fault-report-file-details{font-size:12px;color:#65758b;margin:0}
.dsh-fault-report-file-details>summary{min-height:32px;cursor:pointer;padding:4px 0}
.dsh-fault-report-file-details>summary::marker{color:#7892ac;font-size:10px}
.dsh-fault-report-file-details dl{margin:7px 0 12px}
.dsh-fault-report-file-details dl>div{margin-top:7px}
.dsh-fault-report-file-details dt{color:#65758b}
.dsh-fault-report-file-details dd{margin:2px 0 0;color:#32465d;overflow-wrap:anywhere}
.dsh-fault-report-file-details code{font:12px/1.8 ui-monospace,SFMono-Regular,Consolas,monospace}
.dsh-fault-report-status{font-size:12px;color:#65758b;overflow-wrap:anywhere}
.dsh-fault-report-error{font-size:12px;color:#a03b35;overflow-wrap:anywhere}
@container (max-width:560px){.dsh-fault-report-footer{padding:0 38px 16px 28px}.dsh-fault-report-controls{gap:14px}}
`;

    // Only collapse a known file delivery line; retain other answers and files.
    function redundantDeliveryNodes(node, receipts) {
      if (!receipts.length) return [];
      const normalize = value => value.replace(/\s+/g, '').replace(/[：:。.!！]+$/g, '');
      const intro = value => /^(排查结果如下|排查结果已展示|完整证据见本消息附件\/报告|巡检结果已展示[，,]可查看完整明细和原始报告(?:[。.]?报告入口[：:]?)?|面板未成功展示时的报告兜底入口[（(]同Run原HTML[，,][\d,，]+字节[）)])$/.test(normalize(value));
      const hint = value => /^(?:[（(](?:可预览[\/／、]?下载|可预览|可下载)[）)])?$/.test(normalize(value));
      const references = [...node.querySelectorAll('button[title],a[href]')].filter(link => receipts.some(receipt =>
        link.getAttribute('title') === receipt.file_path || link.getAttribute('href') === receipt.file_path));
      if (!references.length) return intro(node.textContent) ? [node] : [];
      const paragraphs = new Set();
      for (const link of references) {
        const paragraph = link.closest('p');
        if (!paragraph || !node.contains(paragraph)) continue;
        const remainder = paragraph.cloneNode(true);
        remainder.querySelectorAll('button[title],a[href]').forEach(other => {
          if (receipts.some(receipt => other.getAttribute('title') === receipt.file_path || other.getAttribute('href') === receipt.file_path)) other.remove();
        });
        if (hint(remainder.textContent) || intro(remainder.textContent)) paragraphs.add(paragraph);
      }
      if (!paragraphs.size) return [];
      for (const paragraph of node.querySelectorAll('p')) if (intro(paragraph.textContent)) paragraphs.add(paragraph);
      const remainder = node.cloneNode(true);
      const originalParagraphs = [...node.querySelectorAll('p')];
      [...remainder.querySelectorAll('p')].forEach((paragraph, index) => { if (paragraphs.has(originalParagraphs[index])) paragraph.remove(); });
      return normalize(remainder.textContent) ? [...paragraphs] : [node];
    }

    return {
      threatReportIds, reportAddress, fetchThreatReport,
      inject: ['slots', 'locale', 'remote', 'remote.workspaceFiles'],
      apply(ctx) {
        for (const [language, dictionary] of Object.entries(dictionaries)) {
          ctx.effect(() => ctx.locale.register(NS, language, dictionary));
        }
        ctx.slots.inject('conversation.chat.markdown.fence', () => ctx.slots.register({
          name: 'conversation.chat.markdown.fence', key: 'soc-threat-report', id: 'security-report-download/threat-report', locale: NS,
        }, ThreatReportAction));
        ctx.inject(['sidebarRightTabs'], inner => {
          inner.effect(() => inner.sidebarRightTabs.register({
            id: REPORT_TAB, kind: REPORT_TAB, patterns: ['dsh-resource://file/session/**'],
            priority: 'extension', canOpen: address => !!reportAddress(address),
            title: address => reportAddress(address)?.[2] ?? address,
          }));
          inner.effect(() => inner.slots.inject('sidebar.right.pane.tab', () => inner.slots.register({
            name: 'sidebar.right.pane.tab', key: REPORT_TAB, locale: NS,
          }, ThreatReportTab)));
        });
        function SecurityReportTool(props) {
          const { t } = props;
          const sessionId = props.useSession(sessionIdentity);
          const removed = props.useSession(sessionRemoved);
          const receipt = React.useMemo(() => receiptOf(props), [props.toolName, props.phase, props.block, props.callId]);
          // Historical exports retain their original HTML; delegate them to
          // the same shared component. New exports are consumed directly by
          // dsh-ui-html from the top-level presentation metadata.
          const legacyPresentation = props.inConversationBody === true && receipt?.kind === 'fault'
            && receipt.presentation?.schema === 'fault-chat/v1' && receipt.presentation.renderer !== 'dsh-ui-html'
            && receipt.presentation.readonly === true && receipt.presentation.run_id === receipt.source?.run_id
            && typeof receipt.presentation.html === 'string' && receipt.presentation.html.length <= 256 * 1024
            ? receipt.presentation : null;
          const bound = receipt && !removed && props.sessionId === sessionId && receipt.session_id === sessionId;
          const key = bound ? JSON.stringify(FIELDS.map(field => receipt[field])) : null;
          const lifetime = React.useRef(null);
          const anchor = React.useRef(null);
          const [view, setView] = React.useState({ key: null });
          React.useEffect(() => {
            const owner = { key, disposed: false, controller: null, url: null, clicked: null };
            lifetime.current = owner;
            setView({ key });
            return () => {
              owner.disposed = true;
              owner.controller?.abort();
              if (owner.url) URL.revokeObjectURL(owner.url);
            };
          }, [key]);
          React.useEffect(() => {
            const owner = lifetime.current;
            if (!view.url || view.key !== key || owner?.disposed || owner?.key !== key
              || owner.url !== view.url || owner.clicked === view.url || !anchor.current) return;
            owner.clicked = view.url;
            try {
              anchor.current.click();
              setView(current => current.key === key && current.url === view.url
                ? { ...current, status: 'downloadStarted' } : current);
            } catch { setView(current => ({ ...current, status: null, error: 'downloadFailed' })); }
          }, [view.url, view.key, key]);

          async function perform(action) {
            const owner = lifetime.current;
            if (!bound || !key || owner?.disposed || owner?.key !== key || owner.controller) return;
            const controller = new AbortController();
            owner.controller = controller;
            const current = () => !owner.disposed && lifetime.current === owner && !controller.signal.aborted;
            setView({ key, busy: true, url: owner.url });
            try {
              const reply = await ctx.remote.workspaceFiles.readBytes(sessionId, receipt.file_path, {}, controller.signal);
              if (!current()) return;
              if (reply?.ok !== true) throw new Error('readFailed');
              const file = reply.value;
              if (!file || !(file.data instanceof Uint8Array) || file.offset !== 0 || file.eof !== true
                || file.data.byteLength !== receipt.bytes || file.bytes !== undefined && file.bytes !== receipt.bytes) throw new Error('incomplete');
              if (file.absolutePath !== receipt.file_path) throw new Error('wrongPath');
              if (await digest(file.data) !== receipt.sha256) throw new Error('digestMismatch');
              if (!current()) return;
              if (action === 'preview') {
                try { props.openFile(receipt.file_path); } catch { throw new Error('previewFailed'); }
                setView({ key, url: owner.url, status: 'opened' });
              } else {
                if (owner.url) { URL.revokeObjectURL(owner.url); owner.url = null; }
                owner.url = URL.createObjectURL(new Blob([file.data], { type: MIME }));
                setView({ key, url: owner.url });
              }
            } catch (error) {
              const errorKey = error instanceof Error && Object.hasOwn(dictionaries.en, error.message) ? error.message : 'readFailed';
              if (current()) setView({ key, url: owner.url, error: errorKey });
            } finally {
              if (owner.controller === controller) owner.controller = null;
            }
          }

          const inspection = typeof props.inspect === 'function'
            ? h('button', { type: 'button', style: buttonStyle, onClick: props.inspect }, t('inspect')) : null;
          const warning = props.phase !== 'result' ? 'preparing'
            : props.block?.isError || props.block?.error ? 'failed' : !receipt ? 'invalid' : !bound ? 'foreign' : null;
          if (warning) return h('div', { role: 'status', style: { margin: '6px 0', fontSize: 13 } }, t(warning), ' ', inspection);
          const active = view.key === key ? view : {};
          if (props.inConversationBody === true) {
            const resource = receipt.resources?.report;
            const inline = receipt.presentation?.renderer === 'dsh-ui-html' && receipt.status === 'static'
              && receipt.presentation.schema === 'fault-chat/v1' && receipt.presentation.readonly === true
              && receipt.presentation.run_id === receipt.source.run_id
              && /data-fault-report-actions="embedded-v1"|<meta name="fault-report-layout" content="2026-12-01">/u.test(receipt.html || '')
              && resource?.session_id === receipt.session_id && resource.file_path === receipt.file_path
              && resource.sha256 === receipt.sha256 && resource.bytes === receipt.bytes;
            if (receipt.kind === 'inspection' || inline) return null;
          }
          if (props.inConversationBody === true && receipt.kind === 'fault') return h('section', {
            'aria-label': t('fullReport'), 'data-security-report': 'fault', className: 'dsh-fault-report-actions',
            'data-report-run': receipt.source.run_id,
          },
          h('style', null, FAULT_ACTIONS_CSS),
          legacyPresentation ? h(UiHtml.SettledCard, { meta: { status: 'static', html: legacyPresentation.html, title: '逐项排查说明' }, callId: props.callId, uiId: props.callId }) : null,
          h('div', { className: 'dsh-fault-report-footer' },
            h('div', { className: 'dsh-fault-report-toolbar' }, h('strong', null, t('fullReport')),
              h('div', { className: 'dsh-fault-report-controls' },
                h('button', { type: 'button', disabled: !!active.busy, onClick: () => void perform('preview') }, t('previewReport')),
                h('button', { type: 'button', disabled: !!active.busy, onClick: () => void perform('download') }, t('downloadReport')))),
            h('details', { className: 'dsh-fault-report-file-details' }, h('summary', null, t('fileDetails')),
              h('dl', null,
                h('div', null, h('dt', null, t('fileName')), h('dd', null, receipt.filename)),
                h('div', null, h('dt', null, t('fileSize')), h('dd', null, t('bytes', { count: receipt.bytes }))),
                h('div', null, h('dt', null, 'SHA-256'), h('dd', null, h('code', null, receipt.sha256)))), inspection),
            active.url && h('a', { ref: anchor, href: active.url, download: receipt.filename, hidden: true, tabIndex: -1, 'aria-hidden': true }),
            h('div', { role: 'status', 'aria-live': 'polite', className: 'dsh-fault-report-status' }, active.busy ? t('checking') : active.status ? t(active.status) : null),
            active.error && h('div', { role: 'alert', className: 'dsh-fault-report-error' }, t(active.error))));
          return h('section', {
            'aria-label': t(receipt.kind), 'data-security-report': receipt.kind,
            style: { margin: '6px 0', color: 'var(--dsw-alias-label-primary)', fontSize: 13, lineHeight: 1.6 },
          },
          legacyPresentation ? h(UiHtml.SettledCard, { meta: { status: 'static', html: legacyPresentation.html, title: '逐项排查说明' }, callId: props.callId, uiId: props.callId }) : null,
          h('div', null, h('strong', null, t(receipt.kind)), ' · ', receipt.filename, ' · ', t('bytes', { count: receipt.bytes })),
          h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 6 } },
            h('button', { type: 'button', style: buttonStyle, disabled: !!active.busy, onClick: () => void perform('preview') }, t('preview')),
            h('button', { type: 'button', style: buttonStyle, disabled: !!active.busy, onClick: () => void perform('download') }, t('download')),
            inspection),
          active.url && h('a', { ref: anchor, href: active.url, download: receipt.filename, hidden: true, tabIndex: -1, 'aria-hidden': true }),
          h('div', { role: 'status', 'aria-live': 'polite' }, active.busy ? t('checking') : active.status ? t(active.status) : null),
          active.error && h('div', { role: 'alert', style: { color: 'var(--dsw-alias-state-error-primary)' } }, t(active.error)));
        }
        ctx.effect(() => ctx.slots.inject('tool.call.toolview', () => ctx.slots.register({
          name: 'tool.call.toolview', key: TOOL, locale: NS,
        }, SecurityReportTool)));
        // Tool traces collapse after a turn. Accumulate the successful native
        // export result and reconcile its file delivery in the ordinary tail.
        const cardsKey = 'security-report-fault-cards';
        const cardsBefore = owner => {
          const state = owner.turn?.data?.get?.(cardsKey);
          return (state?.cards ?? []).filter(card => card.seq < owner.seq || state.ended === true
            && card.block.meta.kind === 'fault' && card.block.meta.presentation?.schema === 'fault-chat/v1'
            && card.block.meta.status === 'static');
        };
        const definition = {
          kind: cardsKey,
          match(event) {
            if (event.type === 'turn/start') return { id: String(event.data.turn), role: 'start' };
            if (event.type === 'turn/end') return { id: String(event.data.turn), role: 'update' };
            if (event.type === 'tool/call' && event.data.name === TOOL) return { id: String(event.data.turn), role: 'update' };
            const value = event.type === 'tool/result' && canonical(event.data?.meta);
            if (value && value.presentation?.schema === (value.kind === 'fault' ? 'fault-chat/v1' : 'inspection-chat/v1')) return { id: String(event.data.turn), role: 'update' };
            return null;
          },
          start(_context, match) { return { turn: match.event.data.turn, calls: [], cards: [], ended: false }; },
          update(context, match) {
            const event = match.event, state = context.state;
            if (event.type === 'turn/end') return { ...state, ended: true };
            if (event.type === 'tool/call') return { ...state, calls: [...state.calls, event.data.callId] };
            const message = event.data.message, callId = message?.source?.callId;
            const value = canonical(event.data.meta);
            if (event.data.isError === true || event.data.error || message?.isError === true || message?.error || value?.isError === true || value?.error
              || message?.role !== 'tool' || message.source?.kind !== 'tool' || message.toolCallId !== callId
              || !state.calls.includes(callId) || !value
              || value.presentation?.schema !== (value.kind === 'fault' ? 'fault-chat/v1' : 'inspection-chat/v1') || value.presentation.readonly !== true
              || value.presentation.run_id !== value.source.run_id
              || !(value.presentation.renderer === 'dsh-ui-html' && value.status === 'static' && typeof value.html === 'string' || typeof value.presentation.html === 'string')
              || state.cards.some(card => card.callId === callId)) return state;
            return { ...state, cards: [...state.cards, { callId, seq: event.seq, step: event.data.step,
              block: { kind: 'tool-result', name: TOOL, callId, isError: false, meta: value, content: message.content } }] };
          },
          buildLocationData(context, scope) {
            return scope === 'turn' ? { kind: 'turn', turn: context.state.turn, key: cardsKey, value: { cards: context.state.cards, ended: context.state.ended } } : null;
          },
        };
        function FaultReportCards(props) {
          const currentSession = props.useSession(sessionIdentity);
          const removed = props.useSession(sessionRemoved);
          const cards = cardsBefore(props).filter(card => !removed && props.sessionId === currentSession
            && card.block.meta.session_id === currentSession);
          const root = React.useRef(null);
          const sources = cards.map(card => card.block.meta.source.run_id).join('|');
          React.useEffect(() => {
            if (!root.current || !sources) return;
            const turn = root.current.closest('[data-chat-turn]')?.dataset.chatTurn;
            const flow = root.current.closest('[data-chat-flow]');
            if (!turn || !flow) return;
            const chapters = ['排查概况', '逐项排查与依据', '当前判断', '下一步核查'];
            const hidden = new Map();
            const restore = (node, original) => {
              if (original.display) node.style.setProperty('display', original.display, original.priority);
              else node.style.removeProperty('display');
            };
            const reconcile = () => {
              const frames = [...flow.querySelectorAll('iframe.dsh-ui-html-iframe')].filter(frame =>
                frame.closest('[data-chat-turn]')?.dataset.chatTurn === turn
                && frame.closest('.dsh-ui-html-card')?.dataset.state === 'static'
                && frame.clientWidth > 0 && frame.clientHeight >= 120);
              const ready = cards.filter(card => {
                const meta = card.block.meta;
                const body = (meta.html ?? meta.presentation.html)?.match(/<body[^>]*>([\s\S]*?)<\/body>/i)?.[1];
                return body && frames.some(frame => frame.srcdoc.includes(meta.source.run_id) && frame.srcdoc.includes(body));
              }).map(card => card.block.meta);
              for (const footer of root.current.querySelectorAll('.dsh-fault-report-actions')) {
                footer.dataset.panelReady = String(ready.some(receipt => receipt.source.run_id === footer.dataset.reportRun));
              }
              const wanted = new Set();
              // Only completed, same-Run report cards can replace process
              // narration. Keep the native execution trace and later answers.
              const reportStep = Math.max(0, ...cards.filter(card => ready.includes(card.block.meta))
                .map(card => Number.isSafeInteger(card.step) ? card.step : 0));
              for (const node of flow.querySelectorAll('[data-chat-flow-kind="assistant-step"]')) {
                if (node.dataset.chatTurn !== turn || node.contains(root.current) || node.dataset.chatGroupPart === 'reasoning') continue;
                const step = /assistant-step\d+:(\d+)$/.exec(node.dataset.chatFlowKey || '');
                const text = node.textContent;
                if (reportStep > 0 && step && Number(step[1]) <= reportStep) wanted.add(node);
                else if (ready.some(receipt => receipt.kind === 'fault' && text.includes(receipt.source.run_id)) && chapters.every(chapter => text.includes(chapter)) && /证据原文与来源|报告与依据/.test(text)) wanted.add(node);
                else redundantDeliveryNodes(node, ready).forEach(element => wanted.add(element));
              }
              for (const [node, original] of hidden) if (!wanted.has(node)) { restore(node, original); hidden.delete(node); }
              for (const node of wanted) if (!hidden.has(node)) {
                hidden.set(node, { display: node.style.getPropertyValue('display'), priority: node.style.getPropertyPriority('display') });
                node.style.setProperty('display', 'none', 'important');
              }
            };
            let pending;
            const schedule = () => { cancelAnimationFrame(pending); pending = requestAnimationFrame(reconcile); };
            const observer = new MutationObserver(schedule);
            observer.observe(flow, { childList: true, characterData: true, subtree: true, attributes: true, attributeFilter: ['srcdoc', 'data-state', 'style'] });
            reconcile();
            return () => { observer.disconnect(); cancelAnimationFrame(pending); hidden.forEach((original, node) => restore(node, original)); };
          }, [sources, currentSession, props.seq]);
          return cards.length ? h('div', { ref: root, 'data-fault-report-cards': true }, cards.map(card => h(SecurityReportTool, {
            ...props, key: card.callId, callId: card.callId, toolName: TOOL, phase: 'result', block: card.block, inConversationBody: true,
          }))) : null;
        }
        ctx.slots.inject('conversation.chat.turnTail', () => {
          const downloads = ctx.slots.register({ name: 'conversation.chat.turnTail', id: 'security-threat-report-download',
            order: 110, locale: NS,
            select: owner => owner.turn.data.get('deliverables')?.presented?.some(file => file.threatReport) ? true : null,
          }, ({ turn, sessionId, t }) => {
            const files = turn.data.get('deliverables').presented.filter(file => file.threatReport);
            return h('div', null, files.map(file => {
              const href = `${SESSION_REPORT_ROUTE}?${new URLSearchParams({ sessionId, seq: file.seq, index: file.index })}`;
              const filename = file.threatReport.name;
              return h('div', { key: `${file.seq}:${file.index}`, style: { marginBlock: 8 } },
                h('div', null, h('strong', null, t('threatReportAddress')), ' · ', filename),
                h('div', { style: { overflowWrap: 'anywhere', marginBlock: 4 } }, new URL(href, document.baseURI).href),
                h('a', { href, download: filename, style: { ...buttonStyle, display: 'inline-block' },
                  'aria-label': `${t('threatDownloadOriginal')} · ${filename}` }, t('threatDownloadOriginal')));
            }));
          });
          const events = ctx.get?.('uiConversation')?.events;
          const dispose = ctx.slots.register({ name: 'conversation.chat.turnTail', id: cardsKey, order: 105, priority: 105, locale: NS,
            select: owner => cardsBefore(owner).length ? cardsBefore(owner) : null }, FaultReportCards);
          const disposeEvents = events?.register?.(definition);
          return () => { downloads(); dispose(); disposeEvents?.(); };
        });
      },
    };
  },
});
