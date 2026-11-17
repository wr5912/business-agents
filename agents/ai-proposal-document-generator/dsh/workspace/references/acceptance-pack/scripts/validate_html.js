#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const htmlPath=join(dirname(fileURLToPath(import.meta.url)),'..','..','ui-baseline','方案文档生成工具-静态验收原型.html');
if(!existsSync(htmlPath)){console.error('[FAIL] missing HTML baseline');process.exit(1)}
const html=readFileSync(htmlPath,'utf8');
const checks=[
 ['contract',html.includes('id="ui-acceptance-contract"')],
 ['document-indexes',html.includes('data-testid="document-indexes"')],
 ['document-table',html.includes('data-testid="document-table"')],
 ['mermaid-direct-render',html.includes('function renderMermaidBlocks')&&html.includes('className="mermaid-shell no-border"')],
 ['adaptive-mermaid',html.includes('wrapLabel')&&html.includes('nodeWidth')&&html.includes('nodeHeight')],
 ['markdown-workbench',html.includes('id="markdownWorkbench"')&&html.includes('id="markdownSource"')&&html.includes('id="markdownPreview"')],
 ['md-docx-only',html.includes('下载 Markdown')&&html.includes('下载 DOCX')&&!html.includes('release-manifest-demo')&&!html.includes('导出提交包')],
 ['chinese-first',html.includes('方案架构图 · Mermaid 源码')&&html.includes('图表索引')],
];
let failed=0;for(const [name,ok] of checks){console.log(`${ok?'[OK]':'[FAIL]'} ${name}`);if(!ok)failed++}
if(failed)process.exit(1);console.log('[OK] HTML baseline valid');
