#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const htmlPath = path.resolve(process.argv[2] || '方案文档生成工具-静态验收原型.html');
if (!fs.existsSync(htmlPath)) {
  console.error(`FAIL: 找不到 HTML 文件：${htmlPath}`);
  process.exit(1);
}
const html = fs.readFileSync(htmlPath, 'utf8');
const failures = [];
const pass = (name, ok, detail='') => {
  if (!ok) failures.push(`${name}${detail ? `：${detail}` : ''}`);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
};

let contract;
const contractMatch = html.match(/<script type="application\/json" id="ui-acceptance-contract">([\s\S]*?)<\/script>/);
try { contract = JSON.parse(contractMatch[1]); } catch (e) { contract = null; }
pass('验收契约可解析', !!contract);

const requiredZones = contract?.requiredZones || [];
for (const zone of requiredZones) {
  pass(`区域存在：${zone}`, html.includes(`data-testid="${zone}"`));
}
for (const text of (contract?.requiredTexts || [])) {
  pass(`关键文案存在：${text}`, html.includes(text));
}

for (const view of ['overview','materials','requirements','design','review','evidence-library','ai','compare','publish','eval']) {
  pass(`核心视图存在：${view}`, html.includes(`data-view="${view}"`));
}

pass('文档图表索引存在', html.includes('id="document-indexes"') && html.includes('图索引') && html.includes('表索引'));
pass('图索引包含图 3-1', html.includes('href="#fig-1"') && html.includes('图 3-1'));
pass('图索引包含图 3-2', html.includes('href="#fig-2"') && html.includes('图 3-2'));
pass('表索引包含表 3-1', html.includes('href="#tbl-1"') && html.includes('表 3-1'));
pass('正文存在真实 HTML 表格', /<table class="doc-table">/.test(html) && html.includes('data-testid="document-table"'));
pass('Mermaid 源码块存在', (html.match(/class="mermaid-source"/g) || []).length >= 2);
pass('Mermaid 无边框样式存在', html.includes('.mermaid-shell{border:0') && html.includes('.document-mermaid{border:0'));
pass('Mermaid 自适应渲染逻辑存在', html.includes('wrapLabel') && html.includes('nodeWidth') && html.includes('nodeHeight'));
pass('Mermaid 字号与正文接近', html.includes('bodyFontSize=15') && html.includes('hostWidth') && html.includes("font-size=\"'+bodyFontSize+'\""));
pass('Mermaid 连线从节点边缘出入', html.includes('a.x+a.width') && html.includes('a.y+a.height'));
pass('中文优先默认文档存在', html.includes('本节默认使用中文编写') && html.includes('方案草案 · v0.6'));
pass('Markdown 表格渲染逻辑存在', html.includes('splitTableRow') && html.includes('md-table'));
pass('选中文本 AI 浮框存在', html.includes('data-testid="selection-ai-popover"') && html.includes('selectionApply'));
pass('仅保留 Markdown/DOCX 下载', html.includes('下载 Markdown') && html.includes('下载 DOCX') && !html.includes('release-manifest-demo') && !html.includes('导出提交包'));
pass('不含 PDF/ZIP 产品导出入口', !/下载\s*(PDF|ZIP)|导出\s*(PDF|ZIP)/.test(html));

const syntax = spawnSync(process.execPath, ['--check', htmlPath], { encoding: 'utf8' });
// node --check does not parse HTML; extract the executable IIFE for a useful syntax gate.
const scriptMatch = html.match(/<script>\n\(function\(\)\{([\s\S]*?)\n\}\)\(\);\n<\/script>/);
if (scriptMatch) {
  const tmp = path.join(require('os').tmpdir(), `ai-proposal-html-${process.pid}.js`);
  fs.writeFileSync(tmp, `(function(){${scriptMatch[1]}\n})();\n`);
  const jsCheck = spawnSync(process.execPath, ['--check', tmp], { encoding: 'utf8' });
  pass('HTML 主脚本语法正确', jsCheck.status === 0, jsCheck.stderr.trim());
  fs.unlinkSync(tmp);
} else {
  pass('HTML 主脚本语法正确', false, '未找到 IIFE 主脚本');
}

if (failures.length) {
  console.error(`\n验收结果：FAIL，共 ${failures.length} 项失败。`);
  process.exit(1);
}
console.log('\n验收结果：PASS，HTML 静态基线检查全部通过。');
