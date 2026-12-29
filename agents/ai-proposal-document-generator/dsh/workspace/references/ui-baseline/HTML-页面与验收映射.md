# HTML 页面与验收映射

本文件只映射 HTML 中的页面、DOM 区域和验收标记，不依赖效果图片。

| 页面 | HTML 入口 | 关键标记 |
|---|---|---|
| 项目概览 | 左侧“概览” | `view-host[data-view="overview"]` |
| 文档工作台 | 左侧“文档” | `document-paper`、`right-inspector` |
| Markdown 工作台 | 工具栏“Markdown” | `markdown-workbench`、`markdown-source`、`markdown-preview` |
| 要求与评分 | 左侧“要求与评分” | `view-host[data-view="requirements"]` |
| 材料与证据 | 左侧“材料与证据” | `view-host[data-view="materials"]` |
| 方案设计 | 左侧“方案设计” | `view-host[data-view="design"]` |
| 评审与问题 | 左侧“评审与问题” | `view-host[data-view="review"]` |
| 能力与证据库 | 左侧“能力与证据库” | `view-host[data-view="evidence-library"]` |
| AI 协作与生成 | 左侧“AI 协作与生成” | `view-host[data-view="ai"]` |
| 对照与变更 | 左侧“对照与变更” | `view-host[data-view="compare"]` |
| 发布与导出 | 左侧“发布与导出” | `view-host[data-view="publish"]` |
| 评测与治理 | 左侧“评测与治理” | `view-host[data-view="eval"]` |

## 文档图表映射

| 对象 | HTML 标记 | 验收含义 |
|---|---|---|
| 图表索引 | `document-indexes` / `AC-DOC-INDEX-001` | 图索引、表索引和锚点入口 |
| 图 3-1 | `fig-1` / `AC-ARCH-001` | 统一运营平台总体架构 |
| 图 3-2 | `fig-2` / `AC-FLOW-001` | 从要求解析到导出发布的交付流程 |
| 表 3-1 | `tbl-1` / `AC-DOC-TABLE-001` | 要求与证据映射表 |
| 图形容器 | `.mermaid-shell` | 无边框 Mermaid 图形预览，按实际容器宽度建立画布 |
| 字号基线 | `bodyFontSize=15` | Mermaid 节点文字与正文文字保持接近，避免异常放大 |
| Mermaid 源码 | `.mermaid-source` | 可展开、可下载、可追踪的源码 |

## 交互映射

| 行为 | HTML 入口 | 通过条件 |
|---|---|---|
| 生成本节 | `#generateBtn` | 质量分从 86% 更新为 88%，并显示反馈 |
| 选中文本 AI | `#selectionPopover` | 框选正文后浮现并可提交指令 |
| 下载 Markdown | `#downloadMdBtn`、`#markdownDownload`、发布页按钮 | 下载 `.md` |
| 下载 DOCX | `#exportBtn`、`#docxDownload`、发布页按钮 | 下载 `.docx` |
| 发布门禁 | `[data-testid="publish-risk"]` | 默认 blocked，提交时显示阻断提示 |

## 开源复用原则映射

| 能力 | 正式产品优先复用方向 | HTML 静态基线的关系 |
|---|---|---|
| 编辑区 | 成熟 Markdown/Rich Text 编辑器 | 当前 HTML 用自包含编辑区验证布局与交互契约 |
| Mermaid | Mermaid 官方生态或成熟兼容渲染器 | 当前 HTML 保留源码并提供离线渲染示意 |
| 表格与差异 | 成熟表格、diff 和定位组件 | 当前 HTML 验证表格结构、索引和差异入口 |
| DOCX | 成熟 DOCX 生成库或服务 | 当前 HTML 使用最小可打开样例验证下载行为 |
