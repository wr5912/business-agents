# business-agents

本仓库专门存储和版本管理业务智能体的 Harness 资产，以及对应的业务设计、需求和当前验收标准。[manifest.yaml](manifest.yaml) 索引各业务智能体，[release-manifest.yaml](release-manifest.yaml) 定义 active Agent 的发布 allowlist；每个 `agents/<agent-id>/` 保存一份主线资产，由 `harness.yaml` 声明原生装载入口，active Agent 的 `evaluation_path` 指向当前业务验收文件。发布来源统一使用 [GitHub](https://github.com/wr5912/business-agents) 的固定提交；运行时不根据本机地址切换来源。

| 路径 | 内容 |
| --- | --- |
| `agents/<agent-id>/harness.yaml` | 智能体身份与资产装载声明 |
| `agents/<agent-id>/evaluation.md` | 当前业务需求、Case 与验收标准 |
| `agents/<agent-id>/troubleshooting.md` | 已整理的业务智能体故障、修复与复测方法 |
| `agents/<agent-id>/dsh-home/` | 原生 DSH HOME 源码，含 `AGENTS.md`、`skills/`、`references/` 和 `profiles/`。Preset 与插件随 Profile 的本地 Bundle 保存 |
| `agents/<agent-id>/project/` | 可选任务目录初始内容。托管实例有独立的可写任务目录 |
| `agents/<agent-id>/variants/<variant-id>/` | 算力变体的独立资产根。目录内的 `harness.yaml`、`dsh-home/` 和 `variant.json` 分别声明装载、存放原生文件和登记固定来源 |
| [`contract/`](contract/CHANGELOG.md) | 版本化业务资产合同、公开接口与检验样例 |
| `tools/` | 仓库资产维护工具 |

- 安全运营智能体的[故障排查 FAQ](agents/security-operations-expert/troubleshooting.md)
- 安全运营智能体的[基于黑名单的快速研判设计](agents/security-operations-expert/docs/基于黑名单的快速研判设计.md)（未实施）

托管与独立智能体使用同一套 DSH 原生 MCP 发现、调用、资源与重连机制。Harness 文件声明服务 ID、分组和工具选择。托管实例从平台登记取得连接参数及凭据，并经平台 MCP 出口访问宿主回环服务。独立实例使用目标环境的本地配置。分组 Token 由平台生成，保存分组后可获取连接配置。

MCP 分组、组合登记和资产由独立的 `harness-engineering-platform-data` 保存。每个编排只保留当前发布或已保存的草稿，平台宿主按登记读取当前冻结制品或草稿源码。管理页面和获授权的管理助手通过平台接口按编排 ID 查阅状态和源码。业务实例通过 MCP 服务调用已发布工具。

接管后的 MCP 服务登记与凭据、实例登记与 Run 记录由 PostgreSQL 保存。MCP 框架、LFX 和执行器由程序仓维护，配置与开发方法由 `platform-manager-dsh-home` 维护。

托管 Web 实例在 `/var/lib/dsh` 装载原生 HOME。Git 管理的身份、Skill 和 Bundle 以只读方式装载，实例的配置与会话仍写入专用 HOME。任务文件保存在独立的 `/work/project`，重启时保留。验证模式在 `/work/task` 使用只读输入。

当前来源使用 `business:<agent-id>`，固定版本使用 `business:<agent-id>@<URL编码后的Git tag或commit>`。通过平台资产、评测和实例入口使用同一 Harness；未提交修改允许运行，dirty 仅提醒。当前 Harness 以 v3 合同声明 `dsh-home/`。模型及 MCP 连接由目标环境配置，使用平台组合服务的独立实例仍需网络连接平台。

变体草稿使用 `business:<agent-id>/variants/<variant-id>`。登记后的运行来源追加 `@<40位Git提交>`，评测、实例和独立运行包按该来源读取同一份资产。变体名称、父版和已登记的资产提交由同目录下的 `variant.json` 记录。平台先固定资产提交，再写入登记文件。

业务环境变量随 Harness 声明。公开参数的名称、默认值和填写说明位于资产根的 `deployment.env.example`。凭据只在 `harness.yaml` 的 `credential_environment_keys` 中声明名称。新增、删除公开参数无需改平台变量清单。平台通过数据仓 `config/deployment.yaml` 的 `runtimeEnvironment` 覆盖，独立包通过 `config/deployment.env` 覆盖；显式空值保留。修改声明后重载平台实例，独立包重新导出；现场配置修改后执行 `./dsh-dev up --replace`。这些变更均复用标准 Runtime 镜像。

在业务仓运行 `./.hep/hooks/hep-check` 检查本仓规则，使用 `--version` 查询检查器版本。独立检出后运行 `git config --local core.hooksPath .hep/hooks` 启用提交检查。改动业务资产时，hook 校验暂存内容中的装载合同。检查入口同时核对暂存的 hook 路径。

五仓工作区使用当前程序仓的检查器。独立检出的完整检查使用 `hep-check` 1.0.5 或更新版本，安装在 `${XDG_DATA_HOME:-$HOME/.hep/state/share}/hep-check/current`，或通过 `HEP_CHECK_HOME` 指定解包目录。缺少适用版本时，Git hook 执行业务仓本地检查并列明待补验的规则。

业务插件使用 DSH `0.3.0-rc.1`。业务构建、资产检查与测试统一使用 Node.js `^24.22.3 || >=26.13.1`、Python 3.10+。所有命令通过 `tools/hep-env.sh` 生效 `HEP_NODE`、`HEP_PYTHON`、`HEP_PNPM` 及对应 `HARNESS_*` 变量；直接执行命令时使用 `tools/with-env.sh <命令> ...`，不要依赖当前 Shell 的裸解释器。运行 `tools/with-env.sh python3 tools/check_agents.py` 检查资产结构，`tools/with-env.sh python3 -m pytest -q tools` 测试检查工具，`tools/with-env.sh pnpm install --frozen-lockfile && tools/with-env.sh pnpm build && tools/with-env.sh pnpm test` 构建并测试业务插件。位于五仓工作区时，环境入口自动使用程序仓的统一环境。

集成工作区内的业务研发命令和提交检查使用平台分配的数据仓暂存。单仓检出时，命令和业务资产的提交检查通过 `TMPDIR` 继承调用方分配的仓外 `.tmp/` 实体子目录。

资产检查在本仓直接读取 [资产合同](contract/CHANGELOG.md)。独立检出使用 Python 3.10+，从已有的离线 wheel 目录安装检查依赖，再执行 `python3 tools/check_agents.py`。

```sh
python3 -m pip install --no-index --find-links "$WHEELHOUSE" -r tools/requirements-check.txt
python3 tools/check_agents.py
```

业务插件在 Runtime 中通过 `PATH` 调用 `python3`、`node`，不绑定宿主机路径或具体次版本；需要指定解释器时优先使用显式配置，并在不可执行或低于最低版本时返回实际原因。标准 Runtime 负责提供解释器和依赖，镜像与依赖版本仍按平台锁文件构建；修改 Harness 无需重建镜像。

`pnpm build` 构建安全运营报告插件，`pnpm check:build` 核对生成产物。

安全运营与研究智能体共用 `@hep-business/security-operations-common` 的运行模块、工作簿读取、巡检报告卡、报告预览与下载以及工作台。各自的 `plugins/artifacts.json` 固定这些制品和语音控件的 SHA-256，托管与独立部署按摘要装载。在已有对应制品的开发工作区，执行 `hep deploy agent-artifacts --source business:<agent-id> --mode prepare` 准备本地测试文件。

报告浏览器入口由 `node tools/build-report-download-client.mjs <共用包.tgz>` 生成。构建读取共用包的浏览器库，并通过 DSH 的客户端模块表接入 Harness 自己的 HTML 渲染器。两套 Harness 装载同一份生成文件。

两套智能体的回声消除、音频采集与重采样、播报切句来自 `@hep-business/voice-processing@0.1.0`。`voice-processing.SHA256SUMS` 固定同一份包内文件，音频算法的单元测试在该包维护。
语音服务设置、唤醒词解析和语音界面文案由 `@hep-business/voice-settings@0.1.0` 维护，两套 Harness 使用相同的 `voice-settings.SHA256SUMS`。
