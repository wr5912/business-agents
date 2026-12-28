# business-agents

本仓维护业务智能体的需求、验收标准与原生 Harness。[manifest.yaml](manifest.yaml) 索引资产和 `evaluation_path`，[release-manifest.yaml](release-manifest.yaml) 限定发布范围。研发前查阅[智能体审查原则](https://github.com/wr5912/platform-manager-dsh-home/blob/feat/PLATFORM-quasi-production-20261122/docs/harness-research/agent-review.md)和[七仓审查原则](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/REVIEW.md)。

## 从哪里开始

| `agents/<agent-id>/` 下的路径 | 用途 |
| --- | --- |
| `evaluation.md`、`troubleshooting.md` | 当前业务 Case、验收条件与排故方法。参见[安全运营排故](agents/security-operations-expert/troubleshooting.md) |
| `harness.yaml`、`deployment.env.example` | [资产声明](contract/asset-contract.v3.schema.json)及[业务环境参数](contract/environment-contract.v1.md) |
| `dsh-home/` | 原生身份、Skill、参考资料、Profile、Preset、Bundle 和 MCP 选择 |
| `project/` | 可选任务种子。实例在 `project-workspace/` 工作，临时文件放在其中的 `.tmp/` |
| `variants/<variant-id>/` | 独立的 Harness 和原生 HOME，`variant.json` 固定父版与变体资产提交 |

平台以 `business:<agent-id>` 读取当前主线。固定版本追加 `@<URL编码后的Git tag或commit>`。变体草稿用 `business:<agent-id>/variants/<variant-id>`，登记后追加 `@<40位Git提交>`。Run 核对来源提交和评测文件摘要。

## 历史取证

12 月 8 日的抽样记录和设计稿用于历史取证。原统计的撤回标记保留在原件。当前判据见各自的 `evaluation.md`。从完整业务仓读取。

- `git show 114e15274aa111dd2d5fed4e9cd274811f8043ac:agents/security-operations-expert/docs/处置建议抽样工作记录-20261208.md`
- `git show 114e15274aa111dd2d5fed4e9cd274811f8043ac:agents/security-operations-expert/docs/已研判事件抽样与应急处置设计报告-20261208.md`
- `git show 73f3c0f06e191e9e2fbf4e68d46218cd7f554cd0:agents/security-operations-expert/docs/已研判事件处置复测清单.md`

## 研发与交付

开发者共享本仓工作树和索引，提交前核对暂存范围与本次作者、提交者。管理助手通过平台接口查阅授权的 MCP 登记与编排，通过 `platform_agents research/read-reference` 读取 `agent-review`。

共用包由同级 `dsh-business-plugins/` 维护。本仓按[插件合同](contract/plugin-contract.v1.md)选择制品，`plugins/artifacts.json` 固定摘要。已有制品的集成环境可用 `hep deploy agent-artifacts --source business:<agent-id> --mode prepare` 补齐。更新报告浏览器入口时，在本仓运行 `./tools/with-env.sh node tools/build-report-download-client.mjs <共用包.tgz>`。

托管实例只读装载 Git 资产，实例配置和会话写入各自的 `dsh-home/`。托管 MCP 连接按平台登记获取，独立交付使用目标环境配置。调用平台发布的 MCP 工具时，实例需能访问相应服务。

## 本仓验证

集成环境从控制仓执行 `source ./tools/hep-env.sh --inherit` 后进入本仓。独立检出时，向 `TMPDIR` 传入已分配的仓外 `.tmp/` 实体子目录，按 [requirements-check.txt](tools/requirements-check.txt) 准备 Python 依赖。用 `git config --local core.hooksPath .hep/hooks` 启用提交检查，`./.hep/hooks/hep-check --version` 查看检查器，`HEP_CHECK_HOME` 可指定解包目录。

运行全量业务测试前，进入插件目录，执行 `npm ci` 和 `npm run build` 生成浏览器入口。[工作台插件目录](agents/security-operations-expert/dsh-home/profiles/web/harness-bundle/plugins/security-operations-ui)

```sh
./tools/with-env.sh python3 tools/check_agents.py
./tools/with-env.sh python3 -m pytest -q tools
./tools/with-env.sh pnpm install --frozen-lockfile
./tools/with-env.sh pnpm build
./tools/with-env.sh pnpm check:build
./tools/with-env.sh pnpm test
```

业务行为变更还需按对应 `evaluation_path` 在目标环境复验。合同版本见[变更记录](contract/CHANGELOG.md)。
