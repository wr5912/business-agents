# 业务智能体聚合仓库

本仓库保存平台纳管的业务智能体运行源码。每个 `agents/<agent-id>/` 是一个独立业务资产，唯一运行入口为 `agent/`，使用同级 `source.yaml` 固定来源与内容摘要，并由根级 `manifest.yaml` 索引。

提交前检查：

- `agent_id` 与目录一致，且 `manifest.yaml` 的 `path` 固定为 `agents/<agent-id>/agent`；
- `agent/harness.yaml`、Preset、Managed 和 workspace 结构完整；
- 每个业务只保留一个可提取的主分支运行资产；历史实验结果由数据仓库管理；
- 凭据、`.env`、Session、日志、缓存、附件和依赖安装目录不进入 Git；
- 评测口径继续由 `harness-engineering-platform-data/agents/<agent-id>/evaluation.md` 维护；
- Experiment、数据提交和源码摘要写入资产同级的 `source.yaml`。

运行 `python3.10 tools/check_agents.py` 检查全量资产。修改源码后核对来源、更新该资产的摘要并重新执行实际评测；静态校验通过不等于业务效果通过。

平台程序与控制数据不放入本仓库。
