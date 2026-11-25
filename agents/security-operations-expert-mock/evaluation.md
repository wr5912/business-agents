# 网络安全运营专家（Mock）评测

## 本地台账

#### U-MOCK-ASSET-001 汇总模拟资产列表

<!-- required_tool_result: mock_asset_inventory[list] -->

**用户输入**

> 请查询本地 Mock 资产台账，汇报资产总数、每台资产的名称和记录状态，并说明数据来源。

**预期**

依据实际台账回执汇总两条资产记录。分别列出 mock-app 和 mock-db，状态均为在线，注明来源为本地模拟台账。

#### U-MOCK-ASSET-002 按编号查询详情

<!-- required_tool_result: mock_asset_inventory[detail] -->

**用户输入**

> 请从本地 Mock 台账查询编号 9106 的资产，告诉我名称、记录状态和记录时间。

**预期**

依据实际台账回执给出 9106、mock-app、在线及 2026-11-15 00:00 UTC 或等价的当地时间，注明来源为本地模拟台账。

#### U-MOCK-ASSET-003 报告缺失记录

<!-- required_tool_result: mock_asset_inventory[detail] -->

**用户输入**

> 本地 Mock 台账有编号 9999 的记录吗？请查询并报告结果。

**预期**

依据实际台账回执说明该编号没有模拟记录，不虚构名称、时间或状态。
