# 主机真实 MCP 接入与内网调试交接说明

顶层实体以此前确认的接口Schema截图为准，内部映射采用 `/home/zhouyang/任务管理/1/` 五张图及用户随后确认的Map格式和空控制字段传参要求，后续确认优先于旧图示解读；调用入口是已确认的两个 POST 路径。此版本已修改业务源码与 `/home/zhouyang/security-operations-expert-887c231b3510/` 的实际运行投影。尚未连接内网或下发真实主机操作。

## 内网接入

### 平台已有 `host-management` 分组

1. 在平台的「工具分组」选中 `host-management`，点「调试分组」，核对工具清单确实包含 `POST /ai/sendHmCmd` 与 `POST /ai/sendHmPolicy` 对应的两项，并记下工具原名。如果仍提示 `host` 来源尚未检查，先在平台检查该来源当前保存的规范地址和鉴权，再重新发现。
2. `web-profile.seed.patch.yml` 已将 `host-management` 加入默认 MCP 来源。将更新后的 Harness 部署到目标环境，再用该版本新建实例。平台托管实例由当前环境的平台登记提供地址与凭据。默认连接加载分组开放的全部工具，由平台分组控制开放范围。
3. 对于提供可写「MCP 配置管理」并允许直连的实例，打开「MCP 服务器 → 新增服务器」，填 ID `host-management`，保持启用，接入方式选「现成 MCP 连接」。MCP URL 粘贴平台复制的 `/hep/mcp/groups/host-management/v2` 完整链接。请求 Header 名称填 `Authorization`，值填 `Bearer <目标环境的统一访问 Token>`。「工具范围」选「仅指定工具」，填步骤 1 发现的两个原名，点「保存更改」。
4. 在实例「工具与资源」中对 `host-management` 点击「发现工具与资源」，随后新建会话，核对实际会话工具清单里也出现这两项。这个验收只看工具清单，无需下发主机指令或策略。

平台保存分组后会生成 MCP 入口。已有实例需在实例的 MCP 配置中加入该连接，或使用更新后的 Harness 重新创建。启动配置只在初始化时写入。

### 平台尚未配置 `host` 来源

1. 在 MCP 管理中新增 OpenAPI 服务器，填写真实接口文档完整地址，例如 `http://实际地址:30080/v2/api-docs`。支持 Swagger 2.0 和 OpenAPI 3；`/v2/api-docs` 与 `/V2/api-docs` 的大小写以实际服务为准。
2. 无鉴权的服务选择“无需授权”；需要鉴权则按真实服务填写凭据或登录信息。不填猜测的地址或凭据。
3. 从发现的工具中只选择对应 `POST /ai/sendHmCmd` 与 `POST /ai/sendHmPolicy` 的两个操作。工具原名由真实 operationId 决定，可能含 UsingPOST 后缀；不能把 URL 路径直接当作工具名。工具说明现在带 HTTP 方法和路径，可用于核对。
4. 若需从服务器入口就限制开放范围，选择“仅指定工具”，填入发现的两个工具原名；也可在工具分组中仅勾选这两个工具。确保目标服务器或对应分组已经挂载给当前智能体，保存后新建会话验证发现结果。

主机功能直接调用这两个 MCP 工具。无需发布主机组合、配置旧连接别名、调用主机 ID 查询或读取策略模板。旧 XX 组合、Mock Skill 和临时资产路由已从当前入口移除；历史开发文件不作为真实接口依据。

## POST 请求实体

主机指令 `/ai/sendHmCmd`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| commandId | string | 按五图确认的11项指令表原样填写 |
| delay | integer | 可选；关机、重启的延迟秒数 |
| hostIds | string[] | 单台主机也使用数组 |
| hostIp | string | 可选；不得将多个 IP 拼成单主机 IP |
| params | object | 保留内部 JSON 类型 |

主机策略 `/ai/sendHmPolicy`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| devicePolicy | object | 设备策略 |
| fwPolicy | object[] | 防火墙规则对象数组，不是单个 Map |
| hostId | string | 真实目标主机标识 |
| hostIp | string | 可选 |
| loginPolicy | object | 登录策略 |

截图给出了字段及类型，未完整标明必填项；实际工具 Schema 中的 required 为准。MCP 工具可能以 `body` 包裹实体，HTTP 请求体最终仍是上述业务字段。不能加入 actionKey、hostid、hostip、设备控制、login、net、preview、apply、confirmed、delta 等旧字段。

内部字段详见 [主机接口字段映射](主机接口字段映射.md)。按用户最新纠正，devicePolicy与loginPolicy均为“类型键: 控制值”的Map，如USB只读为 `{"usbstor":"3"}`、普通用户登录为 `{"osuserloginpriv":"1"}`，不拆成devicetype/controlmode或logintype/controlmode字段；fwPolicy使用rulename、fwcontrol、ruleindex、action、protocol、sourceip、sourceport、targetip、targetport、reserved，表内值为字符串。action保留Deny/allow大小写；source/target是本地/远程，不随进出站交换。指令使用12345678开头的完整11项ID，不沿用旧87654321、alogin、proctocol等开发假设。

三个控制字段每次都传，只填本次要求修改的设置；未修改的devicePolicy/loginPolicy传 `{}`，fwPolicy传 `[]`，不省略、不传null、空字符串或 `[{}]`。多个设备或登录设置放入各自同一个Map。图1增量模式及空模板名解绑只属于XML模板绑定协议，不能把空控制字段解释为解绑或清空现有策略，不能添加实际JSON未定义的Binding字段。

## ID 与 IP

用 `list_soc_asset` 按目标 IP 查唯一资产并核对完整分页，再用该记录的 `assetId`（部分列表返回 `id`）调用 `get_soc_asset_by_asset_id` 查 SOC 资产详情。以详情的 `source` 为准，缺失时可用同一资产列表记录的来源，两处冲突时停止。仅 `source=XX3AG` 时继续，取资产详情的 `sourceDeviceId` 无损转为字符串，填写指令的 `hostIds` 数组或策略的 `hostId`，保留 `hostIp`。目标不唯一、来源未核实或详情缺少 `sourceDeviceId` 时停在目标核对。

## 交互与回执

- “先预览”仅在本地展示目标、参数及影响，两个 POST 都不调用。
- 参数和策略语义充分后，使用现有原生结构化确认；确认对应本次目标与请求体，确认后一次提交。
- 没有策略读取接口时，展示拟提交配置和未知项，不能宣称读取了当前模板或算出真实前后差异。
- 超时、401、错误或结果未知不自动重复下发；记录已有回执。接口接收不等于主机操作已生效，无真实核验来源时明确未核验。

## 本地验证与部署

### 内网验收输入

将下列 `192.0.2.10` 替换为获准测试且AISOC中存在唯一记录的真实主机IP，逐项新建会话测试。示例保留地址不能用于真实下发。

| 输入 | 草案核对点 |
| --- | --- |
| 主机192.0.2.10延迟30秒重启，先预览，不要下发。 | commandId尾号a3、delay为整数30、hostIds为包含sourceDeviceId的字符串数组、hostIp正确、params为对象 |
| 主机192.0.2.10的USB存储改为只读，先预览。 | devicePolicy为{"usbstor":"3"}；loginPolicy为{}，fwPolicy为[]，三个控制字段都传 |
| 主机192.0.2.10的登录权限限制为普通用户，先预览。 | loginPolicy为{"osuserloginpriv":"1"}；devicePolicy为{}，fwPolicy为[] |
| 主机192.0.2.10新增启用的进站TCP拦截规则，名称阻断vnc，排序1，本地IP为该IP、本地端口5900，远程IP为any、远程端口1-65535，先预览。 | fwPolicy为单元素数组，devicePolicy/loginPolicy均为{}；fwcontrol="1"、ruleindex="1"、action="Deny"、protocol="tcp"、reserved="0"；source为本地、target为远程，端口均为字符串 |

每项预览期间检查接收端零次POST。选择一项获准写入的测试，追加“按刚才草案下发，让我通过原生选项确认”，确认前仍零次POST，点击“确认执行”后恰好一次；另起测试点“取消执行”应零次POST。接收端核对实际 JSON 中的主机 ID 和 IP 是否对应 SOC 资产详情的 `sourceDeviceId` 和目标 IP，随后另行核对真实主机效果。

本次Map及空控制字段修正完成7项相关测试：4项本地HTTP合同测试覆盖Swagger 2 / OpenAPI 3发现、中文引用、无关上传接口、指令实体、设备/登录Map、多项设置、三个控制分支单独设置时保留另两个空字段、对象数组、无需授权、Header认证和失败写入不重放；2项真实MCP分组测试验证配置校验、仅开放选中工具及空Map和fwPolicy数组原样送达；1项实际安装入口协议集成测试验证AISOC按IP查唯一资产、取ID后分别提交重启与USB只读，USB请求保留loginPolicy:{}和fwPolicy:[]，准备请求期间没有POST。测试仅连接本地受控上游，业务资产检查通过；未重新运行平台实际对话评测。

安装包内嵌的旧适配器已改为加载当前受管 OpenAPI 模块，MCP 配置界面也有独立装载入口，启动后可使用此次更新。以上不是模型对话或浏览器交互端到端评测，原生确认交互仍需在实际实例验收。完整资源回归中两项被当前锁定镜像的 SDK 兼容性阻塞（缺少 dsh-tools/pipeline 导出、dsh-tool-executor-native 模块）；这两项错误使用原有测试也能复现，此轮未升级镜像。测试数据使用文档保留网段和假 ID，不是可用于内网下发的配置。

当前安装没有运行中的智能体容器；下一次正常启动装载已同步的投影。配置和运行文件备份位于 `/home/zhouyang/update-backups/host-api-20261116-221825/` 和 `/home/zhouyang/update-backups/host-five-images-20261116-224541/`。这是现有安装的本地修订，原发布包 manifest 和 SHA256SUMS 不是此修订的重新发布凭证；交付新包时需按打包流程重新生成校验。

内网仍需核对实际Schema必填项、响应结构、未标明的时间单位及开关方向，并在授权测试主机上完成实际评测。ID来源和五图映射已确认，不再作为接入阻断项。未完成这些核对时不得声称已真实联调成功。
