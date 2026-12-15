# 研判调用参考

按当前步骤查阅：[取证调用](#取证调用) · [取证回执](#取证回执) · [提交研判](#提交研判) · [回查、修正与续办](#回查修正与续办)。只用当前会话已发现的工具和本案回执，以工具实际参数约束为准。

## 取证调用

`prepare_threat_evidence`：指定事件传 `incident_id`；按待研判队列办理一件传 `next_pending: true`，不同时传两者。只有明确的业务认领冲突（409）才按队列换下一件。

取证回执的 `status`：`full` 完整研判；`fast` 名单快判，采用回执 `verdict`；`failure` 表示已认领但证据不足；`empty`、`select_failed`、`rejected`、`unknown` 分别按原回执处理。必要时按事件 ID 只读核对。

## 取证回执

以下是 `full` 分支的业务 JSON 节选，值为示意，不是提交模板。公开输出契约只要求 `run_id` 和 `status`；其余字段由编排按分支返回。`full` 不保证数据齐全。`evidence_sampled: true` 表示只展示部分冻结证据，`soc_read_failures` 可能列出读取失败，两者均不能作为反证。

```json
{
  "run_id": "run-11111111-1111-4111-8111-111111111111",
  "incident_id": "INC-20261209-000001",
  "status": "full",
  "evidence": {
    "event_snapshot": {"judgement_target": {"claim_type": "HOST_COMPROMISE_REASONING"}},
    "enriched_context": {
      "graph": {"firewall_sessions": [{"source_ip": "192.0.2.10", "destination_ip": "192.0.2.20", "pass_count": 1}]},
      "edr_detail": {"assets": []},
      "asset": {"entities": []},
      "threat_intel": {"indicators": []},
      "history": {"records": []}
    },
    "data_completeness": 0.25
  },
  "evidence_references": [{"ref": "R001", "source": "graph", "field": "firewall_sessions[0].pass_count", "preview": 1}],
  "target_references": [{"ref": "T001", "ip": "192.0.2.20"}],
  "low_confidence_threshold": 0.75
}
```

原始主张类型取 `evidence.event_snapshot.judgement_target.claim_type`，由编排填入正式结果的 `primary_claim.type`，模型不另填。事件标签如确需引用，只在 `claims[].refs` 中使用本案已登记的对应编号，并以实际观察支撑主张。事实或主张各用一句可读文字，不抄内部实体编号；引用原值由编排还原。

## 提交研判

用 `submit_threat_judgement`，每次提交同案原取证回执的 `run_id` 和一个 `outcome` 对象。`outcome`、`decision` 均不传 JSON 字符串。以下按任务条件选示例，实际取值与字段可用性以本案回执和当前工具声明为准。

### 完整研判：低置信度误报的最简对象

本例属于证据不足的低置信度误报，所以保留 `uncertainty`，不填观察路径、后续观察或其他攻击发现。结构必填不等于业务条件全部满足，不直接照抄示例：

```json
{
  "run_id": "run-11111111-1111-4111-8111-111111111111",
  "outcome": {
    "kind": "result_v2",
    "decision": {
      "verdict": "误报",
      "primary_result": "证据不足",
      "confidence_score": 0.4,
      "summary": "本案可见证据未支持攻击判断。",
      "uncertainty": "相关终端记录未完整返回。"
    }
  }
}
```

### 完整研判：带证据和建议的对象示例

以下用虚构取证演示 `result_v2` 全部字段放在哪一层，不是要求每次填满的模板。假定同一案的 `R001` 为脚本与子进程的终端记录，`R002` 为该子进程创建计划任务且任务成功运行的记录，`R003` 为另一台关联终端上经核实的未授权远程登录记录（与前两项没有已证实的因果关系），`R004` 为网关明确拒绝本案外传连接的记录，`T001` 为记录 `R001`、`R002` 的已登记终端。本例阈值为 0.75，置信度为 0.72，有具体的规则优化依据。实际只用同案回执的 `run_id`、引用和阈值，不复制示例值。

```json
{
  "run_id": "run-22222222-2222-4222-8222-222222222222",
  "outcome": {
    "kind": "result_v2",
    "decision": {
      "verdict": "真实告警",
      "primary_result": "支持",
      "confidence_score": 0.72,
      "summary": "终端记录关联了未经授权的脚本执行和计划任务成功运行，支持本案原始主张；另一台关联终端另有已核实的未授权登录，尚不能与主链串联。网关拒绝了本案所见外传连接，未证实数据已外传。",
      "facts": [
        {"ref": "R001", "text": "终端上未经授权的脚本启动了子进程。"},
        {"ref": "R002", "text": "该子进程创建的计划任务已成功运行。"},
        {"ref": "R003", "text": "另一台关联终端记录到成功的未授权远程登录。"},
        {"ref": "R004", "text": "网关拒绝了本次观察到的外传连接。"}
      ],
      "claims": [
        {"claim": "脚本执行与计划任务运行存在同进程链关联。", "refs": ["R001", "R002"], "weight": 0.8},
        {"claim": "另一台终端存在独立可核验的未授权远程登录。", "refs": ["R003"], "weight": 0.7}
      ],
      "counter": [
        {"claim": "本次观察到的外传连接已成功。", "fact": "网关记录明确拒绝了该连接。", "ref": "R004"}
      ],
      "path": [
        {"description": "观察到脚本启动子进程。", "refs": ["R001"]},
        {"description": "同一子进程创建的计划任务成功运行。", "refs": ["R002"]}
      ],
      "chain_stage": "持久化",
      "chain_support_refs": ["R001", "R002"],
      "attack_stage": "持久化",
      "technique": "T1053.005",
      "technique_name": "计划任务",
      "uncertainty": "未核实两台终端的行为是否同源，也未证实发生数据外传。",
      "secondary": {
        "type": "未授权远程登录",
        "description": "另一台关联终端有单独核实的成功登录记录；目前没有证据将其与计划任务关联。",
        "evidence_refs": ["R003"]
      },
      "next_steps": [
        {"technique": "T1053.005", "technique_name": "计划任务", "description": "持续核对该任务是否反复触发，区分已观察的一次运行与持续活动。"}
      ],
      "actions": [
        {"action": "核查该终端的计划任务登记", "target_ref": "T001", "reason": "任务已成功运行，需核对是否为授权配置，控制再次触发的风险。", "priority": "P2"}
      ]
    },
    "suggestions": {
      "items": [
        {"rule_level": "关联规则", "suggestion": "关联同一终端上的脚本子进程及计划任务成功运行记录，避免仅凭脚本启动判定为持久化。", "impact_scope": "仅适用于同时有进程关联和任务运行记录的终端事件。", "evidence_refs": ["R001", "R002"]}
      ]
    }
  }
}
```

这里 `facts`、`path`、`chain_support_refs` 合计只引用了 4 个不同编号。`secondary` 的 `R003` 同时出现在支持该发现的那一条 `claims[].refs` 中；没有独立证据就整个省略。`counter`、`actions` 等没有适用事实时也省略，不填占位数据。`suggestions` 与 `decision` 同级，非空 `items` 不得同时传 `no_suggestion_reason`；本节末尾的空建议说明是另一种分支，不与本例合并。

### 名单快判和失败分支

- 名单快判传 `outcome: {"kind":"fast"}`，不另填判断。
- 已认领但无法完成时传 `outcome.kind: "failure"`，`reason` 从 `EvidenceUnavailable`（证据不可用）、`ModelUnavailable`（模型不可用或未返回可提交结果）、`NoValidJudgement`（未形成有效研判）按原因选择。

### 完整研判的字段

以下字段均在 `outcome.decision` 内。四项结构必填不代表已满足业务校验；其余按正文及下表条件填写，无内容的可选字段省略，但明确要求用 `null` 或 `[]` 的除外。

| 字段 | 结构与填写边界 |
|---|---|
| `verdict`、`primary_result`、`confidence_score`、`summary` | 四项结构必填。分别使用「真实告警／误报／可疑」、「支持／反驳／证据不足」、0 到 1 的数值、覆盖整案关键事实和缺口的中文摘要。枚举各选一项；摘要范围按正文。 |
| `facts` | 每条为 `{ref, text}`，优先保留最能支撑结论的事实，最多 8 条，同一 `ref` 不重复。 |
| `claims`、`counter` | 分别填 `{claim, refs, weight}` 和 `{claim, fact, ref}`；前者写证据支持的主张，后者写直接反证。只用本案 `evidence_references` 的编号，编排补足来源、字段路径和原值。 |
| `path`、`chain_stage`、`chain_support_refs` | 路径节点用 `{description, refs}`。链阶段无法确认填 `null`。链支持可引用路径外证据，无适用证据填 `[]`。`facts`、`path`、`chain_support_refs` 合计最多引用 8 个不同编号，重复编号跨字段只算一个。 |
| `secondary` | 填写 `type`（具体行为）和 `description`（观察、判断依据和何以独立），把直接证据放在描述该发现的同一条 `claims[].refs`；仅当已发现的工具声明支持 `secondary.evidence_refs` 时，还要填写其中直接支持该发现的 1–6 个不同的同案冻结编号，至少一项来自关联图、终端明细或威胁情报，不能只引用规则名、标签或结论。未达到正文门槛时，首次提交直接省略该项，仍保留与整案有关的观察事实。 |
| `attack_stage`、`technique`、`technique_name` | 总体阶段和主要观察行为的技术编号、名称；与 `secondary` 同级。 |
| `uncertainty`、`next_steps` | 前者说明缺口和影响；判为误报时，若置信度低于 0.60 或证据的 `data_completeness` 低于 1，则须填写。后者每项为 `{technique, technique_name, description}`，按正文的定性条件填写。 |
| `actions` | 每条只填 `{action, target_ref, reason, priority}`，将本案 `target_references` 中合适目标的 `ref` 填入 `target_ref`，`priority` 取 `P1`、`P2` 或 `P3`。编排用该编号还原正式结果的 `recommended_actions[].target`：至少有 `ip` 或 `asset_id`，只保留已知的 `host_name`、`ip`、`port`、`asset_id`，不留空、不补造。 |

### 规则优化建议的字段

达到正文条件，即 `decision.confidence_score < low_confidence_threshold` 时，才考虑填写 `outcome.suggestions`，它与 `decision` 同级，事件身份由编排补入。`items` 中每条只填 `rule_level`（「检测规则」或「关联规则」）、`suggestion`（方向和适用条件）、`impact_scope`（范围）、`evidence_refs`（至少一个本案登记的非空业务证据编号）。建议只用于本次研判记录和报告。

不提建议可省略整个 `outcome.suggestions`。若提交 `items: []`，须带 `no_suggestion_reason`，其中 `kind` 取 `data_insufficient`、`no_rule_issue` 或 `no_safe_adjustment`，`detail` 写具体中文原因；非空列表不带此对象。
低于本案阈值、没有足够依据给出具体建议，但需要明确记录空建议原因时，`outcome.suggestions` 可以单独使用以下对象，替换上面的非空建议，不要把它传到 `outcome.decision` 内：

```json
{
  "items": [],
  "no_suggestion_reason": {
    "kind": "data_insufficient",
    "detail": "本案没有可与现行规则触发条件对照的完整记录，无法确认可调整的条件。"
  }
}
```


## 回查、修正与续办

- **回查原操作。** 用同案取证或提交回执的 `run_id` 调用 `get_composition_run`；重复提交如有 `original_run_id`，以它指向的原提交为准。用 `get_composition_details` 读取该次运行给出的结果节点。恢复冻结输入时，读原取证的 `root` 节点，取 `items[0]` 的 `evidence`、`evidence_references` 和 `target_references`，核对同案后才续办。内部引用只用于工具，不对用户展示。
- **同轮纠错。** 明确因格式被拒且提交未启动时，沿用原取证引用和原判断，按「提交研判」重新构造对象一次，不重发原字符串。若本轮同案回执为 `validation_failed` 且带 `repair_field`，沿用原取证 `run_id`，按回执修正判断后再提交一次 `result_v2`。守卫根据失败提交的可信回执生成 `{kind:"repair_v2", failed_run_id, patch: {[repair_field]: value}}`，其余字段由编排从原提交恢复。若指定 `decision`，整体复核定性、原始主张、其他攻击发现和摘要。比如首次用了「真实告警／证据不足」又缺少独立发现，应根据已观察事实改用「可疑」或「误报」并同步说明证据缺口。有直接证据支撑的独立发现应补正引用。
- **停止与续办。** 其他参数拒绝、守卫拦截、超时、回执不明或纠正仍失败时，停止本轮提交，说明失败阶段、回执原因与已确认的 SOC 状态，保留原取证和已有判断。同案可信引用缺失时，按正文走事件 ID 只读核对。后续轮次只有用户要求继续，且已核实同案 SOC 记录尚无结论，才在原取证会话沿用原证据和判断提交 `result_v2`，只改原回执指出的问题；不跨轮复用 `repair_v2` 的校验回执。
