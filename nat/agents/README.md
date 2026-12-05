# nat/agents/ —— 四个专职 Agent

每个 Agent 都是「**规则基线 + 模型增强**」：先跑现有规则得到确定结果，再让模型改
表述层或分组边界；模型不可用、超时、输出不合规时自动回退规则版，主流程不中断。

| 模块 | 角色 | 模型能改什么 | 模型**不能**改什么 |
| --- | --- | --- | --- |
| `router_agent.py` | 调度路由 | 分组边界、组名 | `tool_calls`（永远由规则生成）、`status` |
| `analyzer_agent.py` | 根因推理 | 根因猜想与置信度（只能引用给定回显原文） | 证据片段、排查步骤、命令、风险等级 |
| `summarizer_agent.py` | 报告摘要 | 简报措辞（≤6 行、≤600 字） | 设备名、告警 ID、统计数字 |
| `safecheck_agent.py` | 命令校验 | 追加一句风险提示 | `safe` 结论（只由静态闸门决定） |

## 公共骨架（`base.py`）

- `call_model(...)`：统一调用 + 解析 + 结果记录，异常统一包装为 `Outcome`。
- `Outcome.source`：`llm`（模型产出）或 `rule`（规则兜底），页面/报告据此标注来源。
- `fallback(...)`：记录 `rule_fallback=true` 与错误摘要，绝不把异常抛给主流程。
- `is_model_failure(exc)`：只对“模型侧问题”回退；真实的规则/配置错误仍然上抛。

## 审计

每次模型调用都会写一条 `AuditLog`：`step/role/provider/model/latency_ms/fallback_from/
attempt/rule_fallback/error`。字段白名单在 `nat/audit.py`，**Key 永远不会进入审计**。

## 扩展一个新 Agent

1. 在 `base.py` 之外新建 `xxx_agent.py`，实现 `run(..., client=None, audit=None, use_llm=False)`；
2. 用 `base.call_model` 调用，解析失败抛 `AgentValidationError`；
3. 在 `nat/orchestrator.py` 串联，并在 `nat/agents/__init__.py` 导出；
4. 提示词放 `nat/prompts.py`，外部数据一律用 `<untrusted_data>` 包裹；
5. 在 `tests/test_agents.py` 用 `FakeTransport` 补离线用例（不触网）。

## 已知取舍

- 不做多模型并发投票：成本高、分歧难裁决；主备回退更可预测。
- 模型不生成任何命令：命令集合来自 `config/commands.json`，再由 `safecheck` 逐条复检。
- 模型输出是概率性的，页面与报告始终保留规则基线作为对照（`Outcome.source`）。