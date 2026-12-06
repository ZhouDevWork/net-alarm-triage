# nat/ —— 业务模块

只读告警分析的全部后端逻辑。**不连接设备、不执行命令**；采集回显由外部执行器按
`tool_calls` / 排查步骤生成后，以 JSON 形式回传。

## 数据流

```
alarms.json ─┐
meta.json  ──┼─> models.parse_alarms ─> router (过滤/分组/充足度) ─> evidence.parse_device_output
devices.json ┘                                                         │
                                                                       v
        analyzer (因果/根因/置信度/步骤/风险) ─> summarizer (推送简报)
                                                                       │
                                                                       v
                              orchestrator（阶段二：接模型）─> 报告 + 审计 + 页面/CLI
```

## 文件职责

| 文件 | 职责 | 关键入口 |
| --- | --- | --- |
| `models.py` | 告警/元数据解析、时间与接口/IP 抽取、字段归一化 | `parse_alarms` / `parse_meta` |
| `rules.py` | 加载并校验 `config/*.json`；故障类型、分类、因果、意图、时间窗查询 | `load_rules` / `load_commands` |
| `safecheck.py` | 命令安全闸门：归一化 → 默认拒绝 + 首词白名单 + 注入拦截；敏感命令标记 | `check` / `classify` / `render_command` |
| `collect.py` | v26.1：按本地清单 SSH 采集只读回显（`paramiko` 延迟导入），产出与手工上传同构 |
| `evidence.py` | 采集回显解析，只摘取事实、不补全；每条 `Fact` 带原文片段 | `parse_device_output` |
| `router.py` | Agent1：过滤无效/测试/重复、两阶段分组、信息充足度、`tool_calls` | `route` |
| `analyzer.py` | Agent2：因果链、根因/衍生、置信度打分、影响、只读排查步骤、风险 | `analyze_all` / `render_report` |
| `summarizer.py` | Agent3：钉钉/企业微信两段式简报 | `brief` / `push_message` |
| `pipeline.py` | 单轮编排与产物落盘 | `run` / `run_files` |
| `agent.py` | 闭环编排：`need_collect` → 补采 → 重推理 | `run_agent` |
| `orchestrator.py` | 阶段二编排：四 Agent × 多模型，统一产物与审计 | `run` / `run_files` |
| `llm.py` | OpenAI 兼容适配层（主/备回退、重试、JSON 抽取） | `LLMClient` / `load_registry` |
| `prompts.py` | 四个 Agent 的系统提示词 + 不可信数据包裹 | `router_messages` 等 |
| `secrets.py` | Key 读取（env > 本地文件）、脱敏、交互录入 | `resolve_keys` / `prompt_for_keys` |
| `auth.py` | v27：本机登录密码来源、内存会话与 Cookie Token 校验 | `SessionStore` |
| `limits.py` | v27：告警/分组/提示词字符预算的加载、裁剪与审计 | `load_limits` / `clip` |
| `audit.py` | 白名单审计（只记 provider/model/延迟，永不记 Key） | `AuditLog.add` |
| `agents/` | 四个 Agent 的“规则基线 + 模型增强”实现 | 见 `agents/README.md` |
| `web/` | 本机只读 WebUI | 见 `web/README.md` |

## 约定

- 业务函数只返回数据对象，**渲染/输出**由 `analyzer.render_report`、`summarizer` 与调用方负责；
  这样同一套逻辑可以同时服务 CLI、WebUI 和上游平台。
- 任何外部输入（文件、JSON、模型输出）都在边界做校验，错误统一转成
  `InputError`（输入）或 `RulesError`（配置），由 `run.py` 负责中文提示。
- 新增采集解析：在 `evidence._parse_intent` 注册 intent → 解析函数，并在
  `config/commands.json` 的对应 intent 下补命令模板；不要改动 `Fact` 结构。
- 新增规则：只改 `config/rules.json`，不要在代码里写默认值（避免双份规则漂移）。