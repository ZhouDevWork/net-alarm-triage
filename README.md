# 网络告警多 Agent 排查流水线（Python 标准库实现）

把四段提示词（调度路由 / 根因推理 / 报告摘要 / 命令安全校验）落成**可离线运行、只读**的 Python 程序。
不连接设备、不执行命令、不写任何配置；采集动作由外部执行器按 `router.json` 的 `tool_calls` 完成后回灌。

## 目录结构

```
net-alarm-triage/
├── run.py                  # CLI 入口：route / run / agent / check-cmd / selftest
├── start.bat               # Windows 一键启动（自动定位 venv / py / python）
├── nat/
│   ├── models.py           # 告警与元数据解析、字段归一化、时间/接口/IP 抽取
│   ├── rules.py            # 规则加载与故障类型/分类/因果/意图查询
│   ├── safecheck.py        # 命令安全校验（默认拒绝 + 首词白名单 + 注入拦截）
│   ├── evidence.py         # 采集回显解析，只摘取事实、不补全
│   ├── router.py           # Agent1：过滤、分组、信息充足度、tool_calls
│   ├── analyzer.py         # Agent2：因果判定、根因猜想+置信度、报告渲染
│   ├── summarizer.py       # Agent3：钉钉/企业微信两段式简报
│   ├── pipeline.py         # 单轮编排与产物落盘（router.json / audit.json / reports / briefs）
│   └── agent.py            # 闭环编排：need_collect → 补采 → 重推理 → 出报告
├── config/
│   ├── rules.json          # 分类、故障类型、因果边、时间窗、影响与风险规则
│   └── commands.json       # 四厂商只读命令目录 + 说明
├── samples/                # 5 条样例告警 + 元数据 + 设备回显 + 补采回显
├── tests/                  # unittest（90 项）
└── out/                    # 样例运行产物（可删除重建）
```

## 环境与最小验证

本机 Python 安装已损坏（`PATH` 上的 `python` 是 Store 占位符），使用工作区虚拟环境：

```bash
cd "D:/Program Files (x86)/Agent/net-alarm-triage"
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py selftest
```

期望末行：`OK`（90 个用例通过，约 0.2s）。

Windows 双击或命令行启动（自动定位 `.venv`、`py -3`、`python`）：

```bat
start.bat selftest
start.bat run --alarms samples\alarms.json --meta samples\meta.json --devices samples\device_output.json --out out
start.bat check-cmd "display interface brief" --vendor huawei
```

无参数双击时会打印帮助并暂停。**start.bat 必须保持 CRLF 行尾**：cmd.exe 对 LF-only 的 .bat 会错行执行（曾出现 `'nul' 不是内部命令` 这类报错），修改后请勿用仅支持 LF 的编辑器另存。

样例端到端（一条命令确认流水线生效）：

```bash
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py run \
  --alarms samples/alarms.json --meta samples/meta.json \
  --devices samples/device_output.json --out out
```

期望：stdout 打印 `status=need_collect 分组=2` 与两份简报；`out/` 下生成
`router.json`、`audit.json`、`reports/g1.md`、`reports/g2.md`、`briefs/g1.txt`、`briefs/g2.txt`。

单命令安全校验：

```bash
... run.py check-cmd "display interface brief" --vendor huawei   # {"safe": true, ...}
... run.py check-cmd "system-view"             --vendor huawei   # {"safe": false, ...}
```

## 闭环 Agent（推荐入口）

`pipeline.run` 是单轮执行；`nat/agent.py` 是闭环版：每轮先路由，若状态为 `need_collect`
就把 `tool_calls` 交给采集器，把新回显合并进已有设备数据后重新推理，直到证据充足或达到轮次上限。

```bash
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py agent \
  --alarms samples/alarms.json --meta samples/meta.json \
  --devices samples/device_output.json \
  --collect samples/collect_round1.json --out out_agent
```

期望输出：首行 `status=continue_analysis 轮次=2 分组=2`，随后逐轮打印 `待采` 数量，
第二轮变为 0；`out_agent/` 除常规 6 个产物外多一个 `agent.json`（记录每轮 tool_calls 与停止原因）。

行为约定：

- 未提供采集器（CLI 未传 `--collect`）时，第一轮结束即停止并说明“缺少采集器”，不会空转。
- `--collect` 按顺序每次消费一个 JSON 文件，文件结构同 `--devices`，只需包含本轮补齐的意图。
- `--max-rounds` 默认 3；达到上限仍有缺口时保留当前报告，并在 `stopped_reason` 写明剩余项。
- 采集器返回空值 / 空对象视为“本轮无法补齐”，立即停止，避免死循环。
- 合并策略：同设备的 `vendor`/`collection_status` 后到覆盖，`intents` 逐项追加，不删除已有回显。

## 输入格式

告警（`--alarms`，兼容裸数组或 `{"alarms":[...]}`，字段缺失会进 `audit.json` 的 rejected）：

```json
{"alarm_id":"alarm-001","device_name":"Core-SW-01","alarm_time":"2026-12-05 10:00:00",
 "title":"接口物理状态Down","detail":"GE1/0/1 down","severity":"critical","status":"active"}
```

元数据（`--meta`，可选）：`device_roles`、`business_map`、`alarms[].vendor|correlation_id`。
设备回显（`--devices`，可选）：`{"devices":{"设备名":{"vendor":"huawei","collection_status":"ok",
"intents":{"interface_status":{"raw":"...","status":"ok"}}}}}`。

## 行为约定（与提示词硬规则的对应）

| 规则 | 实现位置 |
| --- | --- |
| 只输出只读命令 | `safecheck.check()` 默认拒绝；`analyzer._commands_for` 逐条过校验；`tests` 断言报告内命令全部 safe |
| 根源/衍生分离 | `rules.causality` + `analyzer._build_edges/_select_root`，衍生告警标注因果链 |
| 置信度必须标注 | 打分：时间一致 +1、有衍生 +1、有回显佐证 +1；歧义或 unknown 封顶；低置信度追加【证据不足，仅为猜想】 |
| 不编造对象/日志 | `evidence.py` 只摘取回显原文，每条 Fact 带 snippet；`collection_status != ok/partial` 一律不产出事实；接口名先归一化（`GE1/0/1` 与 `GigabitEthernet1/0/1` 视为同一对象），避免引用其它端口的回显 |
| 独立告警不合并 | 分组两阶段：显式键（关联ID 直接采信；接口/IP 键需在 `group_seconds` 内；共享 IP 仅对链路/路由类且跨设备生效）+ 同设备同时间窗且存在因果边，否则保持独立 |
| 命令标注厂商 | `commands.json` 提供 huawei/h3c/cisco/ruijie 命令与 `label`，报告按设备实际厂商渲染 |
| 校验前归一化 | `safecheck.check()` 先做 NFKC（全角转半角）、折叠空白、去制表符再判定，`｜`/`＞` 等全角元字符同样拦截；换行仍交给控制字符规则拒绝，不会被拼成单条命令 |
| 敏感只读命令 | `safecheck.classify()` 对 `display saved-configuration` / `current-configuration` / `local-user` 等标记 `sensitive`；报告中默认隐藏（`step.note` 说明原因），需 `allow_sensitive=True` 才展示 |
| 日志证据对象化 | `evidence._parse_logbuffer` 从日志行抽取接口名写入 `Fact.key`；取不到对象时保留为“未关联具体接口”的通用证据，不按对象误排除；`state to up` 等恢复日志不算故障证据 |
| 规则漏配显式报错 | `rules.load_rules()` 校验 risk/impact 覆盖全部 fault_types、causality 引用合法、windows 为正、impact 模板可格式化，缺项抛 `RulesError`（CLI 中文提示，退出码 2） |

## 已知边界与风险（务必人工确认）

1. **命令语法随版本变化**：`commands.json` 中的命令为常见 VRP/Comware/IOS 语法，执行前需按设备版本核对；`display saved-configuration` 读配置属只读但可能含敏感信息，已按只读放行，是否允许由使用者决定。
2. **安全校验是静态模式匹配**，不是完整语法分析：别名、函数调用、畸形缩进、Unicode 同形字（如西里尔字母）仍可能绕过；全角字符与多余空白已做归一化，`ping/tracert` 已明确拒绝（主动流量），如需连通性验证请走变更流程。
3. **不替代现场**：报告基于告警与回显推理，硬件、光路、对端状态必须现场或带外确认。
4. **时间窗与因果边是经验值**：`config/rules.json` 的 300s/60s 与约 40 条因果边需按现网调整；调整后跑 `selftest` 回归。
5. **CPU 类单告警在 core/aggregation 角色上会被提升为「高」风险**（保守策略），若现网噪声大，改 `rules.json` 的 `risk` 或 `device_roles` 即可，不必改代码。
6. 未提供 `business_map` 时报告明确写“业务/客户影响无法评估”，不会编造客户名。

## 扩展方式

- 新增告警类型：在 `config/rules.json` 的 `fault_types` 加条目（`keywords` 支持 `re:` 前缀正则），再在 `causality` 声明因果边，无需改代码。
- 新增厂商/命令：在 `config/commands.json` 的 `vendors.<厂商>.intents` 追加条目；安全校验会自动按该厂商首词白名单生效。
- 新增回显解析：在 `nat/evidence.py` 增加 `_parse_xxx` 并登记到 `_parse_intent` 的 `parsers` 映射，保持“只摘取原文”原则。
- 接入真实采集器：把 `agent.run_agent(collector=...)` 的 collector 实现为调用你们平台/南向接口的函数即可（入参是本轮 `tool_calls`，出参是设备回显 JSON）；本仓库刻意不内置任何设备连接逻辑。