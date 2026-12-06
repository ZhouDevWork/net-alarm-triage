# 网络告警多 Agent 排查流水线（Python 标准库实现）**v27.0.1**

把四段提示词（调度路由 / 根因推理 / 报告摘要 / 命令安全校验）落成**只读**的 Python 程序。

- 默认离线工作：不连接设备，采集回显由外部执行器按 `router.json` 的 `tool_calls` 完成后回灌；
- v26.1 起可选**只读采集**：按本地清单 SSH 登录设备，只执行命令目录里的 `display`/`show`，采完即断开；
- v27.0.0 起 WebUI 需要**本机登录**才能使用，发布包不含任何 API Key，未配置 Key 时走规则引擎；
- 任何模式下都不写设备配置、不保存配置、不执行重启/删除/ACL 变更；模型只能补充措辞与根因猜想，不能改变放行结论。

源码仓库：<https://github.com/ZhouDevWork/net-alarm-triage>（公开，含 v27.0.1 的 Windows 单文件 exe）。

版本历史见 [CHANGELOG.md](CHANGELOG.md)；v27.0.0 的完整改动与升级/回滚步骤见
[docs/v27.0.0-变更说明.md](docs/v27.0.0-变更说明.md)；第一次上手请照着
[演示-连接设备与使用.md](演示-连接设备与使用.md) 走一遍。

## 目录结构

```
net-alarm-triage/
├── run.py                  # CLI 入口：route / run / agent / check-cmd / llm-check / web / selftest
├── launcher.py             # 一键启动器源码（双击 exe 背后的逻辑：起服务 + 开浏览器）
├── start.bat               # Windows 一键启动（自动定位 venv / py / python）
├── build_exe.bat           # 打包一键启动 exe（PyInstaller，仅构建期需要）
├── Dockerfile              # 容器镜像（python:3.12-slim、非 root、零第三方运行时依赖）
├── docker-compose.yml      # 本机容器启动（端口只发布到 127.0.0.1）
├── nat/                    # 业务模块，详见 nat/README.md
│   ├── models.py           # 告警与元数据解析、字段归一化、时间/接口/IP 抽取
│   ├── rules.py            # 规则加载与故障类型/分类/因果/意图查询
│   ├── auth.py             # v27：本机登录、内存会话、Cookie（未登录业务接口 401）
│   ├── collect.py          # v26.1：按清单 SSH 采集只读回显（paramiko，仅采集时导入）
│   ├── limits.py           # v27：告警/分组/提示词字符预算，超限拒绝或裁剪
│   ├── safecheck.py        # 命令安全校验（默认拒绝 + 首词白名单 + 注入拦截）
│   ├── evidence.py         # 采集回显解析，只摘取事实、不补全
│   ├── router.py           # Agent1：过滤、分组、信息充足度、tool_calls
│   ├── analyzer.py         # Agent2：因果判定、根因猜想+置信度、报告渲染
│   ├── summarizer.py       # Agent3：钉钉/企业微信两段式简报
│   ├── pipeline.py         # 单轮编排与产物落盘（router.json / audit.json / reports / briefs）
│   ├── agent.py            # 闭环编排：need_collect → 补采 → 重推理 → 出报告
│   ├── orchestrator.py     # 阶段二编排：四 Agent × 多模型，统一产物与审计
│   ├── llm.py              # OpenAI 兼容适配层（主/备回退、超时重试、JSON 抽取）
│   ├── secrets.py          # Key 读取（env > 本地文件）、脱敏、交互录入
│   ├── audit.py            # 白名单审计（只记 provider/model/延迟，永不记 key）
│   ├── prompts.py          # 四个 Agent 的系统提示词与不可信数据包裹
│   ├── agents/             # 四个 Agent 的实现，详见 nat/agents/README.md
│   └── web/                # WebUI 服务，详见 nat/web/README.md（前端在 web/static/）
├── CHANGELOG.md            # 版本更新记录（页面「版本历史」直接读取）
├── docs/                   # 版本变更说明（v27.0.0-变更说明.md）
├── 演示-连接设备与使用.md   # 演示稿：离线样例 / 真实设备采集两条路径
├── config/                 # rules / commands / models / limits / devices 清单，详见 config/README.md
├── samples/                # 样例数据（5 条告警 + 回显），详见 samples/README.md
├── tests/                  # unittest（全离线，含鉴权/禁用设备/裁剪等用例），详见 tests/README.md
├── dist/                   # 打包产物（git 忽略）
├── logs/                   # 运行日志（git 忽略）
└── out/                    # 样例运行产物（可删除重建）
```

## 环境与最小验证

本机 Python 安装已损坏（`PATH` 上的 `python` 是 Store 占位符），使用工作区虚拟环境：

```bash
cd "D:/Program Files (x86)/Agent/net-alarm-triage"
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py selftest
```

期望末行：`OK`（全部离线；采集用例用 FakeTransport，不触网；新增用例覆盖登录鉴权、
禁用设备、补采去重、Key 不落日志与数量上限，具体数量以运行输出为准）。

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

## 多模型 Agent（阶段二）

`nat/orchestrator.py` 把四个 Agent 串成一条链：路由 → 逐组根因推理 → 逐组简报 → 命令复检。
每个角色先跑规则基线，再由模型增强；缺 Key、调用失败、输出不合规都自动回退规则版，主流程不中断。

模型与角色绑定在 `config/models.json`（存 `base_url`/`model`/`protocol`/`retry` 等元信息，**不存 Key**）。
页面「模型设置」已改为双页签：「第三方模型提供商」从内置厂商目录选择并带出默认值，
「自定义模型 API」可接入任意 OpenAI 兼容端点（标识名 / Base URL / 协议 / 模型名 / temperature / Key）。
保存后即可在角色绑定里选为主模型或备选；自定义服务可删除（正被角色引用时拒绝删除），内置三家只标记「内置」。
默认三家统一走阿里云百炼**工作空间专属**端点
`https://ws-rb4n4khb4769gvvz.cn-beijing.maas.aliyuncs.com/compatible-mode/v1`，
同一把 `sk-ws-` 工作空间 Key 即可访问 deepseek / qwen / kimi 三个模型族
（公共端点 `https://dashscope.aliyuncs.com/compatible-mode/v1` 同样可用；直连各家官方接口则需各自 Key）：

| 角色 | 主（模型） | 备（模型） | 模型能改什么 |
| --- | --- | --- | --- |
| router | deepseek（deepseek-v4.1-flash） | qwen（qwen3.8-max-0902） | 只改分组边界与组名；`tool_calls` 永远由规则生成 |
| analyzer | deepseek（deepseek-v4.1-flash） | qwen（qwen3.8-max-0902） | 只输出根因猜想 JSON；证据必须命中原回显片段，步骤/命令仍由规则渲染 |
| summarizer | kimi（kimi-k3.1-pro） | deepseek（deepseek-v4.1-flash） | 简报 ≤6 行；设备名与告警 ID 必须属于本组 |
| safecheck | deepseek（deepseek-v4.1-flash） | kimi（kimi-k3.1-pro） | `safe` 只由静态闸门决定，模型仅追加一句风险提示 |

三个模型（2026-12-05 实测，同一把工作空间 Key、同一端点）：

| provider | 模型 | 单次探测延迟 | 端到端实测耗时 | 说明 |
| --- | --- | --- | --- | --- |
| deepseek | `deepseek-v4.1-flash` | ~0.6s | 路由 5.5s / 单组分析 3.7–7.1s | 快，默认承担路由与根因推理 |
| qwen | `qwen3.8-max-0902` | ~2.3s | 单组分析 45–89s | 最强但慢，作为备选/高质量档 |
| kimi | `kimi-k3.1-pro` | ~0.8s | 单组简报 19–20s | 只接受 `temperature` 0 或 1.0，配置里单独固定为 0 |

两处易踩的坑，已在代码里处理：
- `kimi-k3.1-pro` 拒绝 `temperature=0.2`（400 `Parameter 'temperature' is not supported`），
  `ProviderConfig.temperature` 支持按 provider 覆盖；若仍收到含 temperature 的 400，会自动去掉该字段重试一次。
- 推理类模型**必须先输出 `reasoning_content` 再输出 `content`**，请求里若带 `max_tokens` 容易被思考内容吃满而拿到空 `content`；
  客户端不设置 `max_tokens`，避免"空内容"误判。

### 模型供应商配置（双页签）

「模型设置」页分为两个页签：

1. **第三方模型提供商**：厂商目录包含 OpenAI / Anthropic / Kimi（Moonshot）/ 通义千问（DashScope）/
   DeepSeek / Amazon Bedrock。选中后自动带出默认 API 地址、协议与模型名，可再修改；
   每个厂商会显示对应环境变量是否已检测到（`NAT_<NAME>_API_KEY`，Bedrock 为
   `AWS_BEARER_TOKEN_BEDROCK`），未检测到会给出提示，但仍可直接在页面填入 Key。
   「自定义设置」可折叠，包含 API 地址、API 协议（只读）、重试策略与模型目录。
2. **自定义模型 API**：填写 Provider ID（2–32 位、小写字母开头，只含字母/数字/`_`/`-`）、
   显示名称、API 地址（`http://` 或 `https://`）、协议、密钥、模型名、temperature（0–2，可选）与模型目录。
   前端与后端执行同一套校验，任一项不合法都不会落盘。

共同行为与边界：

- **协议**：`protocol` 支持 `openai` / `anthropic` / `gemini` / `bedrock`，但**当前仅 `openai` 真正接入**。
  其它协议可以保存，调用时会被跳过并回退规则引擎，页面会标记「暂未支持」；需要真正可用请选择
  OpenAI 兼容端点（自建网关、代理或厂商兼容模式均可）。
- **重试策略**：`retry=default` 使用 `models.json` 的全局 `defaults.retries`（默认 1）；
  `none` 不重试；`strong` 为 `min(全局 + 1, 3)`，即默认配置下重试 2 次。
- **模型目录**：点「获取可用模型」调用 `POST /api/models/catalog`，只对**已保存**的 provider 生效
  （需先保存地址与 Key），请求 `GET {base_url}/models`，15s 超时，**禁止跟随重定向**；
  返回去重并按字母排序的模型 ID，选中后回填模型名。拉取失败只提示错误，不影响已保存配置。
  该接口仅登录后的本机管理员可用，且不会把 Key 返回给页面。
- **厂商目录接口**：`GET /api/models/catalog` 返回厂商默认值、`supported` 标记与环境变量检测结果，
  不包含任何密钥。
- **密钥存储不变**：仍只写 `config/secrets.local.json` 或环境变量，页面、日志、审计只保留脱敏值。

### 耗时与"报告不完整"的保障

- **并行化**：多个分组的根因推理、多个分组的简报生成互不依赖，已用线程池并行调用（审计写入加锁）。
  样例数据（2 组）端到端从 55s 降到 **35s**，其中路由 10.8s、并行推理 5.0s、并行简报 19.4s 是关键路径。
- **报告不会被模型截断**：完整报告的标题、分组概况、证据、排查步骤、风险标记全部由规则引擎确定性渲染；
  模型只产出"根因猜想 + 证据引用"短 JSON（2~4 条）。模型输出不合规/超时/被截断时整段丢弃并回退规则版，
  页面不会出现"半截报告"。
- **页面可自查**：分析结果里显示「各步耗时」与「报告完整性（7 个固定标题齐全）」；
  `audit.json` 的 `steps` 也逐条记录 `step/provider/model/latency_ms`，慢在哪一步可以直接定位。
- 单次调用超时默认 90s（`config/models.json` 的 `defaults.timeout_seconds`），
  推理模型（qwen3.8-max、kimi-k3.1-pro）单组长报告仍可能接近这个量级，追求速度时把 analyzer 主模型保持为 deepseek 即可。

Key 读取顺序：环境变量 `NAT_DEEPSEEK_API_KEY` / `NAT_QWEN_API_KEY` / `NAT_KIMI_API_KEY`
> `config/secrets.local.json`（已被 `.gitignore` 忽略）> 交互询问（`--no-prompt` 可关闭询问）。

**首次使用没有 Key 也能跑**：仓库与发布包内的 `config/secrets.local.json` 默认 `api_key` 全为空，
不配置任何 Key 时不会报错，程序自动以规则引擎完成过滤、分组、根因判定、报告与简报，
页面「模型来源」显示「规则兜底」。需要模型增强时再到页面「模型设置」或环境变量里填自己的 Key。

调用失败重试：`config/models.json` 的 `defaults.retries` 默认 `1`（上限 3），
429 / 5xx / 网络错误会按约 0.5s、1s 指数退避重试一次；400 与鉴权失败不重试。
重试过程写入审计 `attempt`，最终仍失败则按既有逻辑回退备选模型或规则版。

```bash
# 逐家探测连通性，输出 [OK]/[FAIL] 与延迟，不会打印完整 Key
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py llm-check

# 带模型的完整流水线
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py run \\
  --alarms samples/alarms.json --meta samples/meta.json \\
  --devices samples/device_output.json --out out_llm
```

连通性结论（2026-12-05，本机实测）：同一把 `sk-ws-` 工作空间 Key 走上述工作空间端点时，
DeepSeek / Qwen / Kimi **三家全部连通**（`llm-check` 三行均 `[OK]`）；
若把 `base_url` 改回各家官方域名，则只有对应厂商自己的 Key 能通过（DeepSeek / Moonshot 官方会 401）。
这正是 `registry` 把 `base_url` 做成可配置项的原因——换端点不用改代码。

可用环境变量临时改指向（例如统一走聚合网关），不必改仓库内配置：

```bash
NAT_DEEPSEEK_BASE_URL=https://gateway.example.com/v1 NAT_DEEPSEEK_MODEL=deepseek-v4.1-flash ...
```

降级与开关：`--no-llm` 纯规则模式；`--no-prompt` 缺 Key 时不提问；`--models` / `--secrets` 指定文件。

审计落盘在 `audit.json`：`steps[]`（step/role/provider/model/latency_ms/fallback_from/attempt/rule_fallback/error）、
`models`（每个角色实际来源）、`command_checks`（报告内命令复检）。审计只接受白名单字段，Key 不会入库；
新增字段必须先改 `nat/audit.py` 的 `ALLOWED_FIELDS`，否则抛 `ValueError`。

`check-cmd` 静态放行后会追加模型提示；被拒命令不发给模型，避免把危险命令外泄给第三方接口：

```bash
... run.py check-cmd "display transceiver interface GigabitEthernet1/0/1 verbose"
# {"safe": true, "reason": "只读查询命令，允许执行；模型提示：……", "sensitive": false}
```

模型只做推理与表述：**最终根因、风险等级、命令集合与放行结论仍由规则引擎决定**，模型输出不能改变 `safe`。


## 本机 WebUI（阶段三）

零依赖：标准库 `http.server` + 原生 HTML/CSS/JS，只监听回环地址，不提供任何命令执行、
设备连接、配置下载入口；页面与 CLI 共用同一套 `nat/` 模块，不存在两套逻辑。

```bash
"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py web
# 浏览器打开 http://127.0.0.1:8765
```

- `--port 8766` 换端口；`--host` 只接受 `127.0.0.1` / `localhost` / `::1`，其它地址直接拒绝启动
  （避免把告警与设备回显暴露到办公网）。
- 四个入口：**故障分析**（上传 alarms / meta / devices，或一键载入内置样例）、**命令校验**、
  **模型设置**（双页签：第三方模型提供商目录 / 自定义模型 API；脱敏展示 Key、保存 Key 到
  `config/secrets.local.json`、拉取模型目录、调整角色主/备绑定）、**自检**。
  详细字段与限制见上文「模型供应商配置（双页签）」。
- 分析结果支持**复制**与**下载**：每个分组可复制简报/完整报告，也可「下载 TXT」（简报+报告）
  或「下载 JSON」（该分组的结构化结果）；结论卡右上角「下载全部分析结果 JSON」导出完整结果
  （含分组、简报、报告、审计与模型来源）。下载全部在浏览器本地生成，不上传、不落服务器。
- 三个文件各自是一个"文件盒子"：载入后显示文件名，盒子右上角的**删除**按钮只移除该文件，
  底部「全部清空」一次清空三个；分析成功后自动清空全部文件选择（结果仍保留在页面下方），
  这样下一次分析必须重新选文件，不会把上一批文件偷偷带进来。
- 若所选 JSON 同时包含 `alarms`、`meta`、`devices` 三段（导出工具常见的合并格式），
  在「告警文件」盒子载入时会**自动拆分**并填入另外两个盒子（已手选的文件不覆盖），
  页面状态栏会提示"已从合并文件拆分"；告警也可以是「ID → 告警对象」的字典形式。
- 安全边界：请求体 ≤5MB、仅接受 `.json`、CSP `default-src 'self'`（无外链/内联脚本）、
  静态文件路径穿越返回 404、错误统一中文且不暴露堆栈与绝对路径。
- Key 保存走与 CLI 相同的 `nat/secrets.py`：文件已被 `.gitignore` 忽略，页面与响应只返回脱敏值。
- `--no-llm` 启动即纯规则模式；未配置 Key 时同样自动回退，页面显示"规则兜底"来源。
- 冒烟验证：`run.py selftest` 中的 `tests/test_web.py` 会真实起临时端口，覆盖 200/400/401/404/405/413 与
  模型设置的脱敏落盘。

### 登录与访问密码（v27.0.0）

v27.0.0 起，WebUI 必须先登录；除登录页、静态资源与 `/api/version` 外，未登录访问业务接口
一律返回 401，前端收到 401 会自动跳转 `/login`。

**密码来源**（按优先级）：

1. 环境变量 `NAT_ADMIN_PASSWORD`：部署时显式设置，推荐长期使用；
2. 未设置时，**首次启动随机生成**并打印到启动控制台，例如
   `未设置 NAT_ADMIN_PASSWORD，已随机生成本次登录密码：……`。
   该密码只存在当前进程内（重启会重新生成）；**只在那次启动的控制台窗口打印一次**，
   日志/审计里是 `***`，窗口关闭或内容滚掉后无法找回，只能重启（生成新的随机密码）
   或改用 `NAT_ADMIN_PASSWORD`。

```bash
# Linux / macOS / Git Bash
export NAT_ADMIN_PASSWORD='换成你自己的密码'
# Windows cmd
set NAT_ADMIN_PASSWORD=换成你自己的密码
# Windows PowerShell
$env:NAT_ADMIN_PASSWORD='换成你自己的密码'

"/d/Program Files (x86)/Agent/.venv/Scripts/python.exe" run.py web
# 浏览器打开 http://127.0.0.1:8765，会先进入登录页
```

Docker 部署时通过 `-e NAT_ADMIN_PASSWORD=...` 传入（`docker compose` 需在 `environment`
里补同名变量，或使用 `docker run -e`）；未传入时同样在容器控制台打印随机密码。

- 登录页账号固定显示为 `admin`（本机单用户，无多账号体系），只需填密码。
- 登录成功后服务端下发 `nat_session` Cookie（HttpOnly、SameSite=Lax、有效期 30 天）；
  会话只存在内存里，**服务重启后需要重新登录**。
- 主界面顶栏右侧有「退出登录」，调用 `POST /api/logout` 并清除 Cookie。
- 忘记密码：用 `NAT_ADMIN_PASSWORD` 重启；不设置则重启后重新生成随机密码（仅执行启动的
  那个控制台/终端可见，日志里没有明文）。
- 401 自测（未带 Cookie）：

```bash
curl -i http://127.0.0.1:8765/api/models
# 期望：HTTP/1.1 401 Unauthorized
# 响应体：{"error": "未登录或会话已过期，请先登录"}
```

**边界**：这是本机单用户访问保护，不是多用户/权限系统，也没有 CSRF Token；
Cookie 未加 `Secure`（本机 HTTP），只依赖 SameSite=Lax 与「只监听 127.0.0.1」。
不要把端口映射到局域网或公网；如确需远程访问，请自行在前面加 HTTPS 反向代理并重新评估风险。


## 只读设备采集（v26.1）

两种入口，能力一致：

```bash
# 1) CLI：先复制清单示例，填好地址与账号
cp config/devices.example.json config/devices.local.json
# 密码也可以不写进文件，改用环境变量：NAT_DEV_CORE_SW_01_PASSWORD=xxx（设备名里的非字母数字会转成下划线）
python run.py collect --devices Core-SW-01 --intents interface_status,device_health --out devices.json

# 2) WebUI：顶部「设备采集」页，勾设备、勾意图，采集完成后自动填入分析页
python run.py web
```

行为与边界：

| 项目 | 说明 |
| --- | --- |
| 执行范围 | 只执行 `config/commands.json` 中该厂商、该意图下的命令；执行前逐条过静态白名单，含 `{interface}` 占位符的模板跳过（不猜默认接口） |
| 登录方式 | SSH（默认 22 端口），`paramiko` 只在采集时导入；分析链路仍是纯标准库 |
| 凭据 | 只从 `config/devices.local.json`（已 gitignore）或 `NAT_DEV_<设备名>_PASSWORD` 读取；接口与页面都只返回 `has_password: true/false`，不回传密码 |
| 分页 | `--paging-off` 仅发送会话级命令（`screen-length 0 temporary` / `terminal length 0`），退出会话即失效，不写配置 |
| 禁用设备 | 清单条目可写 `"enable": false`（缺省 `true`）；禁用设备保留在清单里但不采集，CLI 会打印跳过列表 |
| 失败处理 | 单台设备异常只把该台标记 `failed`，不影响其它设备；任何一条命令不在白名单内，整台直接跳过并报错 |
| 输出 | 与手工上传的 `device_output.json` 同构（`{"devices": {...}}`），可直接 `--devices` 使用或粘贴进页面 |

## 一键启动 exe（Windows）

```bat
build_exe.bat
```

- 首次运行会 `pip install pyinstaller`（仅构建期依赖，运行期仍是纯标准库），产出
  `dist\网络告警根因分析Agent.exe`（约 10MB，单文件）。
- **仓库内现有的 `dist/` 是旧构建产物**，不含本轮 v27 代码（登录、双页签模型配置、新接口）；
  直接分发旧 `dist/` 会继续是旧行为，必须重新运行 `build_exe.bat` 覆盖打包。
- 把 exe 与 `config\`、`samples\` 放同一目录双击即可：自动启动服务并打开浏览器；
  首次启动若同级没有 `config\`，只从内嵌默认配置复制白名单文件
  （`rules.json` / `commands.json` / `models.json` / `limits.json` / `devices.example.json`），
  **不会复制 `secrets.local.json` 或 `devices.local.json`**。
- **exe 内不含任何 Key 或设备密码**：构建时只打包上述白名单配置；
  密钥请在页面「模型设置」里填写，落在同级 `config\secrets.local.json`。
- 首次启动若未设置 `NAT_ADMIN_PASSWORD`，控制台会打印随机登录密码；长期使用请显式设置该变量
  （见「登录与访问密码」）。
- 端口默认 8765，可用环境变量 `NAT_PORT` 覆盖；日志在 `logs\YYYYMMDD.log`；
  `NAT_NO_BROWSER=1` 可关闭自动开浏览器（无人值守/自测用）。
- 已知风险：PyInstaller 单文件产物在部分杀软下会被误报，企业环境建议走 Docker 或源码运行；
  把 exe 放到 `Program Files` 等受保护目录时，页面保存 Key 会失败——请放在用户可写目录。
- 桌面快捷方式：`build_shortcut.ps1` 会在桌面创建「网络告警根因分析 Agent」快捷方式
  （目标为 `dist\网络告警根因分析Agent.exe`，工作目录即 `dist`，图标取自 exe 本身）。
  重新打包 exe 后快捷方式无需重建（路径不变）；若把 `dist` 挪走需重跑一次该脚本。

## 容器化（Docker）

```bash
docker build -t nat-triage:latest .
docker run -d --name nat-triage -p 127.0.0.1:8765:8765 \
  -e NAT_ADMIN_PASSWORD='换成你自己的密码' nat-triage:latest
# 或（推荐，含 config 持久化与重启策略）：
docker compose up -d --build
```

- 端口只发布到宿主机 `127.0.0.1`；镜像内以非 root（uid 10001）运行，基础镜像 `python:3.12-slim`，
  运行期零第三方依赖。
- 容器内必须监听 `0.0.0.0` 才能被端口映射访问，因此镜像设置 `NAT_ALLOW_PUBLIC_BIND=1`；
  直接 `run.py web --host 0.0.0.0` 仍会被拒绝，必须显式设置该环境变量（默认安全）。
- `docker-compose.yml` 把宿主机 `config/` 挂到 `/app/config`，页面保存的 Key 与角色绑定可持久化；
  `config/secrets*.json` 与 `config/devices.local.json` 同时被 `.gitignore` 与 `.dockerignore` 排除，
  不会进镜像/仓库。`docker compose` 默认不传密码，需在 compose 的 `environment` 中补
  `NAT_ADMIN_PASSWORD`，或使用 `docker run -e`。
- 健康检查：容器每 30s 访问无需登录的 `/api/version`（未登录访问 `/api/models` 会得到 401，
  不能再拿来探活）；查看日志 `docker logs -f nat-triage`。

## 输入格式

告警（`--alarms`，兼容裸数组、`{"alarms":[...]}`，以及 `data`/`result`/`records`/`items`/`alarm_list`
等常见导出包装（最多两层），单条告警对象会当成一条；字段缺失会进 `audit.json` 的 rejected）：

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
| 设备采集只读 | `collect.intent_commands` 只取命令目录内的模板，`collect.collect_device` 执行前逐条 `safecheck.check`，含 `{interface}` 的模板跳过；`paging_off` 只发会话级分页命令；采集结束立即 `close()`，不存在配置写入路径 |
| 规则漏配显式报错 | `rules.load_rules()` 校验 risk/impact 覆盖全部 fault_types、causality 引用合法、windows 为正、impact 模板可格式化，缺项抛 `RulesError`（CLI 中文提示，退出码 2） |

## 已知边界与风险（务必人工确认）

1. **命令语法随版本变化**：`commands.json` 中的命令为常见 VRP/Comware/IOS 语法，执行前需按设备版本核对；`display saved-configuration` 读配置属只读但可能含敏感信息，已按只读放行，是否允许由使用者决定。
2. **安全校验是静态模式匹配**，不是完整语法分析：别名、函数调用、畸形缩进、Unicode 同形字（如西里尔字母）仍可能绕过；全角字符与多余空白已做归一化，`ping/tracert` 已明确拒绝（主动流量），如需连通性验证请走变更流程。
3. **不替代现场**：报告基于告警与回显推理，硬件、光路、对端状态必须现场或带外确认。
4. **时间窗与因果边是经验值**：`config/rules.json` 的 300s/60s 与约 40 条因果边需按现网调整；调整后跑 `selftest` 回归。
5. **CPU 类单告警在 core/aggregation 角色上会被提升为「高」风险**（保守策略），若现网噪声大，改 `rules.json` 的 `risk` 或 `device_roles` 即可，不必改代码。
6. 未提供 `business_map` 时报告明确写“业务/客户影响无法评估”，不会编造客户名。
7. **采集依赖网络与账号权限**：`paramiko` 需能 SSH 到设备（默认 22 端口），账号至少需要只读权限；设备若限制源 IP、使用跳板或二次认证，采集会失败——此时仍可手工导出回显并上传，分析链路不受影响。清单文件含密码，务必保持 `config/devices*.json` 在 `.gitignore` 内，不要提交、不要随镜像分发。
8. **模型侧是概率系统**：同一输入可能给出不同措辞；已用白名单字段、JSON 结构校验、证据原文子串校验把影响面压到“表述层”，但仍可能有遗漏。报告内命令不随模型变化（一律来自 `commands.json`），模型也无法把 `safe=false` 改成放行。每次调用都会产生网络请求与费用，告警量大时建议对 router/summarizer 先用规则版批量跑，仅对关注分组开模型。

## 扩展方式

- 新增告警类型：在 `config/rules.json` 的 `fault_types` 加条目（`keywords` 支持 `re:` 前缀正则），再在 `causality` 声明因果边，无需改代码。
- 新增厂商/命令：在 `config/commands.json` 的 `vendors.<厂商>.intents` 追加条目；安全校验会自动按该厂商首词白名单生效。
- 新增回显解析：在 `nat/evidence.py` 增加 `_parse_xxx` 并登记到 `_parse_intent` 的 `parsers` 映射，保持“只摘取原文”原则。
- 新增/切换模型：在 `config/models.json` 的 `providers` 加一家（`base_url` 需 OpenAI 兼容），再把 `roles` 里对应角色的 `primary`/`fallback` 指向它；Key 用环境变量 `NAT_<名字大写>_API_KEY` 注入，不需要改代码。
- 接入真实采集器：把 `agent.run_agent(collector=...)` 的 collector 实现为调用你们平台/南向接口的函数即可（入参是本轮 `tool_calls`，出参是设备回显 JSON）；本仓库刻意不内置任何设备连接逻辑。