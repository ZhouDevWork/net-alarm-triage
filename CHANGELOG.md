# 版本更新记录

## 版本规则

采用 `主版本.次版本.修订号`：

- **主版本**（v26）：阶段级变化，例如新增多模型链路、WebUI、设备采集这类新形态；
- **次版本**（v26.1）：成组的新功能，例如"设备采集 + 版本历史页"；
- **修订号**（v26.1.1）：缺陷修复、小范围完善、兼容性调整；
- 一次改动属于哪一档，以"是否改变使用方式/是否需要重新部署"为准，并在提交说明中写明理由。

## v27.0.1 — 2026-12-06

修订号变更：只修缺陷与发布产物，使用方式不变。

**修复**
- 合并格式告警包（`{"alarms": {...}, "meta": ..., "devices": ...}`，且 `alarms` 为
  「ID → 告警对象」字典）此前报「无法识别告警列表」；现在 `nat/models.py` 会识别 ID 字典，
  并支持从合并包中直接取告警。
- WebUI「告警文件」盒子载入合并包时自动拆分出告警 / 元数据 / 设备回显三个槽位
  （已手选的文件不覆盖），状态栏给出拆分提示。
- 未登录（401）与 `/api/logout` 返回前先读掉请求体：此前带 JSON 体的 POST 在
  Windows 上会因连接被重置，浏览器/脚本拿到的是网络错误而不是 401 响应。

**发布产物**
- 重新打包 `dist/网络告警根因分析Agent.exe`；发布目录不再复制旧 `config/`（避免把
  旧 Key、旧 `models.json` 带进发布包），首次启动由 exe 内嵌的干净配置生成。
- 清理构建中间产物（`build/`、`*.spec`、`__pycache__`）。

**文档**
- README 补充合并包自动拆分说明；版本号同步为 `27.0.1`。
- 明确“随机登录密码只在启动控制台打印一次、日志中为 `***`、窗口关闭后无法找回”，
  README、v27.0.0 变更说明与《演示-连接设备与使用.md》均已写明；演示稿同步到 v27.0.1。

## v27.0.0 — 2026-12-06

大版本原因：WebUI 从「本机无鉴权」改为「必须登录」，使用方式与部署检查项都变了；
同时新增 `config/limits.json`、模型默认重试从 0 调整为 1，版本号提升到 `27.0.0`。

**不兼容变更**
- WebUI 除登录页、静态资源、`/api/version` 外，所有业务接口未登录一律返回 401；
  升级后第一次打开页面会先看到登录页，不再直接进入「故障分析」。
- 默认重试行为变化：`config/models.json` 的 `defaults.retries` 由 `0` 改为 `1`，
  429 / 5xx / 网络错误会多尝试一次（指数退避），失败耗时和调用次数会相应增加；
  400 / 鉴权失败仍不重试。需要保持旧行为可改回 `0`。
- 新增 `config/limits.json`：告警条数、分组数、提示词字符预算有了显式上限，
  超限会拒绝或裁剪（旧版本没有这些上限）。
- `config/secrets.local.json` 与 `dist/config/secrets.local.json` 不再包含任何内置 Key，
  没有配置自己的 Key 时自动走规则引擎。

**新增**
- 本机登录与会话：新增 `nat/auth.py`，基于 `http.server` 的内存会话；新增
  `POST /api/login`、`POST /api/logout`，登录成功后通过 `Set-Cookie: nat_session`
  下发随机会话 Token（HttpOnly、SameSite=Lax、30 天）；密码优先取环境变量
  `NAT_ADMIN_PASSWORD`，未设置时首次启动随机生成并打印到启动控制台。
- 前端新增登录页（`nat/web/static/login.html` / `login.js`）；所有 fetch 自动携带 Cookie，
  收到 401 跳转登录页；主界面顶栏增加「退出登录」。
- 新增 `config/limits.json` 与 `nat/limits.py`，默认阈值：
  `max_alarms=200`、`max_groups=20`、`max_alarm_detail_chars=600`、
  `max_echo_chars=12000`、`max_evidence_lines=60`、`max_fact_chars=400`、
  `max_device_list=200`；超限拦截或裁剪，裁剪动作写入审计 `step="truncate"`。
- 模型调用重试：`defaults.retries` 支持配置（上限 3），429 / 5xx / 网络错误默认退避重试，
  审计记录 `attempt` 与重试原因。
- 设备清单支持 `enable` 字段；`config/devices.example.json` 增加说明与示例值。
- **模型供应商配置窗口（双页签）**：WebUI「模型设置」改为两个页签：
  - **第三方模型提供商**：内置 OpenAI / Anthropic / Kimi / 通义千问 / DeepSeek / Amazon Bedrock
    目录，选中后带出默认地址、协议与模型；显示对应环境变量是否已检测到，未检测到给出提示；
    「自定义设置」可折叠，包含 API 地址、重试策略、模型目录。
  - **自定义模型 API**：填写 Provider ID、显示名称、API 地址、协议、密钥、模型目录，
    前端与后端做同一套校验（ID 字符集与长度、URL 协议、必填项、temperature 范围、密钥格式）。
- 新增 `GET /api/models/catalog`：返回厂商目录、默认值与 `supported` / 环境变量检测结果（不含密钥）；
  新增 `POST /api/models/catalog`：按**已保存** provider 的地址与密钥拉取模型列表，
  失败只返回错误、不影响已保存配置。
- provider 配置新增 `protocol`（`openai` / `anthropic` / `gemini` / `bedrock`）与
  `retry`（`default` / `none` / `strong`）；当前仅 `openai` 真正接入，其它协议保存后调用时跳过
  并回退规则引擎。`config/models.json` 已补默认值（`protocol=openai`、`retry=default`）。
- 模型目录请求只打已保存的 provider 地址，`GET {base_url}/models`，15s 超时，
  禁止跟随重定向；返回模型 ID 列表（排序、去重）。

**修复**
- `enable:false` 的设备此前仍会被采集，现解析为 `Device.enabled=False` 并在 CLI 与 Web 采集前跳过；
  `enable` 缺省按启用处理，兼容旧清单。
- 闭环 Agent 补采去重：同一 `(device, intent)` 采集失败后不再重复申请，避免空转；
  `stopped_reason` 与 `failed_evidence` 会写明哪些证据未补齐、哪些已尝试失败。

**安全**
- 发布链路不再携带任何密钥与设备密码：`build_exe.bat` 只把 rules/commands/models/limits/
  devices.example 复制进 `build/config-clean`，`.spec`、`Dockerfile`、`.dockerignore`
  排除 `secrets*.json` 与 `devices.local.json`；`launcher.py` 首次启动只复制上述白名单文件。
- 登录接口之外的业务接口统一鉴权；会话只存内存、服务重启即失效，Cookie 不能用于跨站读取；
  服务仍只监听 `127.0.0.1`（Docker 需显式 `NAT_ALLOW_PUBLIC_BIND=1` 且宿主机只映射回环）。
- 日志与接口不回显密码或完整 Key；审计继续只接受白名单字段。
- 模型供应商配置的密钥仍只写 `config/secrets.local.json` 或环境变量
  （`NAT_<NAME>_API_KEY`，Bedrock 为 `AWS_BEARER_TOKEN_BEDROCK`），页面、日志、审计仅保留脱敏值；
  `POST /api/models/catalog` 只接受已保存的 provider，且禁止跟随重定向，减少 SSRF 面。

**升级注意**
- 首次启动前设置 `NAT_ADMIN_PASSWORD`；未设置时才使用控制台打印的随机密码，
  该密码每次重启都会变，不适合长期部署。
- 旧 `config/secrets.local.json` 里如果还留着历史 Key，会继续生效，但不会再随发布包分发；
  建议改为环境变量或确认本地文件权限。
- `limits.json` 缺失时自动使用内置默认值；需要处理更大批次时按机器性能上调，不要盲目放大。
- `dist/` 是旧构建产物，不含本轮 v27 代码；需要重新运行 `build_exe.bat` 打包后才会带上登录、
  双页签模型配置与新接口，直接分发旧 `dist/` 会继续沿用旧行为。
- 其他协议（Anthropic / Gemini / Bedrock）当前只做配置保存，调用时会跳过并回退规则引擎；
  需要真正接入时请选 OpenAI 兼容端点。
- 完整说明见 [docs/v27.0.0-变更说明.md](docs/v27.0.0-变更说明.md)。

**测试**
- `python run.py selftest` 覆盖新增的鉴权、禁用设备、补采去重、Key 不落日志、数量上限等用例；
  不在此记录具体用例数量，以运行结果为准。

## v26.1.2 — 2026-12-06

- **修复**：Web 上传告警只认数组和 `{"alarms": [...]}`，遇到 `{"data": [...]}`、
  `{"data": {"alarms": [...]}}`、`{"records": [...]}`、`{"alarm_list": [...]}` 或单条告警对象
  直接报 `alarms 必须是数组或 {"alarms": [...]} 对象`，用户无从下手。
- **改为**：命令行与 Web 共用 `nat/models.py:extract_alarm_items()`，按
  `alarms / alarm_list / alarmlist / data / result / records / items / list / rows`
  顺序解包（最多两层），单条告警对象自动当成一条；仍无法识别时，报错会附上
  **收到的 JSON 键名**，例如"收到 JSON 对象（键：deadline、offset）"。
- **兼容**：`{"items": []}` 这类空包装现在被识别为空数组（原先报错），
  下游仍走既有的"全部过滤 → useless"逻辑。
- **测试**：用例 173 → 184（`tests/test_models.py` 7 项归一化、`tests/test_web.py` 3 项接口级，
  另修正 1 项旧断言）。

## v26.1.1 — 2026-12-05

- **自定义模型服务**：Web「模型设置」页可新增任意 OpenAI 兼容端点（标识名 / Base URL / 模型名 /
  temperature / Key），保存后即可在「角色绑定」中选为主模型或备选；自定义服务支持删除（内置三家仅标记"内置"）。
  后端 `POST /api/models` 新增 `save_provider`、`delete_provider` 两个 action，先整体校验再落盘，
  正被角色引用的服务拒绝删除；Key 仍只写 `config/secrets.local.json`，接口只回脱敏值。
- **版本号**：`nat/__init__.py` 升为 `26.1.1`，页面、`--version`、启动横幅同步；本文件新增版本规则说明。

## v26.1 — 2026-12-05

- **设备连接采集（只读）**：新增 `run.py collect` 与 Web「设备采集」页，按本地清单 SSH 登录设备，
  执行 `config/commands.json` 内的只读命令（display/show），采集完立即断开。
  - 命令在执行前逐条过静态白名单，含接口占位符或写操作的模板一律跳过；
  - 密码只从本地清单或 `NAT_DEV_<设备名>_PASSWORD` 读取，前后端均不回传；
  - `paging_off` 只发送会话级分页关闭命令（`screen-length 0 temporary` / `terminal length 0`），不写配置；
  - 依赖 `paramiko`（仅采集时导入，分析链路无第三方依赖）。
- **WebUI 版本号与历史**：标题显示 `v26.1`，新增「版本历史」页（读取本文件）；新增 `/api/version`。
- 版本号由 `nat/__init__.py` 的 `__version__` 统一提供，`run.py --version` 输出同样内容。
- 测试：新增 `tests/test_collect.py`（离线 FakeTransport）与 Web 采集接口用例。

## v26.0 — 2026-12-05

- 多模型接入：DeepSeek / Qwen / Kimi 走同一 OpenAI 兼容端点，按角色绑定主备。
- 四 Agent 编排：路由 → 根因推理（多组并行）→ 值班简报 → 命令安全校验。
- 报告正文、证据、命令、风险由规则引擎渲染，模型只补充根因猜想，失败整段回退。
- 本机只读 WebUI（127.0.0.1:8765）、Docker 镜像、Windows 一键 exe、桌面快捷方式。

## v25.3 — 2026-12-05

- 阶段三：WebUI 增加命令校验、模型设置、自检；分析结果支持下载 TXT / JSON。
- 上传文件改为独立文件盒子，可逐个删除或一键清空。

## v25.2 — 2026-12-05

- 阶段一修复：日志证据对象化、CLI 中文错误兜底、命令校验先归一化（全角绕过）、
  业务映射精确匹配、规则漏配抛错。
- 阶段二：模型适配层与密钥三级来源（环境变量 > 本地文件 > 交互询问）。
