# config/ —— 可编辑配置（不含密钥）

| 文件 | 内容 | 谁来读 |
| --- | --- | --- |
| `rules.json` | 分类、故障类型、因果边、时间窗、意图、风险与影响模板 | `nat/rules.py` |
| `commands.json` | 四厂商只读命令模板（按 intent 索引） | `nat/rules.load_commands` |
| `models.json` | 模型 provider 元信息（`base_url`/`model`/`protocol`/`retry`）与角色主备绑定 | `nat/llm.load_registry` |
| `limits.json` | 单批告警/分组/证据行/回显字符上限 | `nat/limits.load_limits` |
| `devices.example.json` | 设备清单示例（含 `enable` 与 `paging_off` 说明），复制为 `devices.local.json` 使用 | `nat/collect.load_inventory` |
| `devices.local.json` | **本地设备清单（含密码），已被 `.gitignore` 忽略**，不要提交 | `nat/collect.load_inventory` |
| `secrets.local.json` | **本地密钥，已被 `.gitignore` 忽略**，不要提交 | `nat/secrets.py` |

## rules.json 校验规则（不满足直接 `RulesError`）

- 必填键：`categories`、`fault_types`、`causality`、`intents_by_category`、`windows`；
- `windows` 至少含 `dedupe_seconds`、`group_seconds`、`causality_seconds`；
- `risk` 必须覆盖所有故障类型，`risk` 的四个等级（紧急/高/中/低）都要给值；
- `impact` 必须覆盖所有故障类型，且模板必须可 `format`（缺字段会抛错）；
- `causality` 的 `cause`/`effect` 必须都存在于 `fault_types`。

修改后最小验证：

```bash
python run.py selftest          # 规则类用例会加载并校验配置
python run.py route --alarms samples/alarms.json
```

## commands.json

按 `vendors.<厂商>.intents.<intent>` 组织；模板里 `{interface}` 会被替换为
`config/rules.json` 里抽出的接口名。命令只是**建议文本**，不会被执行；
报告中每条命令还会再过一遍 `nat/safecheck.py`，不安全或被判定为敏感的会被隐藏。

## models.json

- `providers`：`name → {label, base_url, model, protocol?, retry?, temperature?}`；Key 不放这里；
  `protocol` 可选 `openai`/`anthropic`/`gemini`/`bedrock`，当前只有 `openai` 真正接入，
  其它协议保存后调用时跳过并回退规则引擎；`retry` 可选 `default`/`none`/`strong`；
  `temperature` 可选，部分模型只接受特定值（如 `kimi-k3.1-pro` 仅 0/1.0），
  按 provider 覆盖后，`nat/llm.py` 会用它替代全局默认值；设为 `null` 则不发送该字段。
- `roles`：`router/analyzer/summarizer/safecheck → {primary, fallback}`；
- **自定义模型服务**：页面「模型设置 → 自定义模型 API」会向 `providers` 追加条目，名字限小写字母/数字/`_`/`-`
  （2–32 位），Base URL 必须是 http(s)；保存前会用 `nat/llm.registry_from_payload()` 整体校验，引用不存在的 provider 会拒绝落盘；
  删除时若仍被任一角色引用会拒绝，需先在页面改绑。
- `defaults`：`timeout_seconds`、`retries`、`temperature`，以及页面预填用的 `protocol`/`retry`；
  `retries` 默认 1（读取上限 3），仅对 429/5xx/网络错误生效，400 与鉴权失败不重试；
  慢模型（如 `qwen3.8-max-0902` 单组分析 45–89s）需要把 `timeout_seconds` 放大，否则会超时降级。
- 临时改指向（如统一走聚合网关）可用环境变量，不必改文件：
  `NAT_DEEPSEEK_BASE_URL`、`NAT_DEEPSEEK_MODEL`（qwen/kimi 同理，见 `nat/llm.py`）。

## limits.json

单批分析的上限，超限会被拒绝或裁剪，并在审计里留 `step="truncate"` / 错误提示：

- `max_alarms`：单批告警条数（默认 200），超出直接拒绝并提示分批；
- `max_groups`：路由后分组数（默认 20），超出拒绝；
- `max_alarm_detail_chars` / `max_echo_chars` / `max_evidence_lines` / `max_fact_chars`：
  拼进模型提示词前的字符/行数预算，超出按最次要的回显原文优先截断；
- `max_device_list`：路由提示词里已知设备名上限。

文件缺失或字段非法时自动回退内置默认值；可用 `NAT_LIMITS_PATH` 指向其它文件。

## devices 清单与 `enable`

`devices.example.json` 是模板，复制为 `devices.local.json` 后填写：

- `enable`：缺省 `true`；设为 `false` 时设备保留在清单里，但 CLI 与 WebUI 采集都会跳过，
  页面「设备采集」中以「已禁用」标记且不可勾选；
- `paging_off`：`true` 时采集前只发送会话级分页关闭命令，不写设备配置；
- `password` 可留空，改用环境变量 `NAT_DEV_<设备名>_PASSWORD`。

## 密钥策略

- 读取优先级：环境变量 `NAT_<PROVIDER>_API_KEY` > `secrets.local.json` > 交互询问；
- 文件权限在 POSIX 上尝试 `chmod 600`；Windows 依赖目录权限；
- 页面「模型设置」保存的 Key 也写这个文件，接口只回脱敏值；
- 交付/截图/日志里不要出现完整 Key（`nat/secrets.mask_key` 统一脱敏）。