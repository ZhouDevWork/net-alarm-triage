# tests/ —— 离线单元测试（unittest，无第三方依赖）

全部用例**不触网、不读设备**：模型调用用 `FakeTransport` 注入，WebUI 用临时端口。

## 运行

```bash
python run.py selftest                 # 全部用例（约 2s）
python -m unittest tests.test_web -v   # 单个文件
python -m unittest tests.test_analyzer.AnalyzerTest.test_root_and_derived -v
```

期望末行 `OK`（具体用例数不写死，以运行输出为准）。

## 文件分工

| 文件 | 覆盖点 |
| --- | --- |
| `test_models.py` | 告警/元数据解析、时间与接口/IP 抽取、异常输入 |
| `test_rules.py` | 规则加载与校验（缺字段/非法配置抛 `RulesError`） |
| `test_safecheck.py` | 命令闸门：白名单、黑名单、注入、全角归一化、敏感命令标记 |
| `test_router.py` | 过滤/去重/两阶段分组/信息充足度/`tool_calls` |
| `test_evidence.py` | 回显解析（只摘取不补全、采集失败不产出事实） |
| `test_analyzer.py` | 因果链、根因/衍生、置信度、证据引用、步骤、风险、报告结构 |
| `test_pipeline.py` | 单轮编排与产物落盘、坏输入 |
| `test_agent.py` | 闭环补采轮次与合并语义，补采去重与未补齐证据记录 |
| `test_llm.py` | 适配层：主备回退、401 立即切换、重试/退避、模型目录拉取、JSON 抽取（FakeTransport） |
| `test_secrets.py` | Key 读取优先级、脱敏、坏文件容错 |
| `test_agents.py` | 四 Agent 采用/拒绝/回退、静态闸门优先、审计不含 Key |
| `test_cli.py` | CLI 退出码与中文错误提示（子进程真实调用） |
| `test_collect.py` | 设备采集：清单解析、环境变量密码、`enable:false` 跳过、只读拦截、接口模板跳过、失败隔离、分页命令 |
| `test_web.py` | 真实起临时端口：状态码、安全头、脱敏落盘、路径穿越、超大请求、登录后业务接口、模型目录 |
| `test_auth.py` | 401 矩阵、登录/退出、Cookie 会话、伪造 Token、公开路径 |
| `test_limits.py` | 上限默认值/覆盖/坏值回退、输入裁剪审计、超限拒绝 |

## 约定

- 只用标准库；新用例优先断言**行为**（返回结构与状态），不要断言模型文案。
- 涉及文件写入必须用 `tempfile.TemporaryDirectory()`，禁止写仓库内文件
  （`test_web.py` 会把 `config/models.json` 复制到临时目录再测保存）。
- 涉及模型时注入 `FakeTransport`（见 `test_llm.py`），断言“是否回退”“审计字段”，不断言具体措辞。
- 提示词/规则改动后跑全量；`selftest` 是交付前的最低门槛。