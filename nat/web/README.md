# nat/web/ —— 本机只读 WebUI

零依赖实现：标准库 `http.server` + 原生 HTML/CSS/JS，**不引第三方 Web 框架**。
页面只把上传的 JSON 转发给后端 Agent，不写业务数据、不提供命令执行/设备连接/配置下载入口。

## 启动

```bash
python run.py web                    # http://127.0.0.1:8765
python run.py web --port 8766        # 换端口
NAT_ALLOW_PUBLIC_BIND=1 python run.py web --host 0.0.0.0   # 仅容器等受控场景
```

- 默认只接受回环地址（`127.0.0.1` / `localhost` / `::1`）；`0.0.0.0` 需显式
  `NAT_ALLOW_PUBLIC_BIND=1`，且**必须**只在受控环境（如容器端口映射）使用。
- 无参数时页面为纯规则模式；配置了 Key 才启用模型（见 `nat/secrets.py`）。
- v27 起必须先登录：密码优先取环境变量 `NAT_ADMIN_PASSWORD`，未设置时首次启动随机生成并
  打印到启动控制台；会话只存内存，服务重启后需要重新登录。

## 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/login`、`/login.html` | 登录页（已登录时 302 回 `/`） |
| POST | `/api/login` | `{password}` → 校验通过后 `Set-Cookie: nat_session` |
| POST | `/api/logout` | 注销当前会话并清 Cookie |
| GET | `/`、`/static/*` | 页面与静态资源（路径穿越返回 404；`/` 未登录 302 到 `/login`） |
| GET | `/api/version` | 版本号（无需登录） |
| GET | `/api/models` | 脱敏后的 provider、角色绑定、默认参数 |
| GET | `/api/models/catalog` | 内置厂商目录、默认地址/协议/模型、环境变量检测结果 |
| POST | `/api/models/catalog` | `{name}` → 按已保存 provider 拉取模型目录（需已配 Key） |
| GET | `/api/sample` | 内置样例（一键填充） |
| GET | `/api/inventory` | 设备清单（不含密码），含 `enabled` 标记 |
| POST | `/api/collect` | 按设备名/意图做只读采集，禁用设备会被跳过 |
| POST | `/api/analyze` | `{alarms, meta?, devices?}` → 状态、分组简报/报告、审计 |
| POST | `/api/check-command` | `{command, vendor?}` → `safe/reason/sensitive/model_note` |
| POST | `/api/models` | `{action: "save_keys" \| "save_provider" \| "delete_provider" \| "save_roles", ...}`，先校验后落盘 |
| POST | `/api/selftest` | 跑内置 unittest，返回统计 |

除登录页、`/static/*`、`/api/version` 与 `POST /api/login` 外，其余接口未登录一律返回
`401` 与 `{"error": "未登录或会话已过期，请先登录"}`。

## 安全边界

- 请求体上限 5MB；非 UTF-8 / 非 JSON / 非对象一律 400；只接受 POST 的接口 GET 返回 405。
- 登录 Cookie 为 `nat_session`（HttpOnly、SameSite=Lax、30 天），只存内存；登录失败按来源 IP
  限流（60s 内 10 次），超过返回 429。
- 响应头：`X-Content-Type-Options: nosniff`、`Cache-Control: no-store`、
  `Content-Security-Policy: default-src 'self'`（因此前端不能用内联脚本/样式/外链）。
- Key 只以脱敏形式返回（`sk-w****AY`）；保存走 `nat/secrets.py`，写入
  `config/secrets.local.json`（已被 `.gitignore` 忽略）。
- 500 只回「服务器内部错误，请查看后端日志」，不暴露堆栈与绝对路径。

## 代码结构

- `server.py`：HTTP 解析、路由、静态文件、体积/编码校验、安全头、登录/会话校验、`make_server`/`serve`。
- `handlers.py`：业务接口（`handle_analyze` / `handle_check_command` / `handle_models_*` /
  `handle_login` / `handle_logout` / `handle_selftest` / `handle_sample`）与 `Settings`；不直接写 HTML。
- `static/`：前端三件套，见 `static/README.md`。

## 测试

`tests/test_web.py` 用临时端口真实起服务，覆盖 200/400/404/405/413、脱敏落盘、
非法 host 拒绝启动。运行：`python run.py selftest`。