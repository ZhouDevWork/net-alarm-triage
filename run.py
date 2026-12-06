#!/usr/bin/env python3
"""网络告警根因分析工具的命令行入口。

用法示例：
    python run.py run --alarms samples/alarms.json --meta samples/meta.json \
        --devices samples/device_output.json --out out
    python run.py check-cmd --vendor huawei --command "display interface GigabitEthernet0/0/1"
    python run.py selftest

只读工具：不连接设备、不执行任何命令，仅生成分析报告与只读排查命令建议。
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import unittest
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from nat import __version__, agent, analyzer, audit as audit_mod, collect as collector, llm, orchestrator, pipeline, safecheck, secrets, summarizer  # noqa: E402
from nat.agents import safecheck_agent  # noqa: E402
from nat.collect import CollectError  # noqa: E402
from nat.models import InputError  # noqa: E402
from nat.rules import RulesError  # noqa: E402

DEFAULT_MODELS = PACKAGE_ROOT / "config" / "models.json"
VERSION_TEXT = f"网络告警根因分析 Agent v{__version__}"
DEFAULT_SECRETS = PACKAGE_ROOT / "config" / "secrets.local.json"


def _force_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _secrets_path(args: argparse.Namespace) -> Path:
    return Path(args.secrets).expanduser() if getattr(args, "secrets", None) else DEFAULT_SECRETS


def _build_client(args: argparse.Namespace, audit_log: audit_mod.AuditLog) -> llm.LLMClient | None:
    """按参数与本地密钥构建模型客户端；缺 key 且可交互时逐家询问。

    缺 key、用户跳过、模型全失败都不会报错：相关角色自动回退规则引擎。
    """
    if not getattr(args, "llm", True):
        print("已按 --no-llm 关闭模型调用，使用规则引擎模式", file=sys.stderr)
        return None
    registry = llm.load_registry(getattr(args, "models", None) or DEFAULT_MODELS)
    names = list(registry.providers)
    keys = secrets.resolve_keys(names)
    missing = [name for name in names if not keys.get(name)]
    if missing:
        print(
            "未配置 API Key：" + "、".join(missing) + "（缺 key 的角色将回退规则引擎）",
            file=sys.stderr,
        )
        interactive = sys.stdin.isatty() and not getattr(args, "no_prompt", False)
        if interactive:
            keys = secrets.prompt_for_keys(missing, path=_secrets_path(args))
            still_missing = [name for name in names if not keys.get(name)]
            if still_missing:
                print("仍未配置：" + "、".join(still_missing), file=sys.stderr)
    client = llm.LLMClient(registry, keys, audit=audit_log)
    configured = client.configured()
    if client.usable:
        print("模型：" + "；".join(f"{name}={key}" for name, key in configured.items()), file=sys.stderr)
    else:
        print("当前使用规则兜底模式（无可用模型）", file=sys.stderr)
    return client


def _print_result(result: object, out: str | None) -> None:
    """统一打印 status/模型来源/简报/报告，尽量复用 result 里已有的文本。"""
    contract = getattr(result, "contract")
    analyses = getattr(result, "analyses")
    reports = getattr(result, "reports", {}) or {}
    briefs = getattr(result, "briefs", {}) or {}
    models = getattr(result, "models", {}) or {}
    print(f"status={contract['status']} 分组={len(analyses)}")
    if models:
        print("模型：" + "；".join(f"{role}={label}" for role, label in models.items()))
    delayed: list[str] = []
    for analysis in analyses:
        gid = analysis.group.group_id
        text = briefs.get(gid) or summarizer.push_message(analysis)
        report = reports.get(gid) or analyzer.render_report(analysis)
        delayed.append(f"{text}\n\n{report}")
    for block in delayed:
        print()
        print(block)
    if out:
        written = result.write(out)
        print(f"\n已写出 {len(written)} 个文件到 {out}", file=sys.stderr)


def cmd_route(args: argparse.Namespace) -> int:
    result = pipeline.run_files(
        args.alarms,
        meta_path=args.meta,
        devices_path=args.devices,
        rule_path=args.rules,
        command_path=args.commands,
    )
    _print_json(result.contract)
    if args.out:
        result.write(args.out)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    audit_log = audit_mod.AuditLog()
    client = _build_client(args, audit_log)
    result = orchestrator.run_files(
        args.alarms,
        meta_path=args.meta,
        devices_path=args.devices,
        rule_path=args.rules,
        command_path=args.commands,
        client=client,
        audit=audit_log,
        use_llm=client is not None and client.usable,
        allow_sensitive=args.allow_sensitive,
    )
    _print_result(result, args.out)
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    queue = list(args.collect or [])

    def collector(calls: list[dict], round_no: int):
        if not queue:
            return None
        path = queue.pop(0)
        print(f"[补采] 第 {round_no} 轮使用回显文件：{path}（{len(calls)} 项）", file=sys.stderr)
        return pipeline.load_json(path)

    audit_log = audit_mod.AuditLog()
    client = _build_client(args, audit_log)
    run = agent.run_agent(
        pipeline.load_json(args.alarms),
        pipeline.load_json(args.meta) if args.meta else None,
        pipeline.load_json(args.devices) if args.devices else None,
        collector=collector if queue else None,
        max_rounds=args.max_rounds,
        rule_path=args.rules,
        command_path=args.commands,
        client=client,
        audit=audit_log,
        use_llm=client is not None and client.usable,
        allow_sensitive=args.allow_sensitive,
    )
    result = run.result
    print(f"status={result.contract['status']} 轮次={len(run.rounds)} 分组={len(result.analyses)}")
    for step in run.rounds:
        print(f"  第{step.round}轮 status={step.status} 分组={step.groups} 待采={len(step.tool_calls)}")
    print(f"停止原因：{run.stopped_reason}")
    _print_result(result, None)
    if args.out:
        written = run.write(args.out)
        print(f"\n已写出 {len(written)} 个文件到 {args.out}", file=sys.stderr)
    return 0


def cmd_llm_check(args: argparse.Namespace) -> int:
    """逐家探测模型连通性；只发一条最小请求，不参与业务分析。"""
    registry = llm.load_registry(args.models or DEFAULT_MODELS)
    keys = secrets.resolve_keys(list(registry.providers))
    print(secrets.summary(keys))
    client = llm.LLMClient(registry, keys)
    failed = 0
    for name, cfg in registry.providers.items():
        ok, message, latency = client.probe(name)
        status = "OK" if ok else "FAIL"
        print(f"[{status}] {cfg.label}（{name}）model={cfg.model} url={cfg.base_url} {latency}ms {message}")
        failed += 0 if ok else 1
    return 1 if failed else 0


def cmd_check(args: argparse.Namespace) -> int:
    command = args.command if args.command is not None else args.command_pos
    if not command:
        print("缺少待校验命令：位置参数 command 或 --command", file=sys.stderr)
        return 2
    verdict = safecheck.classify(command, args.vendor)
    # 只有静态闸门放行后才让模型补一句风险说明：被拒命令不发给模型，避免外泄与空转
    if verdict.get("safe") and getattr(args, "llm", True):
        audit_log = audit_mod.AuditLog()
        try:
            client = _build_client(args, audit_log)
            if client is not None and client.usable:
                enriched, outcome = safecheck_agent.check(
                    command, args.vendor, client=client, audit=audit_log, use_llm=True
                )
                if outcome.provider:  # provider 非空表示确实是模型给出的补充说明
                    verdict = enriched
        except (RulesError, llm.LLMError, OSError) as exc:
            logging.getLogger("nat").warning("模型补充说明不可用，仅返回静态结论：%s", exc)
    _print_json(verdict)
    return 0 if verdict.get("safe") else 1


def cmd_selftest(_: argparse.Namespace) -> int:
    suite = unittest.defaultTestLoader.discover(str(PACKAGE_ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
# 容器内必须监听 0.0.0.0 才能被端口映射访问；仅当显式设置该环境变量时放开，
# 并且文档要求只映射到宿主机 127.0.0.1（docker run -p 127.0.0.1:8765:8765）。
PUBLIC_BIND_ENV = "NAT_ALLOW_PUBLIC_BIND"


def cmd_web(args: argparse.Namespace) -> int:
    """启动本机 WebUI：默认只允许回环地址，不提供任何命令执行入口。"""
    from nat import web  # 延迟导入：不用 WebUI 时不引入 http.server

    public_bind = os.environ.get(PUBLIC_BIND_ENV) == "1"
    allowed = LOOPBACK_HOSTS | ({"0.0.0.0", "::"} if public_bind else set())
    if args.host not in allowed:
        hint = "" if public_bind else f"（容器场景需显式设置 {PUBLIC_BIND_ENV}=1）"
        print(
            f"拒绝监听 {args.host}：本工具默认只允许本机回环地址"
            f"（127.0.0.1 / localhost / ::1），避免把告警与回显暴露到办公网{hint}。",
            file=sys.stderr,
        )
        return 2
    try:
        port = int(args.port)
    except ValueError:
        print(f"端口不合法：{args.port}", file=sys.stderr)
        return 2
    if not 0 < port < 65536:
        print(f"端口超出范围：{port}", file=sys.stderr)
        return 2

    settings = web.Settings(
        models_path=Path(args.models or DEFAULT_MODELS),
        secrets_path=_secrets_path(args),
        rules_path=Path(args.rules) if args.rules else None,
        commands_path=Path(args.commands) if args.commands else None,
        allow_llm=getattr(args, "llm", True),
        allow_sensitive=getattr(args, "allow_sensitive", False),
    )
    try:
        web.serve(args.host, port, settings)
    except OSError as exc:
        print(f"启动失败（端口可能被占用）：{exc}", file=sys.stderr)
        return 2
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    """连接设备执行只读命令，产出与手工上传同构的 device_output。"""
    inventory_path = Path(args.inventory).expanduser() if args.inventory else collector.DEFAULT_INVENTORY
    devices = collector.load_inventory(inventory_path)
    disabled = [device.name for device in devices if not device.enabled]
    if disabled:
        print(f"清单中以下设备已禁用（enable=false），跳过采集：{', '.join(disabled)}")
    devices = [device for device in devices if device.enabled]
    if args.devices:
        wanted = {name.strip() for name in args.devices.split(",") if name.strip()}
        devices = [device for device in devices if device.name in wanted]
        if not devices:
            hint = f"（已禁用：{', '.join(disabled)}）" if disabled else ""
            raise CollectError(f"清单里没有匹配的可采集设备：{args.devices}{hint}")

    intents = [item.strip() for item in (args.intents or "").split(",") if item.strip()]
    if not intents:
        intents = ["interface_status", "device_health", "cpu_memory", "memory_usage", "logbuffer"]

    if args.paging_off:
        for device in devices:
            device.paging_off = True

    commands_cfg = pipeline.load_commands(args.commands)
    payload = collector.collect_devices(devices, intents, commands_cfg)
    if args.out:
        pipeline.dump_json(Path(args.out), payload)
        print(f"已写入 {args.out}")
    else:
        _print_json(payload)

    for name, info in payload["devices"].items():
        print(f"[{info['collection_status']:6s}] {name} 意图 {len(info['intents'])} 个", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nat", description="网络告警根因分析（只读）")
    parser.add_argument("--rules", help="规则文件路径，默认 config/rules.json")
    parser.add_argument("--commands", help="命令目录路径，默认 config/commands.json")
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--models", help="模型注册表路径，默认 config/models.json")
    parser.add_argument("--secrets", help="本地密钥文件路径，默认 config/secrets.local.json")
    parser.add_argument("--no-llm", dest="llm", action="store_false", help="关闭模型调用，纯规则模式")
    parser.add_argument("--no-prompt", action="store_true", help="缺少 API Key 时不交互询问")
    parser.add_argument("--allow-sensitive", action="store_true", help="允许在报告中输出敏感只读命令（需人工确认）")
    parser.add_argument("--version", action="version", version=VERSION_TEXT)
    parser.set_defaults(llm=True, no_prompt=False, allow_sensitive=False, models=None, secrets=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_route = sub.add_parser("route", help="只跑调度路由，输出标准 JSON 契约")
    p_route.add_argument("--alarms", required=True)
    p_route.add_argument("--meta")
    p_route.add_argument("--devices")
    p_route.add_argument("--out")
    p_route.set_defaults(func=cmd_route)

    p_run = sub.add_parser("run", help="完整流程：路由 + 根因推理 + 报告/简报")
    p_run.add_argument("--alarms", required=True)
    p_run.add_argument("--meta")
    p_run.add_argument("--devices")
    p_run.add_argument("--out")
    p_run.set_defaults(func=cmd_run)

    p_agent = sub.add_parser("agent", help="闭环执行：缺证据时补采后重新推理")
    p_agent.add_argument("--alarms", required=True)
    p_agent.add_argument("--meta")
    p_agent.add_argument("--devices")
    p_agent.add_argument("--collect", action="append", default=[], metavar="JSON",
                         help="按轮次提供的补充回显文件，可重复传入")
    p_agent.add_argument("--max-rounds", type=int, default=3)
    p_agent.add_argument("--out")
    p_agent.set_defaults(func=cmd_agent)

    p_collect = sub.add_parser("collect", help="连接设备执行只读命令，生成 device_output")
    p_collect.add_argument("--inventory", help="设备清单路径，默认 config/devices.local.json")
    p_collect.add_argument("--devices", help="只采集这些设备（逗号分隔，默认全部）")
    p_collect.add_argument("--intents", help="采集意图，逗号分隔，默认 interface_status,device_health,cpu_memory,memory_usage,logbuffer")
    p_collect.add_argument("--paging-off", action="store_true", help="发送会话级分页关闭命令（不写入配置）")
    p_collect.add_argument("--out", help="输出文件；不填则打印到标准输出")
    p_collect.set_defaults(func=cmd_collect)

    p_check = sub.add_parser("check-cmd", help="校验单条命令是否只读安全")
    p_check.add_argument("command_pos", nargs="?", metavar="command", help="待校验命令（也可用 --command 传入）")
    p_check.add_argument("--command", default=None)
    p_check.add_argument("--vendor", default="")
    p_check.set_defaults(func=cmd_check)

    p_self = sub.add_parser("selftest", help="运行内置单元测试")
    p_self.set_defaults(func=cmd_selftest)

    p_llm = sub.add_parser("llm-check", help="逐家探测模型连通性与密钥有效性（只发最小请求）")
    p_llm.set_defaults(func=cmd_llm_check)

    p_web = sub.add_parser("web", help="启动本机只读 WebUI（默认 http://127.0.0.1:8765）")
    p_web.add_argument("--host", default="127.0.0.1", help="只允许回环地址")
    p_web.add_argument("--port", default="8765", help="监听端口，默认 8765")
    p_web.set_defaults(func=cmd_web)
    return parser


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    try:
        return args.func(args)
    except InputError as exc:
        print(f"输入错误：{exc}", file=sys.stderr)
        return 2
    except CollectError as exc:
        print(f"采集失败：{exc}", file=sys.stderr)
        return 2
    except RulesError as exc:
        # RulesError 继承 RuntimeError，不在此显式捕获会直接抛栈
        print(f"规则/命令目录错误：{exc}", file=sys.stderr)
        return 2
    except UnicodeDecodeError as exc:
        print(f"文件编码不是 UTF-8：{exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"文件不存在：{exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"文件读写失败：{exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        # 含 UnsafeCommand、json.JSONDecodeError 等
        print(f"处理失败：{exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("已中断", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI 兜底：日志留栈，终端只给中文提示
        logging.getLogger("nat").exception("未预期异常")
        print(f"内部错误（详情见日志）：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())