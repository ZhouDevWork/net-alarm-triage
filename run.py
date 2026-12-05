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
import sys
import unittest
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from nat import agent, analyzer, pipeline, safecheck, summarizer  # noqa: E402
from nat.models import InputError  # noqa: E402
from nat.rules import RulesError  # noqa: E402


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
    result = pipeline.run_files(
        args.alarms,
        meta_path=args.meta,
        devices_path=args.devices,
        out_dir=args.out,
        rule_path=args.rules,
        command_path=args.commands,
    )
    print(f"status={result.contract['status']} 分组={len(result.analyses)}")
    for analysis in result.analyses:
        print()
        print(summarizer.push_message(analysis))
        print()
        print(analyzer.render_report(analysis))
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    queue = list(args.collect or [])

    def collector(calls: list[dict], round_no: int):
        if not queue:
            return None
        path = queue.pop(0)
        print(f"[补采] 第 {round_no} 轮使用回显文件：{path}（{len(calls)} 项）", file=sys.stderr)
        return pipeline.load_json(path)

    run = agent.run_agent(
        pipeline.load_json(args.alarms),
        pipeline.load_json(args.meta) if args.meta else None,
        pipeline.load_json(args.devices) if args.devices else None,
        collector=collector if queue else None,
        max_rounds=args.max_rounds,
        rule_path=args.rules,
        command_path=args.commands,
    )
    result = run.result
    print(f"status={result.contract['status']} 轮次={len(run.rounds)} 分组={len(result.analyses)}")
    for step in run.rounds:
        print(f"  第{step.round}轮 status={step.status} 分组={step.groups} 待采={len(step.tool_calls)}")
    print(f"停止原因：{run.stopped_reason}")
    for analysis in result.analyses:
        print()
        print(summarizer.push_message(analysis))
        print()
        print(analyzer.render_report(analysis))
    if args.out:
        written = run.write(args.out)
        print(f"\n已写出 {len(written)} 个文件到 {args.out}", file=sys.stderr)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    command = args.command if args.command is not None else args.command_pos
    if not command:
        print("缺少待校验命令：位置参数 command 或 --command", file=sys.stderr)
        return 2
    verdict = safecheck.classify(command, args.vendor)
    _print_json(verdict)
    return 0 if verdict.get("safe") else 1


def cmd_selftest(_: argparse.Namespace) -> int:
    suite = unittest.defaultTestLoader.discover(str(PACKAGE_ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nat", description="网络告警根因分析（只读）")
    parser.add_argument("--rules", help="规则文件路径，默认 config/rules.json")
    parser.add_argument("--commands", help="命令目录路径，默认 config/commands.json")
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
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

    p_check = sub.add_parser("check-cmd", help="校验单条命令是否只读安全")
    p_check.add_argument("command_pos", nargs="?", metavar="command", help="待校验命令（也可用 --command 传入）")
    p_check.add_argument("--command", default=None)
    p_check.add_argument("--vendor", default="")
    p_check.set_defaults(func=cmd_check)

    p_self = sub.add_parser("selftest", help="运行内置单元测试")
    p_self.set_defaults(func=cmd_selftest)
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