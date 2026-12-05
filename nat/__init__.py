"""网络告警根因分析（只读）工具包。"""

__version__ = "26.1.1"

from .agent import AgentRun, AgentStep, merge_device_payloads, run_agent
from .analyzer import Analysis, analyze_all, render_report
from .audit import AuditLog
from .collect import CollectError, Device, collect_devices, load_inventory
from .evidence import Bundle, parse_device_output
from .llm import LLMClient, LLMError, NoProviderAvailable, load_registry
from .models import Alarm, InputError, parse_alarm, parse_alarms, parse_meta
from .orchestrator import RunResult
from .pipeline import Result, run, run_files
from .router import Group, RouteResult, filter_alarms, group_alarms, route
from .rules import RuleSet, load_commands, load_rules
from .safecheck import UnsafeCommand, assert_safe, check, classify, render_command
from .secrets import mask_key, prompt_for_keys, resolve_keys, save_secrets, summary
from .summarizer import brief, push_message

__all__ = [
    "AgentRun",
    "AgentStep",
    "Alarm",
    "Analysis",
    "Bundle",
    "CollectError",
    "Device",
    "Group",
    "InputError",
    "Result",
    "RouteResult",
    "RuleSet",
    "UnsafeCommand",
    "analyze_all",
    "assert_safe",
    "brief",
    "check",
    "collect_devices",
    "load_inventory",
    "filter_alarms",
    "group_alarms",
    "load_commands",
    "load_rules",
    "merge_device_payloads",
    "parse_alarm",
    "parse_alarms",
    "parse_device_output",
    "parse_meta",
    "push_message",
    "render_command",
    "render_report",
    "route",
    "run",
    "run_agent",
    "run_files",
    "AuditLog",
    "LLMClient",
    "LLMError",
    "NoProviderAvailable",
    "RunResult",
    "classify",
    "load_registry",
    "mask_key",
    "prompt_for_keys",
    "resolve_keys",
    "save_secrets",
    "summary",
]