# samples/ —— 内置样例（全部虚构，勿用于生产）

用于 `run.py` 与 WebUI「载入内置样例」，覆盖“根源 + 衍生 + 无关 + 重复 + 测试”五种情形。

| 文件 | 内容 |
| --- | --- |
| `alarms.json` | 5 条告警：`alarm-001` GE1/0/1 链路 Down（根源）；`alarm-002` OSPF 邻居 10.0.0.2 Down（衍生）；`alarm-003` Agg-SW-02 CPU 92%（独立）；`alarm-004` 测试告警（被过滤）；`alarm-005` 与 001 重复（被去重） |
| `meta.json` | 设备角色（Core 核心 / Agg 汇聚）、业务映射（接口与业务）、告警来源厂商 |
| `device_output.json` | 第一轮采集回显：Core 的接口状态/详情/光模块/日志/邻居；Agg 的 CPU/内存 |
| `collect_round1.json` | 第二轮补采回显：Core 路由表、Agg 设备健康/日志/资源 |

## 字段形状

- `alarms.json`：`{"alarms": [{alarm_id, device_name, alarm_time, title, detail, severity, status?, vendor?}]}`
- `device_output.json`：

```json
{
  "devices": {
    "Core-SW-01": {
      "vendor": "huawei",
      "collection_status": "ok",
      "collected_at": "2026-12-05 10:02:00",
      "intents": {
        "interface_status": {"raw": "…设备原始回显…", "status": "ok"},
        "logbuffer": "…也可直接给字符串…"
      }
    }
  }
}
```

- `collection_status` 取值 `ok` / `partial` 才会产出事实；`failed` / `not_collected`
  一律不解析（避免把“采集失败”误当成“无异常”）。

## 自定义

复制本目录改内容即可；接口名、设备名、IP 都是虚构的，替换时同步检查
`config/rules.json` 的关键字与 `tests/` 里引用的样例字段。