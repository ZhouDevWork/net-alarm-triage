/* 网络告警根因分析 Agent —— 前端逻辑（原生 JS，无第三方依赖） */
"use strict";

const $ = (id) => document.getElementById(id);

/* ---------- 通用 ---------- */

async function postJSON(path, payload) {
  const resp = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => ({ error: "响应不是 JSON" }));
  if (!resp.ok) {
    throw new Error(data.error || `请求失败（HTTP ${resp.status}）`);
  }
  return data;
}

async function getJSON(path) {
  const resp = await fetch(path, { headers: { Accept: "application/json" } });
  const data = await resp.json().catch(() => ({ error: "响应不是 JSON" }));
  if (!resp.ok) {
    throw new Error(data.error || `请求失败（HTTP ${resp.status}）`);
  }
  return data;
}

function setStatus(el, text, kind) {
  el.textContent = text;
  el.className = "status" + (kind ? ` ${kind}` : "");
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/* ---------- Tab 切换 ---------- */

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    $(`panel-${tab.dataset.tab}`).classList.add("active");
    if (tab.dataset.tab === "models") loadModels();
    if (tab.dataset.tab === "collect") loadInventory();
    if (tab.dataset.tab === "changelog") loadChangelog();
  });
});

/* ---------- 文件读取 ---------- */

// 每个槽位存 {data, name}；三个文件是"盒子"，各自带一个删除按钮，
// 可以单独移除某个文件，避免旧文件残留到下一次分析。
const fileState = { alarms: null, meta: null, devices: null };
// 最近一次分析结果：供"下载全部分析结果 JSON"使用。
let lastResult = null;
const FILE_SLOTS = [
  { key: "alarms", label: "告警", input: "file-alarms", name: "name-alarms", box: "box-alarms", del: "del-alarms" },
  { key: "meta", label: "元数据", input: "file-meta", name: "name-meta", box: "box-meta", del: "del-meta" },
  { key: "devices", label: "设备回显", input: "file-devices", name: "name-devices", box: "box-devices", del: "del-devices" },
];

function refreshFileSummary() {
  const loaded = FILE_SLOTS.filter((slot) => fileState[slot.key]);
  FILE_SLOTS.forEach((slot) => {
    const filled = Boolean(fileState[slot.key]);
    $(slot.del).hidden = !filled;
    $(slot.box).classList.toggle("loaded", filled);
  });
  $("file-summary").textContent = loaded.length
    ? `已载入 ${loaded.map((slot) => `${slot.label}：${fileState[slot.key].name}`).join("；")}`
    : "尚未载入任何文件（至少需要告警文件）";
}

// keep 为空表示只清空某个槽位；不传则三个槽位全清。
function resetFiles(message, keep) {
  FILE_SLOTS.filter((slot) => slot.key !== keep).forEach((slot) => {
    $(slot.input).value = "";
    $(slot.name).textContent = "未选择";
    fileState[slot.key] = null;
  });
  refreshFileSummary();
  if (message) setStatus($("analyze-status"), message, "ok");
}

function bindFile(slot) {
  $(slot.input).addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    try {
      if (!file.name.toLowerCase().endsWith(".json")) throw new Error("只接受 .json 文件");
      if (file.size > 5 * 1024 * 1024) throw new Error("文件超过 5 MB");
      const text = await file.text();
      // 选择新文件直接覆盖该槽位，不会与上一次的文件叠加。
      fileState[slot.key] = { data: JSON.parse(text), name: `${file.name}（${file.size} 字节）` };
      $(slot.name).textContent = fileState[slot.key].name;
      refreshFileSummary();
      setStatus($("analyze-status"), `已载入 ${file.name}`, "ok");
    } catch (err) {
      fileState[slot.key] = null;
      $(slot.name).textContent = "解析失败";
      event.target.value = "";
      refreshFileSummary();
      setStatus($("analyze-status"), err.message, "bad");
    }
  });

  // 单个文件的删除按钮：只清掉这个槽位，其它已选文件不受影响。
  $(slot.del).addEventListener("click", () => {
    resetFiles(`已移除${slot.label}文件`, slot.key);
    setStatus($("analyze-status"), `已移除${slot.label}文件`, "ok");
  });
}

FILE_SLOTS.forEach(bindFile);

$("btn-clear-files").addEventListener("click", () => {
  resetFiles();
  setStatus($("analyze-status"), "已清空全部文件", "ok");
  $("analyze-result").hidden = true;
  $("summary-list").innerHTML = "";
  $("groups").innerHTML = "";
  $("audit-view").textContent = "";
});

refreshFileSummary();

/* ---------- 分析 ---------- */

$("btn-sample").addEventListener("click", async () => {
  try {
    const sample = await getJSON("/api/sample");
    FILE_SLOTS.forEach((slot) => {
      $(slot.input).value = "";
      $(slot.name).textContent = "内置样例";
      fileState[slot.key] = { data: sample[slot.key], name: "内置样例" };
    });
    refreshFileSummary();
    setStatus($("analyze-status"), "样例已载入", "ok");
  } catch (err) {
    setStatus($("analyze-status"), err.message, "bad");
  }
});

$("btn-analyze").addEventListener("click", async () => {
  const status = $("analyze-status");
  if (!fileState.alarms) {
    setStatus(status, "请先选择告警文件", "bad");
    return;
  }
  setStatus(status, "分析中，模型调用可能需要十几秒…", "");
  $("btn-analyze").disabled = true;
  try {
    const data = await postJSON("/api/analyze", {
      alarms: fileState.alarms.data,
      meta: fileState.meta ? fileState.meta.data : null,
      devices: fileState.devices ? fileState.devices.data : null,
    });
    renderAnalyze(data);
    // 分析完成后立即清空文件选择：结果仍在页面下方保留，
    // 但下一次分析必须重新选文件，杜绝"上一次的文件混进这一次"。
    resetFiles();
    setStatus(status, `完成：${data.groups.length} 个分组（已清空文件选择，可分析下一批）`, "ok");
  } catch (err) {
    setStatus(status, err.message, "bad");
  } finally {
    $("btn-analyze").disabled = false;
  }
});

const STATUS_TEXT = {
  continue_analysis: "信息充足，可直接处置",
  need_collect: "证据不足，需要补采",
  useless: "全部为无效/测试/已清除告警",
};

function renderAnalyze(data) {
  lastResult = data;
  $("analyze-result").hidden = false;
  const list = $("summary-list");
  list.innerHTML = "";
  const steps = (data.audit && data.audit.steps) || [];
  const timing = steps
    .filter((step) => step.latency_ms)
    .map((step) => `${step.step}:${(step.latency_ms / 1000).toFixed(1)}s`);
  // 完整报告的固定标题：缺一个就说明模型/渲染环节出了问题，必须在页面上提示。
  const HEADS = [
    "# 故障分析报告", "## 故障分组概况", "## 告警因果判定", "## 根因推测",
    "## 影响范围评估", "## 优先排查步骤", "## 风险标记",
  ];
  const incomplete = data.groups
    .filter((group) => HEADS.some((head) => !String(group.report || "").includes(head)))
    .map((group) => group.group_id);

  const rows = [
    ["状态", `${data.status}（${STATUS_TEXT[data.status] || "未知"}）`],
    ["理由", data.reason || "—"],
    ["分组数", String(data.groups.length)],
    ["丢弃告警", String(data.audit.dropped)],
    ["模型来源", Object.entries(data.models || {}).map(([k, v]) => `${k}=${v}`).join("；") || "规则引擎"],
    ["各步耗时", timing.join("；") || "未调用模型（规则引擎）"],
    ["报告完整性", incomplete.length ? `缺固定标题：${incomplete.join("、")}` : "7 个固定标题齐全"],
  ];
  rows.forEach(([k, v]) => {
    list.appendChild(el("dt", "", k));
    list.appendChild(el("dd", "", v));
  });

  const wrap = $("groups");
  wrap.innerHTML = "";
  data.groups.forEach((group) => {
    const card = el("div", "card group-card");
    const head = el("div", "group-head");
    head.appendChild(el("h2", "", `${group.group_id} · ${group.name}`));
    head.appendChild(el("span", "tag", group.category));
    card.appendChild(head);
    card.appendChild(el("p", "hint", `涉及设备：${group.devices.join("、")}`));

    const btns = el("div", "actions");
    const btnBrief = el("button", "ghost", "复制简报");
    const btnReport = el("button", "ghost", "复制完整报告");
    const btnTxt = el("button", "ghost", "下载 TXT");
    const btnJson = el("button", "ghost", "下载 JSON");
    btnBrief.addEventListener("click", () => copyText(group.brief, btnBrief));
    btnReport.addEventListener("click", () => copyText(group.report, btnReport));

    // TXT：值班简报 + 完整报告，便于直接归档或转发。
    btnTxt.addEventListener("click", () => {
      const base = `${group.group_id}-${safeName(group.name)}`;
      downloadText(`${base}.txt`, `【值班简报】\n${group.brief}\n\n${group.report}\n`, "text/plain");
    });
    // JSON：该分组的结构化结果（含分组信息、简报、报告、状态）。
    btnJson.addEventListener("click", () => {
      const base = `${group.group_id}-${safeName(group.name)}`;
      const payload = {
        group_id: group.group_id,
        name: group.name,
        category: group.category,
        devices: group.devices,
        status: data.status,
        reason: data.reason,
        models: data.models,
        brief: group.brief,
        report: group.report,
      };
      downloadText(`${base}.json`, JSON.stringify(payload, null, 2), "application/json");
    });

    btns.appendChild(btnBrief);
    btns.appendChild(btnReport);
    btns.appendChild(btnTxt);
    btns.appendChild(btnJson);
    card.appendChild(btns);

    const brief = el("pre", "code brief", group.brief);
    const report = el("pre", "code report", group.report);
    card.appendChild(el("h3", "", "值班简报"));
    card.appendChild(brief);
    card.appendChild(el("h3", "", "完整报告"));
    card.appendChild(report);
    wrap.appendChild(card);
  });

  if (!renderAnalyze._boundDownload) {
    // 每次分析后只需绑一次；结果通过 lastResult 取最新值。
    renderAnalyze._boundDownload = true;
    $("btn-download-all").addEventListener("click", () => {
      if (!lastResult) return;
      const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      downloadText(`告警分析结果-${stamp}.json`, JSON.stringify(lastResult, null, 2), "application/json");
    });
  }

  $("audit-view").textContent = JSON.stringify(
    {
      dropped: data.audit.dropped,
      rejected: data.audit.rejected,
      steps: data.audit.steps,
      command_checks: data.audit.command_checks,
    },
    null,
    2
  );
}

function safeName(text) {
  return String(text || "group").replace(/[\\/:*?"<>|\s]+/g, "_").slice(0, 40);
}

function downloadText(filename, text, mime) {
  const blob = new Blob([text], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // 立刻回收，避免长时间占用内存；部分浏览器需要延迟一帧。
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const old = button.textContent;
    button.textContent = "已复制";
    setTimeout(() => (button.textContent = old), 1200);
  } catch {
    button.textContent = "复制失败（浏览器未授权）";
  }
}

/* ---------- 命令校验 ---------- */

$("btn-check").addEventListener("click", async () => {
  const command = $("command-input").value.trim();
  const box = $("check-result");
  box.hidden = false;
  if (!command) {
    box.textContent = "请输入待校验命令";
    return;
  }
  box.textContent = "校验中…";
  try {
    const data = await postJSON("/api/check-command", {
      command,
      vendor: $("vendor-select").value,
    });
    box.textContent = JSON.stringify(data, null, 2);
    box.className = "code " + (data.safe ? "ok-text" : "bad-text");
  } catch (err) {
    box.textContent = err.message;
    box.className = "code bad-text";
  }
});

$("command-input").addEventListener("keydown", (event) => {
  if (event.key === "Enter") $("btn-check").click();
});

/* ---------- 模型设置 ---------- */

let modelState = null;

async function loadModels() {
  try {
    const data = await getJSON("/api/models");
    modelState = data;
    renderProviders(data);
    renderRoles(data);
    setStatus($("keys-status"), data.usable ? "已有可用 Key" : "当前无 Key，运行时会回退规则引擎",
      data.usable ? "ok" : "");
  } catch (err) {
    setStatus($("keys-status"), err.message, "bad");
  }
}

function renderProviders(data) {
  const tbody = $("provider-table").querySelector("tbody");
  tbody.innerHTML = "";
  data.providers.forEach((p) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", `${p.label}（${p.name}）`));
    tr.appendChild(el("td", "mono", p.model));
    const keyCell = el("td");
    keyCell.appendChild(el("span", p.has_key ? "tag ok-tag" : "tag", p.has_key ? p.masked_key : "未配置"));
    tr.appendChild(keyCell);
    const inputCell = el("td");
    const input = el("input", "key-input");
    input.type = "password";
    input.placeholder = "留空表示不修改";
    input.dataset.provider = p.name;
    inputCell.appendChild(input);
    tr.appendChild(inputCell);
    // 自定义服务可以删除；内置三家只允许改 Key/配置，避免一键删掉默认链路
    const opsCell = el("td");
    if (p.builtin) {
      opsCell.appendChild(el("span", "hint", "内置"));
    } else {
      const del = el("button", "ghost", "删除");
      del.dataset.provider = p.name;
      del.addEventListener("click", () => deleteProvider(p.name));
      opsCell.appendChild(del);
    }
    tr.appendChild(opsCell);
    tbody.appendChild(tr);
  });
}

function renderRoles(data) {
  const tbody = $("role-table").querySelector("tbody");
  tbody.innerHTML = "";
  const names = data.providers.map((p) => p.name);
  Object.entries(data.roles).forEach(([role, binding]) => {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", role));
    tr.appendChild(selectCell(role, "primary", binding.primary, names, true));
    tr.appendChild(selectCell(role, "fallback", binding.fallback || "", names, false));
    tbody.appendChild(tr);
  });
}

function selectCell(role, field, value, names, required) {
  const td = el("td");
  const select = el("select", "role-select");
  select.dataset.role = role;
  select.dataset.field = field;
  if (!required) {
    const empty = el("option", "", "无");
    empty.value = "";
    select.appendChild(empty);
  }
  names.forEach((name) => {
    const opt = el("option", "", name);
    opt.value = name;
    if (name === value) opt.selected = true;
    select.appendChild(opt);
  });
  td.appendChild(select);
  return td;
}

$("btn-save-keys").addEventListener("click", async () => {
  const status = $("keys-status");
  const keys = {};
  document.querySelectorAll(".key-input").forEach((input) => {
    const value = input.value.trim();
    if (value) keys[input.dataset.provider] = value;
  });
  if (!Object.keys(keys).length) {
    setStatus(status, "没有填写新的 Key", "bad");
    return;
  }
  try {
    const data = await postJSON("/api/models", { action: "save_keys", keys });
    document.querySelectorAll(".key-input").forEach((input) => (input.value = ""));
    setStatus(status, `已保存：${data.saved.join("、")}；${data.summary}`, "ok");
    loadModels();
  } catch (err) {
    setStatus(status, err.message, "bad");
  }
});

$("btn-save-provider").addEventListener("click", async () => {
  const status = $("provider-status");
  const body = {
    action: "save_provider",
    name: $("np-name").value.trim(),
    label: $("np-label").value.trim(),
    base_url: $("np-base-url").value.trim(),
    model: $("np-model").value.trim(),
    temperature: $("np-temperature").value.trim(),
    api_key: $("np-api-key").value.trim(),
  };
  if (!body.name || !body.base_url || !body.model) {
    setStatus(status, "标识名、Base URL、模型名都不能为空", "bad");
    return;
  }
  try {
    const data = await postJSON("/api/models", body);
    setStatus(
      status,
      `已保存${data.created ? "新" : ""}模型服务：${data.saved}${data.has_key ? "（Key 已配置）" : "（未配置 Key）"}`,
      "ok"
    );
    ["np-name", "np-label", "np-base-url", "np-model", "np-temperature", "np-api-key"].forEach(
      (id) => ($(id).value = "")
    );
    loadModels();
  } catch (err) {
    setStatus(status, err.message, "bad");
  }
});

async function deleteProvider(name) {
  if (!window.confirm(`确定删除模型服务 ${name}？密钥文件中的对应 Key 也会一并删除。`)) return;
  try {
    const data = await postJSON("/api/models", { action: "delete_provider", name });
    setStatus($("provider-status"), `已删除 ${data.deleted}，剩余：${data.remaining.join("、")}`, "ok");
    loadModels();
  } catch (err) {
    setStatus($("provider-status"), err.message, "bad");
  }
}

$("btn-save-roles").addEventListener("click", async () => {
  const status = $("roles-status");
  const roles = {};
  document.querySelectorAll(".role-select").forEach((select) => {
    const role = select.dataset.role;
    roles[role] = roles[role] || {};
    roles[role][select.dataset.field] = select.value;
  });
  try {
    const data = await postJSON("/api/models", { action: "save_roles", roles });
    setStatus(status, `已保存：${data.saved.join("、")}`, "ok");
    loadModels();
  } catch (err) {
    setStatus(status, err.message, "bad");
  }
});

/* ---------- 自检 ---------- */

$("btn-selftest").addEventListener("click", async () => {
  const status = $("selftest-status");
  const box = $("selftest-result");
  setStatus(status, "运行中…", "");
  box.hidden = false;
  try {
    const data = await postJSON("/api/selftest", {});
    box.textContent = JSON.stringify(data, null, 2);
    setStatus(
      status,
      data.ok ? `通过：${data.tests} 项` : `失败：${data.failures} 失败 / ${data.errors} 错误`,
      data.ok ? "ok" : "bad"
    );
  } catch (err) {
    box.textContent = err.message;
    setStatus(status, err.message, "bad");
  }
});

/* ---------- 版本号 ---------- */

(async () => {
  try {
    const data = await getJSON("/api/version");
    const text = `v${data.version}`;
    $("app-version").textContent = text;
    $("foot-version").textContent = text;
    $("changelog-version").textContent = text;
  } catch (err) {
    /* 版本号只是展示信息，取不到也不影响分析功能 */
  }
})();

/* ---------- 设备采集（v26.1，只读命令） ---------- */

let inventoryDevices = [];

function renderInventory(data) {
  const body = $("inventory-table").querySelector("tbody");
  body.innerHTML = "";
  inventoryDevices = data.devices || [];
  $("inventory-path").textContent = `清单文件：config/${data.path}（共 ${inventoryDevices.length} 台）`;
  if (!inventoryDevices.length) {
    const row = document.createElement("tr");
    const cell = el("td", "empty", "清单为空：请复制 config/devices.example.json 为 config/devices.local.json 后填写设备");
    cell.colSpan = 5;
    row.appendChild(cell);
    body.appendChild(row);
  }
  inventoryDevices.forEach((device, index) => {
    const row = document.createElement("tr");
    const pick = document.createElement("td");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = true;
    box.dataset.index = String(index);
    box.className = "pick-device";
    pick.appendChild(box);
    row.appendChild(pick);
    row.appendChild(el("td", "", device.name));
    row.appendChild(el("td", "mono", `${device.host}:${device.port}`));
    row.appendChild(el("td", "", device.vendor));
    row.appendChild(el("td", device.has_password ? "ok" : "bad", device.has_password ? "已配置" : "缺密码"));
    body.appendChild(row);
  });
  const intentBox = $("intent-box");
  intentBox.querySelectorAll("label").forEach((node) => node.remove());
  (data.intents || []).forEach((intent) => {
    const label = el("label", "mini");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = true;
    box.dataset.intent = intent;
    label.appendChild(box);
    label.appendChild(document.createTextNode(` ${intent}`));
    intentBox.appendChild(label);
  });
}

async function loadInventory() {
  const status = $("collect-status");
  setStatus(status, "读取清单…", "");
  try {
    renderInventory(await getJSON("/api/inventory"));
    setStatus(status, "清单已加载", "ok");
  } catch (err) {
    setStatus(status, err.message, "bad");
  }
}

$("btn-inventory-refresh").addEventListener("click", loadInventory);

$("btn-collect").addEventListener("click", async () => {
  const status = $("collect-status");
  const box = $("collect-result");
  const names = Array.from(document.querySelectorAll(".pick-device"))
    .filter((node) => node.checked)
    .map((node) => inventoryDevices[Number(node.dataset.index)].name);
  const intents = Array.from($("intent-box").querySelectorAll("input[data-intent]"))
    .filter((node) => node.checked)
    .map((node) => node.dataset.intent);
  if (!names.length) { setStatus(status, "请至少勾选一台设备", "bad"); return; }
  if (!intents.length) { setStatus(status, "请至少勾选一个采集意图", "bad"); return; }

  $("btn-collect").disabled = true;
  setStatus(status, `采集中：${names.length} 台设备（只执行只读命令，完成后自动断开）…`, "");
  box.hidden = false;
  box.textContent = "采集中…";
  try {
    const data = await postJSON("/api/collect", {
      devices: names,
      intents,
      paging_off: $("collect-paging-off").checked,
    });
    box.textContent = JSON.stringify(data.summary, null, 2);
    const failed = (data.summary || []).filter((item) => item.status !== "ok");
    setStatus(
      status,
      failed.length ? `完成，但有 ${failed.length} 台异常（见下方）` : "采集完成",
      failed.length ? "bad" : "ok"
    );
    if ($("collect-to-analyze").checked) {
      fileState.devices = { data: data.devices, name: `设备采集（${names.length} 台）` };
      refreshFileSummary();
      document.querySelector('.tab[data-tab="analyze"]').click();
      setStatus($("analyze-status"), "已把采集结果填入设备回显，可直接开始分析", "ok");
    }
  } catch (err) {
    box.textContent = err.message;
    setStatus(status, err.message, "bad");
  } finally {
    $("btn-collect").disabled = false;
  }
});

/* ---------- 版本历史 ---------- */

async function loadChangelog() {
  const body = $("changelog-body");
  body.innerHTML = "";
  try {
    const data = await getJSON("/api/changelog");
    data.text.split("\n").forEach((line) => {
      const text = line.trim();
      if (!text) return;
      if (text.startsWith("## ")) body.appendChild(el("h3", "ver-title", text.slice(3)));
      else if (text.startsWith("# ")) body.appendChild(el("h3", "ver-title", text.slice(2)));
      else if (text.startsWith("- ")) {
        const item = el("li", "", text.slice(2));
        const list = body.lastElementChild;
        list && list.tagName === "UL" ? list.appendChild(item) : (() => {
          const ul = document.createElement("ul");
          ul.appendChild(item);
          body.appendChild(ul);
        })();
      } else body.appendChild(el("p", "hint", text));
    });
  } catch (err) {
    body.appendChild(el("p", "status bad", err.message));
  }
}

/* 首屏载入模型信息（失败不打扰用户） */
loadModels().catch(() => {});