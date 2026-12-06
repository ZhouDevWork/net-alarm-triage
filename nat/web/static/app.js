/* 网络告警根因分析 Agent —— 前端逻辑（原生 JS，无第三方依赖） */
"use strict";

const $ = (id) => document.getElementById(id);

/* ---------- 通用 ---------- */

// 统一的登录态失效处理：清掉本地临时状态并回到登录页。
// 放在 fetch 封装里，所有接口共用，避免漏掉某个 401 分支。
function handleUnauthorized(message) {
  try {
    sessionStorage.clear();
  } catch (err) {
    /* 隐私模式等场景下 sessionStorage 不可用，忽略即可 */
  }
  location.replace("/login");
  throw new Error(message || "未登录或会话已过期，请先登录");
}

async function postJSON(path, payload) {
  const resp = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => ({ error: "响应不是 JSON" }));
  if (resp.status === 401) return handleUnauthorized(data.error);
  if (!resp.ok) {
    throw new Error(data.error || `请求失败（HTTP ${resp.status}）`);
  }
  return data;
}

async function getJSON(path) {
  const resp = await fetch(path, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  const data = await resp.json().catch(() => ({ error: "响应不是 JSON" }));
  if (resp.status === 401) return handleUnauthorized(data.error);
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

/* ---------- 退出登录 ---------- */

$("btn-logout").addEventListener("click", async () => {
  const button = $("btn-logout");
  button.disabled = true;
  try {
    await postJSON("/api/logout", {});
  } catch (err) {
    /* 退出接口失败（含会话已过期）也回登录页，不把用户留在需要登录的页面 */
  } finally {
    try {
      sessionStorage.clear();
    } catch (err) {
      /* 忽略不可用的 sessionStorage */
    }
    location.replace("/login");
  }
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

function slotByKey(key) {
  return FILE_SLOTS.find((slot) => slot.key === key);
}

function markSlot(slot, data, name) {
  fileState[slot.key] = { data, name };
  $(slot.name).textContent = name;
}

// 兼容"一个文件包含 alarms/meta/devices"的导出包：
// 在告警槽位选择合并文件时，把另外两段自动填到对应槽位；已手选的文件不覆盖。
function splitCombinedPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  if (!Object.prototype.hasOwnProperty.call(payload, "alarms")) return null;
  if (!["meta", "devices"].some((key) => Object.prototype.hasOwnProperty.call(payload, key))) {
    return null;
  }
  return { alarms: payload.alarms, meta: payload.meta, devices: payload.devices };
}

function bindFile(slot) {
  $(slot.input).addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    try {
      if (!file.name.toLowerCase().endsWith(".json")) throw new Error("只接受 .json 文件");
      if (file.size > 5 * 1024 * 1024) throw new Error("文件超过 5 MB");
      const text = await file.text();
      const fileName = `${file.name}（${file.size} 字节）`;
      let data = JSON.parse(text);
      let note = `已载入 ${file.name}`;
      // 选择新文件直接覆盖该槽位，不会与上一次的文件叠加。
      if (slot.key === "alarms") {
        const combined = splitCombinedPayload(data);
        if (combined) {
          data = combined.alarms;
          const filled = ["告警"];
          ["meta", "devices"].forEach((key) => {
            if (!combined[key] || fileState[key]) return;
            const target = slotByKey(key);
            markSlot(target, combined[key], `${file.name} · ${key}`);
            filled.push(target.label);
          });
          note = `已从合并文件拆分：${filled.join(" / ")}`;
        }
      }
      markSlot(slot, data, fileName);
      refreshFileSummary();
      setStatus($("analyze-status"), note, "ok");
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
let catalogVendors = [];
let editingProvider = null;
const catalogCache = {};

// 仅当 GET /api/models/catalog 不可用时使用；只保留 id + label，不复制第二份默认配置。
const VENDOR_FALLBACK = [
  { id: "openai", label: "OpenAI" },
  { id: "anthropic", label: "Anthropic" },
  { id: "kimi", label: "Kimi" },
  { id: "qwen", label: "通义千问" },
  { id: "deepseek", label: "DeepSeek" },
  { id: "bedrock", label: "Amazon Bedrock" },
];

const RETRY_LABELS = { default: "默认", none: "不重试", strong: "加强" };
const CUSTOM_ERROR_IDS = [
  "err-np-name",
  "err-np-label",
  "err-np-base-url",
  "err-np-protocol",
  "err-np-api-key",
  "err-np-model",
  "err-np-temperature",
];

function providerByName(name) {
  return modelState && modelState.providers
    ? modelState.providers.find((p) => p.name === name) || null
    : null;
}

function retryLabel(value) {
  return RETRY_LABELS[value] || value || "默认";
}

function setFieldError(id, message) {
  const node = $(id);
  if (!node) return;
  node.textContent = message || "";
  node.hidden = !message;
}

function clearCustomErrors() {
  CUSTOM_ERROR_IDS.forEach((id) => setFieldError(id, ""));
}

function validBaseUrl(value) {
  try {
    const url = new URL(value);
    const path = url.pathname.replace(/\/+$/, "");
    return (url.protocol === "http:" || url.protocol === "https:") && path.endsWith("/v1");
  } catch (err) {
    return false;
  }
}

function resetCatalogPicker(selectId, hintId, placeholder) {
  const select = $(selectId);
  select.innerHTML = "";
  const opt = el("option", "", placeholder);
  opt.value = "";
  select.appendChild(opt);
  select.disabled = true;
  $(hintId).textContent = "";
  select.onchange = null;
}

function fillCatalogSelect(select, hint, models, modelInput) {
  select.innerHTML = "";
  if (!models.length) {
    const opt = el("option", "", "模型目录为空");
    opt.value = "";
    select.appendChild(opt);
    select.disabled = true;
    hint.textContent = "模型目录为空；仍可手动填写模型 ID。";
    return;
  }
  models.forEach((name) => {
    const opt = el("option", "", name);
    opt.value = name;
    select.appendChild(opt);
  });
  select.disabled = false;
  const current = modelInput.value.trim();
  select.value = models.includes(current) ? current : models[0];
  modelInput.value = select.value;
  hint.textContent = `已获取 ${models.length} 个模型；目录外 ID 仍可直接发送。`;
  select.onchange = () => {
    modelInput.value = select.value;
  };
}

async function loadVendorCatalog() {
  try {
    const data = await getJSON("/api/models/catalog");
    const vendors = Array.isArray(data.vendors) ? data.vendors : [];
    if (!vendors.length) throw new Error("厂商目录为空");
    catalogVendors = vendors;
    $("ms-catalog-status").textContent = "";
  } catch (err) {
    catalogVendors = VENDOR_FALLBACK.slice();
    $("ms-catalog-status").textContent =
      `未能读取厂商目录（${err.message}）；已使用内置兜底列表，请手动填写 API 地址与模型名。`;
  }
  Object.keys(catalogCache).forEach((key) => delete catalogCache[key]);
  catalogVendors.forEach((vendor) => {
    catalogCache[vendor.id] = vendor;
  });
  fillVendorOptions();
}

function fillVendorOptions() {
  const select = $("ms-vendor");
  const previous = select.value;
  select.innerHTML = "";
  catalogVendors.forEach((vendor) => {
    const opt = el("option", "", vendor.label || vendor.id);
    opt.value = vendor.id;
    select.appendChild(opt);
  });
  if (!catalogVendors.length) return;
  const chosen = catalogVendors.some((vendor) => vendor.id === previous)
    ? previous
    : catalogVendors[0].id;
  select.value = chosen;
  applyVendor(chosen);
}

function applyVendor(id) {
  const vendor = catalogCache[id] || {};
  $("ms-vendor-label").value = vendor.label || "";
  $("ms-vendor-model").value = vendor.model || "";
  $("ms-vendor-base-url").value = vendor.base_url || "";
  $("ms-vendor-protocol").value = vendor.protocol || "openai";
  $("ms-vendor-env-hint").textContent = vendor.env_hint || "";

  const keyInput = $("ms-vendor-key");
  keyInput.placeholder = vendor.env_name
    ? `留空使用环境变量 ${vendor.env_name}`
    : "留空表示稍后再填";

  const hint = $("ms-vendor-key-hint");
  hint.className = "hint";
  if (vendor.env_name && vendor.env_available === false) {
    hint.textContent = `未检测到环境变量 ${vendor.env_name}；请填写 API 密钥，或设置该环境变量后重启服务。`;
    hint.classList.add("warn-text");
  } else if (vendor.env_name) {
    hint.textContent = `环境变量 ${vendor.env_name} 已就绪，密钥可留空。`;
  } else {
    hint.textContent = "";
  }

  const unsupported = $("ms-vendor-supported");
  unsupported.hidden = vendor.supported !== false;
  unsupported.textContent = unsupported.hidden
    ? ""
    : "该厂商当前版本暂未支持，保存后不会参与实际调用。";

  resetCatalogPicker("ms-vendor-catalog-select", "ms-vendor-catalog-hint", "尚未获取模型目录");
  renderVendorKeyState();
}

function renderVendorKeyState() {
  const tag = $("ms-vendor-key-state");
  const provider = providerByName($("ms-vendor").value);
  if (provider && provider.has_key) {
    tag.textContent = `已配置 ${provider.masked_key || ""}`.trim();
    tag.className = "tag ok-tag";
  } else {
    tag.textContent = "未配置";
    tag.className = "tag";
  }
}

function switchSubtab(name) {
  document.querySelectorAll(".subtab").forEach((tab) => {
    const active = tab.dataset.subtab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".subpanel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `subpanel-${name}`);
  });
}

document.querySelectorAll(".subtab").forEach((tab) => {
  tab.addEventListener("click", () => switchSubtab(tab.dataset.subtab));
});

$("ms-vendor").addEventListener("change", () => applyVendor($("ms-vendor").value));

$("np-protocol").addEventListener("change", () => {
  $("np-protocol-warn").hidden = $("np-protocol").value === "openai";
});

function resetCustomForm() {
  ["np-name", "np-label", "np-base-url", "np-model", "np-temperature", "np-api-key"].forEach(
    (id) => ($(id).value = "")
  );
  $("np-name").readOnly = false;
  $("np-protocol").value = "openai";
  $("np-protocol-warn").hidden = true;
  $("np-key-state").textContent = "未配置";
  $("np-key-state").className = "tag";
  resetCatalogPicker("ms-custom-catalog-select", "ms-custom-catalog-hint", "尚未获取模型目录");
  clearCustomErrors();
  editingProvider = null;
}

async function fetchVendorModels() {
  const btn = $("ms-vendor-catalog-fetch");
  const select = $("ms-vendor-catalog-select");
  const hint = $("ms-vendor-catalog-hint");
  const name = $("ms-vendor").value;
  if (!name) return;
  btn.disabled = true;
  hint.className = "hint";
  hint.textContent = "获取中…";
  try {
    const data = await postJSON("/api/models/catalog", { name });
    fillCatalogSelect(select, hint, data.models || [], $("ms-vendor-model"));
  } catch (err) {
    resetCatalogPicker("ms-vendor-catalog-select", "ms-vendor-catalog-hint", "无法获取模型目录");
    hint.textContent =
      `获取失败：${err.message}；模型选择器中将不显示任何模型；目录外 ID 仍可直接发送。`;
  } finally {
    btn.disabled = false;
  }
}

async function fetchCustomModels() {
  const btn = $("ms-custom-catalog-fetch");
  const select = $("ms-custom-catalog-select");
  const hint = $("ms-custom-catalog-hint");
  const name = $("np-name").value.trim();
  const baseUrl = $("np-base-url").value.trim();
  if (!name || !baseUrl) {
    hint.className = "hint";
    hint.textContent = "先填写 Provider ID 与 API 地址，再获取模型目录。";
    return;
  }
  btn.disabled = true;
  hint.className = "hint";
  hint.textContent = "获取中…";
  try {
    const data = await postJSON("/api/models/catalog", {
      name,
      base_url: baseUrl,
      protocol: $("np-protocol").value,
    });
    fillCatalogSelect(select, hint, data.models || [], $("np-model"));
  } catch (err) {
    resetCatalogPicker("ms-custom-catalog-select", "ms-custom-catalog-hint", "无法获取模型目录");
    hint.textContent =
      `获取失败：${err.message}；模型选择器中将不显示任何模型；目录外 ID 仍可直接发送。`;
  } finally {
    btn.disabled = false;
  }
}

$("ms-vendor-catalog-fetch").addEventListener("click", fetchVendorModels);
$("ms-custom-catalog-fetch").addEventListener("click", fetchCustomModels);

async function loadModels() {
  try {
    const data = await getJSON("/api/models");
    modelState = data;
    renderProviders(data);
    renderRoles(data);
    renderVendorKeyState();
    setStatus(
      $("keys-status"),
      data.usable
        ? "已有可用 Key"
        : "未配置 Key，请填入自己的 API Key；当前无 Key，运行时会回退规则引擎",
      data.usable ? "ok" : ""
    );
  } catch (err) {
    setStatus($("keys-status"), err.message, "bad");
  }
}

function renderProviders(data) {
  const tbody = $("provider-table").querySelector("tbody");
  tbody.innerHTML = "";
  if (!data.providers.length) {
    const row = el("tr");
    const cell = el("td", "empty", "尚未配置任何模型服务");
    cell.colSpan = 6;
    row.appendChild(cell);
    tbody.appendChild(row);
    return;
  }
  data.providers.forEach((p) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", `${p.label || p.name}（${p.name}）`));
    const modelCell = el("td", "mono", p.model || "—");
    if (p.supported === false) modelCell.appendChild(el("span", "tag", "暂不支持"));
    tr.appendChild(modelCell);
    tr.appendChild(el("td", "", p.protocol || "openai"));
    tr.appendChild(el("td", "", retryLabel(p.retry)));
    const keyCell = el("td");
    if (p.has_key) {
      keyCell.appendChild(el("span", "tag ok-tag", p.masked_key || "已配置"));
    } else if (p.env_available) {
      keyCell.appendChild(el("span", "tag ok-tag", "环境变量可用"));
    } else {
      keyCell.appendChild(el("span", "tag", "未配置"));
    }
    tr.appendChild(keyCell);
    // 自定义服务可以删除；内置厂商只允许改 Key/配置，避免一键删掉默认链路
    const opsCell = el("td", "ops-cell");
    const edit = el("button", "ghost", "编辑");
    edit.type = "button";
    edit.dataset.provider = p.name;
    edit.addEventListener("click", () => editProvider(p.name));
    opsCell.appendChild(edit);
    if (!p.builtin) {
      const del = el("button", "ghost", "删除");
      del.type = "button";
      del.dataset.provider = p.name;
      del.addEventListener("click", () => deleteProvider(p.name));
      opsCell.appendChild(del);
    }
    tr.appendChild(opsCell);
    tbody.appendChild(tr);
  });
}

function editProvider(name) {
  const p = providerByName(name);
  if (!p) return;
  editingProvider = p;
  if (catalogCache[p.name]) {
    switchSubtab("vendors");
    $("ms-vendor").value = p.name;
    applyVendor(p.name);
    $("ms-vendor-label").value = p.label || "";
    $("ms-vendor-model").value = p.model || "";
    $("ms-vendor-base-url").value = p.base_url || (catalogCache[p.name].base_url || "");
    $("ms-vendor-protocol").value = p.protocol || "openai";
    $("ms-vendor-retry").value = p.retry || "default";
    $("ms-vendor-key").value = "";
    renderVendorKeyState();
    $("keys-status").textContent = `正在编辑 ${p.name}；密钥只会显示脱敏值。`;
    return;
  }
  switchSubtab("custom");
  $("np-name").value = p.name;
  $("np-name").readOnly = true;
  $("np-label").value = p.label || "";
  $("np-base-url").value = p.base_url || "";
  $("np-model").value = p.model || "";
  $("np-protocol").value = p.protocol || "openai";
  $("np-protocol-warn").hidden = $("np-protocol").value === "openai";
  $("np-temperature").value = p.temperature != null ? String(p.temperature) : "";
  $("np-api-key").value = "";
  $("np-key-state").textContent = p.has_key ? `已配置 ${p.masked_key || ""}`.trim() : "未配置";
  $("np-key-state").className = p.has_key ? "tag ok-tag" : "tag";
  resetCatalogPicker("ms-custom-catalog-select", "ms-custom-catalog-hint", "尚未获取模型目录");
  clearCustomErrors();
  setStatus($("provider-status"), `正在编辑 ${p.name}；保存后覆盖原配置。`, "");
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
  const button = $("btn-save-keys");
  const name = $("ms-vendor").value;
  const label = $("ms-vendor-label").value.trim();
  const model = $("ms-vendor-model").value.trim();
  const baseUrl = $("ms-vendor-base-url").value.trim();
  const protocol = $("ms-vendor-protocol").value.trim() || "openai";
  const retry = $("ms-vendor-retry").value;
  const key = $("ms-vendor-key").value.trim();

  if (!name) {
    setStatus(status, "请先选择厂商", "bad");
    return;
  }
  if (label.length > 40) {
    setStatus(status, "显示名称不能超过 40 个字符", "bad");
    return;
  }
  if (!model) {
    setStatus(status, "模型名不能为空", "bad");
    return;
  }
  if (!/^https?:\/\//i.test(baseUrl)) {
    setStatus(status, "API 地址需以 http:// 或 https:// 开头", "bad");
    return;
  }
  if (key && (/\s/.test(key) || key.length > 512)) {
    setStatus(status, "API 密钥不能包含空白字符，且不超过 512 个字符", "bad");
    return;
  }

  button.disabled = true;
  let configSaved = false;
  try {
    await postJSON("/api/models", {
      action: "save_provider",
      name,
      label: label || name,
      base_url: baseUrl,
      model,
      protocol,
      retry,
    });
    configSaved = true;
    if (key) {
      await postJSON("/api/models", {
        action: "save_keys",
        provider: name,
        key,
        keys: { [name]: key },
      });
    }
    $("ms-vendor-key").value = "";
    await loadModels();
    renderVendorKeyState();
    setStatus(status, key ? `已保存 ${name} 的配置与 API 密钥` : `已保存 ${name} 的配置`, "ok");
  } catch (err) {
    setStatus(
      status,
      configSaved ? `配置已保存，但密钥保存失败：${err.message}` : err.message,
      "bad"
    );
  } finally {
    button.disabled = false;
  }
});

$("btn-save-provider").addEventListener("click", async () => {
  const status = $("provider-status");
  const button = $("btn-save-provider");
  clearCustomErrors();

  const name = $("np-name").value.trim();
  const label = $("np-label").value.trim();
  const baseUrl = $("np-base-url").value.trim();
  const model = $("np-model").value.trim();
  const protocol = $("np-protocol").value;
  const temperature = $("np-temperature").value.trim();
  const key = $("np-api-key").value.trim();
  let valid = true;

  if (!/^[a-z][a-z0-9_-]{1,31}$/.test(name)) {
    setFieldError("err-np-name", "2-32 位小写字母/数字/下划线/短横线，且以字母开头");
    valid = false;
  }
  if (label.length > 40) {
    setFieldError("err-np-label", "显示名称不能超过 40 个字符");
    valid = false;
  }
  if (!validBaseUrl(baseUrl)) {
    setFieldError("err-np-base-url", "API 地址需为 http(s)://…/v1");
    valid = false;
  }
  if (protocol !== "openai") {
    setFieldError("err-np-protocol", "该协议暂未支持，请选择 OpenAI Chat Completions");
    valid = false;
  }
  if (key && (/\s/.test(key) || key.length > 512)) {
    setFieldError("err-np-api-key", "API 密钥不能包含空白字符，且不超过 512 个字符");
    valid = false;
  }
  if (!model) {
    setFieldError("err-np-model", "模型名不能为空");
    valid = false;
  }
  if (temperature) {
    const value = Number(temperature);
    if (!Number.isFinite(value) || value < 0 || value > 2) {
      setFieldError("err-np-temperature", "temperature 需为 0-2 之间的数字");
      valid = false;
    }
  }
  if (!valid) {
    setStatus(status, "请修正表单中标出的字段", "bad");
    return;
  }

  const body = {
    action: "save_provider",
    name,
    label,
    base_url: baseUrl,
    model,
    protocol,
    retry: (editingProvider && editingProvider.name === name && editingProvider.retry) || "default",
  };
  if (temperature !== "") body.temperature = temperature;

  button.disabled = true;
  let configSaved = false;
  try {
    const data = await postJSON("/api/models", body);
    configSaved = true;
    if (key) {
      await postJSON("/api/models", {
        action: "save_keys",
        provider: name,
        key,
        keys: { [name]: key },
      });
    }
    setStatus(
      status,
      `已保存${data.created ? "新" : ""}模型服务：${data.saved || name}${key ? "（Key 已配置）" : "（未配置 Key）"}`,
      "ok"
    );
    resetCustomForm();
    await loadModels();
  } catch (err) {
    setStatus(
      status,
      configSaved ? `配置已保存，但密钥保存失败：${err.message}` : err.message,
      "bad"
    );
  } finally {
    button.disabled = false;
  }
});

async function deleteProvider(name) {
  if (!window.confirm(`确定删除模型服务 ${name}？密钥文件中的对应 Key 也会一并删除。`)) return;
  try {
    const data = await postJSON("/api/models", { action: "delete_provider", name });
    setStatus($("providers-status"), `已删除 ${data.deleted}，剩余：${data.remaining.join("、")}`, "ok");
    if (editingProvider && editingProvider.name === name) editingProvider = null;
    loadModels();
  } catch (err) {
    setStatus($("providers-status"), err.message, "bad");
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
    // 后端用 enabled=false 标记已禁用设备：不可勾选、默认不勾选，并在设备名后给出标签。
    const disabled = device.enabled === false;
    const pick = document.createElement("td");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = !disabled;
    box.disabled = disabled;
    box.dataset.index = String(index);
    box.className = "pick-device";
    pick.appendChild(box);
    row.appendChild(pick);
    const nameCell = el("td");
    nameCell.appendChild(document.createTextNode(device.name));
    if (disabled) {
      nameCell.appendChild(document.createTextNode(" "));
      nameCell.appendChild(el("span", "tag", "已禁用"));
    }
    row.appendChild(nameCell);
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
    .filter((node) => node.checked && !node.disabled)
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

/* 首屏载入厂商目录与模型信息（失败不打扰用户） */
(async () => {
  await loadVendorCatalog().catch(() => {});
  await loadModels().catch(() => {});
})();