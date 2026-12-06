/* 登录页逻辑（原生 JS，无第三方依赖） */
"use strict";

const $ = (id) => document.getElementById(id);

const form = $("login-form");
const passwordInput = $("login-password");
const loginButton = $("btn-login");
const errorBox = $("login-error");

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function clearError() {
  errorBox.textContent = "";
  errorBox.hidden = true;
}

// 表单 submit 事件同时覆盖点击按钮与在输入框内按回车。
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();

  const password = passwordInput.value;
  if (!password) {
    showError("请输入密码");
    passwordInput.focus();
    return;
  }

  loginButton.disabled = true;
  loginButton.textContent = "登录中…";
  try {
    const resp = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ password }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `登录失败（HTTP ${resp.status}）`);
    }
    // 成功后整页替换，避免用户用“后退”回到登录页表单。
    location.replace("/");
  } catch (err) {
    // fetch 网络层失败抛 TypeError；后端返回的错误则是普通 Error。
    const message = err instanceof TypeError
      ? "登录失败，请检查服务是否运行"
      : err.message || "登录失败，请检查服务是否运行";
    showError(message);
  } finally {
    loginButton.disabled = false;
    loginButton.textContent = "登录";
  }
});

// 用户重新输入时清掉上一次错误提示。
passwordInput.addEventListener("input", clearError);

// 版本号只是展示信息，取不到不影响登录。
(async () => {
  try {
    const resp = await fetch("/api/version", { credentials: "same-origin" });
    if (!resp.ok) return;
    const data = await resp.json();
    const text = `v${data.version}`;
    $("login-version").textContent = text;
    $("login-foot-version").textContent = text;
  } catch (err) {
    /* 忽略：保留页面上的占位版本号 */
  }
})();