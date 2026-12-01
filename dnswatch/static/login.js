"use strict";

(() => {
  const form = document.querySelector("#login-form");
  const error = document.querySelector("#login-error");
  const button = document.querySelector("#login-submit");
  if (!form || !error || !button) return;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!form.reportValidity()) return;
    error.hidden = true;
    button.disabled = true;
    button.textContent = "正在验证…";
    try {
      const data = new FormData(form);
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: {"Content-Type": "application/json", "Accept": "application/json"},
        body: JSON.stringify({username: String(data.get("username") || "").trim(), password: String(data.get("password") || "")}),
        credentials: "same-origin",
        cache: "no-store",
      });
      let body = {};
      try { body = await response.json(); } catch { /* non-JSON proxy error */ }
      if (!response.ok) {
        throw new Error(response.status === 429
          ? "登录失败次数过多，请 15 分钟后再试。"
          : (body.detail || "用户名或密码错误。"));
      }
      window.location.replace("/");
    } catch (failure) {
      error.textContent = failure.message || "无法连接管理服务，请稍后重试。";
      error.hidden = false;
      form.elements.password.value = "";
      form.elements.password.focus();
    } finally {
      button.disabled = false;
      button.textContent = "登录";
    }
  });
  button.disabled = false;
})();
