"use strict";

(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

  const icons = {
    grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c4.5 5 4.5 13 0 18-4.5-5-4.5-13 0-18Z"/>',
    layers: '<path d="m3 7 9-4 9 4-9 4-9-4Zm0 5 9 4 9-4M3 17l9 4 9-4"/>',
    bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9ZM10 21h4"/>',
    shield: '<path d="m12 3 8 3v6c0 4-3.5 7-8 9-4.5-2-8-5-8-9V6Z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
    server: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h5M12 17.5h5"/>',
    lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2"/>',
    help: '<circle cx="12" cy="12" r="9"/><path d="M9.6 8.5a2.5 2.5 0 1 1 4.1 2.6c-1.3.8-1.7 1.1-1.7 2.4M12 17h.01"/>',
    key: '<circle cx="8" cy="9" r="5"/><path d="m12 13 8 8m-4-4 3-3m-6 0 3-3"/>',
    menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
    refresh: '<path d="M20 7a9 9 0 0 0-15-1L3 9m0-6v6h6m-5 8a9 9 0 0 0 15 1l2-3m0 6v-6h-6"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    close: '<path d="m6 6 12 12M6 18 18 6"/>',
    arrow: '<path d="M5 12h14m-5-5 5 5-5 5"/>',
    back: '<path d="M19 12H5m6-6-6 6 6 6"/>',
    check: '<path d="m5 12 4 4L19 6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    activity: '<path d="M2 12h5l3-8 4 16 3-8h5"/>',
    file: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9Zm0 0v6h6M8 13h8M8 17h6"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/>',
    alert: '<path d="m12 3 10 18H2Zm0 6v5m0 3h.01"/>',
    play: '<path d="m8 5 11 7-11 7Z"/>',
    search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
    code: '<path d="m8 6-6 6 6 6m8-12 6 6-6 6M14 3l-4 18"/>',
    link: '<path d="m10 13 4-4M8 15l-1 1a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0m2 3 1-1a4 4 0 1 1 6 6l-4 4a4 4 0 0 1-6 0" transform="translate(1 0)"/>',
    trash: '<path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7M14 10v7"/>',
    edit: '<path d="m15 4 5 5M4 20l5-1L21 7a2 2 0 0 0-5-5L4 14Z"/>',
  };
  const icon = (name) => `<svg viewBox="0 0 24 24" aria-hidden="true">${icons[name] || icons.info}</svg>`;

  const state = {
    view: "overview",
    dashboard: null,
    targets: [],
    resolvers: [],
    observations: [],
    alerts: [],
    baselines: [],
    candidates: [],
    ranges: [],
    notifications: [],
    users: [],
    smtp: null,
    smtpDirty: false,
    baselineTab: "ips",
    selectedCandidates: new Set(),
    selectedObservations: new Set(),
    baselineReview: null,
    csrf: null,
    user: null,
    busy: false,
    needsRefresh: false,
    loaded: false,
    evidence: null,
    jobs: new Set(),
    history: [],
    filters: { target_id: "", severity: "", alert_status: "", signal: "", search: "" },
  };

  const names = {
    overview: "总览",
    targets: "监控目标",
    observations: "解析记录",
    alerts: "告警事件",
    baselines: "可信基线",
    resolvers: "DNS 服务器",
    settings: "系统设置",
    users: "用户管理",
  };
  const isAdmin = () => state.user?.role === "admin";
  const severityNames = { normal: "正常", low: "低危", medium: "中危", high: "高危", fault: "故障", unknown: "待验证" };
  const categoryNames = { normal: "正常", change: "解析变化", suspected_pollution: "疑似污染", availability: "可用性故障", incomplete: "验证不完整" };
  const statusNames = { open: "待处理", acknowledged: "已确认", resolved: "已关闭", pass: "通过", fail: "异常", unknown: "未完成", skipped: "未验证", ok: "成功", nxdomain: "域名不存在", servfail: "解析失败", timeout: "超时", error: "错误" };
  const allowedBadge = new Set(["normal", "low", "medium", "high", "fault", "unknown", "pass", "fail", "open", "acknowledged", "resolved", "change"]);

  const badge = (value, label) => `<span class="badge badge-${allowedBadge.has(value) ? value : "unknown"}">${esc(label || severityNames[value] || statusNames[value] || value || "待验证")}</span>`;
  const num = (value) => Number.isFinite(Number(value)) ? Number(value).toLocaleString("zh-CN") : "0";
  const parsedDate = (value) => value ? new Date(value) : null;
  const date = (value, full = false) => {
    const d = parsedDate(value);
    return d && !Number.isNaN(d.getTime())
      ? d.toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", ...(full ? { year: "numeric", second: "2-digit" } : {}) })
      : "—";
  };
  const timeAgo = (value) => {
    const d = parsedDate(value);
    if (!d || Number.isNaN(d.getTime())) return "未采集";
    const sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    return sec < 60 ? "刚刚" : sec < 3600 ? `${Math.floor(sec / 60)} 分钟前` : sec < 86400 ? `${Math.floor(sec / 3600)} 小时前` : date(value);
  };
  const ipChips = (ips = []) => ips.length
    ? ips.slice(0, 3).map(ip => `<span class="ip-chip">${esc(ip)}</span>`).join("") + (ips.length > 3 ? `<span class="cell-sub">+${esc(ips.length - 3)}</span>` : "")
    : '<span class="text-muted">—</span>';

  const signalNames = { dns: "DNS", tls: "TLS", content: "内容" };
  const signalStatusNames = { pass: "通过", fail: "异常", unknown: "未知", skipped: "跳过", not_configured: "未配置" };

  function signalChips(o) {
    const signals = o.signals || {}, parts = [];
    for (const key of ["dns", "tls", "content"]) {
      const status = signals[key]?.status || "unknown";
      parts.push(`<span class="signal-chip signal-${allowedBadge.has(status) ? status : "unknown"}" title="${signalNames[key]}：${signalStatusNames[status] || status}">${signalNames[key]}</span>`);
    }
    const official = o.official || {};
    if (official.status && official.status !== "not_configured") {
      const st = official.status === "pass" ? "pass" : official.status === "fail" ? "fail" : "unknown";
      parts.push(`<span class="signal-chip signal-${st}" title="官方地址段：${esc(official.source || "")}">官方段${official.status === "fail" && official.outside_count ? ` ${official.outside_count}` : ""}</span>`);
    }
    if (o.skipped_count) parts.push(`<span class="signal-chip signal-unknown" title="地址族不可达，仅做 DNS 比对">跳过 ${o.skipped_count}</span>`);
    if (o.candidate_count) parts.push(`<span class="signal-chip signal-pass" title="满足自动基线候选条件">候选 ${o.candidate_count}</span>`);
    return `<div class="signal-chips">${parts.join("")}</div>`;
  }

  const domainCell = (domain, sub = "") => `<div class="domain-name"><div>${esc(domain)}${sub ? `<div class="cell-sub">${esc(sub)}</div>` : ""}</div></div>`;
  const safeId = (id) => esc(String(id ?? ""));
  const signalStatus = (value) => typeof value === "string" ? value : value?.status || "unknown";
  const contentDecision = (result, endpoint) => result?.per_ip?.[endpoint.ip]?.content || endpoint.content?.status || "unknown";

  function fillIcons(root = document) {
    $$("[data-icon]", root).forEach(el => {
      el.innerHTML = icon(el.dataset.icon);
      delete el.dataset.icon;
    });
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}) };
    if (state.csrf && !["GET", "HEAD"].includes(method)) headers["X-CSRF-Token"] = state.csrf;
    const controller = new AbortController(), timeout = setTimeout(() => controller.abort(), 15000);
    let response;
    try {
      response = await fetch(path, { ...options, signal: controller.signal, credentials: "same-origin", headers: { ...headers, ...options.headers }, cache: "no-store" });
    } catch (error) {
      throw new Error(error.name === "AbortError" ? "请求超时，请检查服务是否正常。" : "无法连接管理服务。");
    } finally {
      clearTimeout(timeout);
    }
    let data = null;
    try { data = await response.json(); } catch { /* non-JSON proxy error */ }
    if (!response.ok) {
      let detail = data?.detail;
      if (Array.isArray(detail)) detail = detail.map(item => typeof item === "string" ? item : `${(item.loc || []).slice(1).join(".")}: ${item.msg || "输入不正确"}`).join("；");
      if (typeof detail !== "string") detail = response.status === 401 ? "登录已失效，请重新登录。" : `请求失败（${response.status}）`;
      const failure = new Error(detail);
      failure.status = response.status;
      if (response.status === 401 && path !== "/api/auth/session" && !path.startsWith("/api/auth/login")) location.replace("/login");
      throw failure;
    }
    return data;
  }

  function toast(message, error = false) {
    const el = document.createElement("div");
    el.className = `toast${error ? " error" : ""}`;
    el.innerHTML = `${icon(error ? "alert" : "check")}<span>${esc(message)}</span>`;
    $("#toast-container").append(el);
    setTimeout(() => el.remove(), 5000);
  }

  function notice(message = "") {
    const el = $("#notice");
    el.textContent = message;
    el.hidden = !message;
  }

  function empty(title, message = "", options = {}) {
    return `<div class="empty-state${options.compact ? " compact" : ""}"><div class="empty-symbol">${icon(options.icon || "layers")}</div><h3>${esc(title)}</h3>${message ? `<p>${esc(message)}</p>` : ""}${options.action ? `<button class="button button-secondary button-small" data-action="${esc(options.action)}">${esc(options.button || "添加")}</button>` : ""}</div>`;
  }

  let helpSequence = 0;
  function infoHelp(label, text) {
    const id = `help-${++helpSequence}`;
    return `<span class="info-help"><button type="button" class="icon-button info-button" data-action="toggle-help" aria-label="${esc(label)}说明" aria-expanded="false" aria-controls="${id}" aria-describedby="${id}">${icon("info")}</button><span id="${id}" class="help-tooltip" role="tooltip" hidden>${esc(text)}</span></span>`;
  }

  function closeHelp() {
    $$('.info-button[aria-expanded="true"]').forEach(button => {
      button.setAttribute("aria-expanded", "false");
      document.getElementById(button.getAttribute("aria-controls")).hidden = true;
    });
  }

  function toggleHelp(button) {
    const tip = document.getElementById(button.getAttribute("aria-controls"));
    const open = button.getAttribute("aria-expanded") === "true";
    closeHelp();
    if (open) return;
    button.setAttribute("aria-expanded", "true");
    tip.hidden = false;
    tip.style.left = "0px";
    tip.style.top = "100%";
    tip.style.bottom = "auto";
    const targetFields = button.closest(".target-form-fields");
    const bounds = (targetFields || button.closest("dialog") || document.documentElement).getBoundingClientRect();
    const rect = tip.getBoundingClientRect();
    tip.style.left = `${Math.max(bounds.left + 12, Math.min(rect.left, bounds.right - rect.width - 12)) - rect.left}px`;
    if (rect.bottom > Math.min(bounds.bottom, window.innerHeight) - 12) {
      if (targetFields) {
        const top = Math.max(bounds.top + 8, button.getBoundingClientRect().top - rect.height - 4);
        tip.style.top = "calc(100% + " + (top - rect.top) + "px)";
      } else {
        tip.style.top = "auto";
        tip.style.bottom = "100%";
      }
    }
  }

  function primaryAction() {
    if (state.view === "resolvers") return { action: "add-resolver", label: "添加 DNS 服务器" };
    if (state.view === "targets") return { action: "add-target", label: "添加监控目标" };
    if (state.view === "overview" && state.dashboard?.summary?.unacknowledged_high > 0)
      return { action: "review-high", label: "处理高危告警" };
    if (!state.resolvers.some(r => r.enabled && r.role === "monitored")) return { action: "add-resolver", label: "添加 DNS 服务器" };
    if (!state.targets.length) return { action: "add-target", label: "添加监控目标" };
    if (!state.dashboard?.worker?.online) return { action: "help", label: "启动采集服务" };
    return { action: "view-targets", label: "管理监控目标" };
  }

  function runPrimary() {
    const { action } = primaryAction();
    if (action === "add-resolver") resolverForm();
    else if (action === "add-target") targetForm();
    else if (action === "help") showHelp();
    else if (action === "review-high") navigate("alerts", { alert_status: "open", severity: "high" });
    else navigate("targets");
  }

  function workerWarning() {
    if (state.dashboard?.worker?.online) {
      const job = state.dashboard?.last_job;
      return job?.status === "failed"
        ? `<div class="worker-warning">${icon("alert")}<div><strong>最近一次采集失败</strong><p>${esc(job.error || "请检查 DNS 配置与网络连通性。")}</p></div><button class="button button-quiet button-small" data-action="help">排查说明 ${icon("arrow")}</button></div>`
        : "";
    }
    return `<div class="worker-warning">${icon("info")}<div><strong>采集服务离线</strong><p>${Number(state.dashboard?.queued_jobs) > 0 ? `当前有 ${esc(state.dashboard.queued_jobs)} 项任务等待执行。` : "定时采集与手动扫描尚未执行。"}</p></div><button class="button button-quiet button-small" data-action="help">启动方式 ${icon("arrow")}</button></div>`;
  }

  function panel(title, body, options = {}) {
    const heading = title || options.tools
      ? `<div class="panel-heading"><div class="panel-title">${title ? `<h2>${esc(title)}</h2>` : ""}${options.help ? infoHelp(title, options.help) : ""}</div>${options.tools || ""}</div>`
      : "";
    return `<section class="panel">${heading}${body}</section>`;
  }

  function table(headers, rows, emptyMarkup, className = "") {
    return `<div class="table-wrap"><table class="${esc(className)}"><thead><tr>${headers.map(h => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows || `<tr class="empty-row"><td colspan="${headers.length}">${emptyMarkup || empty("暂无数据", "", { compact: true })}</td></tr>`}</tbody></table></div>`;
  }

  function hourlyBuckets(items) {
    const hourMs = 3600000;
    const currentHour = Math.floor(Date.now() / hourMs) * hourMs;
    const byHour = new Map(items.map(item => [String(item.hour).slice(0, 13), item]));
    return Array.from({ length: 24 }, (_, index) => {
      const d = new Date(currentHour - (23 - index) * hourMs);
      return {
        time: d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false }),
        item: byHour.get(d.toISOString().slice(0, 13)),
      };
    });
  }

  function chartTimes(rows) {
    return `<div class="chart-times" aria-hidden="true">${[0, 6, 12, 18, 23].map((index, tick) =>
      `<time${tick % 2 ? ' class="chart-time-extra"' : ""}>${esc(rows[index].time)}</time>`
    ).join("")}</div>`;
  }

  function activityChart(activity = []) {
    const rows = hourlyBuckets(activity);
    const values = key => rows.map(row => Number(row.item?.[key]) || 0);
    const counts = values("count");
    const anomalies = values("anomalies");
    const step = Math.max(1, Math.ceil(Math.max(...counts, ...anomalies) / 3));
    const height = 144, width = 690;
    const points = data => data.map((value, index) => [
      4 + index * (width - 8) / 23,
      4 + (1 - value / (step * 3)) * (height - 8),
    ]);
    const path = coordinates => coordinates.map(([x, y], index) => `${index ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
    const countsPath = path(points(counts));
    const hasData = counts.some(Boolean);
    const grid = [4, 49.3, 94.7, 140].map(y => `<line x1="4" y1="${y}" x2="686" y2="${y}" class="chart-gridline"/>`).join("");
    const eventDots = points(anomalies).map(([x, y], i) => anomalies[i]
      ? `<circle cx="${x}" cy="${y}" r="3" class="chart-event-dot"/>`
      : "").join("");
    const totals = `近 24 小时观测量 ${num(counts.reduce((sum, value) => sum + value, 0))}，异常 ${num(anomalies.reduce((sum, value) => sum + value, 0))}`;
    return `<div class="activity-chart" role="img" aria-label="${hasData ? totals : "暂无采集数据"}">
      <div class="activity-axis" aria-hidden="true">${[3, 2, 1, 0].map(tick => `<span>${num(tick * step)}</span>`).join("")}</div>
      <div class="activity-plot">
        <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="volume-gradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#2563eb" stop-opacity="0.16"/>
              <stop offset="100%" stop-color="#2563eb" stop-opacity="0"/>
            </linearGradient>
          </defs>
          ${grid}
          ${hasData ? `<path d="${countsPath} L686,140 L4,140 Z" class="chart-volume-fill"/>
            <path d="${countsPath}" class="chart-volume"/>
            ${anomalies.some(Boolean) ? `<path d="${path(points(anomalies))}" class="chart-events"/>${eventDots}` : ""}` : ""}
        </svg>
        ${hasData ? "" : '<span class="chart-empty-overlay">暂无采集数据</span>'}
      </div>
      ${chartTimes(rows)}
    </div>`;
  }

  function signalTrendChart(trends = []) {
    const rows = hourlyBuckets(trends);
    const signals = [["dns_fail", "DNS"], ["tls_fail", "TLS"], ["content_fail", "网页内容"], ["official_fail", "官方地址段"]];
    const signalRows = signals.map(([key, label]) => {
      const count = rows.reduce((sum, row) => sum + (Number(row.item?.[key]) || 0), 0);
      const blocks = rows.map(row => {
        const value = Number(row.item?.[key]) || 0;
        const status = value ? "failed" : row.item ? "recorded" : "missing";
        const description = row.item ? `异常 ${num(value)}` : "未采集";
        return `<span class="signal-hour ${status}" title="${esc(row.time)} · ${description}" aria-hidden="true"></span>`;
      }).join("");
      return `<div class="signal-timeline-row">
        <span>${label}</span><div class="signal-hours">${blocks}</div>
        <strong class="${count ? "has-events" : ""}" aria-label="${num(count)} 项异常">${num(count)}</strong>
      </div>`;
    }).join("");
    const details = rows.map(row => `<tr><th scope="row">${esc(row.time)}</th>${signals.map(([key]) =>
      `<td>${row.item ? num(row.item[key]) : "—"}</td>`
    ).join("")}</tr>`).join("");
    return `<div class="signal-timeline">
      ${signalRows}
      <div class="signal-timeline-axis">${chartTimes(rows)}</div>
      <div class="signal-timeline-footer">
        <span><i class="signal-hour failed"></i>异常</span>
        <span><i class="signal-hour recorded"></i>正常</span>
        <span><i class="signal-hour missing"></i>未采集</span>
      </div>
      <details class="signal-details">
        <summary>小时明细</summary>
        ${table(["时间", ...signals.map(([, label]) => label)], details, "", "signal-detail-table")}
      </details>
    </div>`;
  }

  const observationHeaders = ["域名 / DNS", "返回地址", "检测信号", "判定", "时间", "操作"];

  function observationRows(items, selectable = false) {
    return items.map(o => {
      const select = selectable
        ? `<input type="checkbox" data-observation-id="${safeId(o.id)}" aria-label="选择 ${esc(o.domain)} ${esc(o.resolver_name)} ${esc(date(o.checked_at, true))}"${state.selectedObservations.has(o.id) ? " checked" : ""}${o.ips?.length ? "" : " disabled"}>`
        : "";
      return `<tr>
        <td><div class="observation-domain">${select}${domainCell(o.domain, o.resolver_name || "—")}</div></td>
        <td><div class="ip-list">${ipChips(o.ips || [])}</div></td>
        <td>${signalChips(o)}</td>
        <td>${badge(o.severity)}</td>
        <td><time class="mono" datetime="${esc(o.checked_at)}" title="${esc(date(o.checked_at, true))}">${esc(date(o.checked_at))}</time></td>
        <td><div class="table-actions"><button class="text-button" data-action="evidence" data-id="${safeId(o.id)}">查看证据</button></div></td>
      </tr>`;
    }).join("");
  }

  function independentReferenceCount() {
    return state.resolvers.filter(r => r.enabled && r.role === "reference" && r.independent === true).length;
  }

  function renderOverview() {
    const d = state.dashboard || {}, s = d.summary || {}, active = s.enabled_targets || 0;
    const recent = d.recent_observations || [], alerts = d.alerts || [];
    const hasAlerts = Number(s.open_alerts) > 0;

    const referenceCount = independentReferenceCount();
    const monitoredCount = state.resolvers.filter(r => r.role === "monitored" && r.enabled).length;

    const cards = [
      { icon: "globe", name: "监控域名", value: s.targets, foot: `${num(active)} 已启用` },
      { icon: "activity", name: "24h 观测", value: s.observations_24h, foot: timeAgo(s.last_scan_at) },
      { icon: "bell", name: "未恢复告警", value: s.open_alerts, foot: Number(s.high_alerts) ? `${num(s.high_alerts)} 项高危` : "无高危", link: true, alert: hasAlerts },
      { icon: "shield", name: "可信基线", value: s.baseline_count, foot: `${num(referenceCount)} 个独立参照` },
    ].map(card => `<div class="stat-card${card.alert ? " is-alert" : ""}">
      <div class="stat-top"><span>${card.name}</span>${icon(card.icon)}</div>
      ${card.link
        ? `<button type="button" class="stat-value alert-count-link${card.alert ? " has-alert" : ""}" data-action="unresolved-alerts" aria-label="查看未恢复告警，共 ${num(card.value)} 项">${num(card.value)}${icon("arrow")}</button>`
        : `<div class="stat-value">${num(card.value)}</div>`}
      ${card.foot ? `<div class="stat-foot">${esc(card.foot)}</div>` : ""}
    </div>`).join("");

    const configured = state.targets.filter(t => !["仅可用性","未配置特征"].includes(pageRuleStatus(t))).length;
    const health = `<div class="security-list">${[
      { icon: "server", name: "独立解析参照", desc: `${num(monitoredCount)} 台监控 · ${num(referenceCount)} 个参照`, state: referenceCount >= 2 ? "就绪" : referenceCount ? "参照不足" : "待配置", ready: referenceCount >= 2 },
      { icon: "lock", name: "TLS 身份验证", state: s.observations_24h ? "运行中" : "等待采集", ready: !!s.observations_24h },
      { icon: "code", name: "网页特征规则", state: `${configured}/${state.targets.length} 个目标`, ready: configured > 0 && configured === state.targets.length },
    ].map(row => `<div class="security-row"><span class="security-check">${icon(row.icon)}</span><div><strong>${esc(row.name)}</strong>${row.desc ? `<p>${esc(row.desc)}</p>` : ""}</div><span class="security-state${row.ready ? "" : " muted"}">${esc(row.state)}</span></div>`).join("")}</div>`;

    const activity = panel("解析活动", activityChart(d.activity || []), {
      tools: '<div class="chart-legend"><span class="legend-item"><i class="legend-dot"></i>观测量</span><span class="legend-item"><i class="legend-dot amber"></i>异常</span></div>',
    });
    const verification = panel("验证状态", health);
    const incidents = alerts.length ? panel("待确认告警", `<div class="incident-feed">${alerts.slice(0, 4).map(a =>
      `<article class="incident-entry">
        <div class="incident-byline">${badge(a.severity)}<time datetime="${esc(a.last_seen)}" title="${esc(date(a.last_seen, true))}">${esc(timeAgo(a.last_seen))}</time></div>
        <button class="incident-link" type="button" data-action="alert-detail" data-id="${safeId(a.id)}" aria-label="查看 ${esc(a.domain)} 的告警">${esc(a.domain)}${icon("arrow")}</button>
        <p>${esc((a.reasons || [])[0] || categoryNames[a.category] || "发现解析异常")}</p>
        ${a.resolver_name ? `<span class="incident-resolver">${icon("server")}${esc(a.resolver_name)}</span>` : ""}
      </article>`).join("")}</div>`,
      { tools: '<button class="text-button" data-action="open-alerts">全部 →</button>' }) : "";

    let html = `${workerWarning()}<div class="stats-grid">${cards}</div>
      <div class="overview-columns overview-lead">${activity}${incidents || verification}</div>`;

    const coverage = d.signal_coverage || {};
    const coverageRow = (label, data = {}, note = "") => `<tr>
      <th scope="row">${label}${note ? `<span class="cell-sub">${note}</span>` : ""}</th>
      ${["pass", "fail", "unknown"].map(status => `<td class="mono${status === "fail" && data.fail ? " has-failures" : ""}">${num(data[status] || 0)}</td>`).join("")}
    </tr>`;
    const coverageRows = coverageRow("DNS", coverage.dns)
      + coverageRow("TLS", coverage.tls)
      + coverageRow("网页内容", coverage.content, coverage.skipped_total ? `跳过 ${num(coverage.skipped_total)}` : "")
      + coverageRow("官方地址段", coverage.official, coverage.official?.not_configured ? `未启用 ${num(coverage.official.not_configured)}` : "");
    const coverageBody = table(["检测项", "通过", "异常", "未知"], coverageRows, "", "coverage-matrix")
      + (Number(d.notifications_pending || 0) ? `<div class="coverage-foot">邮件待发送 ${num(d.notifications_pending)} 条</div>` : "");

    html += `<div class="overview-columns overview-diagnostics">${panel("信号趋势", signalTrendChart(d.signal_trends || []))}${panel("检测覆盖", coverageBody)}</div>`;
    html += panel("最近解析记录", table(
      observationHeaders,
      observationRows(recent.slice(0, 6)),
      empty("暂无解析记录", "", { icon: "activity", ...primaryAction(), button: primaryAction().label }),
      "result-table observation-table"
    ), { tools: '<button class="text-button" data-action="navigate" data-view="observations">全部 →</button>' });
    if (incidents) html += verification;
    return html;
  }

  const pageStrategies = [["auto","有身份特征时对比基线"],["identity","仅校验配置的身份特征"],["baseline","校验特征并对比基线"],["availability","仅检查 HTTPS 可用性"]];
  const pageFields = [
    ["element","必需页面元素",128,"使用 #id 或 标签#id。"],
    ["ignore","正文对比忽略区域",128,"使用 #id 或 标签#id。仅影响正文相似度。"],
    ["description","页面描述包含",300,"匹配 HTML 的 meta description。"],
    ["canonical_path","规范链接路径",500,"必须与目标同源，如 /index.html。"],
    ["form_path","表单提交路径",500,"必须与目标同源；如果指定了 form#id，则核对此表单。"],
    ["script_host","必需脚本域名",253,"填写域名，不含协议或路径。"],
  ];
  function pageRuleStatus(t) {
    const p = t.page_checks || {};
    if (p.strategy === "availability") return "仅可用性";
    if (p.strategy === "baseline") return "已配置基线对比";
    return t.expected_title || t.expected_text || pageFields.some(([key])=>key!=="ignore" && p[key]) ? "已配置特征" : "未配置特征";
  }
  function pageRuleDetails(p = {}) {
    return [["检测策略",pageStrategies.find(([key])=>key===(p.strategy || "auto"))[1]],
      ...pageFields.filter(([key])=>p[key]).map(([key,label])=>[label,key==="form_path" ? (p.form_method || "post").toUpperCase()+" "+p[key] : p[key]])];
  }
  function renderTargets() {
    const items = state.targets.filter(t => !state.filters.search || t.domain.toLowerCase().includes(state.filters.search.toLowerCase()));
    const rows = items.map(t => {
      const id = safeId(t.id);
      const menuId = "target-actions-" + id;
      const strategy = `<button type="button" class="text-button" data-action="strategy" data-id="${id}">检测策略</button>`;
      const actions = isAdmin() ? `
        <button type="button" class="text-button" data-action="scan" data-id="${id}">立即扫描</button>
        <button type="button" class="text-button" data-action="edit-target" data-id="${id}">编辑</button>
        <button type="button" class="text-button" popovertarget="${menuId}" aria-label="更多操作 · ${esc(t.domain)}">更多<span class="target-chevron" aria-hidden="true"></span></button>
        <div class="target-menu" id="${menuId}" popover>
          ${strategy}
          <button type="button" class="text-button" data-action="toggle-target" data-id="${id}">${t.enabled ? "暂停监控" : "启用监控"}</button>
          <button type="button" class="text-button danger" data-action="delete-target" data-id="${id}">删除目标</button>
        </div>` : strategy;
      const interval = t.interval_seconds >= 60 ? `${Math.round(t.interval_seconds / 60)} 分钟` : `${t.interval_seconds} 秒`;
      return `<tr class="${t.enabled ? "" : "row-disabled"}">
        <td class="target-domain">${domainCell(t.domain, t.https_path || "/")}</td>
        <td class="target-status">${badge(t.enabled ? "normal" : "unknown", t.enabled ? "监控中" : "已暂停")}</td>
        <td class="target-interval"><span class="target-compact-label" aria-hidden="true">间隔 </span><span class="mono">${esc(interval)}</span></td>
        <td class="target-verification">${esc(pageRuleStatus(t))}</td>
        <td class="target-last-scan"><span class="target-compact-label" aria-hidden="true">最近 </span><time class="mono" datetime="${esc(t.last_scan_at || "")}" title="${esc(date(t.last_scan_at, true))}">${esc(timeAgo(t.last_scan_at))}</time></td>
        <td class="target-controls"><div class="table-actions target-actions">${actions}</div></td>
      </tr>`;
    }).join("");
    const emptyAction = state.filters.search
      ? { action: "clear-filters", button: "清除筛选" }
      : isAdmin() ? { action: "add-target", button: "添加监控目标" } : {};
    const targetTable = table(
      ["域名 / 路径", "状态", "间隔", "网页验证", "最近采集", "操作"],
      rows,
      empty(state.filters.search ? "无匹配目标" : "暂无监控目标", "", { icon: "globe", ...emptyAction }),
      "target-table"
    );
    const enabledMeta = `${num(state.targets.filter(t => t.enabled).length)} / ${num(state.targets.length)} 启用`;
    return workerWarning() + panel("监控域名", targetTable, {
      tools: `<div class="panel-tools"><span class="subtle">${esc(enabledMeta)}</span>${inlineSearch("搜索域名")}</div>`,
    });
  }

  function positionTargetMenu(menu, rect = menu.previousElementSibling.getBoundingClientRect()) {
    const below = window.innerHeight - rect.bottom;
    const openDown = below >= rect.top;
    menu.style.right = Math.max(8, window.innerWidth - rect.right) + "px";
    menu.style.top = openDown ? rect.bottom + 4 + "px" : "auto";
    menu.style.bottom = openDown ? "auto" : window.innerHeight - rect.top + 4 + "px";
    menu.style.maxHeight = Math.max(0, (openDown ? below : rect.top) - 12) + "px";
  }

  function inlineSearch(placeholder) {
    return `<div class="inline-search"><input id="search-filter" aria-label="搜索" data-filter="search" type="search" placeholder="${esc(placeholder)}" value="${esc(state.filters.search)}" autocomplete="off"></div>`;
  }

  function severityOptions(selected) {
    return `<option value="">全部等级</option>${Object.entries(severityNames).map(([v, n]) => `<option value="${v}"${selected === v ? " selected" : ""}>${n}</option>`).join("")}`;
  }

  function targetOptions(selected) {
    return `<option value="">全部域名</option>${state.targets.map(t => `<option value="${safeId(t.id)}"${String(selected) === String(t.id) ? " selected" : ""}>${esc(t.domain)}</option>`).join("")}`;
  }

  function visibleObservations() {
    return state.observations.filter(o => {
      const filter = state.filters.signal;
      if (!filter) return true;
      if (filter === "dns_fail") return o.signals?.dns?.status === "fail";
      if (filter === "tls_fail") return o.signals?.tls?.status === "fail";
      if (filter === "content_fail") return o.signals?.content?.status === "fail";
      if (filter === "official_fail") return o.official?.status === "fail";
      if (filter === "skipped") return Number(o.skipped_count || 0) > 0;
      if (filter === "candidate") return Number(o.candidate_count || 0) > 0;
      return true;
    });
  }

  function renderObservations() {
    const items = visibleObservations();
    const bulk = isAdmin() ? `<div class="observation-bulk">
      <span class="toolbar-divider" aria-hidden="true"></span>
      <label><input id="select-observations" type="checkbox"${items.some(o => o.ips?.length) ? "" : " disabled"}>全选</label>
      <button type="button" id="review-observations" class="button button-secondary button-small" data-action="review-observations" disabled>批量批准为可信地址</button>
      <span id="observation-selection" role="status"></span>
    </div>` : "";
    const filters = `<div class="filters">
      <div class="filter-field"><label for="target-filter">域名</label><select id="target-filter" data-filter="target_id">${targetOptions(state.filters.target_id)}</select></div>
      <div class="filter-field"><label for="severity-filter">判定</label><select id="severity-filter" data-filter="severity">${severityOptions(state.filters.severity)}</select></div>
      <div class="filter-field"><label for="signal-filter">信号</label><select id="signal-filter" data-filter="signal"><option value="">全部</option>${[["dns_fail", "DNS 异常"], ["tls_fail", "TLS 异常"], ["content_fail", "内容异常"], ["official_fail", "官方段越界"], ["skipped", "含跳过地址"], ["candidate", "含基线候选"]].map(([value, label]) => `<option value="${value}"${state.filters.signal === value ? " selected" : ""}>${label}</option>`).join("")}</select></div>
      <span class="subtle">${num(items.length)} 条</span>
      ${bulk}
    </div>`;
    return `${workerWarning()}${panel("", `${filters}${table(observationHeaders, observationRows(items, isAdmin()), empty("暂无匹配记录", "", { icon: "layers", action: "clear-filters", button: "清除筛选" }), "result-table observation-table")}`)}`;
  }

  function selectedObservationIds() {
    return visibleObservations().filter(o => o.ips?.length && state.selectedObservations.has(o.id)).map(o => o.id);
  }

  function syncObservationSelection() {
    const all = $("#select-observations");
    if (!all) return;
    const count = selectedObservationIds().length;
    all.checked = count > 0 && count === visibleObservations().filter(o => o.ips?.length).length;
    all.indeterminate = count > 0 && !all.checked;
    $("#review-observations").disabled = !count;
    $("#observation-selection").textContent = count ? `已选 ${num(count)} 条` : "";
  }

  const monitoringLabels = {
    active: "异常持续",
    recovering: "恢复验证中",
    unverified: "当前状态待验证",
    recovered: "已恢复",
    archived: "已停止监测",
  };

  function eventStatus(alert) {
    const monitor = alert.monitoring_state || (alert.status === "resolved" ? "recovered" : "active");
    const acknowledgement = alert.status === "resolved" && !alert.acknowledged_at
      ? ""
      : badge(alert.status === "open" ? "open" : "acknowledged", alert.status === "open" ? "待确认" : "已确认");
    return `<div class="incident-status">${acknowledgement}<span>${esc(monitoringLabels[monitor] || monitoringLabels.unverified)}</span></div>`;
  }

  function renderAlerts() {
    const filters = `<div class="filters">
      <div class="filter-field"><label for="alert-status-filter">状态</label>
        <select id="alert-status-filter" data-filter="alert_status"><option value="">全部</option>
          ${["unresolved", "open", "acknowledged", "resolved"].map(value => `<option value="${value}"${state.filters.alert_status === value ? " selected" : ""}>${value === "unresolved" ? "未恢复" : value === "open" ? "待确认" : statusNames[value]}</option>`).join("")}
        </select>
      </div>
      <div class="filter-field"><label for="alert-severity-filter">等级</label>
        <select id="alert-severity-filter" data-filter="severity">${severityOptions(state.filters.severity)}</select>
      </div>
      <span class="filter-status-count">${num(state.alerts.length)} 条</span>
    </div>`;
    const rows = state.alerts.map(alert => `<tr>
      <td>${badge(alert.severity)}</td>
      <td>${domainCell(alert.domain, alert.resolver_name || "")}</td>
      <td><div class="reason-preview">${esc(alert.reasons?.[0] || "解析异常")}</div></td>
      <td>${eventStatus(alert)}</td>
      <td><time class="mono" datetime="${esc(alert.last_seen)}" title="${esc(date(alert.last_seen, true))}">${esc(date(alert.last_seen))}</time></td>
      <td><button class="text-button" data-action="alert-detail" data-id="${safeId(alert.id)}">详情</button></td>
    </tr>`).join("");
    return panel("", filters + table(
      ["峰值等级", "监控目标", "触发原因", "状态", "最近异常", "操作"],
      rows,
      empty("暂无匹配告警", "", { icon: "shield", action: "clear-filters", button: "清除筛选" }),
      "result-table alert-table"
    ));
  }

  function notificationName(status) {
    return { sent: "已发送", failed: "发送失败", pending: "待发送", skipped: "已跳过" }[status] || "未排队";
  }

  function alertDetail(id, snapshot = null) {
    const items = state.view === "overview" ? state.dashboard?.alerts || [] : state.alerts;
    const alert = items.find(item => String(item.id) === String(id)) || snapshot;
    if (!alert) return;
    const recovery = alert.recovery_progress;
    const peak = alert.peak_observation_id;
    const trigger = alert.trigger_observation_id;
    const evidence = [
      [trigger, trigger === peak ? "触发及峰值证据" : "触发证据"],
      [peak !== trigger ? peak : null, "峰值证据"],
      [alert.recovery_observation_id, "恢复证据"],
      [alert.status !== "resolved" && ![trigger, peak].includes(alert.latest_observation_id) ? alert.latest_observation_id : null, "最近采样"],
    ].filter(([observationId]) => observationId).map(([observationId, label]) =>
      `<button type="button" class="button button-secondary" data-action="evidence" data-id="${safeId(observationId)}">${label}</button>`
    ).join("");
    const acknowledgement = isAdmin() && alert.status === "open"
      ? `<button type="button" class="button button-primary" data-action="ack-alert" data-id="${safeId(alert.id)}" data-severity="${esc(alert.severity)}">标记已知悉</button>`
      : "";
    const reasons = (alert.reasons || []).map(reason => `<li>${esc(reason)}</li>`).join("");
    const recoveryText = alert.status !== "resolved" && recovery ? `${recovery.count}/${recovery.required} 次完整正常采样` : null;
    showModal(`告警 · ${alert.domain}`, `<div class="modal-body" data-alert-detail="${safeId(alert.id)}">
      <div class="evidence-summary">
        <div class="incident-status">${badge(alert.severity)} ${eventStatus(alert)}</div>
        <div class="evidence-meta">${esc(alert.resolver_name || "—")}</div>
        ${reasons ? `<ul class="evidence-reasons">${reasons}</ul>` : ""}
      </div>
      ${kv([
        ["首次异常", date(alert.first_seen, true)], ["最近异常", date(alert.last_seen, true)],
        ["复现次数", alert.occurrences], ["最近采样", alert.latest_checked_at ? date(alert.latest_checked_at, true) : null],
        ["恢复验证", recoveryText], ["关闭时间", alert.resolved_at ? date(alert.resolved_at, true) : null],
        ["确认人", alert.acknowledged_by], ["确认时间", alert.acknowledged_at ? date(alert.acknowledged_at, true) : null],
        ["邮件通知", notificationName(alert.notification_status)], ["通知错误", alert.notification_error],
      ])}
      ${!peak ? '<p class="settings-note">历史峰值证据无法定位。</p>' : ""}
      <div class="form-actions">${evidence}${acknowledgement}</div>
    </div>`);
  }

  function baselineSourceName(source) {
    return source === "manual" ? "人工确认" : ["verified", "reference_verified", "auto_verified"].includes(source) ? "交叉验证" : source || "验证记录";
  }

  function groupBaselines(items) {
    const groups = new Map();
    for (const b of items) {
      const key = `${b.target_id ?? b.domain}|${b.resolver_id ?? b.resolver_name ?? ""}`;
      if (!groups.has(key)) groups.set(key, { domain: b.domain, resolver: b.resolver_name || "", items: [] });
      groups.get(key).items.push(b);
    }
    return [...groups.values()].sort((a, b) => a.domain.localeCompare(b.domain) || a.resolver.localeCompare(b.resolver));
  }

  function visibleCandidates() {
    const search = state.filters.search.toLowerCase();
    return state.candidates.filter(item => `${item.domain} ${item.ip}`.toLowerCase().includes(search));
  }

  function candidateKey(item) { return `${item.observation_id}|${item.ip}`; }

  function renderBaselines() {
    const tabs = [["ips", "IP 基线"], ["official", "官方地址段"], ["candidates", `候选地址${state.candidates.length ? ` (${state.candidates.length})` : ""}`]];
    const tabsMarkup = `<div class="tabs">${tabs.map(([key, label]) => `<button type="button" class="tab-button${state.baselineTab === key ? " active" : ""}" data-action="baseline-tab" data-tab="${key}">${label}</button>`).join("")}</div>`;

    if (state.baselineTab === "official") {
      const range = state.ranges.find(item => item.source === "microsoft365") || {};
      const header = `<div class="tabs-bar">${tabsMarkup}${isAdmin() ? '<div class="panel-tools"><button type="button" class="button button-secondary button-small" data-action="refresh-ranges">立即同步</button></div>' : ""}</div>`;
      const body = `<div class="settings-card-body">
        <div class="evidence-kv">
          <dt>来源</dt><dd>Microsoft 365 ${infoHelp("官方地址段", "厂商公布的地址范围仅用于越界比对，不会自动写入可信基线。")}</dd>
          <dt>CIDR 数量</dt><dd class="mono">${range.count ? num(range.count) : "未同步"}</dd>
          <dt>最近同步</dt><dd class="mono">${esc(range.fetched_at ? date(range.fetched_at, true) : "—")}</dd>
          <dt>状态</dt><dd>${range.stale ? badge("medium", "已过期") : badge("normal", "有效")}</dd>
        </div>
      </div>`;
      return panel("", `${header}${body}`);
    }

    if (state.baselineTab === "candidates") {
      const items = visibleCandidates();
      const rows = items.map(item => `<tr>
        ${isAdmin() ? `<td><input type="checkbox" data-candidate-key="${esc(candidateKey(item))}" aria-label="选择 ${esc(item.domain)} 的 ${esc(item.ip)}"${state.selectedCandidates.has(candidateKey(item)) ? " checked" : ""}></td>` : ""}
        <td>${domainCell(item.domain, item.resolver_name || "")}</td>
        <td class="mono">${esc(item.ip)}</td>
        <td><time class="mono" datetime="${esc(item.checked_at)}" title="${esc(date(item.checked_at, true))}">${esc(timeAgo(item.checked_at))}</time></td>
        <td>${badge(item.severity)}</td>
        <td>${item.official?.status === "pass" ? '<span class="signal-chip signal-pass">官方段</span>' : item.official?.status === "fail" ? '<span class="signal-chip signal-fail">越界</span>' : '<span class="text-muted">—</span>'}</td>
        <td><div class="table-actions">${isAdmin() ? `<button class="text-button" data-action="approve-baseline" data-id="${safeId(item.observation_id)}" data-ip="${esc(item.ip)}">批准为可信</button>` : '<span class="text-muted">只读</span>'}</div></td>
      </tr>`).join("");
      const reviewBtn = isAdmin() && items.length
        ? `<button type="button" class="button button-secondary button-small" data-action="review-candidates"${items.some(item => state.selectedCandidates.has(candidateKey(item))) ? "" : " disabled"}>核对所选</button>`
        : "";
      const header = `<div class="tabs-bar">${tabsMarkup}<div class="panel-tools">${inlineSearch("搜索域名或 IP")}${reviewBtn}</div></div>`;
      return panel("", `${header}${table([...(isAdmin() ? ["选择"] : []), "域名 / DNS", "候选地址", "时间", "等级", "官方段", "操作"], rows, empty("暂无候选地址", "", { icon: "shield" }), "actions-end")}`);
    }

    const items = state.baselines.filter(b => !state.filters.search || `${b.domain} ${b.ip}`.toLowerCase().includes(state.filters.search.toLowerCase()));
    const groups = groupBaselines(items);
    const rows = groups.map(group => {
      const sources = new Map();
      for (const b of group.items) {
        const name = baselineSourceName(b.source);
        sources.set(name, (sources.get(name) || 0) + 1);
      }
      const sourceText = [...sources.entries()].map(([name, count]) => `${name} ${count}`).join(" · ");
      const created = group.items.map(b => b.created_at).filter(Boolean).sort().at(-1);
      const expiry = group.items.map(b => b.expires_at).filter(Boolean).sort()[0];
      const expired = expiry && new Date(expiry).getTime() < Date.now();
      const ids = group.items.map(b => b.id);
      const chips = group.items.slice().sort((a, b) => String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true })).map(b =>
        `<span class="baseline-ip"><span>${esc(b.ip)}</span>${isAdmin() ? `<button type="button" data-action="delete-baseline" data-id="${safeId(b.id)}" aria-label="移出 ${esc(b.ip)}" title="移出此地址">×</button>` : ""}</span>`
      ).join("");
      const first = group.items[0];
      const add = isAdmin()
        ? `<button type="button" class="icon-button history-add" data-action="add-history-ip" data-target="${safeId(first.target_id)}" data-resolver="${safeId(first.resolver_id)}" aria-label="为 ${esc(group.domain)} 在 ${esc(group.resolver)} 新增可信地址" title="从历史解析新增">${icon("plus")}</button>`
        : "";
      return `<tr class="${expired ? "row-disabled" : ""}">
        <td>${domainCell(group.domain, group.resolver)}</td>
        <td><div class="ip-list">${chips}${add}</div></td>
        <td><span class="baseline-source">${esc(sourceText)}</span></td>
        <td><span class="mono">${esc(date(created))}</span></td>
        <td><span class="mono">${esc(date(expiry))}</span>${expired ? '<div class="cell-sub">已过期</div>' : ""}</td>
        <td><div class="table-actions">${isAdmin() ? `<button class="text-button danger" data-action="delete-baseline-group" data-ids="${ids.map(safeId).join(",")}">${ids.length === 1 ? "移出" : `移出全部 (${num(ids.length)})`}</button>` : '<span class="text-muted">只读</span>'}</div></td>
      </tr>`;
    }).join("");

    const addBtn = isAdmin()
      ? `<button type="button" class="button button-primary button-small" data-action="add-history-ip">${icon("plus")}新增可信地址</button>`
      : "";
    const header = `<div class="tabs-bar">${tabsMarkup}<div class="panel-tools">${inlineSearch("搜索域名或 IP")}${addBtn}</div></div>`;
    return panel("", `${header}${table(["域名 / DNS", "可信地址", "来源", "加入时间", "有效期至", "操作"], rows, empty(state.filters.search ? "无匹配基线" : "暂无可信基线", "", { icon: "shield", action: state.filters.search ? "clear-filters" : "view-candidates", button: state.filters.search ? "清除筛选" : "查看候选地址" }), "actions-end")}`);
  }

  function renderResolvers() {
    const rows = state.resolvers.map(r => {
      const h = r.health || {};
      const rate = h.queries ? Math.round((h.ok / h.queries) * 100) : null;
      return `<tr class="${r.enabled ? "" : "row-disabled"}">
        <td><div class="cell-main">${esc(r.name)}</div>${r.enabled ? "" : '<div class="cell-sub">已停用</div>'}</td>
        <td>${badge(r.role === "reference" ? "low" : "normal", r.role === "reference" ? "独立参照" : "企业 DNS")}${r.role === "reference" && r.independent === false ? '<div class="cell-sub">去重排除</div>' : ""}</td>
        <td><span class="mono">${esc(r.address)}${r.transport === "doh" ? "" : `:${esc(r.port || 53)}`}</span>${r.transport === "doh" ? `<div class="cell-sub mono">${esc(r.doh_url)}</div>` : ""}</td>
        <td><span class="baseline-source">${esc((r.transport || "udp").toUpperCase())}</span></td>
        <td>${h.queries ? `<span class="mono">${rate}% · ${h.avg_latency_ms != null ? `${h.avg_latency_ms} ms` : "—"}</span><div class="cell-sub mono">${num(h.ok)}/${num(h.queries)} · ${esc(timeAgo(h.last_checked_at))}</div>` : '<span class="text-muted">—</span>'}</td>
        <td>${isAdmin() ? `<div class="table-actions"><button class="text-button" data-action="edit-resolver" data-id="${safeId(r.id)}">编辑</button><button class="text-button" data-action="toggle-resolver" data-id="${safeId(r.id)}">${r.enabled ? "停用" : "启用"}</button><button class="icon-button" data-action="delete-resolver" data-id="${safeId(r.id)}" aria-label="删除 ${esc(r.name)}">${icon("trash")}</button></div>` : '<span class="text-muted">只读</span>'}</td>
      </tr>`;
    }).join("");
    const meta = `${num(state.resolvers.filter(r => r.role === "monitored" && r.enabled).length)} 台企业 DNS · ${num(independentReferenceCount())} 个独立参照`;
    return panel("解析服务器", table(["名称", "用途", "地址 / DoH", "协议", "24h 健康", "操作"], rows, empty("暂无 DNS 服务器", "", { icon: "server", ...(isAdmin() ? { action: "add-resolver", button: "添加 DNS 服务器" } : {}) }), "actions-end"), { tools: `<span class="subtle">${esc(meta)}</span>` });
  }

  function renderSettings() {
    const s = state.smtp?.settings || {}, templates = state.smtp?.templates || {};
    const templateOptions = Object.entries(templates).map(([key, item]) => [key, item.name]);
    const securityOptions = [["starttls", "STARTTLS"], ["ssl", "SSL / TLS"], ["none", "不加密（仅限内网）"]];
    const sevOptions = (state.smtp?.severity_order || ["low", "fault", "medium", "high"]).map(level => [level, level === "high" ? "仅高危" : `${severityNames[level]}及以上`]);
    const passwordConfigured = Boolean(state.smtp?.password_configured);
    const passwordHelp = passwordConfigured
      ? "SMTP 密码已通过环境变量配置。"
      : "未配置 SMTP 密码。需要认证时请设置环境变量 DNSWATCH_SMTP_PASSWORD 并重启 Web 与 Worker。";

    const smtpForm = `
      <form data-form="smtp" aria-labelledby="smtp-title">
        <div class="panel-heading smtp-heading">
          <div class="panel-title">
            <h2 id="smtp-title">邮件告警</h2>
            ${infoHelp("邮件告警", "告警新建或等级升级时发送邮件，恢复事件不发送。")}
          </div>
          <label class="smtp-toggle">
            <span>自动发送</span>
            <input id="smtp-enabled" type="checkbox" role="switch" name="enabled"${s.enabled ? " checked" : ""}>
            <span class="smtp-toggle-track" aria-hidden="true"></span>
          </label>
        </div>
        <div class="smtp-columns">
          <fieldset class="smtp-group">
            <legend>SMTP 连接</legend>
            <div class="smtp-connection">
              ${field("host", "SMTP 主机", s.host, { maxlength: 255, hint: "主机名或 IP，不含协议和路径。" })}
              ${field("port", "端口", s.port || 25, { type: "number", min: 1, max: 65535 })}
            </div>
            ${selectField("security", "加密方式", securityOptions, s.security || "starttls")}
            <div class="smtp-credentials">
              ${field("username", "SMTP 用户名", s.username, { placeholder: "免认证留空", maxlength: 255, hint: passwordHelp })}
              ${passwordConfigured ? "" : '<p class="smtp-password-warning">已填写用户名，但尚未配置 DNSWATCH_SMTP_PASSWORD。</p>'}
            </div>
          </fieldset>
          <fieldset class="smtp-group">
            <legend>发送规则</legend>
            ${field("sender", "发件人", s.sender, { maxlength: 320 })}
            ${field("recipients", "收件人", (s.recipients || []).join("\n"), { textarea: true, requirement: "一行一个邮箱，最多 20 个。", maxlength: 4000 })}
            <div class="form-grid">
              ${selectField("min_severity", "最低等级", sevOptions, s.min_severity || "low")}
              ${selectField("template", "邮件模板", templateOptions, s.template || "card")}
            </div>
            <button type="button" class="text-button smtp-preview" data-action="preview-email">预览模板</button>
          </fieldset>
        </div>
        <div class="form-error smtp-error" role="alert" hidden></div>
        <div class="smtp-footer">
          <span id="smtp-edit-state" class="smtp-edit-state" role="status"></span>
          <div class="smtp-actions">
            <button type="button" class="button button-secondary" data-action="test-email">发送测试邮件</button>
            ${infoHelp("发送测试邮件", "使用已保存的 SMTP 配置发送给已保存的收件人。")}
            <button id="smtp-save" type="submit" class="button button-primary">保存设置</button>
          </div>
        </div>
      </form>`;

    const range = state.ranges.find(item => item.source === "microsoft365") || {};
    const rangePanel = panel("官方地址段", `<div class="settings-card-body">
      <div class="policy-summary">
        <div class="policy-row"><span>数据源</span><strong>Microsoft 365</strong></div>
        <div class="policy-row"><span>CIDR 数量</span><strong class="mono">${range.count ? `${num(range.count)} 条` : "未同步"}</strong></div>
        <div class="policy-row"><span>最近同步</span><strong class="mono">${esc(range.fetched_at ? date(range.fetched_at, true) : "—")}</strong></div>
        <div class="policy-row"><span>状态</span><strong>${range.stale ? badge("medium", "已过期") : badge("normal", "有效")}</strong></div>
      </div>
    </div>`, { tools: '<button type="button" class="button button-secondary button-small" data-action="refresh-ranges">立即同步</button>' });

    const policy = state.dashboard?.alert_policy || { confirmations: 2, high_recovery_references: 2 };
    const rulesPanel = panel("检测规则", `<div class="settings-card-body">
      <div class="policy-summary">
        <div class="policy-row"><span>低 / 中危与故障</span><strong>连续 ${num(policy.confirmations)} 次异常触发</strong></div>
        <div class="policy-row"><span>高危疑似污染</span><strong>单次立即触发</strong></div>
        <div class="policy-row"><span>自动恢复条件</span><strong>连续 ${num(policy.confirmations)} 次正常（高危需 ${num(policy.high_recovery_references)} 个参照）</strong></div>
        <div class="policy-row"><span>邮件通知触发</span><strong>新建或升级时入队</strong></div>
      </div>
    </div>`, { tools: '<button type="button" class="button button-secondary button-small" data-action="detection-help">完整判定逻辑</button>' });

    const notifications = state.notifications || [];
    const notificationRows = notifications.map(item => `<tr>
      <td><span class="mono">${esc(date(item.created_at))}</span></td>
      <td>${esc(item.domain || "—")}</td>
      <td>${esc(item.event === "escalated" ? "等级升级" : "新建告警")}</td>
      <td>${badge(item.severity)}</td>
      <td>${badge(item.status === "sent" ? "normal" : item.status === "failed" ? "fail" : "unknown", notificationName(item.status))}</td>
      <td>${num(item.attempts || 0)} 次${item.last_error ? `<div class="cell-sub">${esc(item.last_error)}</div>` : ""}</td>
    </tr>`).join("");
    const queueState = state.smtp?.settings && !s.enabled ? '<span class="smtp-queue-state">自动发送已关闭</span>' : "";
    const notificationPanel = panel("通知队列", table(["时间", "域名", "事件", "等级", "状态", "尝试"], notificationRows, empty("暂无通知记录", "", { icon: "bell", compact: true })), { tools: queueState });
    return `${workerWarning()}<div class="settings-grid">${panel("", smtpForm)}<div class="settings-secondary">${rangePanel}${rulesPanel}</div>${notificationPanel}</div>`;
  }

  function renderUsers() {
    const items = state.users.filter(u => !state.filters.search || u.username.toLowerCase().includes(state.filters.search.toLowerCase()));
    const self = String(state.user?.id || "");
    const rows = items.map(u => `<tr class="${u.enabled ? "" : "row-disabled"}">
      <td><div class="cell-main">${esc(u.username)}${String(u.id) === self ? ' <span class="baseline-source">当前</span>' : ""}</div></td>
      <td>${badge(u.role === "admin" ? "normal" : "low", u.role === "admin" ? "管理员" : "只读")}</td>
      <td>${u.enabled ? badge("normal", "启用") : badge("unknown", "停用")}</td>
      <td><span class="mono">${esc(date(u.created_at))}</span></td>
      <td><span class="mono">${esc(u.last_login_at ? date(u.last_login_at, true) : "从未")}</span></td>
      <td><div class="table-actions">${String(u.id) === self
        ? '<button class="text-button" data-action="auth">修改密码</button>'
        : `<button class="text-button" data-action="edit-user" data-id="${safeId(u.id)}">编辑</button><button class="text-button" data-action="reset-password" data-id="${safeId(u.id)}">重置密码</button><button class="text-button" data-action="toggle-user" data-id="${safeId(u.id)}">${u.enabled ? "停用" : "启用"}</button><button class="text-button danger" data-action="delete-user" data-id="${safeId(u.id)}">删除</button>`}</div></td>
    </tr>`).join("");
    return panel("用户账号", table(["用户名", "角色", "状态", "创建时间", "最近登录", "操作"], rows, empty("暂无用户", "", { icon: "key", action: "add-user", button: "添加用户" }), "actions-end"), {
      help: "系统至少保留一个启用的管理员。停用、修改角色或重置密码会立即失效该账号的全部会话。",
      tools: `<div class="panel-tools">${inlineSearch("搜索用户名")}<button class="button button-primary button-small" data-action="add-user">${icon("plus")}添加用户</button></div>`,
    });
  }

  function userForm(id) {
    const user = state.users.find(item => String(item.id) === String(id));
    const editing = !!user;
    const username = editing
      ? `<p class="cell-main">${esc(user.username)}</p>`
      : field("username", "用户名", "", { required: true, maxlength: 64, requirement: "3–64 位字母、数字或 . _ @ -。" });
    const password = editing ? "" : field("password", "初始密码", "", { type: "password", required: true, min: 10, maxlength: 256, requirement: "至少 10 个字符。" });
    const roles = [["viewer", "只读用户"], ["admin", "管理员"]];
    showModal(editing ? "编辑用户" : "添加用户", `<form data-form="user" data-id="${safeId(user?.id)}">
      <div class="modal-body">
        ${username}
        ${selectField("role", "角色", roles, user?.role || "viewer")}
        ${password}
        <label class="checkbox-field"><input type="checkbox" name="enabled"${user?.enabled !== false ? " checked" : ""}><span>启用账号</span></label>
        <div class="form-error" role="alert" hidden></div>
      </div>${formActions(editing ? "保存" : "创建")}
    </form>`);
  }

  function resetPasswordForm(id) {
    const user = state.users.find(item => String(item.id) === String(id));
    if (!user) return;
    showModal(`重置密码 · ${user.username}`, `<form data-form="reset-password" data-id="${safeId(id)}">
      <div class="modal-body">
        <p class="danger-note">重置后，该账号的所有登录会话会立即退出。</p>
        <div style="margin-top:14px">${field("password", "新密码", "", { type: "password", required: true, min: 10, maxlength: 256, requirement: "至少 10 个字符。" })}</div>
        <div class="form-error" role="alert" hidden></div>
      </div>${formActions("确认重置")}
    </form>`);
  }

  function rememberControl() {
    const el = document.activeElement;
    if (!el || !$("#view").contains(el)) return null;
    const keys = ["data-action", "data-id", "data-ip", "data-ids", "data-view", "data-tab", "data-observation-id", "data-candidate-key", "popovertarget", "name", "aria-label"];
    const attrs = keys.filter(key => el.hasAttribute(key));
    if (!el.id && !attrs.length) return null;
    const selector = el.id ? `#${CSS.escape(el.id)}` : el.localName + attrs.map(key => `[${key}="${CSS.escape(el.getAttribute(key))}"]`).join("");
    const rect = el.getBoundingClientRect();
    const tbl = el.closest(".table-wrap");
    return {
      selector, top: rect.top, visible: rect.bottom > 0 && rect.top < innerHeight,
      row: el.closest("tr")?.sectionRowIndex, tableLeft: tbl?.scrollLeft,
      checkbox: el.hasAttribute("data-observation-id"),
      start: el.tagName === "INPUT" ? el.selectionStart : null,
      end: el.tagName === "INPUT" ? el.selectionEnd : null,
    };
  }

  function restoreControl(saved) {
    if (!saved) return;
    const view = $("#view");
    let el = $(saved.selector, view);
    if ((!el || el.disabled) && state.view === "observations") {
      const selector = saved.checkbox ? "input[data-observation-id]:enabled" : '[data-action="evidence"]';
      const rows = $$(selector, view);
      el = rows[Math.min(saved.row ?? 0, rows.length - 1)] || $("#target-filter");
    }
    if (!el || el.disabled) return;
    const tbl = el.closest(".table-wrap");
    if (tbl && saved.tableLeft != null) tbl.scrollLeft = saved.tableLeft;
    el.focus({ preventScroll: true });
    if (saved.start != null) el.setSelectionRange(saved.start, saved.end);
    if (saved.visible) window.scrollBy(0, el.getBoundingClientRect().top - saved.top);
  }

  function render() {
    const heading = $("#page-title");
    if (heading.textContent !== names[state.view]) heading.textContent = names[state.view];
    const hourlyDetails = $(".signal-details[open]");
    const hourlySummaryFocused = hourlyDetails?.contains(document.activeElement);
    $$(".nav-item").forEach(el => {
      el.classList.toggle("active", el.dataset.view === state.view);
      el.setAttribute("aria-current", el.dataset.view === state.view ? "page" : "false");
    });
    $("#nav-settings").hidden = !isAdmin();
    $("#nav-users").hidden = !isAdmin();
    const primary = primaryAction();
    $("#primary-button").hidden = (!isAdmin() && primary.action !== "review-high") || !["overview", "targets", "resolvers"].includes(state.view);
    $("#primary-label").textContent = primary.label;
    $("#primary-icon").innerHTML = icon(primary.action === "help" ? "help" : ["view-targets", "review-high"].includes(primary.action) ? "arrow" : "plus");
    $("#view").innerHTML = ({
      overview: renderOverview, targets: renderTargets, observations: renderObservations,
      alerts: renderAlerts, baselines: renderBaselines, resolvers: renderResolvers,
      settings: renderSettings, users: renderUsers,
    })[state.view]();
    $("#view").setAttribute("aria-busy", "false");
    if (state.view === "observations" && isAdmin()) syncObservationSelection();
    if (hourlyDetails && state.view === "overview") {
      const details = $(".signal-details");
      details.open = true;
      if (hourlySummaryFocused) $("summary", details)?.focus({ preventScroll: true });
    }
    $("#target-count").textContent = num(state.targets.length);
    const open = Number(state.dashboard?.summary?.open_alerts) || 0;
    $("#alert-count").textContent = num(open);
    $("#alert-count").hidden = !open;
    const online = !!state.dashboard?.worker?.online;
    updateConnection(online ? "采集在线" : "采集离线", online);
    const backBtn = $("#back-button");
    if (backBtn) backBtn.hidden = !state.history.length && state.view === "overview";
  }

  function updateConnection(label, online) {
    const status = $("#connection-status");
    if (status.dataset.label === label) return;
    status.dataset.label = label;
    status.innerHTML = `<i class="status-dot ${online ? "online" : "offline"}"></i><span>${esc(label)}</span>`;
  }

  async function refresh(quiet = false) {
    if (state.view === "settings" && state.smtpDirty) {
      if (!quiet) toast("请先保存邮件设置，刷新已暂停。");
      return;
    }
    if (state.busy) { state.needsRefresh = true; return; }
    state.busy = true;
    $("#refresh-button").classList.add("spinning");
    $("#refresh-button").disabled = true;
    try {
      const current = state.view;
      const params = new URLSearchParams();
      if (current === "observations") {
        params.set("limit", "100");
        if (state.filters.target_id) params.set("target_id", state.filters.target_id);
      }
      if (current === "alerts" && state.filters.alert_status) params.set("status", state.filters.alert_status);
      if (["observations", "alerts"].includes(current) && state.filters.severity) params.set("severity", state.filters.severity);
      const extra = current === "observations" ? `/api/observations?${params}` : current === "alerts" ? `/api/alerts?${params}` : null;
      const extraRequest = extra ? api(extra)
        : current === "baselines" ? Promise.all([api("/api/baselines"), api("/api/ranges"), api("/api/baselines/candidates")])
        : current === "settings" ? Promise.all([api("/api/notifications/settings"), api("/api/ranges"), api("/api/notifications?limit=30")])
        : current === "users" ? api("/api/users")
        : Promise.resolve(null);
      const [dashboard, targets, resolvers, more] = await Promise.all([api("/api/dashboard"), api("/api/targets"), api("/api/resolvers"), extraRequest]);
      state.dashboard = dashboard;
      state.targets = targets?.items || [];
      state.resolvers = resolvers?.items || [];
      if (current === "observations") state.observations = more?.items || [];
      if (current === "alerts") state.alerts = more?.items || [];
      if (current === "baselines") { state.baselines = more?.[0]?.items || []; state.ranges = more?.[1]?.sources || []; state.candidates = more?.[2]?.items || []; }
      if (current === "settings") { if (!state.smtpDirty) state.smtp = more?.[0] || null; state.ranges = more?.[1]?.sources || []; state.notifications = more?.[2]?.items || []; }
      if (current === "users") state.users = more?.items || [];
      state.loaded = true;
      notice();
      if (current === state.view && !(current === "settings" && state.smtpDirty)) {
        const focused = rememberControl();
        render();
        restoreControl(focused);
      }
      $("#updated-at").textContent = new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
    } catch (error) {
      notice(error.message || "暂时无法读取数据，请检查服务是否在线。");
      updateConnection("连接异常", false);
      if (!state.loaded) { render(); $("#view").setAttribute("aria-busy", "false"); }
      if (!quiet && state.loaded) toast(error.message, true);
    } finally {
      state.busy = false;
      $("#refresh-button").classList.remove("spinning");
      $("#refresh-button").disabled = false;
      if (state.needsRefresh) { state.needsRefresh = false; queueMicrotask(() => refresh(true)); }
    }
  }

  function navigate(view, filters = {}, options = {}) {
    if (!names[view]) view = "overview";
    if (!isAdmin() && (view === "settings" || view === "users")) view = "overview";
    const changed = state.view !== view;
    if (changed && state.smtpDirty) {
      if (!confirm("邮件设置尚未保存，离开会放弃这些更改。")) {
        history.replaceState(null, "", `#${state.view}`);
        return;
      }
      state.smtpDirty = false;
    }
    if (changed && !options.fromBack) {
      state.history.push({ view: state.view, filters: { ...state.filters } });
      if (state.history.length > 30) state.history.shift();
    }
    state.view = view;
    state.filters.search = "";
    if (changed) { state.filters.severity = ""; state.filters.signal = ""; state.selectedObservations.clear(); }
    Object.assign(state.filters, filters);
    if (location.hash !== `#${view}`) {
      if (!options.fromBack && typeof history.pushState === "function") history.pushState(null, "", `#${view}`);
      else history.replaceState(null, "", `#${view}`);
    }
    const fromMobileNavigation = $("#sidebar").classList.contains("open");
    setMobileNavigation(false);
    if (fromMobileNavigation) $("#main").focus();
    if (state.loaded) render();
    refresh(true);
  }

  function goBack() {
    if (state.history.length) {
      const prev = state.history.pop();
      navigate(prev.view, prev.filters, { fromBack: true });
    } else if (state.view !== "overview") {
      navigate("overview", {}, { fromBack: true });
    }
  }

  function showModal(title, content) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = content;
    const modal = $("#modal");
    if (!modal.open) modal.showModal();
    fillIcons(modal);
  }

  const field = (name, label, value = "", options = {}) => {
    const id = `field-${name}`, note = `${id}-requirement`;
    const common = `id="${esc(id)}" name="${esc(name)}" ${options.required ? "required" : ""} ${options.requirement ? `aria-describedby="${esc(note)}"` : ""} placeholder="${esc(options.placeholder || "")}" maxlength="${options.maxlength || 4000}"`;
    const control = options.textarea
      ? `<textarea ${common}>${esc(value)}</textarea>`
      : `<input ${common} type="${options.type || "text"}" value="${esc(value)}" ${options.readonly ? "readonly" : ""} ${options.min !== undefined ? (options.type === "password" ? `minlength="${options.min}"` : `min="${options.min}"`) : ""} ${options.max !== undefined ? `max="${options.max}"` : ""} ${options.step !== undefined ? `step="${options.step}"` : ""} autocomplete="${options.type === "password" ? (name === "current_password" ? "current-password" : "new-password") : "off"}">`;
    return `<div class="form-field"><div class="field-heading"><label for="${esc(id)}">${esc(label)}${options.required ? '<span class="required">*</span>' : ""}</label>${options.hint ? infoHelp(label, options.hint) : ""}</div>${control}${options.requirement ? `<small id="${esc(note)}">${esc(options.requirement)}</small>` : ""}</div>`;
  };

  const selectField = (name, label, options, value, hint = "") =>
    `<div class="form-field"><div class="field-heading"><label for="field-${esc(name)}">${esc(label)}</label>${hint ? infoHelp(label, hint) : ""}</div><select id="field-${esc(name)}" name="${esc(name)}">${options.map(([key, text]) => `<option value="${esc(key)}"${String(value) === String(key) ? " selected" : ""}>${esc(text)}</option>`).join("")}</select></div>`;

  const formActions = (label = "保存") =>
    `<div class="form-actions"><button type="button" class="button button-secondary" data-action="close-modal">取消</button><button type="submit" class="button button-primary">${esc(label)}</button></div>`;

  function targetForm(id) {
    const t = state.targets.find(target => String(target.id) === String(id)) || {};
    showModal(t.id ? "编辑监控目标" : "添加监控目标", `
      <form class="target-form" data-form="target" data-id="${safeId(t.id)}">
        <div class="modal-body target-form-fields">
          ${field("domain", "监控域名", t.domain, { required: true, placeholder: "www.example.com", requirement: "不含协议、端口或路径。", maxlength: 253 })}
          <div class="form-grid">
            ${field("interval_seconds", "采样间隔（秒）", t.interval_seconds || 300, { required: true, type: "number", min: 30, max: 86400 })}
            ${field("https_path", "HTTPS 路径", t.https_path || "/", { required: true, placeholder: "/", maxlength: 2048 })}
          </div>
          <label class="checkbox-field">
            <input type="checkbox" name="enabled"${t.enabled !== false ? " checked" : ""}>
            <span>启用监控</span>
          </label>
          <details class="form-group">
            <summary>网页特征（可选）</summary>
            <div class="form-group-body">
              ${selectField("page_strategy","内容检测策略",pageStrategies,t.page_checks?.strategy || "auto","没有身份特征时，默认不按正文或布局变化判定异常。危险跳转仍会检查。")}
              ${field("expected_title", "预期标题", t.expected_title, { maxlength: 500 })}
              ${field("expected_text", "预期正文", t.expected_text, { textarea: true, maxlength: 2000 })}
              <div class="form-grid">${pageFields.map(([key,label,max,hint])=>field("page_"+key,label,t.page_checks?.[key] || "",{maxlength:max,hint})).join("")}
              ${selectField("page_form_method","表单提交方式",[["post","POST"],["get","GET"]],t.page_checks?.form_method || "post")}</div>
              ${field("allowed_redirect_hosts", "允许跳转域名", (t.allowed_redirect_hosts || []).join("\n"), {
                textarea: true, requirement: "一行一个，最多 20 个。", hint: "允许的跨域跳转仅记录结果，不跟随抓取。", maxlength: 6000,
              })}
            </div>
          </details>
          <details class="form-group">
            <summary>高级检测设置</summary>
            <div class="form-group-body">
              <div class="form-grid">
                ${selectField("ip_families", "地址族", [["auto", "自动（A / AAAA）"], ["ipv4", "仅 IPv4"], ["ipv6", "仅 IPv6"]], t.ip_families || "auto", "缺少对应出口时仅做 DNS 比对。")}
                ${selectField("official_ranges", "官方地址段", [["", "不使用"], ["microsoft365", "Microsoft 365"]], t.official_ranges || "", "解析 IP 不在官方段内将升级为疑似污染。")}
              </div>
              <div class="form-grid">
                ${selectField("content_mode", "响应类型", [["auto", "自动识别"], ["html", "仅 HTML"], ["text", "仅纯文本"], ["redirect", "仅跳转"]], t.content_mode || "auto")}
                ${field("request_timeout", "页面超时（秒）", t.request_timeout || 10, { type: "number", min: 3, max: 30 })}
              </div>
              <div class="form-grid">
                ${field("text_similarity", "正文相似度阈值", t.text_similarity ?? 0.85, { type: "number", min: 0.5, max: 1, step: "0.01" })}
                ${field("structure_similarity", "结构相似度阈值", t.structure_similarity ?? 0.90, { type: "number", min: 0.5, max: 1, step: "0.01" })}
              </div>
              <div class="field-heading">
                <label class="checkbox-field">
                  <input type="checkbox" name="strict_assets"${t.strict_assets !== false ? " checked" : ""}>
                  <span>严格校验外部资源</span>
                </label>
                ${infoHelp("严格校验外部资源", "新增外部脚本或表单域名会升级风险。")}
              </div>
              <label class="checkbox-field">
                <input type="checkbox" name="allow_private"${t.allow_private ? " checked" : ""}>
                <span>允许探测内网地址<small>仅监控内网站点时启用；环回与链路本地地址始终禁止。</small></span>
              </label>
            </div>
          </details>
        </div>
        <div class="target-form-footer">
          <div class="form-error" role="alert" hidden></div>
          ${formActions(t.id ? "保存更改" : "添加目标")}
        </div>
      </form>`);
  }

  function strategyDetails(id) {
    const t = state.targets.find(item => String(item.id) === String(id));
    if (!t) return;
    const mode = { auto: "自动识别", html: "仅 HTML", text: "仅纯文本", redirect: "仅跳转" }[t.content_mode] || "自动识别";
    showModal(`检测策略 · ${t.domain}`, `<div class="modal-body">${kv([
      ["检测路径", t.https_path || "/"], ["采样间隔", t.interval_seconds ? `${t.interval_seconds} 秒` : "—"],
      ["请求超时", t.request_timeout ? `${t.request_timeout} 秒` : "—"],
      ["地址族", t.ip_families === "ipv4" ? "仅 IPv4" : t.ip_families === "ipv6" ? "仅 IPv6" : "A + AAAA"],
      ["内容模式", mode], ["严格资源", t.strict_assets !== false ? "是" : "否"],
      ["正文相似度阈值", t.text_similarity ?? 0.85], ["结构相似度阈值", t.structure_similarity ?? 0.90],
      ...pageRuleDetails(t.page_checks), ["预期标题", t.expected_title || "未配置"], ["预期正文", t.expected_text || "未配置"],
      ["允许跳转", (t.allowed_redirect_hosts || []).join("、") || "未配置"],
      ["官方地址段", t.official_ranges === "microsoft365" ? "Microsoft 365" : "未启用"],
      ["允许内网地址", t.allow_private ? "是" : "否"], ["状态", t.enabled ? "监控中" : "已暂停"],
    ])}<div class="form-actions"><button type="button" class="button button-primary" data-action="edit-target" data-id="${safeId(t.id)}">编辑</button><button type="button" class="button button-secondary" data-action="close-modal">关闭</button></div></div>`);
  }

  function resolverForm(id) {
    const r = state.resolvers.find(item => String(item.id) === String(id)) || {};
    showModal(r.id ? "编辑 DNS 服务器" : "添加 DNS 服务器", `<form data-form="resolver" data-id="${safeId(r.id)}">
      <div class="modal-body">
        ${field("name", "名称", r.name, { required: true, placeholder: "例如：总部递归 DNS", maxlength: 80 })}
        <div class="form-grid">
          <div class="form-field"><label for="field-role">用途<span class="required">*</span></label>
            <select id="field-role" name="role">
              <option value="monitored"${r.role !== "reference" ? " selected" : ""}>企业 DNS（被监控）</option>
              <option value="reference"${r.role === "reference" ? " selected" : ""}>独立参照</option>
            </select>
          </div>
          <div class="form-field"><label for="field-transport">协议</label>
            <select id="field-transport" name="transport">
              <option value="udp"${!r.transport || r.transport === "udp" ? " selected" : ""}>UDP</option>
              <option value="tcp"${r.transport === "tcp" ? " selected" : ""}>TCP</option>
              <option value="doh"${r.transport === "doh" ? " selected" : ""}>DoH (HTTPS)</option>
            </select>
          </div>
        </div>
        <div class="form-divider"></div>
        <div class="form-grid">
          ${field("address", "服务器 IP", r.address, { required: true, placeholder: "IPv4 或 IPv6", hint: "DoH 直连此引导 IP，不依赖系统 DNS。" })}
          ${field("port", "端口", r.port || 53, { required: true, type: "number", min: 1, max: 65535 })}
        </div>
        <div id="doh-fields">${field("doh_url", "DoH 地址", r.doh_url, { type: "url", placeholder: "https://dns.example.com/dns-query", requirement: "仅支持 HTTPS 443 端口。", hint: "按 URL 域名校验证书，连接直连上方引导 IP。", maxlength: 2048 })}</div>
        <label class="checkbox-field"><input type="checkbox" name="enabled"${r.enabled !== false ? " checked" : ""}><span>启用</span></label>
        <div class="form-error" role="alert" hidden></div>
      </div>${formActions(r.id ? "保存更改" : "添加服务器")}
    </form>`);
    const form = $('form[data-form="resolver"]');
    const sync = () => {
      const reference = form.elements.role.value === "reference";
      if (reference) form.elements.transport.value = "doh";
      form.elements.transport.disabled = reference;
      const doh = form.elements.transport.value === "doh";
      $("#doh-fields").hidden = !doh;
      form.elements.doh_url.required = doh;
      form.elements.port.disabled = doh;
    };
    form.elements.role.addEventListener("change", sync);
    form.elements.transport.addEventListener("change", sync);
    sync();
  }

  async function logout() {
    try { await api("/api/auth/logout", { method: "POST" }); } catch { /* ignore */ }
    location.replace("/login");
  }

  async function testEmail(button) {
    button.disabled = true;
    try {
      const result = await api("/api/notifications/test?severity=high", { method: "POST" });
      toast(`测试邮件已发送至 ${(result.recipients || []).join("、")}。`);
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  function previewEmail() {
    const form = document.querySelector('form[data-form="smtp"]');
    const template = form?.elements.template?.value || "card";
    window.open(`/api/notifications/preview?template=${encodeURIComponent(template)}&severity=high`, "_blank", "noopener");
  }

  function detectionHelp() {
    const policy = state.dashboard?.alert_policy;
    const recovery = policy
      ? `连续 ${policy.confirmations} 次完整正常后恢复；高危还需 ${policy.high_recovery_references} 个可用参照。`
      : "连续完整正常后恢复。";
    const confirmation = policy
      ? `低危、中危与故障需连续 ${policy.confirmations} 次同类异常；高危立即触发。`
      : "高危立即触发，其余等级需连续异常确认。";
    showModal("检测规则", `<div class="help-content">
      <h3>检测</h3><p>DNS 比对、TLS 身份与网页特征共同判定风险；连接或超时归为可用性故障。</p>
      <h3>告警</h3><p>${confirmation}${recovery}</p>
      <h3>通知</h3><p>告警新建或升级时按已保存的邮件规则入队发送。</p>
    </div><div class="form-actions"><button class="button button-primary" data-action="close-modal">关闭</button></div>`);
  }

  async function refreshRanges(button) {
    button.disabled = true;
    try {
      const result = await api("/api/ranges/refresh", { method: "POST" });
      toast(`已同步 ${result.count} 个官方 CIDR。`);
      await refresh(true);
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  function passwordForm() {
    showModal("修改密码", `<form data-form="password">
      <div class="modal-body">
        <p class="danger-note">修改后，其他设备上的登录会话会立即退出。</p>
        <div style="margin-top:14px">
          ${field("current_password", "当前密码", "", { type: "password", required: true, maxlength: 256 })}
          ${field("new_password", "新密码", "", { type: "password", required: true, min: 10, maxlength: 256, requirement: "至少 10 个字符。" })}
          ${field("confirm_password", "确认新密码", "", { type: "password", required: true, maxlength: 256 })}
        </div>
        <div class="form-error" role="alert" hidden></div>
      </div>${formActions("更新密码")}
    </form>`);
  }

  function showHelp() {
    showModal("使用帮助", `<div class="help-content">
      <h3>快速开始</h3>
      <ol>
        <li>在「DNS 服务器」添加待监控的企业 DNS 及两家独立 DoH 参照。</li>
        <li>在「监控目标」添加业务域名与稳定的页面特征。</li>
        <li>确认后台采集服务已启动：</li>
      </ol>
      <pre>python -m dnswatch worker</pre>
      <h3>基线策略</h3>
      <p>历史解析不会自动成为白名单；仅人工确认或两家独立参照共识且 TLS/内容通过的 IP 才可进入可信基线。</p>
    </div><div class="form-actions"><button class="button button-primary" data-action="close-modal">知道了</button></div>`);
  }

  let evidenceReturn = null;
  $("#evidence").addEventListener("close", () => {
    const origin = evidenceReturn;
    evidenceReturn = null;
    if (!origin || origin.view !== state.view || $("#evidence").open) return;
    alertDetail(origin.alert.id, origin.alert);
    $("#modal").scrollTop = origin.scroll;
    const trigger = $(`#modal [data-action="evidence"][data-id="${origin.observationId}"]`);
    (trigger || $('#modal [data-action="close-modal"]')).focus({ preventScroll: true });
  });

  function openEvidenceFrom(button) {
    const parent = button.closest("[data-alert-detail]");
    if (parent) {
      const items = state.view === "overview" ? state.dashboard.alerts : state.alerts;
      const alert = items.find(item => String(item.id) === parent.dataset.alertDetail);
      if (alert) evidenceReturn = { view: state.view, alert, observationId: button.dataset.id, scroll: $("#modal").scrollTop };
    }
    if ($("#modal").open) $("#modal").close();
    openEvidence(button.dataset.id);
  }

  let evidenceRequest = 0;
  async function openEvidence(id) {
    if (id === undefined || id === null || id === "") return toast("暂无关联观测记录。", true);
    $("#evidence-title").textContent = "解析证据";
    $("#evidence-body").innerHTML = '<div class="initial-loading"><span class="spinner"></span>读取中…</div>';
    const drawer = $("#evidence");
    if (!drawer.open) drawer.showModal();
    const request = ++evidenceRequest;
    try {
      const data = await api(`/api/observations/${encodeURIComponent(id)}`);
      if (request !== evidenceRequest || !drawer.open) return;
      state.evidence = data;
      renderEvidence(data);
    } catch (error) {
      if (request === evidenceRequest && drawer.open) $("#evidence-body").innerHTML = empty("无法读取证据", error.message, { icon: "alert" });
    }
  }

  function kv(items) {
    const display = (v) => Array.isArray(v) ? v.map(display).join("、") : typeof v === "object" ? JSON.stringify(v) : String(v);
    return `<dl class="evidence-kv">${items.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(display(v))}</dd>`).join("")}</dl>`;
  }

  function renderEvidence(o) {
    const dns = o.dns || {}, result = o.result || {}, endpoints = o.endpoints || [], references = o.references || [];
    const ips = o.ips || dns.ips || [], reasons = o.reasons || result.reasons || [];
    $("#evidence-title").textContent = o.domain || "解析证据";

    const summary = `<div class="evidence-summary">
      <div class="evidence-meta">
        <span class="evidence-severity">${badge(o.severity || result.severity)}</span>
        <span>${esc(o.resolver_name || dns.resolver_name || "—")}</span>
        <span class="mono">${esc(date(o.checked_at, true))}</span>
        <span>${esc(categoryNames[o.category || result.category] || "观测")}</span>
      </div>
      <div class="evidence-signals">${[["DNS", result.signals?.dns], ["TLS", result.signals?.tls], ["网页特征", result.signals?.content]].map(([label, signal]) => `<span>${esc(label)} ${badge(signalStatus(signal), statusNames[signalStatus(signal)] || "未完成")}</span>`).join("")}</div>
      ${reasons.length ? `<ul class="evidence-reasons">${reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
    </div>`;

    const cfg = result.config_snapshot?.target || {}, per = result.per_ip || {}, candidates = result.candidate_ips || [], official = result.signals?.dns?.official_ranges || {};
    const explainSection = `<details class="evidence-section evidence-fold"><summary>判定参数</summary><div class="evidence-content">${kv([
      ["内容模式", ({ auto: "自动识别", html: "仅 HTML", text: "纯文本", redirect: "仅跳转" })[cfg.content_mode] || "自动识别"],
      ["地址族", cfg.ip_families === "ipv4" ? "仅 IPv4" : cfg.ip_families === "ipv6" ? "仅 IPv6" : "A + AAAA"],
      ["严格资源", cfg.strict_assets === false ? "否" : "是"],
      ["正文阈值", cfg.text_similarity ?? 0.85], ["结构阈值", cfg.structure_similarity ?? 0.90],
      ...pageRuleDetails(cfg.page_checks), ["预期标题", cfg.expected_title || "未配置"], ["预期正文", cfg.expected_text || "未配置"],
      ["允许跳转", (cfg.allowed_redirect_hosts || []).join("、") || "未配置"],
      ["官方地址段", official.source ? `${official.source} · ${official.status}` : "未启用"],
      ["基线候选", result.baseline_eligible ? "满足" : "不满足"], ["候选 IP", candidates.join("、") || "无"],
    ])}${infoHelp("基线候选", "需至少两个独立参照支持、TLS 通过、成功获取页面且无内容异常。")}</div></details>`;

    const records = dns.records || [];
    const dnsTable = records.length ? table(["类型", "名称", "返回值", "TTL"], records.map(r => `<tr><td class="mono">${esc(r.type)}</td><td class="mono">${esc(r.name)}</td><td class="mono">${esc(r.value)}</td><td class="mono">${esc(r.ttl)}</td></tr>`).join("")) : "";
    const dnsSection = `<details class="evidence-section evidence-fold"><summary>DNS 查询证据</summary><div class="evidence-content">${kv([
      ["状态", statusNames[dns.status] || dns.status], ["协议", dns.transport?.toUpperCase()],
      ["耗时", dns.latency_ms !== undefined ? `${Number(dns.latency_ms).toFixed(1)} ms` : null],
      ["官方地址段", official.status === "pass" ? "通过" : official.status === "fail" ? "越界" : official.status === "unknown" ? "未同步" : null],
      ["不在官方段", official.outside_ips], ["错误", dns.error],
    ])}</div>${dnsTable}${!records.length ? '<div class="evidence-content text-muted">无地址记录。</div>' : ""}</details>`;

    const refSection = `<details class="evidence-section evidence-fold"><summary>独立参照</summary><div class="evidence-content">${references.length ? references.map(r => `<div class="endpoint-block"><div class="endpoint-heading"><span>${esc(r.resolver_name || r.name || "独立参照")}</span>${badge(r.status === "ok" ? "pass" : r.status === "nxdomain" ? "low" : "unknown", statusNames[r.status] || r.status)}</div><div class="ip-list">${ipChips(r.ips || [])}</div>${r.error ? `<p class="check-reason">${esc(r.error)}</p>` : ""}</div>`).join("") : '<p class="check-reason">未配置可用参照。</p>'}</div></details>`;

    const endpointSection = `<details class="evidence-section evidence-fold"><summary>TLS 与网页验证</summary><div class="evidence-content">${endpoints.length ? endpoints.map(e => {
      const tls = e.tls || {}, content = e.content || {}, assessed = contentDecision(result, e), ipMetrics = result.per_ip?.[e.ip] || {};
      const skipped = !!e.skipped || tls.status === "skipped" || content.status === "skipped";
      return `<div class="endpoint-block">
        <div class="endpoint-heading"><span class="mono">${esc(e.ip)}</span></div>
        <div class="check-row">TLS 身份验证 ${badge(tls.status || "unknown", statusNames[tls.status] || "未完成")}</div>
        ${tls.reason ? `<p class="check-reason">${esc(tls.reason)}</p>` : ""}
        <details class="certificate-details"><summary>证书详情</summary>${kv([["主题", tls.subject], ["签发机构", tls.issuer], ["有效期至", tls.not_after], ["SAN", tls.san], ["指纹", tls.fingerprint]])}</details>
        <div class="check-row">网页特征判定 ${badge(assessed, statusNames[assessed] || "未完成")}</div>
        ${content.fingerprint ? `<p class="check-reason">${esc(content.kind || "unknown")} · 正文相似度 ${ipMetrics.content_similarity == null ? "—" : esc(ipMetrics.content_similarity)} · 结构相似度 ${ipMetrics.structure_similarity == null ? "—" : esc(ipMetrics.structure_similarity)}${ipMetrics.asset_escalation ? " · 外部资源已升级" : ""}</p>` : ""}
        ${content.reason ? `<p class="check-reason">${esc(content.reason)}</p>` : ""}
        ${kv([
          ["验证范围", skipped ? "地址族不可达，仅 DNS 比对" : null], ["页面获取", statusNames[content.status] || content.status],
          ["响应类型", content.kind], ["标题", content.title], ["HTTP 状态", content.status_code],
          ["最终地址", content.final_url], ["跳转域名", content.redirect_hosts], ["脚本来源", content.script_hosts],
          ["表单目标", content.form_hosts], ["链接资源", content.link_hosts], ["图片资源", content.img_hosts],
          ["采集受限", content.truncated ? "响应达到大小限制" : null],
        ])}
      </div>`;
    }).join("") : '<p class="check-reason">无端点验证记录。</p>'}</div></details>`;

    const eligibleIps = ips.filter(ip => o.approval?.[ip]?.status === "eligible");
    const addresses = [...new Set([...ips, ...Object.keys(per), ...endpoints.map(e => e.ip).filter(Boolean)])];
    const approvalRows = addresses.map(ip => {
      const m = per[ip] || {}, endpoint = endpoints.find(e => e.ip === ip) || {};
      const tls = m.tls || endpoint.tls?.status || "unknown", content = contentDecision(result, { ...endpoint, ip });
      const metrics = kv([["正文相似度", m.content_similarity], ["结构相似度", m.structure_similarity], ["基线候选", candidates.includes(ip) ? "是" : "否"]]);
      const decision = o.approval?.[ip];
      let action = "";
      if (!ips.includes(ip)) action = '<span class="text-muted">非本次返回</span>';
      else if (decision?.status === "trusted") action = '<span class="signal-chip signal-pass">已可信</span>';
      else if (isAdmin() && decision?.status === "eligible") action = `<button class="button button-secondary button-small" data-action="approve-baseline" data-id="${safeId(o.id)}" data-ip="${esc(ip)}">批准为可信</button>`;
      else if (isAdmin()) action = `<span class="text-muted">暂不满足批准条件</span><small class="approve-blocker">${esc(decision?.reason || "请重新打开记录核实。")}</small>`;
      else action = '<span class="text-muted">未授信</span>';
      return `<tr>
        <td><span class="mono">${esc(ip)}</span><details class="address-metrics"><summary>明细</summary>${metrics}</details>${m.skipped || endpoint.skipped ? '<small class="cell-sub">地址族不可达</small>' : ""}</td>
        <td>${badge(tls, statusNames[tls] || "未完成")}</td>
        <td>${badge(content, statusNames[content] || "未完成")}</td>
        <td>${action}</td>
      </tr>`;
    }).join("");

    const approve = addresses.length
      ? `<section class="evidence-section ip-verdicts"><h3>IP 验证与基线</h3>${table(["IP", "TLS", "内容", "基线"], approvalRows, "", "address-verdict-table")}${isAdmin() && eligibleIps.length > 1 ? `<button class="button button-secondary button-small" data-action="review-evidence" data-id="${safeId(o.id)}">批量批准为可信地址</button>` : ""}</section>`
      : "";
    const raw = JSON.stringify(o, null, 2);
    const rawLimited = raw.length > 120000 ? `${raw.slice(0, 120000)}\n…已截断` : raw;
    $("#evidence-body").innerHTML = `${summary}${approve}${explainSection}${dnsSection}${refSection}${endpointSection}<details class="evidence-section evidence-fold"><summary>原始观测数据</summary><pre>${esc(rawLimited)}</pre></details>`;
  }

  function openHistoryPicker(button) {
    const targets = state.targets.map(t => [t.id, t.domain]);
    const resolvers = state.resolvers.filter(r => r.role === "monitored").map(r => [r.id, r.name]);
    showModal("新增可信地址", `<form data-form="history-ip">
      <div class="modal-body">
        <div class="form-grid">${selectField("target_id", "域名", targets, button.dataset.target)}${selectField("resolver_id", "DNS 服务器", resolvers, button.dataset.resolver)}</div>
        <div class="history-options" aria-live="polite"></div>
        ${field("expires_days", "有效期（天）", 90, { type: "number", required: true, min: 1, max: 365 })}
        <p class="danger-note">确认后，所选 IP 将在有效期内作为该域名在此 DNS 上的可信地址。</p>
        <div class="form-error" role="alert" hidden></div>
      </div>${formActions("确认加入")}
    </form>`);
    loadHistoryOptions($('form[data-form="history-ip"]'));
  }

  async function loadHistoryOptions(form) {
    const target = form.elements.target_id.value, resolver = form.elements.resolver_id.value;
    const list = $(".history-options", form), submit = $('button[type="submit"]', form);
    const status = document.createElement("p");
    status.className = "subtle";
    list.replaceChildren(status);
    submit.disabled = true;
    $(".form-error", form).hidden = true;
    if (!target || !resolver) { status.textContent = "请先配置监控目标与企业 DNS。"; return; }
    status.textContent = "读取历史解析…";
    try {
      const result = await api(`/api/baselines/history/${encodeURIComponent(target)}/${encodeURIComponent(resolver)}`);
      if (!status.isConnected) return;
      if (!result.items.length) { status.textContent = "近 24 小时无符合条件的历史 IP。"; return; }
      list.innerHTML = `<fieldset><legend>可选历史 IP</legend>${result.items.map(item => `<label class="history-choice"><input type="checkbox" name="history_ip" value="${esc(item.ip)}" data-observation="${safeId(item.observation_id)}"><span class="mono">${esc(item.ip)}</span><time datetime="${esc(item.checked_at)}">${esc(date(item.checked_at, true))}</time></label>`).join("")}</fieldset>`;
    } catch (error) {
      if (status.isConnected) status.textContent = error.message;
    }
  }

  function renderBaselineReview(items, result = null) {
    const eligible = items.filter(item => item.status === "eligible");
    const withinLimit = eligible.length <= 100;
    const rows = items.map(item => `<tr>
      <td>${esc(item.domain || "—")}<div class="cell-sub">${esc(item.resolver_name || "")}</div></td>
      <td class="mono">${esc(item.ip || "—")}</td>
      <td>${esc(item.status === "eligible" ? "可加入" : item.status === "approved" ? "已加入" : item.reason || "无法加入")}</td>
    </tr>`).join("");
    const fields = result
      ? `<p role="status" class="form-intro" style="margin-top:14px">已加入 ${num(result.approved)} 个地址，未加入 ${num(result.skipped)} 个。</p>`
      : eligible.length && !withinLimit ? '<p role="status" class="danger-note">每批最多确认 100 个地址，请减少选择。</p>'
      : eligible.length ? `<div style="margin-top:14px">${field("expires_days", "有效期（天）", 90, { type: "number", required: true, min: 1, max: 365, requirement: "1–365 天。" })}</div><p class="danger-note">确认后，可加入的 IP 将在有效期内进入可信基线。</p>`
      : '<p role="status" class="subtle" style="margin-top:14px">当前没有可加入的地址。</p>';
    const actions = eligible.length && withinLimit && !result
      ? formActions("确认加入")
      : '<div class="form-actions"><button type="button" class="button button-secondary" data-action="close-modal">关闭</button></div>';
    state.baselineReview = eligible.map(({ observation_id, ip }) => ({ observation_id, ip }));
    showModal(result ? "加入结果" : "核对可信地址", `<form data-form="baseline">
      <div class="modal-body">
        ${table(["域名 / DNS", "IP", "状态"], rows)}
        ${fields}
        <div class="form-error" role="alert" hidden></div>
      </div>${actions}
    </form>`);
  }

  let baselinePreviewRequest = 0;
  async function reviewBaseline(selection, button) {
    const count = (selection.addresses || selection.observation_ids).length;
    if (!count) return;
    if (count > 100) { toast("每次最多核对 100 项。", true); return; }
    const request = ++baselinePreviewRequest;
    const view = state.view;
    const drawer = button.closest("#evidence");
    const evidenceVersion = evidenceRequest;
    button.disabled = true;
    try {
      const preview = await api("/api/baselines/preview", { method: "POST", body: JSON.stringify(selection) });
      if (request === baselinePreviewRequest && view === state.view && !$("#modal").open && (!drawer || (drawer.open && evidenceRequest === evidenceVersion))) {
        renderBaselineReview(preview.items);
      }
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  async function submitForm(event) {
    const form = event.target.closest("form[data-form]");
    if (!form) return;
    event.preventDefault();
    if (!form.reportValidity()) return;
    const button = $('button[type="submit"]', form), errorBox = $(".form-error", form);
    const restoreSmtpFocus = form.dataset.form === "smtp" && document.activeElement === button;
    button.disabled = true;
    errorBox.hidden = true;
    try {
      const data = new FormData(form), kind = form.dataset.form, id = form.dataset.id;
      if (kind === "history-ip") {
        const addresses = $$('input[name="history_ip"]:checked', form).map(input => ({ ip: input.value, observation_id: Number(input.dataset.observation) }));
        if (!addresses.length || addresses.length > 100) throw new Error("每次请选择 1–100 个 IP。");
        const target = data.get("target_id"), resolver = data.get("resolver_id");
        const controls = $$("input,select", form);
        controls.forEach(c => { c.disabled = true; });
        let result;
        try {
          result = await api(`/api/baselines/history/${encodeURIComponent(target)}/${encodeURIComponent(resolver)}`, {
            method: "POST", body: JSON.stringify({ addresses, expires_days: Number(data.get("expires_days")) }),
          });
        } catch (error) {
          if (error.status === 409 && form.isConnected) await loadHistoryOptions(form);
          throw error;
        } finally {
          controls.forEach(c => { c.disabled = false; });
        }
        if (form.isConnected && $("#modal").open) $("#modal").close();
        toast(`已加入 ${num(result.approved)} 个可信地址。`);
        await refresh(true);
        return;
      }
      if (kind === "revoke-baselines") {
        const ids = form.dataset.ids.split(",").map(Number);
        const result = await api("/api/baselines/revoke", { method: "POST", body: JSON.stringify(ids) });
        $("#modal").close();
        toast(`已移出 ${num(result.removed)} 个可信地址。`);
        await refresh(true);
        return;
      }
      if (kind === "password") {
        const next = String(data.get("new_password") || ""), confirmPwd = String(data.get("confirm_password") || "");
        if (next !== confirmPwd) throw new Error("两次输入的新密码不一致。");
        await api("/api/auth/password", { method: "POST", body: JSON.stringify({ current_password: String(data.get("current_password") || ""), new_password: next }) });
        $("#modal").close();
        toast("密码已更新。");
        return;
      }
      if (kind === "smtp") {
        const recipients = String(data.get("recipients") || "").split(/[\n,，]/).map(v => v.trim()).filter(Boolean);
        const payload = {
          enabled: data.get("enabled") === "on", host: String(data.get("host") || "").trim(),
          port: Number(data.get("port")), security: String(data.get("security") || "starttls"),
          username: String(data.get("username") || "").trim(), sender: String(data.get("sender") || "").trim(),
          recipients, template: String(data.get("template") || "card"), min_severity: String(data.get("min_severity") || "low"),
        };
        await api("/api/notifications/settings", { method: "PATCH", body: JSON.stringify(payload) });
        state.smtpDirty = false;
        $("#smtp-edit-state").textContent = "";
        toast("邮件设置已保存。");
        await refresh(true);
        if (restoreSmtpFocus && state.view === "settings" && document.activeElement === document.body) $("#smtp-save").focus({ preventScroll: true });
        return;
      }
      if (kind === "reset-password") {
        await api(`/api/users/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ password: String(data.get("password") || "") }) });
        $("#modal").close();
        toast("密码已重置。");
        await refresh(true);
        return;
      }
      if (kind === "user") {
        const password = String(data.get("password") || "");
        const common = { role: String(form.elements.role.value), enabled: data.get("enabled") === "on" };
        if (password) common.password = password;
        if (id) await api(`/api/users/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(common) });
        else await api("/api/users", { method: "POST", body: JSON.stringify({ username: String(data.get("username") || "").trim(), ...common }) });
        $("#modal").close();
        toast(id ? "用户已更新。" : "用户已创建。");
        await refresh(true);
        return;
      }
      if (kind === "target") {
        const payload = {
          domain: String(data.get("domain") || "").trim(),
          interval_seconds: Number(data.get("interval_seconds")),
          https_path: String(data.get("https_path") || "/").trim(),
          page_checks: {strategy:String(data.get("page_strategy") || "auto"),form_method:String(data.get("page_form_method") || "post"),
            ...Object.fromEntries(pageFields.map(([key])=>[key,String(data.get("page_"+key) || "").trim()]))},
          expected_title: String(data.get("expected_title") || "").trim(),
          expected_text: String(data.get("expected_text") || "").trim(),
          allowed_redirect_hosts: String(data.get("allowed_redirect_hosts") || "").split(/[\n,，]/).map(v => v.trim()).filter(Boolean),
          allow_private: data.get("allow_private") === "on",
          enabled: data.get("enabled") === "on",
          content_mode: String(data.get("content_mode") || "auto"),
          strict_assets: data.get("strict_assets") === "on",
          text_similarity: Number(data.get("text_similarity")),
          structure_similarity: Number(data.get("structure_similarity")),
          request_timeout: Number(data.get("request_timeout")),
          ip_families: String(data.get("ip_families") || "auto"),
          official_ranges: String(data.get("official_ranges") || ""),
        };
        await api(`/api/targets${id ? `/${encodeURIComponent(id)}` : ""}`, { method: id ? "PATCH" : "POST", body: JSON.stringify(payload) });
        toast(id ? "监控目标已更新。" : "监控目标已添加。");
      } else if (kind === "resolver") {
        const transport = form.elements.transport.value, role = form.elements.role.value;
        const payload = {
          name: String(data.get("name") || "").trim(),
          address: String(data.get("address") || "").trim(),
          port: Number(form.elements.port.value) || 53,
          role, transport,
          doh_url: transport === "doh" ? String(data.get("doh_url") || "").trim() : "",
          enabled: data.get("enabled") === "on",
        };
        await api(`/api/resolvers${id ? `/${encodeURIComponent(id)}` : ""}`, { method: id ? "PATCH" : "POST", body: JSON.stringify(payload) });
        toast(id ? "DNS 服务器已更新。" : "DNS 服务器已添加。");
      } else if (kind === "baseline") {
        if (!state.baselineReview?.length) return;
        const result = await api("/api/baselines/batch", { method: "POST", body: JSON.stringify({ addresses: state.baselineReview, expires_days: Number(data.get("expires_days")) }) });
        state.selectedCandidates.clear();
        state.selectedObservations.clear();
        renderBaselineReview(result.items, result);
        if ($("#evidence").open && state.evidence) await openEvidence(state.evidence.id);
        await refresh(true);
        return;
      }
      $("#modal").close();
      await refresh(true);
    } catch (error) {
      errorBox.textContent = error.message;
      errorBox.hidden = false;
    } finally {
      button.disabled = form.dataset.form === "history-ip" && !form.querySelector('input[name="history_ip"]:checked');
    }
  }

  function pollJob(jobId, domain) {
    if (jobId === undefined || jobId === null || state.jobs.has(String(jobId))) return;
    const key = String(jobId);
    state.jobs.add(key);
    let attempts = 0;
    const tick = async () => {
      try {
        const job = await api(`/api/jobs/${encodeURIComponent(key)}`);
        if (job.status === "done" || job.status === "failed") {
          state.jobs.delete(key);
          toast(job.status === "done" ? `${domain || "目标"} 扫描完成。` : `${domain || "目标"} 扫描失败：${job.error || "请检查网络配置。"}`, job.status === "failed");
          await refresh(true);
          return;
        }
      } catch (error) {
        state.jobs.delete(key);
        toast(`任务跟踪失败：${error.message}`, true);
        return;
      }
      if (++attempts < 240) setTimeout(tick, 1500);
      else { state.jobs.delete(key); toast("任务仍在执行中，请稍后在解析记录查看。"); }
    };
    setTimeout(tick, 1000);
  }

  async function mutation(action, id, button) {
    const t = state.targets.find(item => String(item.id) === String(id));
    const r = state.resolvers.find(item => String(item.id) === String(id));
    const u = state.users.find(item => String(item.id) === String(id));

    if (action === "delete-baseline-group" || action === "delete-baseline") {
      const ids = new Set((button.dataset.ids || id).split(",").map(Number));
      const items = state.baselines.filter(item => ids.has(item.id));
      if (items.length !== ids.size || !items.length) { toast("列表已变化，请刷新后重试。", true); return; }
      const { domain, resolver_name } = items[0];
      const label = items.length === 1 ? "确认移出" : `确认移出 ${num(items.length)} 个地址`;
      showModal("移出可信地址", `<form data-form="revoke-baselines" data-ids="${items.map(item => safeId(item.id)).join(",")}">
        <div class="modal-body">
          ${kv([["域名", domain], ["DNS 服务器", resolver_name]])}
          <ul class="revoke-addresses">${items.map(item => `<li class="mono">${esc(item.ip)}</li>`).join("")}</ul>
          <p class="danger-note">移出后，上列 IP 将失去基线信任（历史观测仍会保留）。</p>
          <div class="form-error" role="alert" hidden></div>
        </div>
        <div class="form-actions">
          <button type="button" class="button button-secondary" data-action="close-modal" autofocus>取消</button>
          <button type="submit" class="button button-danger">${label}</button>
        </div>
      </form>`);
      return;
    }

    if (action === "delete-target" && !confirm(`删除监控目标“${t?.domain || "该域名"}”？该目标将停止采集，历史记录会保留。`)) return;
    if (action === "delete-resolver" && !confirm(`删除 DNS 服务器“${r?.name || "该服务器"}”？它将不再参与后续采集。`)) return;
    if (action === "delete-user" && !confirm(`删除用户“${u?.username || "该账号"}”？其所有登录会话将立即失效。`)) return;

    button.disabled = true;
    try {
      const encoded = encodeURIComponent(id);
      if (action === "scan") {
        const job = await api(`/api/targets/${encoded}/scan`, { method: "POST" });
        toast(state.dashboard?.worker?.online ? "扫描已入队。" : "扫描已入队，等待采集服务上线。");
        pollJob(job.job_id, t?.domain);
      } else if (action === "ack-alert") {
        const alert = await api(`/api/alerts/${encoded}/ack`, { method: "POST", body: JSON.stringify({ expected_severity: button.dataset.severity }) });
        if ($("#modal").open) $("#modal").close();
        if (alert.acknowledgement_stale) toast("告警等级已变化，请复查最新证据。", true);
        else if (alert.status === "resolved") toast("事件已关闭。");
        else toast("告警已确认。");
      } else if (action === "toggle-target") {
        await api(`/api/targets/${encoded}`, { method: "PATCH", body: JSON.stringify({ enabled: !t.enabled }) });
        toast(t.enabled ? "监控已暂停。" : "监控已启用。");
      } else if (action === "toggle-resolver") {
        await api(`/api/resolvers/${encoded}`, { method: "PATCH", body: JSON.stringify({ enabled: !r.enabled }) });
        toast(r.enabled ? "已停用。" : "已启用。");
      } else if (action === "toggle-user") {
        await api(`/api/users/${encoded}`, { method: "PATCH", body: JSON.stringify({ enabled: !u.enabled }) });
        toast(u.enabled ? "账号已停用。" : "账号已启用。");
      } else if (action === "delete-target") {
        await api(`/api/targets/${encoded}`, { method: "DELETE" });
        toast("监控目标已删除。");
      } else if (action === "delete-resolver") {
        await api(`/api/resolvers/${encoded}`, { method: "DELETE" });
        toast("DNS 服务器已删除。");
      } else if (action === "delete-user") {
        await api(`/api/users/${encoded}`, { method: "DELETE" });
        toast("用户已删除。");
      }
      await refresh(true);
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  document.addEventListener("click", (event) => {
    const nav = event.target.closest("[data-view]");
    if (nav && nav.matches(".nav-item")) { event.preventDefault(); navigate(nav.dataset.view); return; }
    const account = $("#account-menu");
    if (account?.open && !event.target.closest("#account-menu")) account.open = false;
    const button = event.target.closest("[data-action]");
    if (!button) return;
    if (account?.open && button.closest("#account-menu")) account.open = false;
    button.closest(".target-menu")?.hidePopover();
    const { action, id } = button.dataset;
    if (action === "add-history-ip") { openHistoryPicker(button); return; }
    if (action === "open-alerts") navigate("alerts", { alert_status: "open", severity: "" });
    else if (action === "review-high") navigate("alerts", { alert_status: "open", severity: "high" });
    else if (action === "unresolved-alerts") navigate("alerts", { alert_status: "unresolved", severity: "" });
    else if (action === "review-observations") reviewBaseline({ observation_ids: selectedObservationIds() }, button);
    else if (action === "toggle-help") toggleHelp(button);
    else if (action === "clear-filters") { state.selectedObservations.clear(); state.filters = { target_id: "", severity: "", alert_status: "", signal: "", search: "" }; refresh(true); }
    else if (action === "view-targets") navigate("targets");
    else if (action === "view-candidates") { state.baselineTab = "candidates"; render(); }
    else if (action === "refresh") refresh();
    else if (action === "back") goBack();
    else if (action === "navigate") navigate(button.dataset.view);
    else if (action === "primary") runPrimary();
    else if (action === "add-target") targetForm();
    else if (action === "edit-target") targetForm(id);
    else if (action === "add-user") userForm();
    else if (action === "edit-user") userForm(id);
    else if (action === "reset-password") resetPasswordForm(id);
    else if (action === "strategy") strategyDetails(id);
    else if (action === "baseline-tab") { state.baselineTab = button.dataset.tab || "ips"; state.filters.search = ""; render(); }
    else if (action === "add-resolver") resolverForm();
    else if (action === "edit-resolver") resolverForm(id);
    else if (action === "auth") { account?.querySelector("summary")?.focus(); passwordForm(); }
    else if (action === "logout") logout();
    else if (action === "test-email") testEmail(button);
    else if (action === "preview-email") previewEmail();
    else if (action === "detection-help") detectionHelp();
    else if (action === "refresh-ranges") refreshRanges(button);
    else if (action === "help") showHelp();
    else if (action === "close-modal") $("#modal").close();
    else if (action === "close-evidence") $("#evidence").close();
    else if (action === "evidence") openEvidenceFrom(button);
    else if (action === "alert-detail") alertDetail(id);
    else if (action === "review-candidates") {
      const addresses = visibleCandidates().filter(item => state.selectedCandidates.has(candidateKey(item))).map(({ observation_id, ip }) => ({ observation_id, ip }));
      reviewBaseline({ addresses }, button);
    } else if (action === "review-evidence") reviewBaseline({ observation_ids: [Number(id)] }, button);
    else if (action === "approve-baseline") reviewBaseline({ addresses: [{ observation_id: Number(id), ip: button.dataset.ip }] }, button);
    else if (action === "menu") setMobileNavigation(!$("#sidebar").classList.contains("open"), true);
    else mutation(action, id, button);
  });

  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && $$('.info-button[aria-expanded="true"]').length) {
      event.preventDefault();
      event.stopPropagation();
      closeHelp();
    }
  });
  document.addEventListener("click", event => { if (!event.target.closest(".info-help")) closeHelp(); });

  function markSmtpEdited(event) {
    if (state.smtpDirty || !event.target.closest('form[data-form="smtp"]')) return;
    state.smtpDirty = true;
    $("#smtp-edit-state").textContent = "有未保存更改";
  }
  document.addEventListener("input", markSmtpEdited);
  document.addEventListener("change", markSmtpEdited);

  document.addEventListener("invalid", event => {
    let group = event.target.parentElement;
    while (group) { if (group.tagName === "DETAILS") group.open = true; group = group.parentElement; }
  }, true);

  window.addEventListener("beforeunload", event => { if (state.smtpDirty) { event.preventDefault(); event.returnValue = ""; } });
  document.addEventListener("beforetoggle", event => {
    if (event.newState === "open" && event.target.matches(".target-menu")) positionTargetMenu(event.target);
  }, true);

  function syncTargetMenu() {
    const menu = $(".target-menu:popover-open");
    if (!menu) return;
    const rect = menu.previousElementSibling.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.top >= window.innerHeight) menu.hidePopover();
    else positionTargetMenu(menu, rect);
  }
  window.addEventListener("resize", () => {
    syncTargetMenu();
    if (window.innerWidth > 680 && $("#sidebar").classList.contains("open")) setMobileNavigation(false);
  });
  window.addEventListener("scroll", syncTargetMenu, { passive: true });
  document.addEventListener("submit", submitForm);

  document.addEventListener("change", event => {
    const historyForm = event.target.closest('form[data-form="history-ip"]');
    if (historyForm) {
      if (event.target.matches("select")) loadHistoryOptions(historyForm);
      if (event.target.name === "history_ip") $('button[type="submit"]', historyForm).disabled = !historyForm.querySelector('input[name="history_ip"]:checked');
      return;
    }
    if (event.target.matches("#select-observations")) {
      for (const input of $$("[data-observation-id]:enabled")) {
        input.checked = event.target.checked;
        const id = Number(input.dataset.observationId);
        if (input.checked) state.selectedObservations.add(id); else state.selectedObservations.delete(id);
      }
      syncObservationSelection();
      return;
    }
    if (event.target.matches("[data-observation-id]")) {
      const id = Number(event.target.dataset.observationId);
      if (event.target.checked) state.selectedObservations.add(id); else state.selectedObservations.delete(id);
      syncObservationSelection();
      return;
    }
    const checkbox = event.target.closest("[data-candidate-key]");
    if (!checkbox) return;
    if (checkbox.checked) state.selectedCandidates.add(checkbox.dataset.candidateKey);
    else state.selectedCandidates.delete(checkbox.dataset.candidateKey);
    const review = $('[data-action="review-candidates"]');
    if (review) review.disabled = !visibleCandidates().some(item => state.selectedCandidates.has(candidateKey(item)));
  });

  document.addEventListener("change", event => {
    const ctrl = event.target.closest("[data-filter]");
    if (!ctrl || ctrl.dataset.filter === "search") return;
    state.selectedObservations.clear();
    state.filters[ctrl.dataset.filter] = ctrl.value;
    refresh(true);
  });

  let searchTimer;
  document.addEventListener("input", event => {
    const ctrl = event.target.closest('[data-filter="search"]');
    if (!ctrl) return;
    state.filters.search = ctrl.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      const start = ctrl.selectionStart, end = ctrl.selectionEnd;
      render();
      const replacement = $('[data-filter="search"]');
      if (replacement) { replacement.focus(); replacement.setSelectionRange(start, end); }
    }, 180);
  });

  function setMobileNavigation(open, moveFocus = false) {
    $("#sidebar").classList.toggle("open", open);
    $("#mobile-scrim").hidden = !open;
    const toggle = $("#mobile-menu-toggle");
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-label", open ? "关闭导航" : "展开导航");
    if (moveFocus) (open ? $(".nav-item.active") : toggle)?.focus();
  }
  $("#mobile-scrim").addEventListener("click", () => setMobileNavigation(false, true));
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && !event.defaultPrevented && $("#sidebar").classList.contains("open")) setMobileNavigation(false, true);
  });

  function enableBackdropClose(dialog) {
    if (!dialog) return;
    let downOnBackdrop = false;
    dialog.addEventListener("pointerdown", event => { downOnBackdrop = event.target === dialog; });
    dialog.addEventListener("click", event => {
      if (downOnBackdrop && event.target === dialog && dialog.open) dialog.close();
      downOnBackdrop = false;
    });
  }
  enableBackdropClose($("#modal"));
  enableBackdropClose($("#evidence"));

  window.addEventListener("hashchange", () => navigate(location.hash.slice(1), {}, { fromBack: true }));
  document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("#modal").open) refresh(true); });
  fillIcons();

  async function boot() {
    try {
      const session = await api("/api/auth/session");
      state.csrf = session.csrf;
      state.user = session.user;
      const username = state.user?.username;
      if (username) {
        $("#user-avatar").textContent = String(username).slice(0, 1).toUpperCase();
        $("#account-name").textContent = username;
      }
    } catch (error) {
      if (error.status === 401) { location.replace("/login"); return; }
      notice(error.message || "无法确认登录状态。");
    }
    const initial = location.hash.slice(1);
    state.view = names[initial] ? initial : "overview";
    if (!isAdmin() && (state.view === "settings" || state.view === "users")) state.view = "overview";
    refresh(true);
  }
  boot();
  setInterval(() => {
    if (state.loaded && !document.hidden && !$("#modal").open && !$("#evidence").open && !$(".target-menu:popover-open") && !$('.info-button[aria-expanded="true"]')) {
      refresh(true);
    }
  }, 15000);
})();
