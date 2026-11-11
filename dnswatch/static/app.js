"use strict";

(() => {
  // 前端约定：默认呈现任务、状态、主操作；不重复产品口号和算法教学。
  // 完成输入必需的格式、风险操作后果与真实异常原因必须可见。
  // 原理说明归入按需帮助或源码注释；折叠只改变展示，不改变检测配置及保存语义。

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const icons = {
    grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z"/>',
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
  const state = {view:"overview", dashboard:null, targets:[], resolvers:[], observations:[], alerts:[], baselines:[], candidates:[], ranges:[], notifications:[], users:[], smtp:null, smtpDirty:false, baselineTab:"ips", csrf:null, user:null, busy:false, needsRefresh:false, loaded:false, evidence:null, jobs:new Set(), filters:{target_id:"",severity:"",alert_status:"",signal:"",search:""}};
  const names = {overview:"监控总览",targets:"监控目标",observations:"解析记录",alerts:"告警事件",baselines:"可信与官方段",resolvers:"DNS 配置",settings:"系统设置",users:"用户管理"};
  const isAdmin = () => state.user?.role === "admin";
  const severityNames = {normal:"正常",low:"低危观察",medium:"中危",high:"高危",fault:"故障",unknown:"待验证"};
  const categoryNames = {normal:"正常",change:"解析变化",suspected_pollution:"疑似污染",availability:"可用性故障",incomplete:"验证不完整"};
  const statusNames = {open:"待处理",acknowledged:"已确认",resolved:"已恢复",pass:"通过",fail:"异常",unknown:"未完成",skipped:"未验证",ok:"成功",nxdomain:"域名不存在",servfail:"解析失败",timeout:"超时",error:"错误"};
  const allowedBadge = new Set(["normal","low","medium","high","fault","unknown","pass","fail","open","acknowledged","resolved","change"]);
  const badge = (value, label) => `<span class="badge badge-${allowedBadge.has(value) ? value : "unknown"}">${esc(label || severityNames[value] || statusNames[value] || value || "待验证")}</span>`;
  const num = (value) => Number.isFinite(Number(value)) ? Number(value).toLocaleString("zh-CN") : "0";
  const parsedDate = (value) => value ? new Date(value) : null;
  const date = (value, full = false) => {const d = parsedDate(value);return d && !Number.isNaN(d.getTime()) ? d.toLocaleString("zh-CN",{month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",...(full ? {year:"numeric",second:"2-digit"} : {})}) : "—";};
  const timeAgo = (value) => {const d = parsedDate(value); if(!d || Number.isNaN(d.getTime())) return "尚未采集"; const sec = Math.max(0, Math.floor((Date.now()-d.getTime())/1000)); return sec < 60 ? "刚刚" : sec < 3600 ? `${Math.floor(sec/60)} 分钟前` : sec < 86400 ? `${Math.floor(sec/3600)} 小时前` : date(value);};
  const ipChips = (ips = []) => ips.length ? ips.slice(0,4).map(ip => `<span class="ip-chip">${esc(ip)}</span>`).join("") + (ips.length > 4 ? `<span class="cell-sub">另 ${esc(ips.length-4)} 个</span>` : "") : '<span class="text-muted">无地址记录</span>';
  const signalNames = {dns:"DNS",tls:"TLS",content:"内容"};
  const signalStatusNames = {pass:"通过",fail:"异常",unknown:"未知",skipped:"跳过",not_configured:"未配置"};
  function signalChips(o) {
    const signals=o.signals||{},parts=[];
    for(const key of ["dns","tls","content"]){
      const status=signals[key]?.status||"unknown";
      parts.push(`<span class="signal-chip signal-${allowedBadge.has(status)?status:"unknown"}" title="${signalNames[key]}：${signalStatusNames[status]||status}">${signalNames[key]} ${signalStatusNames[status]||status}</span>`);
    }
    const official=o.official||{};
    if(official.status&&official.status!=="not_configured"){
      parts.push(`<span class="signal-chip signal-${official.status==="pass"?"pass":official.status==="fail"?"fail":"unknown"}" title="官方地址段：${esc(official.source||"")}">官方段 ${official.status==="pass"?"通过":official.status==="fail"?`越界${official.outside_count?` ${official.outside_count}`:""}`:"未同步"}</span>`);
    }
    if(o.skipped_count)parts.push(`<span class="signal-chip signal-unknown" title="地址族不可达，仅做 DNS 比对">跳过 ${o.skipped_count}</span>`);
    if(o.candidate_count)parts.push(`<span class="signal-chip signal-pass" title="满足自动基线候选条件">候选 ${o.candidate_count}</span>`);
    return `<div class="signal-chips">${parts.join("")}</div>`;
  }
  const domainCell = (domain, sub = "") => `<div class="domain-name"><span class="domain-dot">${icon("globe")}</span><div>${esc(domain)}${sub ? `<div class="cell-sub">${esc(sub)}</div>` : ""}</div></div>`;
  const safeId = (id) => esc(String(id ?? ""));
  const signalStatus = (value) => typeof value === "string" ? value : value?.status || "unknown";
  const contentDecision = (result, endpoint) => result?.per_ip?.[endpoint.ip]?.content || endpoint.content?.status || "unknown";
  function fillIcons(root = document) { $$("[data-icon]", root).forEach(el => {el.innerHTML = icon(el.dataset.icon);delete el.dataset.icon;}); }
  async function api(path, options = {}) {
    const method=(options.method||"GET").toUpperCase();
    const headers = {"Accept":"application/json", ...(options.body ? {"Content-Type":"application/json"} : {})};
    if(state.csrf && !["GET","HEAD"].includes(method)) headers["X-CSRF-Token"] = state.csrf;
    const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),15000);
    let response;
    try {response = await fetch(path,{...options,signal:controller.signal,credentials:"same-origin",headers:{...headers,...options.headers},cache:"no-store"});}
    catch(error) {throw new Error(error.name==="AbortError"?"请求超时，请检查管理服务是否正常。":"无法连接管理服务，请确认应用正在运行。");}
    finally {clearTimeout(timeout);}
    let data = null; try {data = await response.json();} catch { /* A proxy may return a non-JSON error page. */ }
    if(!response.ok) {
      let detail = data?.detail;
      if(Array.isArray(detail)) detail = detail.map(item => typeof item === "string" ? item : `${(item.loc || []).slice(1).join(".")}: ${item.msg || "输入不正确"}`).join("；");
      if(typeof detail !== "string") detail = response.status === 401 ? "登录已失效，请重新登录。" : `请求失败（${response.status}），请稍后重试。`;
      const failure=new Error(detail);failure.status=response.status;
      if(response.status===401 && path!=="/api/auth/session" && !path.startsWith("/api/auth/login")) location.replace("/login");
      throw failure;
    }
    return data;
  }
  function toast(message, error = false) {
    const el = document.createElement("div");el.className = `toast${error ? " error" : ""}`;el.innerHTML = `${icon(error ? "alert" : "check")}<span>${esc(message)}</span>`;$("#toast-container").append(el);setTimeout(() => el.remove(),6000);
  }
  function notice(message = "") {const el = $("#notice");el.textContent=message;el.hidden=!message;}
  // 空状态用真实入口回答“下一步”；不再重复产品介绍或静态教学步骤。
  function empty(title, message = "", options = {}) {
    return `<div class="empty-state${options.compact ? " compact" : ""}"><div class="empty-symbol">${icon(options.icon || "layers")}</div><h3>${esc(title)}</h3>${message ? `<p>${esc(message)}</p>` : ""}${options.action ? `<button class="button button-secondary button-small" data-action="${esc(options.action)}">${esc(options.button || "添加")}</button>` : ""}</div>`;
  }
  // 提示内容需支持键盘和触屏；不要用仅鼠标可见的 title 替代必要标签。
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
    const tip=document.getElementById(button.getAttribute("aria-controls"));
    const open=button.getAttribute("aria-expanded")==="true";
    closeHelp();
    if(open)return;
    button.setAttribute("aria-expanded","true");tip.hidden=false;
    // 提示限制在当前对话框内；窄屏、右侧字段和底部字段均不能被滚动容器裁掉。
    tip.style.left="0px";tip.style.top="100%";tip.style.bottom="auto";
    const bounds=(button.closest("dialog")||document.documentElement).getBoundingClientRect();
    const rect=tip.getBoundingClientRect();
    tip.style.left=`${Math.max(bounds.left+12,Math.min(rect.left,bounds.right-rect.width-12))-rect.left}px`;
    if(rect.bottom>Math.min(bounds.bottom,window.innerHeight)-12){tip.style.top="auto";tip.style.bottom="100%";}
  }
  // Web 只负责入队，不能伪装成可以启动 Worker；离线入口打开真实运行方法。
  function primaryAction() {
    if (state.view === "resolvers") return {action:"add-resolver", label:"添加 DNS 服务器"};
    if (state.view === "targets") return {action:"add-target", label:"添加监控目标"};
    if (!state.resolvers.some(r => r.enabled && r.role === "monitored")) return {action:"add-resolver", label:"添加 DNS 服务器"};
    if (!state.targets.length) return {action:"add-target", label:"添加监控目标"};
    if (!state.dashboard?.worker?.online) return {action:"help", label:"查看启动方式"};
    return {action:"view-targets", label:"查看监控目标"};
  }
  function runPrimary() {
    const {action} = primaryAction();
    if (action === "add-resolver") resolverForm();
    else if (action === "add-target") targetForm();
    else if (action === "help") showHelp();
    else navigate("targets");
  }
  function workerWarning() {
    if(state.dashboard?.worker?.online) {
      const job=state.dashboard?.last_job;
      return job?.status==="failed"?`<div class="worker-warning">${icon("alert")}<div><strong>最近一次采集未完成</strong><p>${esc(job.error||"请检查 DNS 配置与网络连通性。下一次采集将按计划继续执行。")}</p></div><button class="button button-quiet button-small" data-action="help">查看启动方式 ${icon("arrow")}</button></div>`:"";
    }
    return `<div class="worker-warning">${icon("info")}<div><strong>采集服务暂未在线</strong><p>定时采集与手动扫描尚未执行。${Number(state.dashboard?.queued_jobs)>0?` 当前有 ${esc(state.dashboard.queued_jobs)} 项任务排队。`:""}</p></div><button class="button button-quiet button-small" data-action="help">查看启动方式 ${icon("arrow")}</button></div>`;
  }
  // 卡片标题默认自解释。只有会影响理解或操作选择的内容才传 help。
  function panel(title, body, options = {}) {
    return `<section class="panel"><div class="panel-heading"><div class="panel-title"><h2>${options.icon ? icon(options.icon) : ""}${esc(title)}</h2>${options.help ? infoHelp(title, options.help) : ""}</div>${options.tools || ""}</div>${body}</section>`;
  }
  function table(headers, rows, emptyMarkup) {
    return `<div class="table-wrap"><table><thead><tr>${headers.map(h=>`<th scope="col">${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows || `<tr class="empty-row"><td colspan="${headers.length}">${emptyMarkup || empty("暂无数据","新的观测结果会显示在这里。",{compact:true})}</td></tr>`}</tbody></table></div>`;
  }
  function activityChart(activity = []) {
    const currentHour=Math.floor(Date.now()/3600000)*3600000,buckets=new Map();
    for(const item of activity){const raw=String(item.hour||""),stamp=new Date(/^\d{4}-\d\d-\d\dT\d\d$/.test(raw)?`${raw}:00:00Z`:raw).getTime();if(Number.isFinite(stamp))buckets.set(Math.floor(stamp/3600000)*3600000,item);}
    activity=Array.from({length:24},(_,i)=>{const stamp=currentHour-(23-i)*3600000;return {count:0,anomalies:0,...buckets.get(stamp),hour:new Date(stamp).toISOString()};});
    const width=600,height=160,left=31,right=12,top=14,bottom=26,plotH=height-top-bottom,plotW=width-left-right;
    const max=Math.max(1,...activity.map(item=>Number(item.count)||0));
    const points=activity.map((item,i)=>[left+(activity.length>1 ? i/(activity.length-1) : 0)*plotW, top+plotH-(Number(item.count)||0)/max*plotH]);
    const anomalies=activity.map((item,i)=>[left+(activity.length>1 ? i/(activity.length-1) : 0)*plotW, top+plotH-(Number(item.anomalies)||0)/max*plotH]);
    const line=(p)=>p.map((v,i)=>`${i ? "L" : "M"}${v[0].toFixed(1)},${v[1].toFixed(1)}`).join(" ");
    const ticks=[0,.5,1].map(n=>{const y=top+plotH-n*plotH;return `<line x1="${left}" y1="${y}" x2="${width-right}" y2="${y}" stroke="#eaf0ed" stroke-dasharray="3 4"/><text x="${left-8}" y="${y+3}" text-anchor="end">${esc(Math.round(n*max))}</text>`;}).join("");
    const labels=activity.length ? [...new Set([0,Math.floor((activity.length-1)/3),Math.floor((activity.length-1)*2/3),activity.length-1])].map(i=>{const x=left+(activity.length>1 ? i/(activity.length-1) : 0)*plotW;const d=parsedDate(activity[i].hour);const text=d&&!Number.isNaN(d.getTime()) ? d.toLocaleTimeString("zh-CN",{hour:"2-digit",minute:"2-digit",hour12:false}) : String(activity[i].hour || "").slice(-5);return `<text x="${x}" y="${height-5}" text-anchor="${i===0?"start":i===activity.length-1?"end":"middle"}">${esc(text)}</text>`;}).join("") : `<text x="${left}" y="${height-5}">过去 24 小时</text><text x="${width-right}" y="${height-5}" text-anchor="end">现在</text>`;
    const paths=points.length>1 ? `<path d="${line(points)} L${points.at(-1)[0]},${top+plotH} L${points[0][0]},${top+plotH}Z" fill="url(#activity-fill)"/><path d="${line(points)}" stroke="#4aab93" stroke-width="1.8"/><path d="${line(anomalies)}" stroke="#d4a166" stroke-width="1.4"/>` : "";
    return `<div class="chart-wrap"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="过去24小时解析观测量及异常数量趋势"><defs><linearGradient id="activity-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8dd2b6" stop-opacity=".22"/><stop offset="1" stop-color="#8dd2b6" stop-opacity=".02"/></linearGradient></defs>${ticks}${paths}${labels}</svg>${max===1&&!activity.some(i=>Number(i.count)) ? '<div class="chart-empty-overlay">暂无采集数据</div>' : ""}</div>`;
  }
  function signalTrendChart(trends = []) {
    const currentHour=Math.floor(Date.now()/3600000)*3600000,buckets=new Map();
    for(const item of trends){const raw=String(item.hour||""),stamp=new Date(/^\d{4}-\d\d-\d\dT\d\d$/.test(raw)?`${raw}:00:00Z`:raw).getTime();if(Number.isFinite(stamp))buckets.set(Math.floor(stamp/3600000)*3600000,item);}
    const series=[["dns_fail","DNS 异常","#b3261e"],["tls_fail","TLS 异常","#c2410c"],["content_fail","内容异常","#b45309"],["official_fail","官方越界","#2563eb"]];
    const rows=Array.from({length:24},(_,i)=>{const stamp=currentHour-(23-i)*3600000;return {stamp,...buckets.get(stamp)};});
    const width=600,height=180,left=31,right=12,top=14,bottom=26,plotH=height-top-bottom,plotW=width-left-right;
    const max=Math.max(1,...rows.flatMap(row=>series.map(([key])=>Number(row[key])||0)));
    const x=i=>left+(rows.length>1?i/(rows.length-1):0)*plotW, y=v=>top+plotH-(Number(v)||0)/max*plotH;
    const lines=series.map(([key,label,color])=>{const path=rows.map((row,i)=>`${i?"L":"M"}${x(i).toFixed(1)},${y(row[key]).toFixed(1)}`).join(" ");return `<path d="${path}" fill="none" stroke="${color}" stroke-width="1.6" opacity=".9"><title>${esc(label)}</title></path>`;}).join("");
    const ticks=[0,.5,1].map(n=>{const yy=top+plotH-n*plotH;return `<line x1="${left}" y1="${yy}" x2="${width-right}" y2="${yy}" stroke="#eaf0ed" stroke-dasharray="3 4"/><text x="${left-8}" y="${yy+3}" text-anchor="end">${esc(Math.round(n*max))}</text>`;}).join("");
    const labels=[0,8,16,23].map(i=>`<text x="${x(i)}" y="${height-5}" text-anchor="${i===0?"start":i===23?"end":"middle"}">${esc(parsedDate(new Date(rows[i].stamp).toISOString())?.toLocaleTimeString("zh-CN",{hour:"2-digit",minute:"2-digit",hour12:false})||"")}</text>`).join("");
    return `<div class="chart-wrap"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="各检测信号 24 小时异常趋势">${ticks}${lines}${labels}</svg><div class="chart-legend">${series.map(([key,label,color])=>`<span class="legend-item"><i class="legend-dot" style="background:${color}"></i>${esc(label)}</span>`).join("")}</div></div>`;
  }
  function observationRows(items) {
    return items.map(o=>`<tr><td>${domainCell(o.domain)}</td><td>${esc(o.resolver_name || "—")}</td><td class="ip-list">${ipChips(o.ips || [])}</td><td>${signalChips(o)}</td><td>${badge(o.severity)}</td><td><span class="mono">${esc(date(o.checked_at))}</span></td><td><div class="table-actions"><button class="text-button" data-action="evidence" data-id="${safeId(o.id)}">查看证据</button></div></td></tr>`).join("");
  }
  function renderOverview() {
    const d=state.dashboard || {},s=d.summary || {},active=s.enabled_targets || 0, recent=d.recent_observations || [],alerts=d.alerts || [];
    const cards=[
      {name:"监控域名",value:s.targets,unit:"个",foot:`${num(active)} 个持续监控中`,icon:"globe"},
      {name:"24 小时解析观测",value:s.observations_24h,unit:"条",foot:`最近采集：${timeAgo(s.last_scan_at)}`,icon:"activity"},
      {name:"未恢复告警",value:s.open_alerts,unit:"项",foot:`${num(s.high_alerts)} 项高危需关注`,icon:"bell",alert:true},
      {name:"可信解析基线",value:s.baseline_count,unit:"条",foot:"",icon:"shield"},
    ].map(c=>`<div class="stat-card${c.alert ? " stat-alert" : ""}"><div class="stat-top"><span>${esc(c.name)}</span><span class="stat-icon">${icon(c.icon)}</span></div><div class="stat-value${c.alert&&Number(c.value)>0?" has-alert":""}">${num(c.value)}<span class="stat-unit">${esc(c.unit)}</span></div>${c.foot ? `<div class="stat-foot">${c.alert&&Number(c.value)>0 ? '<i class="status-dot offline"></i>' : c.icon==="globe"&&active>0 ? '<i class="status-dot online"></i>' : ""}${esc(c.foot)}</div>` : ""}</div>`).join("");
    const referenceCount=state.resolvers.filter(r=>r.role==="reference"&&r.enabled).length;
    const monitoredCount=state.resolvers.filter(r=>r.role==="monitored"&&r.enabled).length;
    const health=`<div class="security-list">${[
      {icon:"server",name:"独立解析参照",desc:`${num(monitoredCount)} 台被监控 DNS · ${num(referenceCount)} 台参照`,state:referenceCount>=2?"已配置":referenceCount?"建议再加一台":"待配置",ready:referenceCount>=2},
      {icon:"lock",name:"TLS 身份验证",desc:"固定目标 IP · 域名与信任链校验",state:s.observations_24h?"持续检查":"等待采集",ready:!!s.observations_24h},
      {icon:"code",name:"网页内容验证",desc:"稳定特征 · 关键文本 · 跳转目的地",state:state.targets.some(t=>t.expected_text||t.expected_title)?"规则已配置":"可配置规则",ready:state.targets.some(t=>t.expected_text||t.expected_title)},
    ].map(row=>`<div class="security-row"><span class="security-check">${icon(row.icon)}</span><div><strong>${esc(row.name)}</strong>${row.icon==="server"?`<p>${esc(row.desc)}</p>`:""}</div><span class="security-state${row.ready ? "" : " muted"}">${esc(row.state)}</span></div>`).join("")}</div>`;
    let html=`${workerWarning()}<div class="stats-grid">${cards}</div>`;
    html+=`<div class="overview-columns">${panel("解析活动 · 近24小时",activityChart(d.activity || []),{tools:'<div class="chart-legend"><span class="legend-item"><i class="legend-dot"></i>观测量</span><span class="legend-item"><i class="legend-dot amber"></i>异常</span></div>'})}${panel("验证状态",health,{icon:"shield"})}</div>`;
    const coverage=d.signal_coverage||{};
    const coverageRow=(label,data,extra="")=>{const parts=["pass","fail","unknown"].map(status=>`<span class="signal-chip signal-${status}">${signalStatusNames[status]} ${num(data[status]||0)}</span>`);if(extra)parts.push(extra);return `<div class="coverage-row"><strong>${esc(label)}</strong><div class="signal-chips">${parts.join("")}</div></div>`;};
    const officialData=coverage.official||{};
    const coverageBody=`<div class="coverage-list">${coverageRow("DNS",coverage.dns||{})}${coverageRow("TLS",coverage.tls||{})}${coverageRow("网页内容",coverage.content||{},Number(coverage.skipped_total||0)?`<span class="signal-chip signal-unknown">跳过 ${num(coverage.skipped_total)}</span>`:"")}${coverageRow("官方地址段",officialData,officialData.not_configured?`<span class="signal-chip signal-unknown">未配置 ${num(officialData.not_configured)}</span>`:"")}<div class="coverage-foot">近 24 小时 ${num(coverage.observations||0)} 条观测${Number(d.notifications_pending||0)?` · 邮件待发送 ${num(d.notifications_pending)} 条`:""}</div></div>`;
    html+=panel("检测覆盖 · 近24小时",coverageBody,{icon:"activity"});
    html+=panel("信号趋势 · 近24小时",signalTrendChart(d.signal_trends||[]),{icon:"activity"});
    html+=panel("最近解析记录",table(["监控域名","解析服务器","返回地址","检测信号","判定","采集时间",""],observationRows(recent.slice(0,6)),empty("暂无解析记录","",{icon:"activity",...primaryAction(),button:primaryAction().label})),{tools:'<button class="text-button" data-action="navigate" data-view="observations">全部记录 →</button>'});
    if(alerts.length) html+=panel("需要关注的事件",`<div class="alert-list">${alerts.slice(0,4).map(a=>`<div class="alert-mini">${badge(a.severity)}<div><strong>${esc(a.domain)}</strong><p>${esc((a.reasons||[])[0] || categoryNames[a.category] || "发现解析异常")}</p></div><button class="text-button" data-action="evidence" data-id="${safeId(a.observation_id)}">查看证据</button></div>`).join("")}</div>`,{tools:'<button class="text-button" data-action="navigate" data-view="alerts">查看告警 →</button>'});
    return html;
  }
  function renderTargets() {
    const items=state.targets.filter(t=>!state.filters.search||String(t.domain).toLowerCase().includes(state.filters.search.toLowerCase()));
    const rows=items.map(t=>`<tr class="${t.enabled?"":"row-disabled"}"><td>${domainCell(t.domain,t.https_path || "/")}</td><td>${badge(t.enabled?"normal":"unknown",t.enabled?"监控中":"已暂停")}</td><td><span class="mono">${esc(t.interval_seconds>=60 ? `${Math.round(t.interval_seconds/60)} 分钟` : `${t.interval_seconds} 秒`)}</span></td><td>${t.expected_title||t.expected_text?'<span class="cell-main">已配置特征</span>':'<span class="text-muted">基础验证</span>'}</td><td><time class="mono" datetime="${esc(t.last_scan_at||"")}" title="${esc(date(t.last_scan_at,true))}">${esc(timeAgo(t.last_scan_at))}</time></td><td><div class="table-actions">${isAdmin()?`<button class="text-button" data-action="scan" data-id="${safeId(t.id)}">立即扫描</button><button class="text-button" data-action="edit-target" data-id="${safeId(t.id)}">编辑</button><details class="row-more"><summary aria-label="${esc(t.domain)}的更多操作">更多</summary><div class="row-more-actions"><button class="text-button" data-action="strategy" data-id="${safeId(t.id)}">检测策略</button><button class="text-button" data-action="toggle-target" data-id="${safeId(t.id)}">${t.enabled?"暂停监控":"启用监控"}</button><button class="text-button danger" data-action="delete-target" data-id="${safeId(t.id)}">删除目标</button></div></details>`:`<button class="text-button" data-action="strategy" data-id="${safeId(t.id)}">检测策略</button>`}</div></td></tr>`).join("");
    return `${workerWarning()}${panel("监控域名",`${searchFilter("搜索域名")} ${table(["域名 / 检测路径","状态","采样间隔","网页验证","最近采集","操作"],rows,empty(state.filters.search?"没有匹配的域名":"暂无监控目标","",{icon:"globe",...(state.filters.search?{action:"clear-filters",button:"清除筛选"}:isAdmin()?{action:"add-target",button:"添加监控目标"}:{})}))}<div class="table-footer"><span>共 ${num(items.length)} 个目标</span></div>`,{tools:`<span class="subtle">${num(state.targets.filter(t=>t.enabled).length)} 个已启用</span>`})}`;
  }
  function searchFilter(placeholder) {return `<div class="filters"><div class="filter-field filter-search"><label for="search-filter">搜索</label><input id="search-filter" data-filter="search" type="search" placeholder="${esc(placeholder)}" value="${esc(state.filters.search)}" autocomplete="off"></div></div>`;}
  function severityOptions(selected) {return `<option value="">全部等级</option>${Object.entries(severityNames).map(([v,n])=>`<option value="${v}"${selected===v?" selected":""}>${n}</option>`).join("")}`;}
  function targetOptions(selected) {return `<option value="">全部域名</option>${state.targets.map(t=>`<option value="${safeId(t.id)}"${String(selected)===String(t.id)?" selected":""}>${esc(t.domain)}</option>`).join("")}`;}
  function visibleObservations() {
    return state.observations.filter(o=>{
      const filter=state.filters.signal;
      if(!filter)return true;
      if(filter==="dns_fail")return o.signals?.dns?.status==="fail";
      if(filter==="tls_fail")return o.signals?.tls?.status==="fail";
      if(filter==="content_fail")return o.signals?.content?.status==="fail";
      if(filter==="official_fail")return o.official?.status==="fail";
      if(filter==="skipped")return Number(o.skipped_count||0)>0;
      if(filter==="candidate")return Number(o.candidate_count||0)>0;
      return true;
    });
  }
  function renderObservations() {
    const items=visibleObservations();
    const filters=`<div class="filters"><div class="filter-field"><label for="target-filter">域名</label><select id="target-filter" data-filter="target_id">${targetOptions(state.filters.target_id)}</select></div><div class="filter-field"><label for="severity-filter">判定</label><select id="severity-filter" data-filter="severity">${severityOptions(state.filters.severity)}</select></div><div class="filter-field"><label for="signal-filter">检测信号</label><select id="signal-filter" data-filter="signal"><option value="">全部信号</option>${[["dns_fail","DNS 异常"],["tls_fail","TLS 异常"],["content_fail","内容异常"],["official_fail","官方段越界"],["skipped","含跳过地址"],["candidate","含基线候选"]].map(([value,label])=>`<option value="${value}"${state.filters.signal===value?" selected":""}>${label}</option>`).join("")}</select></div><span class="filter-status-count">最近 ${num(items.length)} 条</span></div>`;
    const batch=isAdmin()&&items.length?`<button class="button button-secondary button-small" data-action="approve-observations">${icon("check")}批量加入可信基线</button>`:"";
    return `${workerWarning()}${panel("解析观测记录",`${filters}${table(["监控域名","解析服务器","返回地址","检测信号","判定","采集时间",""],observationRows(items),empty("暂无符合条件的记录","",{icon:"layers",action:"clear-filters",button:"清除筛选"}))}<div class="table-footer"><span>查询范围：最近100条 · 当前显示 ${num(items.length)} 条</span></div>`,{tools:batch})}`;
  }
  function renderAlerts() {
    const filters=`<div class="filters"><div class="filter-field"><label for="alert-status-filter">状态</label><select id="alert-status-filter" data-filter="alert_status"><option value="">全部状态</option>${["open","acknowledged","resolved"].map(v=>`<option value="${v}"${state.filters.alert_status===v?" selected":""}>${statusNames[v]}</option>`).join("")}</select></div><div class="filter-field"><label for="alert-severity-filter">等级</label><select id="alert-severity-filter" data-filter="severity">${severityOptions(state.filters.severity)}</select></div><span class="filter-status-count">${num(state.alerts.length)} 个事件</span></div>`;
    const rows=state.alerts.map(a=>`<tr><td>${badge(a.severity)}</td><td>${domainCell(a.domain,a.resolver_name||"")}</td><td>${signalChips(a)}</td><td><div class="reason-preview" title="${esc((a.reasons||[]).join("；"))}">${esc((a.reasons||[])[0] || categoryNames[a.category] || "解析异常")}</div><div class="cell-sub">首次 ${esc(date(a.first_seen))}</div></td><td>${badge(a.status,statusNames[a.status])}</td><td><span class="mono">${num(a.occurrences)} 次</span><div class="cell-sub">${esc(timeAgo(a.last_seen))}</div></td><td><div class="table-actions"><button class="text-button" data-action="alert-detail" data-id="${safeId(a.id)}">详情</button><button class="text-button" data-action="evidence" data-id="${safeId(a.observation_id)}">查看证据</button>${isAdmin()&&a.status==="open"?`<button class="text-button" data-action="ack-alert" data-id="${safeId(a.id)}">标记已处理</button>`:""}</div></td></tr>`).join("");
    return `${panel("告警事件",`${filters}${table(["等级","监控目标","检测信号","触发原因","事件状态","复现情况","操作"],rows,empty("暂无匹配的告警事件","",{icon:"shield",action:"clear-filters",button:"清除筛选"}))}`,{})}`;
  }
  function notificationName(status) {return {sent:"已发送",failed:"发送失败",pending:"待发送",skipped:"已跳过"}[status]||"未排队";}
  function alertDetail(id) {
    const a=state.alerts.find(item=>String(item.id)===String(id));if(!a)return;
    const streak=a.streak_signature?(a.streak_signature==="recovery"?`恢复确认 ${a.streak_count||0}/2`:`连续同类 ${a.streak_count||0} 次`):"暂无连续计数";
    showModal(`告警详情 · ${a.domain}`,`<div class="modal-body"><div class="evidence-summary"><div class="domain-name">${icon("globe")}${esc(a.domain)}<span class="evidence-severity">${badge(a.severity)}</span></div><div class="evidence-meta"><span>${esc(a.resolver_name||"—")}</span><span>首次 ${esc(date(a.first_seen,true))}</span><span>最近 ${esc(date(a.last_seen,true))}</span></div><div class="evidence-signals">${signalChips(a)}</div>${(a.reasons||[]).length?`<ul class="evidence-reasons">${a.reasons.map(r=>`<li>${esc(r)}</li>`).join("")}</ul>`:""}</div>${kv([["峰值等级",severityNames[a.severity]||a.severity],["事件状态",statusNames[a.status]||a.status],["复现次数",a.occurrences],["连续/恢复进度",streak],["邮件通知",notificationName(a.notification_status)],["通知尝试",a.notification_attempts],["通知错误",a.notification_error],["恢复要求","连续 2 次完整正常；高危还需至少 2 个可用参照"]])}<p class="settings-note">标记已处理不会消除风险或删除证据；等级升级会重新打开事件。</p><div class="form-actions"><button type="button" class="button button-primary" data-action="evidence" data-id="${safeId(a.observation_id)}">查看完整证据</button>${isAdmin()&&a.status==="open"?`<button type="button" class="button button-secondary" data-action="ack-alert" data-id="${safeId(a.id)}">标记已处理</button>`:""}<button type="button" class="button button-secondary" data-action="close-modal">关闭</button></div></div>`);
  }
  function baselineSourceName(source) {return source==="manual"?"人工确认":["verified","reference_verified","auto_verified"].includes(source)?"交叉验证":source||"验证记录";}
  function groupBaselines(items) {
    const groups=new Map();
    for(const b of items){const key=`${b.target_id??b.domain}|${b.resolver_id??b.resolver_name??""}`;if(!groups.has(key))groups.set(key,{domain:b.domain,resolver:b.resolver_name||"",items:[]});groups.get(key).items.push(b);}
    return [...groups.values()].sort((a,b)=>a.domain.localeCompare(b.domain)||a.resolver.localeCompare(b.resolver));
  }
  function renderBaselines() {
    const tabs=[["ips","IP 基线"],["official","官方地址段"],["candidates",`候选地址${state.candidates.length?` ${state.candidates.length}`:""}`]];
    const tabBar=`<div class="tabs">${tabs.map(([key,label])=>`<button type="button" class="tab-button${state.baselineTab===key?" active":""}" data-action="baseline-tab" data-tab="${key}">${label}</button>`).join("")}</div>`;
    if(state.baselineTab==="official"){
      const range=state.ranges.find(item=>item.source==="microsoft365")||{};
      const body=`<div class="settings-form">${infoHelp("官方地址段", "厂商公布的地址范围用于比对，不等同于可信 IP 基线，也不会自动授信地址。")}<div class="evidence-kv"><dt>来源</dt><dd>Microsoft 365</dd><dt>CIDR 数量</dt><dd>${range.count?num(range.count):"尚未同步"}</dd><dt>最近同步</dt><dd>${esc(range.fetched_at?date(range.fetched_at,true):"—")}</dd><dt>数据状态</dt><dd>${range.stale?"已过期，建议重新同步":"有效"}</dd></div>${isAdmin()?`<div class="form-actions"><button type="button" class="button button-secondary" data-action="refresh-ranges">立即同步官方地址段</button></div>`:""}</div>`;
      return `${panel("可信与官方地址",`${tabBar}${body}`,{icon:"shield"})}`;
    }
    if(state.baselineTab==="candidates"){
      const items=state.candidates.filter(item=>!state.filters.search||`${item.domain} ${item.ip}`.toLowerCase().includes(state.filters.search.toLowerCase()));
      const rows=items.map(item=>`<tr><td>${domainCell(item.domain,item.resolver_name||"")}</td><td class="mono">${esc(item.ip)}</td><td><time class="mono" datetime="${esc(item.checked_at)}" title="${esc(date(item.checked_at,true))}">${esc(timeAgo(item.checked_at))}</time></td><td>${badge(item.severity)}</td><td>${item.official?.status==="pass"?'<span class="signal-chip signal-pass">官方段通过</span>':item.official?.status==="fail"?'<span class="signal-chip signal-fail">官方段越界</span>':item.official?.status==="unknown"?'<span class="signal-chip signal-unknown">官方段未同步</span>':'<span class="signal-chip signal-unknown">官方段未启用</span>'}</td><td><div class="table-actions">${isAdmin()?`<button class="text-button" data-action="approve-baseline" data-id="${safeId(item.observation_id)}" data-ip="${esc(item.ip)}">批准为可信</button>`:'<span class="text-muted">只读</span>'}</div></td></tr>`).join("");
      return `${panel("可信与官方地址",`${tabBar}${searchFilter("搜索域名或候选 IP")}${table(["域名 / DNS","候选地址","证据时间","等级","官方段","操作"],rows,empty("暂无候选地址","",{icon:"shield"}))}<div class="table-footer"><span>${num(items.length)} 个候选地址</span><span>批准后进入 90 天可信基线</span></div>`,{icon:"shield"})}`;
    }
    const items=state.baselines.filter(b=>!state.filters.search||`${b.domain} ${b.ip}`.toLowerCase().includes(state.filters.search.toLowerCase()));
    const groups=groupBaselines(items);
    const rows=groups.map(group=>{
      const sources=new Map();for(const b of group.items){const name=baselineSourceName(b.source);sources.set(name,(sources.get(name)||0)+1);}
      const sourceText=[...sources.entries()].map(([name,count])=>`${name} ${count}`).join(" · ");
      const created=group.items.map(b=>b.created_at).filter(Boolean).sort().at(-1);
      const expiry=group.items.map(b=>b.expires_at).filter(Boolean).sort()[0];
      const expired=expiry&&new Date(expiry).getTime()<Date.now();
      const ids=group.items.map(b=>b.id);
      const chips=group.items.slice().sort((a,b)=>String(a.ip).localeCompare(String(b.ip),undefined,{numeric:true})).map(b=>`<span class="baseline-ip"><span>${esc(b.ip)}</span>${isAdmin()?`<button type="button" data-action="delete-baseline" data-id="${safeId(b.id)}" aria-label="移出 ${esc(b.ip)}" title="移出此地址">×</button>`:""}</span>`).join("");
      return `<tr class="${expired?"row-disabled":""}"><td>${domainCell(group.domain,group.resolver)}</td><td><div class="ip-list">${chips}</div><div class="cell-sub">共 ${num(group.items.length)} 个地址</div></td><td><span class="baseline-source">${esc(sourceText)}</span></td><td><span class="mono">${esc(date(created))}</span><div class="cell-sub">最近加入</div></td><td><span class="mono">${esc(date(expiry))}</span><div class="cell-sub">${group.items.length>1?"最早到期":"到期时间"}${expired?" · 已过期":""}</div></td><td><div class="table-actions">${isAdmin()?`<button class="text-button danger" data-action="delete-baseline-group" data-ids="${ids.map(safeId).join(",")}">全部移出</button>`:'<span class="text-muted">只读</span>'}</div></td></tr>`;
    }).join("");
    return `${panel("可信与官方地址",`${tabBar}${searchFilter("搜索域名或 IP 地址")}${table(["域名 / DNS","可信地址","确认来源","加入时间","有效期至","操作"],rows,empty(state.filters.search?"没有匹配的基线":"尚未建立可信基线",state.filters.search?"":"",{icon:"shield",action:state.filters.search?"clear-filters":"view-candidates",button:state.filters.search?"清除筛选":"查看候选地址"}))}<div class="table-footer"><span>共 ${num(items.length)} 个地址 · ${num(groups.length)} 个域名/DNS</span></div>`,{icon:"shield"})}`;
  }
  function renderResolvers() {
    const rows=state.resolvers.map(r=>{const h=r.health||{};const rate=h.queries?Math.round((h.ok/h.queries)*100):null;return `<tr class="${r.enabled?"":"row-disabled"}"><td><div class="cell-main">${esc(r.name)}</div><div class="cell-sub">${r.enabled?"已启用":"已停用"}</div></td><td>${badge(r.role==="reference"?"low":"normal",r.role==="reference"?"独立参照":"企业 DNS")}${r.role==="reference"&&r.independent===false?'<div class="cell-sub">参照去重排除</div>':""}</td><td><span class="mono">${esc(r.address)}${r.transport==="doh"?"":`:${esc(r.port || 53)}`}</span>${r.transport==="doh"?`<div class="cell-sub mono">${esc(r.doh_url)}</div>`:""}</td><td><span class="baseline-source">${esc((r.transport || "udp").toUpperCase())}</span></td><td>${h.queries?`<span class="mono">${num(h.ok)}/${num(h.queries)}</span>${rate!==null?`<div class="cell-sub">${rate}% 成功 · ${h.avg_latency_ms!==null&&h.avg_latency_ms!==undefined?`${h.avg_latency_ms} ms`:"—"}</div>`:""}<div class="cell-sub">${esc(timeAgo(h.last_checked_at))}</div>`:'<span class="text-muted">暂无数据</span>'}</td><td>${isAdmin()?`<div class="table-actions"><button class="text-button" data-action="edit-resolver" data-id="${safeId(r.id)}">编辑</button><button class="text-button" data-action="toggle-resolver" data-id="${safeId(r.id)}">${r.enabled?"停用":"启用"}</button><button class="icon-button" data-action="delete-resolver" data-id="${safeId(r.id)}" aria-label="删除 ${esc(r.name)}">${icon("trash")}</button></div>`:'<span class="text-muted">只读</span>'}</td></tr>`;}).join("");
    return `${panel("解析服务器",`${table(["服务器名称","用途","地址 / DoH 端点","传输方式","近 24 小时","操作"],rows,empty("暂无 DNS 服务器","",{icon:"server",...(isAdmin()?{action:"add-resolver",button:"添加 DNS 服务器"}:{})}))}<div class="table-footer"><span>${num(state.resolvers.filter(r=>r.role==="monitored"&&r.enabled).length)} 台企业 DNS · ${num(state.resolvers.filter(r=>r.role==="reference"&&r.enabled).length)} 台独立参照</span></div>`,{})}`;
  }
  function renderSettings() {
    const s=state.smtp?.settings||{},templates=state.smtp?.templates||{};
    const templateOptions=Object.entries(templates).map(([key,item])=>[key,item.name]);
    const securityOptions=[["starttls","STARTTLS（推荐）"],["ssl","SSL / TLS"],["none","不加密（仅限可信内网）"]];
    const severityOptions=[["low","低危及以上"],["medium","中危及以上"],["high","仅高危"],["fault","可用性故障及以上"]];
    // SMTP 密码仅由环境变量注入；页面只显示配置状态，不伪造可保存密码的输入框。
    const passwordNote=`SMTP 密码：${state.smtp?.password_configured ? "已配置" : "未配置"} ${infoHelp("SMTP 密码", "需要认证时，由部署管理员设置 DNSWATCH_SMTP_PASSWORD，并重启 Web 和采集服务。无认证的内网中继无需配置。")}`;
    const smtpForm=`<form data-form="smtp"><div class="settings-form"><label class="checkbox-field"><input type="checkbox" name="enabled"${s.enabled?" checked":""}><span>启用邮件告警</span></label><div class="form-grid">${field("host","SMTP 主机",s.host,{placeholder:"mail.intranet.local",maxlength:255,hint:"主机名或固定 IP，不含协议和路径。"})}${field("port","端口",s.port||25,{type:"number",min:1,max:65535})}</div><div class="form-grid">${selectField("security","加密方式",securityOptions,s.security||"starttls")}${selectField("template","邮件模板",templateOptions,s.template||"card")}</div><div class="form-grid">${field("username","SMTP 用户名",s.username,{placeholder:"可选",maxlength:255})}${field("sender","发件人",s.sender,{placeholder:"dnswatch@example.com",maxlength:320})}</div>${field("recipients","收件人",(s.recipients||[]).join("\n"),{textarea:true,placeholder:"noc@example.com\nsecurity@example.com",requirement:"一行一个，最多20个邮箱。",maxlength:4000})}${selectField("min_severity","最低发送等级",severityOptions,s.min_severity||"low","低于该等级的告警只保留在页面，不发邮件。")}<p class="settings-note">${passwordNote}</p><div class="form-actions"><button type="submit" class="button button-primary">保存邮件设置</button><button type="button" class="button button-secondary" data-action="test-email">测试已保存配置</button><button type="button" class="button button-secondary" data-action="preview-email">预览所选模板</button></div></div><div class="form-error" hidden></div></form>`;
    const range=state.ranges.find(item=>item.source==="microsoft365")||{};
    // 官方来源由后端固定；界面只暴露同步状态和动作，不提供自定义 URL 输入。
    const rangePanel=panel("微软官方地址段",`<div class="settings-form"><div class="evidence-kv"><dt>来源</dt><dd>Microsoft 365</dd><dt>同步状态</dt><dd>${range.count?`${num(range.count)} 个 CIDR`:"尚未同步"}</dd><dt>最近同步</dt><dd>${esc(range.fetched_at?date(range.fetched_at,true):"—")}</dd><dt>数据状态</dt><dd>${range.stale?"已过期，建议重新同步":"有效"}</dd></div><div class="form-actions"><button type="button" class="button button-secondary" data-action="refresh-ranges">立即同步官方地址段</button></div></div>`,{icon:"shield"});
    const account=panel("账户与安全",`<div class="settings-form"><p class="settings-note">当前用户：<strong>${esc(state.user?.username||"—")}</strong>（${esc(state.user?.role||"admin")}）。</p><div class="form-actions"><button type="button" class="button button-secondary" data-action="auth">修改登录密码</button><button type="button" class="button button-secondary" data-action="logout">退出登录</button></div></div>`,{icon:"lock"});
    const notifications=state.notifications||[];
    const notificationRows=notifications.map(item=>`<tr><td><span class="mono">${esc(date(item.created_at))}</span></td><td>${esc(item.domain||"—")}</td><td>${esc(item.event==="escalated"?"等级升级":"新建告警")}</td><td>${badge(item.severity)}</td><td>${badge(item.status==="sent"?"normal":item.status==="failed"?"fail":"unknown",notificationName(item.status))}</td><td>${num(item.attempts||0)} 次${item.last_error?`<div class="cell-sub">${esc(item.last_error)}</div>`:""}</td></tr>`).join("");
    const notificationPanel=panel("通知队列",`${table(["时间","域名","事件","等级","状态","尝试/错误"],notificationRows,empty("暂无邮件通知记录","",{icon:"bell"}))}`,{icon:"bell"});
    const rulesPanel=panel("检测规则",`<div class="settings-form"><div class="form-actions"><button type="button" class="button button-secondary" data-action="detection-help">查看完整检测逻辑</button></div></div>`,{icon:"code"});
    return `${workerWarning()}<div class="settings-grid">${panel("邮件告警",smtpForm,{icon:"bell",help:"在告警新建或等级升级时发送；恢复暂不发送通知。"})}${rangePanel}${notificationPanel}${rulesPanel}${account}</div>`;
  }
  function renderUsers() {
    const items=state.users.filter(u=>!state.filters.search||u.username.toLowerCase().includes(state.filters.search.toLowerCase()));
    const self=String(state.user?.id||"");
    const rows=items.map(u=>`<tr class="${u.enabled?"":"row-disabled"}"><td><div class="cell-main">${esc(u.username)}${String(u.id)===self?'<span class="baseline-source">当前账号</span>':""}</div><div class="cell-sub">ID ${esc(u.id)}</div></td><td>${badge(u.role==="admin"?"normal":"low",u.role==="admin"?"管理员":"只读")}</td><td>${u.enabled?badge("normal","启用"):badge("unknown","停用")}</td><td><span class="mono">${esc(date(u.created_at))}</span></td><td><span class="mono">${esc(u.last_login_at?date(u.last_login_at,true):"从未登录")}</span></td><td><div class="table-actions">${String(u.id)===self?'<span class="text-muted">使用右上角修改密码</span>':`<button class="text-button" data-action="edit-user" data-id="${safeId(u.id)}">编辑</button><button class="text-button" data-action="toggle-user" data-id="${safeId(u.id)}">${u.enabled?"停用":"启用"}</button><button class="text-button danger" data-action="delete-user" data-id="${safeId(u.id)}">删除</button>`}</div></td></tr>`).join("");
    return `${panel("用户账号",`${searchFilter("搜索用户名")}${table(["用户名","角色","状态","创建时间","最近登录","操作"],rows,empty("暂无用户","点击右上角添加用户，为运维人员开设账号。",{icon:"key"}))}<div class="table-footer"><span>共 ${num(items.length)} 个账号</span><span>至少保留一个启用的管理员</span></div>`,{description:"管理员可管理全部功能；只读用户只能查看数据",icon:"key",tools:`<button class="button button-secondary button-small" data-action="add-user">${icon("plus")}添加用户</button>`})}`;
  }
  function userForm(id) {
    const u=state.users.find(item=>String(item.id)===String(id))||{};
    const editing=!!u.id;
    showModal(editing?"编辑用户":"添加用户",`<form data-form="user" data-id="${safeId(u.id)}"><div class="modal-body"><p class="form-intro">管理员拥有全部配置权限；只读用户只能查看目标、解析记录、告警与证据。</p>${field("username","用户名",u.username,{required:true,readonly:editing,placeholder:"例如：noc-user",maxlength:64,hint:editing?"用户名创建后不能修改。":"3–64 位字母、数字或 . _ @ -。"})}<div class="form-grid"><div class="form-field"><label for="field-user-role">角色</label><select id="field-user-role" name="role"><option value="viewer"${u.role!=="admin"?" selected":""}>只读用户</option><option value="admin"${u.role==="admin"?" selected":""}>管理员</option></select></div>${field("password",editing?"重置密码（可选）":"初始密码","",{type:"password",required:!editing,min:10,maxlength:256,hint:editing?"留空则不修改；修改后该用户所有会话失效。":"至少 10 个字符。"})}</div><label class="checkbox-field"><input type="checkbox" name="enabled"${u.enabled!==false?" checked":""}><span>启用此账号</span></label><div class="form-error" hidden></div></div>${formActions(editing?"保存用户":"创建用户")}</form>`);
  }
  function render() {
    $("#page-title").textContent=names[state.view];
    $$(".nav-item").forEach(el=>{el.classList.toggle("active",el.dataset.view===state.view);el.setAttribute("aria-current",el.dataset.view===state.view?"page":"false");});
    $("#nav-settings").hidden=!isAdmin();$("#nav-users").hidden=!isAdmin();
    $("#primary-button").hidden=!isAdmin()||!["overview","targets","resolvers"].includes(state.view);$("#primary-label").textContent=primaryAction().label;
    $("#view").innerHTML=({overview:renderOverview,targets:renderTargets,observations:renderObservations,alerts:renderAlerts,baselines:renderBaselines,resolvers:renderResolvers,settings:renderSettings,users:renderUsers})[state.view]();$("#view").setAttribute("aria-busy","false");
    $("#target-count").textContent=num(state.targets.length);
    const open=Number(state.dashboard?.summary?.open_alerts)||0;$("#alert-count").textContent=num(open);$("#alert-count").hidden=!open;
    const online=!!state.dashboard?.worker?.online;
    $("#sidebar-worker").textContent=online?"采集服务在线":"采集服务离线";$("#sidebar-worker-dot").className=`status-dot ${online?"online":"offline"}`;
    $("#connection-status").innerHTML=`<i class="status-dot ${online?"online":"offline"}"></i><span>${online?"持续监测中":"等待采集"}</span>`;
  }
  async function refresh(quiet = false) {
    if(state.view==="settings" && state.smtpDirty){if(!quiet)toast("请先保存邮件设置，刷新已暂停。");return;}
    if(state.busy) {state.needsRefresh=true;return;}state.busy=true;$("#refresh-button").classList.add("spinning");$("#refresh-button").disabled=true;
    try {
      const current=state.view;
      const params=new URLSearchParams();
      if(current==="observations"){params.set("limit","100");if(state.filters.target_id)params.set("target_id",state.filters.target_id);}
      if(current==="alerts"&&state.filters.alert_status)params.set("status",state.filters.alert_status);
      if(["observations","alerts"].includes(current)&&state.filters.severity)params.set("severity",state.filters.severity);
      const extra=current==="observations" ? `/api/observations?${params}` : current==="alerts" ? `/api/alerts?${params}` : null;
      const extraRequest=extra ? api(extra)
        : current==="baselines" ? Promise.all([api("/api/baselines"),api("/api/ranges"),api("/api/baselines/candidates")])
        : current==="settings" ? Promise.all([api("/api/notifications/settings"),api("/api/ranges"),api("/api/notifications?limit=30")])
        : current==="users" ? api("/api/users")
        : Promise.resolve(null);
      const [dashboard,targets,resolvers,more]=await Promise.all([api("/api/dashboard"),api("/api/targets"),api("/api/resolvers"),extraRequest]);
      state.dashboard=dashboard;state.targets=targets?.items||[];state.resolvers=resolvers?.items||[];
      if(current==="observations") state.observations=more?.items||[];
      if(current==="alerts") state.alerts=more?.items||[];
      if(current==="baselines"){state.baselines=more?.[0]?.items||[];state.ranges=more?.[1]?.sources||[];state.candidates=more?.[2]?.items||[];}
      if(current==="settings"){if(!state.smtpDirty)state.smtp=more?.[0]||null;state.ranges=more?.[1]?.sources||[];state.notifications=more?.[2]?.items||[];}
      if(current==="users") state.users=more?.items||[];
      state.loaded=true;notice();if(current===state.view && !(current==="settings" && state.smtpDirty)) render();
      $("#updated-at").textContent=`更新于 ${new Date().toLocaleTimeString("zh-CN",{hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false})} · 每 15 秒自动刷新`;
    } catch(error) {
      notice(error.message || "暂时无法读取数据，请检查服务是否在线。");
      $("#connection-status").innerHTML='<i class="status-dot offline"></i><span>连接异常</span>';
      if(!state.loaded){render();$("#view").setAttribute("aria-busy","false");}
      if(!quiet&&state.loaded) toast(error.message,true);
    } finally {state.busy=false;$("#refresh-button").classList.remove("spinning");$("#refresh-button").disabled=false;if(state.needsRefresh){state.needsRefresh=false;queueMicrotask(()=>refresh(true));}}
  }
  function navigate(view) {
    if(!names[view]) view="overview";
    if(!isAdmin() && (view==="settings"||view==="users")) view="overview";
    const changed=state.view!==view;if(changed&&state.smtpDirty){if(!confirm("邮件设置尚未保存，离开会放弃这些更改。")){history.replaceState(null,"",`#${state.view}`);return;}state.smtpDirty=false;}state.view=view;state.filters.search="";
    if(changed) state.filters.severity="";
    if(changed) state.filters.signal="";
    if(location.hash!==`#${view}`) history.replaceState(null,"",`#${view}`);
    $("#sidebar").classList.remove("open");$("#mobile-scrim").hidden=true;
    if(state.loaded)render();refresh(true);
  }
  function showModal(title, content) {$("#modal-title").textContent=title;$("#modal-body").innerHTML=content;const modal=$("#modal");if(!modal.open)modal.showModal();fillIcons(modal);}
  // hint 是按需解释；requirement 是完成输入必需的格式/限制，始终展示并关联到控件。
  const field = (name,label,value="",options={}) => {
    const id=`field-${name}`,note=`${id}-requirement`;
    const common=`id="${esc(id)}" name="${esc(name)}" ${options.required?"required":""} ${options.requirement?`aria-describedby="${esc(note)}"`:""} placeholder="${esc(options.placeholder||"")}" maxlength="${options.maxlength||4000}"`;
    const control=options.textarea ? `<textarea ${common}>${esc(value)}</textarea>` : `<input ${common} type="${options.type||"text"}" value="${esc(value)}" ${options.readonly?"readonly":""} ${options.min!==undefined?(options.type==="password"?`minlength="${options.min}"`:`min="${options.min}"`):""} ${options.max!==undefined?`max="${options.max}"`:""} ${options.step!==undefined?`step="${options.step}"`:""} autocomplete="${options.type==="password"?(name==="current_password"?"current-password":"new-password"):"off"}">`;
    return `<div class="form-field"><div class="field-heading"><label for="${esc(id)}">${esc(label)}${options.required?'<span class="required">*</span>':""}</label>${options.hint?infoHelp(label,options.hint):""}</div>${control}${options.requirement?`<small id="${esc(note)}">${esc(options.requirement)}</small>`:""}</div>`;
  };
  const selectField = (name,label,options,value,hint="") => `<div class="form-field"><div class="field-heading"><label for="field-${esc(name)}">${esc(label)}</label>${hint?infoHelp(label,hint):""}</div><select id="field-${esc(name)}" name="${esc(name)}">${options.map(([key,text])=>`<option value="${esc(key)}"${String(value)===String(key)?" selected":""}>${esc(text)}</option>`).join("")}</select></div>`;
  const formActions=(label="保存设置")=>`<div class="form-actions"><button type="button" class="button button-secondary" data-action="close-modal">取消</button><button type="submit" class="button button-primary">${esc(label)}</button></div>`;
  // 折叠不会禁用输入；所有原有策略值仍随表单保存，避免收起高级项后重置配置。
  function targetForm(id) {
    const t=state.targets.find(t=>String(t.id)===String(id))||{};
    showModal(t.id?"编辑监控目标":"添加监控目标",`<form data-form="target" data-id="${safeId(t.id)}"><div class="modal-body">${field("domain","监控域名",t.domain,{required:true,placeholder:"www.example.com",requirement:"不含协议、端口或路径。",maxlength:253})}<div class="form-grid">${field("interval_seconds","采样间隔（秒）",t.interval_seconds||300,{required:true,type:"number",min:30,max:86400,hint:"普通网站建议 300 秒，关键网站可设 60 秒。"})}${field("https_path","HTTPS 检测路径",t.https_path||"/",{required:true,placeholder:"/",hint:"探测固定连接返回 IP 的 443 端口。",maxlength:2048})}</div><details class="form-group"><summary>网页特征（可选）</summary><div class="form-group-body">${field("expected_title","预期标题特征",t.expected_title,{placeholder:"例如：企业服务门户",hint:"验证标题中是否包含这段稳定文字。",maxlength:500})}${field("expected_text","预期页面文字",t.expected_text,{textarea:true,placeholder:"选择页面中长期稳定的一小段文字",maxlength:2000})}${field("allowed_redirect_hosts","允许的跳转域名",(t.allowed_redirect_hosts||[]).join("\n"),{textarea:true,placeholder:"login.example.com\nwww.example.com",requirement:"一行一个，最多20个。",hint:"允许的跨域跳转只记录结果，不继续抓取该网站。",maxlength:6000})}</div></details><details class="form-group"><summary>高级检测设置</summary><div class="form-group-body"><div class="form-field"><div class="field-heading"><label for="field-ip_families">地址族</label>${infoHelp("地址族", "auto 会保留 AAAA 记录；本机无对应出口的地址只做 DNS 比对，不做 TLS/网页验证。")}</div><select id="field-ip_families" name="ip_families"><option value="auto"${(!t.ip_families||t.ip_families==="auto")?" selected":""}>自动 · 同时查询 A / AAAA</option><option value="ipv4"${t.ip_families==="ipv4"?" selected":""}>仅 IPv4</option><option value="ipv6"${t.ip_families==="ipv6"?" selected":""}>仅 IPv6</option></select></div><div class="form-field"><div class="field-heading"><label for="field-official_ranges">官方地址段</label>${infoHelp("官方地址段", "启用后，解析 IP 不在官方 CIDR 范围内会升级为疑似污染；地址段在系统设置中同步。")}</div><select id="field-official_ranges" name="official_ranges"><option value=""${!t.official_ranges?" selected":""}>不使用</option><option value="microsoft365"${t.official_ranges==="microsoft365"?" selected":""}>Microsoft 365 官方地址段</option></select></div><div class="form-grid"><div class="form-field"><div class="field-heading"><label for="field-content_mode">响应类型</label>${infoHelp("响应类型", "自动模式会按返回的 Content-Type 选择指纹提取器。")}</div><select id="field-content_mode" name="content_mode"><option value="auto"${(!t.content_mode||t.content_mode==="auto")?" selected":""}>自动识别 HTML / 文本</option><option value="html"${t.content_mode==="html"?" selected":""}>仅 HTML 页面</option><option value="text"${t.content_mode==="text"?" selected":""}>仅纯文本响应</option><option value="redirect"${t.content_mode==="redirect"?" selected":""}>仅校验跳转</option></select></div><div class="form-field"><div class="field-heading"><label class="checkbox-field"><input type="checkbox" name="strict_assets"${t.strict_assets!==false?" checked":""}><span>严格校验外部资源</span></label>${infoHelp("严格资源校验", "新增外部脚本或表单域名会升级风险。")}</div></div></div><div class="form-grid">${field("text_similarity","正文相似度阈值",t.text_similarity??0.85,{type:"number",min:0.5,max:1,step:"0.01",hint:"4-gram 相似度低于该值时判定内容漂移，默认 0.85。"})}${field("structure_similarity","DOM 结构相似度阈值",t.structure_similarity??0.90,{type:"number",min:0.5,max:1,step:"0.01",hint:"标签 3-gram 相似度阈值，默认 0.90。"})}</div>${field("request_timeout","单次页面超时（秒）",t.request_timeout||10,{type:"number",min:3,max:30,hint:"大页面或跨境站点建议 10–20 秒。"})}<label class="checkbox-field"><input type="checkbox" name="allow_private"${t.allow_private?" checked":""}><span>允许访问此域名的内网地址<small>仅在确需监控内网站点时启用；环回、链路本地等地址始终禁止。</small></span></label></div></details><label class="checkbox-field"><input type="checkbox" name="enabled"${t.enabled!==false?" checked":""}><span>保存后启用持续监控</span></label><div class="form-error" hidden></div></div>${formActions(t.id?"保存更改":"添加目标")}</form>`);
  }
  function strategyDetails(id) {
    const t=state.targets.find(t=>String(t.id)===String(id));if(!t)return;
    const mode={auto:"自动识别 HTML / 文本",html:"仅 HTML",text:"仅纯文本",redirect:"仅校验跳转"}[t.content_mode]||"自动识别";
    showModal(`检测策略 · ${t.domain}`,`<div class="modal-body">${kv([["检测路径",t.https_path||"/"],["采样间隔",t.interval_seconds?`${t.interval_seconds} 秒`:"—"],["请求超时",t.request_timeout?`${t.request_timeout} 秒`:"—"],["地址族",t.ip_families==="ipv4"?"仅 IPv4":t.ip_families==="ipv6"?"仅 IPv6":"A + AAAA"],["内容模式",mode],["严格资源",t.strict_assets!==false?"是":"否"],["正文相似度阈值",t.text_similarity??0.85],["结构相似度阈值",t.structure_similarity??0.90],["预期标题",t.expected_title||"未配置"],["预期正文",t.expected_text||"未配置"],["允许跳转",(t.allowed_redirect_hosts||[]).join("、")||"未配置"],["官方地址段",t.official_ranges==="microsoft365"?"Microsoft 365":"未启用"],["允许内网地址",t.allow_private?"是":"否"],["启用状态",t.enabled?"监控中":"已暂停"]])}<div class="form-actions"><button type="button" class="button button-primary" data-action="edit-target" data-id="${safeId(t.id)}">编辑配置</button><button type="button" class="button button-secondary" data-action="close-modal">关闭</button></div></div>`);
  }
  function resolverForm(id) {
    const r=state.resolvers.find(r=>String(r.id)===String(id))||{};
    showModal(r.id?"编辑 DNS 服务器":"添加 DNS 服务器",`<form data-form="resolver" data-id="${safeId(r.id)}"><div class="modal-body">${field("name","服务器名称",r.name,{required:true,placeholder:"例如：总部 · 供应商线路 DNS",maxlength:80})}<div class="form-grid"><div class="form-field"><label for="field-role">用途<span class="required">*</span></label><select id="field-role" name="role"><option value="monitored"${r.role!=="reference"?" selected":""}>企业 DNS · 被监控</option><option value="reference"${r.role==="reference"?" selected":""}>独立参照</option></select></div><div class="form-field"><label for="field-transport">传输方式</label><select id="field-transport" name="transport"><option value="udp"${!r.transport||r.transport==="udp"?" selected":""}>UDP</option><option value="tcp"${r.transport==="tcp"?" selected":""}>TCP</option><option value="doh"${r.transport==="doh"?" selected":""}>DoH · HTTPS</option></select></div></div><div class="form-divider"></div>${field("address","服务器 IP",r.address,{required:true,placeholder:"填写 IPv4 或 IPv6 地址",hint:"DoH 使用这个地址建立连接，避免再次通过系统 DNS 解析。"})}${field("port","DNS 端口",r.port||53,{required:true,type:"number",min:1,max:65535,hint:"仅用于 UDP / TCP；DoH 端口由 HTTPS URL 决定。"})}<div id="doh-fields">${field("doh_url","DoH HTTPS 地址",r.doh_url,{type:"url",placeholder:"https://dns.example.com/dns-query",requirement:"HTTPS 地址，仅支持443端口。",hint:"证书按 URL 中的域名验证，连接使用上方固定 IP。",maxlength:2048})}</div><label class="checkbox-field"><input type="checkbox" name="enabled"${r.enabled!==false?" checked":""}><span>启用此服务器</span></label><div class="form-error" hidden></div></div>${formActions(r.id?"保存更改":"添加服务器")}</form>`);
    const form=$('form[data-form="resolver"]');
    const sync=()=>{const reference=form.elements.role.value==="reference";if(reference)form.elements.transport.value="doh";form.elements.transport.disabled=reference;const doh=form.elements.transport.value==="doh";$("#doh-fields").hidden=!doh;form.elements.doh_url.required=doh;form.elements.port.disabled=doh;};
    form.elements.role.addEventListener("change",sync);form.elements.transport.addEventListener("change",sync);sync();
  }
  async function logout() {try{await api("/api/auth/logout",{method:"POST"});}catch{/* session may already be gone */}location.replace("/login");}
  async function testEmail(button) {button.disabled=true;try{const result=await api("/api/notifications/test?severity=high",{method:"POST"});toast(`测试邮件已发送至 ${(result.recipients||[]).join("、")}。`);}catch(error){toast(error.message,true);}finally{button.disabled=false;}}
  function previewEmail() {const form=document.querySelector('form[data-form="smtp"]');const template=form?.elements.template?.value||"card";window.open(`/api/notifications/preview?template=${encodeURIComponent(template)}&severity=high`,"_blank","noopener");}
  function detectionHelp() {showModal("检测逻辑说明",`<div class="help-content"><h3>DNS 信号</h3><p>可信基线外的新 IP 为低危变化；无法验证的 IPv6 只记未验证。至少两个独立参照才计算共识/分歧。受限地址、NXDOMAIN 矛盾、官方地址段越界会提升风险；查询超时/失败属于可用性故障。</p><h3>TLS 信号</h3><p>域名不匹配、信任链失败、证书不可信为中危；证书过期、连接失败、超时为可用性故障；无法验证保持未知。同一 IP 同时有参照强分歧或官方段越界时，TLS 身份异常升级为高危。</p><h3>网页内容</h3><p>配置的标题/正文锚点必须命中；危险跳转、外部表单、严格模式外部脚本会提升风险。有响应指纹时使用正文 4-gram 相似度（<0.65 失败，<0.85 低危）、DOM 3-gram（<0.75 失败，<0.90 低危）和元素比例；旧记录回退到文本相似度。meta/安全头变化为低危，body/inline hash 只作证据。</p><h3>基线与官方段</h3><p>自动候选要求 DNS 成功、参照共识、TLS 通过、抓到页面、内容不失败、不是受限地址且不在官方段外。官方地址段是厂商级 CIDR 参考，不进入可信基线页面，也不直接授信 IP。人工批准要求 24 小时内、配置未变、TLS 通过且内容无异常；目前人工批准不强制官方段。</p><h3>告警</h3><p>低危/中危/故障需连续 2 次同签名，高危立即建立。确认只改状态，不删证据。连续 2 次完整正常才恢复，高危还要求至少 2 个可用参照；未知状态不会恢复高危。</p><h3>通知</h3><p>告警新建或升级进入通知队列，按最低等级过滤，Worker 发送；失败最多重试 5 次，超过 24 小时跳过。恢复暂不发邮件。</p></div><div class="form-actions"><button class="button button-primary" data-action="close-modal">知道了</button></div>`);}
  async function refreshRanges(button) {button.disabled=true;try{const result=await api("/api/ranges/refresh",{method:"POST"});toast(`已同步 ${result.count} 个官方 CIDR。`);await refresh(true);}catch(error){toast(error.message,true);}finally{button.disabled=false;}}
  function passwordForm() {showModal("修改登录密码",`<form data-form="password"><div class="modal-body"><p class="form-intro">修改后其他已登录会话会立即失效，当前会话保留。</p>${field("current_password","当前密码","",{type:"password",required:true,maxlength:256})}${field("new_password","新密码","",{type:"password",required:true,min:10,maxlength:256,requirement:"至少10个字符。"})}${field("confirm_password","确认新密码","",{type:"password",required:true,maxlength:256})}<div class="form-error" hidden></div></div>${formActions("更新密码")}</form>`);}
  function showHelp() {showModal("开始使用 DNS Monitor",`<div class="help-content"><h3>三步开始监测</h3><ol><li>在“DNS 配置”中添加企业内网实际使用的 DNS，建议同时添加两家独立参照。</li><li>添加需要保护的业务域名，配置采样间隔与稳定的网页特征。</li><li>在应用运行环境中启动持续采集服务。</li></ol><pre>python -m dnswatch worker</pre><p>Web 页面负责配置、查询和证据查看；采集服务执行定时检查与手动扫描。每条解析观测包含 A 与 AAAA 两类查询。</p><h3>如何理解验证结果</h3><p>新 IP 首先作为变化观察。TLS 校验、网页特征及独立参照共同提供证据。证书过期、解析超时等故障与疑似污染分开显示。</p><h3>学习与可信基线</h3><p>建议用 30 天观察正常变化，但从首日就检测异常。历史出现过的地址不会直接进入白名单；请在解析证据中核实后批准基线。</p><h3>数据与范围</h3><p>观测记录覆盖本应用主动发出的查询，不能代表全部员工 DNS 请求。本版本不接入微步或其他第三方威胁情报。</p></div><div class="form-actions"><button class="button button-primary" data-action="close-modal">知道了</button></div>`);}
  let evidenceRequest=0;
  async function openEvidence(id) {
    if(id===undefined||id===null||id==="")return toast("此事件尚无关联的观测记录。",true);
    $("#evidence-title").textContent="解析证据";$("#evidence-body").innerHTML='<div class="initial-loading"><span class="spinner"></span>正在读取证据…</div>';const drawer=$("#evidence");if(!drawer.open)drawer.showModal();
    const request=++evidenceRequest;
    try{const data=await api(`/api/observations/${encodeURIComponent(id)}`);if(request!==evidenceRequest||!drawer.open)return;state.evidence=data;renderEvidence(data);}catch(error){if(request===evidenceRequest&&drawer.open)$("#evidence-body").innerHTML=empty("无法读取这条证据",error.message,{icon:"alert"});}
  }
  function kv(items) {const display=(v)=>Array.isArray(v)?v.map(display).join("、"):typeof v==="object"?JSON.stringify(v):String(v);return `<dl class="evidence-kv">${items.filter(([,v])=>v!==undefined&&v!==null&&v!=="").map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(display(v))}</dd>`).join("")}</dl>`;}
  // 风险原因是业务证据，不能当作冗余文案删除。算法参数、证书和原始数据可按需展开。
  function renderEvidence(o) {
    const dns=o.dns||{},result=o.result||{},endpoints=o.endpoints||[],references=o.references||[],ips=o.ips||dns.ips||[],reasons=o.reasons||result.reasons||[];
    $("#evidence-title").textContent=o.domain || "解析证据";
    const summary=`<div class="evidence-summary"><div class="domain-name">${icon("globe")}${esc(o.domain)}<span class="evidence-severity">${badge(o.severity||result.severity)}</span></div><div class="evidence-meta"><span>${esc(o.resolver_name||dns.resolver_name||"—")}</span><span>${esc(date(o.checked_at,true))}</span><span>${esc(categoryNames[o.category||result.category]||"观测结果")}</span></div><div class="evidence-signals">${[["DNS",result.signals?.dns],["TLS",result.signals?.tls],["网页特征",result.signals?.content]].map(([label,signal])=>`<span>${esc(label)} ${badge(signalStatus(signal),statusNames[signalStatus(signal)]||"未完成")}</span>`).join("")}</div>${reasons.length?`<ul class="evidence-reasons">${reasons.map(r=>`<li>${esc(r)}</li>`).join("")}</ul>`:""}</div>`;
    const cfg=result.config_snapshot?.target||{},per=result.per_ip||{},candidates=result.candidate_ips||[],official=result.signals?.dns?.official_ranges||{};
    const perRows=Object.entries(per).map(([ip,m])=>`<tr><td class="mono">${esc(ip)}</td><td>${badge(m.tls||"unknown",statusNames[m.tls]||"未完成")}</td><td>${badge(m.content||"unknown",statusNames[m.content]||"未完成")}</td><td class="mono">${m.content_similarity==null?"—":esc(m.content_similarity)}</td><td class="mono">${m.structure_similarity==null?"—":esc(m.structure_similarity)}</td><td>${candidates.includes(ip)?'<span class="signal-chip signal-pass">是</span>':'<span class="text-muted">否</span>'}</td><td>${m.skipped?'<span class="signal-chip signal-unknown">地址族不可达</span>':'—'}</td></tr>`).join("");
    const explainSection=`<details class="evidence-section evidence-fold"><summary>判定参数</summary><div class="evidence-content">${kv([["内容模式",({auto:"自动识别",html:"仅 HTML",text:"纯文本",redirect:"仅跳转"})[cfg.content_mode]||"自动识别"],["地址族",cfg.ip_families==="ipv4"?"仅 IPv4":cfg.ip_families==="ipv6"?"仅 IPv6":"A + AAAA"],["严格资源",cfg.strict_assets===false?"否":"是"],["正文阈值",cfg.text_similarity??0.85],["结构阈值",cfg.structure_similarity??0.90],["预期标题锚点",cfg.expected_title||"未配置"],["预期正文锚点",cfg.expected_text||"未配置"],["允许跳转",(cfg.allowed_redirect_hosts||[]).join("、")||"未配置"],["官方地址段",official.source?`${official.source} · ${official.status}`:"未启用"],["基线候选",result.baseline_eligible?"满足候选条件":"不满足候选条件"],["候选 IP",candidates.join("、")||"无"]])}${infoHelp("基线候选", "候选需至少两个独立参照支持、TLS 通过、成功获取页面且无内容异常。候选状态不等同于已写入可信基线。")}</div></details>`;
    const records=dns.records||[];
    const dnsTable=records.length?table(["记录类型","名称","返回值","TTL"],records.map(r=>`<tr><td class="mono">${esc(r.type)}</td><td class="mono">${esc(r.name)}</td><td class="mono">${esc(r.value)}</td><td class="mono">${esc(r.ttl)}</td></tr>`).join("")):"";
    const dnsSection=`<details class="evidence-section evidence-fold"><summary>DNS 查询证据</summary><div class="evidence-content">${kv([["查询状态",statusNames[dns.status]||dns.status],["连接方式",dns.transport?.toUpperCase()],["耗时",dns.latency_ms!==undefined?`${Number(dns.latency_ms).toFixed(1)} ms`:null],["官方地址段",(result.signals?.dns?.official_ranges?.status)==="pass"?"通过":(result.signals?.dns?.official_ranges?.status)==="fail"?"不在官方范围":(result.signals?.dns?.official_ranges?.status)==="unknown"?"尚未同步":null],["官方段来源",result.signals?.dns?.official_ranges?.source],["不在官方段",result.signals?.dns?.official_ranges?.outside_ips],["异常说明",dns.error]])}</div>${dnsTable}${!records.length?'<div class="evidence-content text-muted">本次查询没有返回地址记录。</div>':""}</details>`;
    const refSection=`<details class="evidence-section evidence-fold"><summary>独立参照</summary><div class="evidence-content">${references.length?references.map(r=>`<div class="endpoint-block"><div class="endpoint-heading"><span>${esc(r.resolver_name||r.name||"独立参照")}</span>${badge(r.status==="ok"?"pass":r.status==="nxdomain"?"low":"unknown",statusNames[r.status]||r.status)}</div><div class="ip-list">${ipChips(r.ips||[])}</div>${r.error?`<p class="check-reason">${esc(r.error)}</p>`:""}</div>`).join(""): '<p class="check-reason">没有可用的独立参照证据。请配置参照服务，并检查网络连通性。</p>'}</div></details>`;
    const endpointSection=`<details class="evidence-section evidence-fold"><summary>TLS 与网页验证</summary><div class="evidence-content">${endpoints.length?endpoints.map(e=>{const tls=e.tls||{},content=e.content||{},assessed=contentDecision(result,e),per=result.per_ip?.[e.ip]||{},skipped=!!e.skipped||tls.status==="skipped"||content.status==="skipped";return `<div class="endpoint-block"><div class="endpoint-heading"><span class="mono">${esc(e.ip)}</span></div><div class="check-row">TLS 身份验证 ${badge(tls.status||"unknown",statusNames[tls.status]||"未完成")}</div>${tls.reason?`<p class="check-reason">${esc(tls.reason)}</p>`:""}<details class="certificate-details"><summary>证书详情</summary>${kv([["证书主题",tls.subject],["签发机构",tls.issuer],["有效期至",tls.not_after],["SAN 域名",tls.san],["证书指纹",tls.fingerprint]])}</details><div class="check-row">网页特征判定 ${badge(assessed,statusNames[assessed]||"未完成")}</div>${content.fingerprint?`<p class="check-reason">内容指纹 ${esc(content.kind||"unknown")} · 正文相似度 ${per.content_similarity==null?"—":esc(per.content_similarity)} · 结构相似度 ${per.structure_similarity==null?"—":esc(per.structure_similarity)}${per.asset_escalation?" · 外部资源已升级":""}</p>`:""}${content.reason?`<p class="check-reason">${esc(content.reason)}</p>`:""}${assessed==="unknown"&&content.status==="pass"?'<p class="check-reason">页面已获取，但尚缺少可用的业务特征或可信基线，无法确认内容是否符合预期。</p>':""}${kv([["验证范围",skipped?"地址族不可达，仅 DNS 验证":null],["页面获取",statusNames[content.status]||content.status],["响应类型",content.kind],["页面标题",content.title],["HTTP 状态",content.status_code],["最终地址",content.final_url],["跳转域名",content.redirect_hosts],["脚本来源",content.script_hosts],["表单目标",content.form_hosts],["链接资源",content.link_hosts],["图片资源",content.img_hosts],["采集受限",content.truncated?"响应达到大小限制，内容判断可能不完整":null]])}</div>`;}).join(""): '<p class="check-reason">未完成目标 IP 验证。查询无地址、目标受限或网络错误时会保留此状态。</p>'}</div></details>`;
    const stamp=parsedDate(o.checked_at),stale=!stamp||!Number.isFinite(stamp.getTime())||stamp.getTime()<Date.now()-86400000;
    // 批准条件保留在确认流程和禁用原因中；列表只常驻真正的信任后果。
    const approve=isAdmin()&&ips.length?`<div class="approve-box"><h3>加入可信基线</h3><p>批准后将在有效期内信任该地址；请先核实业务归属。</p>${ips.map((ip,index)=>{
      const e=endpoints.find(item=>item.ip===ip)||{};
      const blocker=stale?"证据已超过24小时，请重新采集。":(o.status||dns.status)!=="ok"?"DNS 查询未完整成功，请重新采集。":e.blocked?"该地址受访问策略限制。":e.tls?.status!=="pass"?"TLS 尚未通过，请查看验证详情。":e.content?.status==="fail"||contentDecision(result,{...e,ip})==="fail"?"存在网页异常，请先核实证据。":"";
      return `<div class="approve-line"><span class="mono">${esc(ip)}</span><button class="button button-secondary button-small" data-action="approve-baseline" data-id="${safeId(o.id)}" data-ip="${esc(ip)}"${blocker?` disabled aria-describedby="approve-blocker-${index}"`:""}>${blocker?"暂不满足批准条件":"批准为可信"}</button>${blocker?`<small id="approve-blocker-${index}" class="approve-blocker">${esc(blocker)}</small>`:""}</div>`;
    }).join("")}</div>`:"";
    const raw=JSON.stringify(o,null,2),rawLimited=raw.length>120000?`${raw.slice(0,120000)}\n…显示已截断，完整记录保存在数据库中。`:raw;
    $("#evidence-body").innerHTML=`${summary}${perRows?`<section class="evidence-section"><h3>IP 验证结果</h3>${table(["IP","TLS","内容","正文相似度","结构相似度","候选","跳过"],perRows)}</section>`:""}${approve}${explainSection}${dnsSection}${refSection}${endpointSection}<section class="evidence-section"><details><summary>查看原始观测数据</summary><pre>${esc(rawLimited)}</pre></details></section>`;
  }
  function approveForm(id,ip) {showModal("批准可信解析地址",`<form data-form="baseline" data-id="${safeId(id)}"><div class="modal-body"><p class="form-intro">此操作会将当前观测的地址加入可信基线，请先确认业务归属与验证证据。</p>${field("ip","可信地址",ip,{readonly:true,required:true})}${field("expires_days","有效天数",90,{required:true,type:"number",min:1,max:365,hint:"到期后应重新核实，不建议永久信任。"})}<label class="checkbox-field"><input type="checkbox" name="confirmed" required><span>我已核实这个地址属于预期业务服务</span></label><div class="form-error" hidden></div></div>${formActions("确认批准")}</form>`);}
  async function submitForm(event) {
    const form=event.target.closest("form[data-form]");if(!form)return;event.preventDefault();if(!form.reportValidity())return;
    const button=$('button[type="submit"]',form),errorBox=$(".form-error",form);button.disabled=true;errorBox.hidden=true;
    try {
      const data=new FormData(form),kind=form.dataset.form,id=form.dataset.id;
      if(kind==="password") {
        const next=String(data.get("new_password")||""),confirm=String(data.get("confirm_password")||"");
        if(next!==confirm)throw new Error("两次输入的新密码不一致。");
        await api("/api/auth/password",{method:"POST",body:JSON.stringify({current_password:String(data.get("current_password")||""),new_password:next})});
        $("#modal").close();toast("登录密码已更新。");return;
      }
      if(kind==="smtp") {
        const recipients=String(data.get("recipients")||"").split(/[\n,，]/).map(value=>value.trim()).filter(Boolean);
        const payload={enabled:data.get("enabled")==="on",host:String(data.get("host")||"").trim(),port:Number(data.get("port")),security:String(data.get("security")||"starttls"),username:String(data.get("username")||"").trim(),sender:String(data.get("sender")||"").trim(),recipients,template:String(data.get("template")||"card"),min_severity:String(data.get("min_severity")||"low")};
        await api("/api/notifications/settings",{method:"PATCH",body:JSON.stringify(payload)});
        $("#modal").close();toast("邮件告警设置已保存。");state.smtpDirty=false;await refresh(true);return;
      }
      if(kind==="user") {
        const password=String(data.get("password")||"");
        const common={role:String(form.elements.role.value),enabled:data.get("enabled")==="on"};
        if(password)common.password=password;
        if(id) await api(`/api/users/${encodeURIComponent(id)}`,{method:"PATCH",body:JSON.stringify(common)});
        else await api("/api/users",{method:"POST",body:JSON.stringify({username:String(data.get("username")||"").trim(),...common})});
        $("#modal").close();toast(id?"用户已更新。":"用户已创建。");await refresh(true);return;
      }
      if(kind==="target") {
        const payload={domain:String(data.get("domain")||"").trim(),interval_seconds:Number(data.get("interval_seconds")),https_path:String(data.get("https_path")||"/").trim(),expected_title:String(data.get("expected_title")||"").trim(),expected_text:String(data.get("expected_text")||"").trim(),allowed_redirect_hosts:String(data.get("allowed_redirect_hosts")||"").split(/[\n,，]/).map(v=>v.trim()).filter(Boolean),allow_private:data.get("allow_private")==="on",enabled:data.get("enabled")==="on",content_mode:String(data.get("content_mode")||"auto"),strict_assets:data.get("strict_assets")==="on",text_similarity:Number(data.get("text_similarity")),structure_similarity:Number(data.get("structure_similarity")),request_timeout:Number(data.get("request_timeout")),ip_families:String(data.get("ip_families")||"auto"),official_ranges:String(data.get("official_ranges")||"")};
        await api(`/api/targets${id?`/${encodeURIComponent(id)}`:""}`,{method:id?"PATCH":"POST",body:JSON.stringify(payload)});toast(id?"监控目标已更新。":"监控目标已添加。");
      } else if(kind==="resolver") {
        const transport=form.elements.transport.value,role=form.elements.role.value;
        const payload={name:String(data.get("name")||"").trim(),address:String(data.get("address")||"").trim(),port:Number(form.elements.port.value)||53,role,transport,doh_url:transport==="doh"?String(data.get("doh_url")||"").trim():"",enabled:data.get("enabled")==="on"};
        await api(`/api/resolvers${id?`/${encodeURIComponent(id)}`:""}`,{method:id?"PATCH":"POST",body:JSON.stringify(payload)});toast(id?"DNS 服务器已更新。":"DNS 服务器已添加。");
      } else if(kind==="baseline") {
        await api("/api/baselines",{method:"POST",body:JSON.stringify({observation_id:Number(id),ip:String(data.get("ip")),expires_days:Number(data.get("expires_days"))})});toast("地址已批准，可信基线将持续复核。");
      }
      $("#modal").close();await refresh(true);
    }catch(error){errorBox.textContent=error.message;errorBox.hidden=false;}finally{button.disabled=false;}
  }
  function pollJob(jobId, domain) {
    if(jobId===undefined||jobId===null||state.jobs.has(String(jobId)))return;
    const key=String(jobId);state.jobs.add(key);let attempts=0;
    const tick=async()=>{
      try{
        const job=await api(`/api/jobs/${encodeURIComponent(key)}`);
        if(job.status==="done"||job.status==="failed"){
          state.jobs.delete(key);toast(job.status==="done"?`${domain||"目标"} 扫描已完成。`:`${domain||"目标"} 扫描失败：${job.error||"请检查网络与 DNS 配置。"}`,job.status==="failed");await refresh(true);return;
        }
      }catch(error){state.jobs.delete(key);toast(`无法跟踪扫描任务：${error.message}`,true);return;}
      if(++attempts<240)setTimeout(tick,1500);else{state.jobs.delete(key);toast("任务仍在等待或执行中，请稍后在解析记录中查看结果。");}
    };
    setTimeout(tick,1000);
  }
  async function approveObservations(button) {
    const ids=visibleObservations().map(o=>o.id);
    if(!ids.length)return toast("当前列表没有解析记录。",true);
    if(!confirm(`将当前筛选结果中 ${ids.length} 条解析记录中所有满足条件的 IP 加入可信基线（默认 90 天）？\n\n仅批准 24 小时内完整采集、配置未变、TLS 通过且网页无异常的地址。已有告警不会自动关闭，需后续正常采集恢复。`))return;
    button.disabled=true;
    try {
      const result=await api("/api/baselines/batch",{method:"POST",body:JSON.stringify({observation_ids:ids,expires_days:90})});
      toast(result.approved?`已批准 ${result.approved} 个地址，跳过 ${result.skipped} 个。`:`没有符合条件的地址，已跳过 ${result.skipped} 个。`,!result.approved);
      await refresh(true);
    }catch(error){toast(error.message,true);}finally{button.disabled=false;}
  }
  async function mutation(action,id,button) {
    const t=state.targets.find(t=>String(t.id)===String(id)),r=state.resolvers.find(r=>String(r.id)===String(id)),b=state.baselines.find(b=>String(b.id)===String(id)),u=state.users.find(u=>String(u.id)===String(id));
    if(action==="delete-baseline-group") {
      const ids=(button.dataset.ids||"").split(",").filter(Boolean);
      if(!ids.length)return;
      const group=state.baselines.filter(item=>ids.includes(String(item.id)));
      const domain=group[0]?.domain||"该域名";
      if(!confirm(`将 ${domain} 的 ${ids.length} 个地址全部移出可信基线？历史观测仍会保留。`))return;
      button.disabled=true;
      try{for(const each of ids){await api(`/api/baselines/${encodeURIComponent(each)}`,{method:"DELETE"});}toast("已移出该域名的可信基线。");await refresh(true);}catch(error){toast(error.message,true);}finally{button.disabled=false;}
      return;
    }
    if(action==="delete-target"&&!confirm(`删除监控目标“${t?.domain||"该域名"}”？该目标将停止采集。`))return;
    if(action==="delete-resolver"&&!confirm(`删除 DNS 服务器“${r?.name||"该服务器"}”？它将不再参与后续采集。`))return;
    if(action==="delete-baseline"&&!confirm(`将 ${b?.ip||"此地址"} 移出可信基线？历史观测仍会保留。`))return;
    if(action==="delete-user"&&!confirm(`删除用户“${u?.username||"该账号"}”？其所有登录会话将立即失效。`))return;
    button.disabled=true;
    try {
      const encoded=encodeURIComponent(id);
      if(action==="scan") {const job=await api(`/api/targets/${encoded}/scan`,{method:"POST"});toast(state.dashboard?.worker?.online?"扫描已加入队列，采集完成后会自动更新。":"扫描已排队。启动采集服务后将开始执行。");pollJob(job.job_id,t?.domain);}
      else if(action==="ack-alert") {if(!confirm("将此事件标记为已处理？风险等级和证据仍会保留，等级升级会重新打开事件。"))return;await api(`/api/alerts/${encoded}/ack`,{method:"POST"});if($("#modal").open)$("#modal").close();toast("事件已确认，后续变化仍会持续记录。");}
      else if(action==="toggle-target") {await api(`/api/targets/${encoded}`,{method:"PATCH",body:JSON.stringify({enabled:!t.enabled})});toast(t.enabled?"监控已暂停。":"监控已启用。");}
      else if(action==="toggle-resolver") {await api(`/api/resolvers/${encoded}`,{method:"PATCH",body:JSON.stringify({enabled:!r.enabled})});toast(r.enabled?"DNS 服务器已停用。":"DNS 服务器已启用。");}
      else if(action==="toggle-user") {await api(`/api/users/${encoded}`,{method:"PATCH",body:JSON.stringify({enabled:!u.enabled})});toast(u.enabled?"用户已停用。":"用户已启用。");}
      else if(action==="delete-target") {await api(`/api/targets/${encoded}`,{method:"DELETE"});toast("监控目标已删除。");}
      else if(action==="delete-resolver") {await api(`/api/resolvers/${encoded}`,{method:"DELETE"});toast("DNS 服务器已删除。");}
      else if(action==="delete-baseline") {await api(`/api/baselines/${encoded}`,{method:"DELETE"});toast("地址已移出可信基线。");}
      else if(action==="delete-user") {await api(`/api/users/${encoded}`,{method:"DELETE"});toast("用户已删除。");}
      await refresh(true);
    }catch(error){toast(error.message,true);}finally{button.disabled=false;}
  }
  document.addEventListener("click",(event)=>{
    const nav=event.target.closest("[data-view]");if(nav&&nav.matches(".nav-item")){event.preventDefault();navigate(nav.dataset.view);return;}
    const button=event.target.closest("[data-action]");if(!button)return;const more=button.closest(".row-more");if(more)more.open=false;const {action,id}=button.dataset;
    if(action==="toggle-help")toggleHelp(button);else if(action==="clear-filters"){state.filters={target_id:"",severity:"",alert_status:"",signal:"",search:""};refresh(true);}else if(action==="view-targets")navigate("targets");else if(action==="view-candidates"){state.baselineTab="candidates";render();}else if(action==="refresh")refresh();else if(action==="navigate")navigate(button.dataset.view);else if(action==="primary")runPrimary();else if(action==="add-target")targetForm();else if(action==="edit-target")targetForm(id);else if(action==="add-user")userForm();else if(action==="edit-user")userForm(id);else if(action==="strategy")strategyDetails(id);else if(action==="baseline-tab"){state.baselineTab=button.dataset.tab||"ips";state.filters.search="";render();}else if(action==="add-resolver")resolverForm();else if(action==="edit-resolver")resolverForm(id);else if(action==="auth")passwordForm();else if(action==="logout")logout();else if(action==="test-email")testEmail(button);else if(action==="preview-email")previewEmail();else if(action==="detection-help")detectionHelp();else if(action==="refresh-ranges")refreshRanges(button);else if(action==="help")showHelp();else if(action==="close-modal")$("#modal").close();else if(action==="close-evidence")$("#evidence").close();else if(action==="evidence"){if($("#modal").open)$("#modal").close();openEvidence(id);}else if(action==="alert-detail")alertDetail(id);else if(action==="approve-observations")approveObservations(button);else if(action==="approve-baseline")approveForm(id,button.dataset.ip);else if(action==="menu"){$("#sidebar").classList.toggle("open");$("#mobile-scrim").hidden=!$("#sidebar").classList.contains("open");}else mutation(action,id,button);
  });
  document.addEventListener("keydown", event => {if(event.key === "Escape" && $$('.info-button[aria-expanded="true"]').length){event.preventDefault();event.stopPropagation();closeHelp();}});
  document.addEventListener("click", event => {if(!event.target.closest(".info-help"))closeHelp();});
  document.addEventListener("input", event => {if(event.target.closest('form[data-form="smtp"]'))state.smtpDirty=true;});
  document.addEventListener("change", event => {if(event.target.closest('form[data-form="smtp"]'))state.smtpDirty=true;});
  document.addEventListener("invalid", event => {
    // 折叠字段仍参与校验；先展开祖先，浏览器才能聚焦并展示错误。
    let group=event.target.parentElement;
    while(group){if(group.tagName==="DETAILS")group.open=true;group=group.parentElement;}
  }, true);
  window.addEventListener("beforeunload", event => {if(state.smtpDirty){event.preventDefault();event.returnValue="";}});
  document.addEventListener("submit",submitForm);
  document.addEventListener("change",event=>{const field=event.target.closest("[data-filter]");if(!field||field.dataset.filter==="search")return;state.filters[field.dataset.filter]=field.value;refresh(true);});
  let searchTimer;
  document.addEventListener("input",event=>{const field=event.target.closest('[data-filter="search"]');if(!field)return;state.filters.search=field.value;clearTimeout(searchTimer);searchTimer=setTimeout(()=>{const start=field.selectionStart,end=field.selectionEnd;render();const replacement=$('[data-filter="search"]');if(replacement){replacement.focus();replacement.setSelectionRange(start,end);}},180);});
  $("#mobile-scrim").addEventListener("click",()=>{$("#sidebar").classList.remove("open");$("#mobile-scrim").hidden=true;});
  window.addEventListener("hashchange",()=>navigate(location.hash.slice(1)));
  document.addEventListener("visibilitychange",()=>{if(!document.hidden&&!$("#modal").open)refresh(true);});
  fillIcons();
  async function boot() {
    try {
      const session=await api("/api/auth/session");
      state.csrf=session.csrf;state.user=session.user;
      const avatar=$("#user-avatar");if(avatar&&state.user?.username)avatar.textContent=String(state.user.username).slice(0,1).toUpperCase();
    } catch(error) {
      if(error.status===401){location.replace("/login");return;}
      notice(error.message||"无法确认登录状态。");
    }
    const initial=location.hash.slice(1);state.view=names[initial]?initial:"overview";if(!isAdmin()&&(state.view==="settings"||state.view==="users"))state.view="overview";refresh(true);
  }
  boot();
  setInterval(()=>{if(state.loaded&&!document.hidden&&!$("#modal").open&&!$("#evidence").open)refresh(true);},15000);
})();
