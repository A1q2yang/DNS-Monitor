"use strict";

(() => {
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
  const state = {view:"overview", dashboard:null, targets:[], resolvers:[], observations:[], alerts:[], baselines:[], busy:false, needsRefresh:false, loaded:false, evidence:null, jobs:new Set(), filters:{target_id:"",severity:"",alert_status:"",search:""}};
  const names = {overview:"监控总览",targets:"监控目标",observations:"解析记录",alerts:"告警事件",baselines:"可信基线",resolvers:"DNS 配置"};
  const descriptions = {overview:"看见每一次解析变化，让异常有据可查。",targets:"从关键业务域名开始，持续观察解析与服务身份。",observations:"完整保留每次主动查询，让变化可以追溯。",alerts:"结合证据与持续性，识别值得关注的解析异常。",baselines:"只有经验证的结果，才进入可信解析基线。",resolvers:"配置企业 DNS 与独立参照，交叉验证解析结果。"};
  const severityNames = {normal:"正常",low:"低危观察",medium:"中危",high:"高危",fault:"故障",unknown:"待验证"};
  const categoryNames = {normal:"正常",change:"解析变化",suspected_pollution:"疑似污染",availability:"可用性故障",incomplete:"验证不完整"};
  const statusNames = {open:"待处理",acknowledged:"已确认",resolved:"已恢复",pass:"通过",fail:"异常",unknown:"未完成",ok:"成功",nxdomain:"域名不存在",servfail:"解析失败",timeout:"超时",error:"错误"};
  const allowedBadge = new Set(["normal","low","medium","high","fault","unknown","pass","fail","open","acknowledged","resolved","change"]);
  const badge = (value, label) => `<span class="badge badge-${allowedBadge.has(value) ? value : "unknown"}">${esc(label || severityNames[value] || statusNames[value] || value || "待验证")}</span>`;
  const num = (value) => Number.isFinite(Number(value)) ? Number(value).toLocaleString("zh-CN") : "0";
  const parsedDate = (value) => value ? new Date(value) : null;
  const date = (value, full = false) => {const d = parsedDate(value);return d && !Number.isNaN(d.getTime()) ? d.toLocaleString("zh-CN",{month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",...(full ? {year:"numeric",second:"2-digit"} : {})}) : "—";};
  const timeAgo = (value) => {const d = parsedDate(value); if(!d || Number.isNaN(d.getTime())) return "尚未采集"; const sec = Math.max(0, Math.floor((Date.now()-d.getTime())/1000)); return sec < 60 ? "刚刚" : sec < 3600 ? `${Math.floor(sec/60)} 分钟前` : sec < 86400 ? `${Math.floor(sec/3600)} 小时前` : date(value);};
  const ipChips = (ips = []) => ips.length ? ips.slice(0,4).map(ip => `<span class="ip-chip">${esc(ip)}</span>`).join("") + (ips.length > 4 ? `<span class="cell-sub">另 ${esc(ips.length-4)} 个</span>` : "") : '<span class="text-muted">无地址记录</span>';
  const domainCell = (domain, sub = "") => `<div class="domain-name"><span class="domain-dot">${icon("globe")}</span><div>${esc(domain)}${sub ? `<div class="cell-sub">${esc(sub)}</div>` : ""}</div></div>`;
  const safeId = (id) => esc(String(id ?? ""));
  const signalStatus = (value) => typeof value === "string" ? value : value?.status || "unknown";
  const contentDecision = (result, endpoint) => result?.per_ip?.[endpoint.ip]?.content || endpoint.content?.status || "unknown";
  function fillIcons(root = document) { $$("[data-icon]", root).forEach(el => {el.innerHTML = icon(el.dataset.icon);delete el.dataset.icon;}); }
  function readToken() {try{return sessionStorage.getItem("dnswatch-token") || "";}catch{return "";}}
  function writeToken(value) {try{value ? sessionStorage.setItem("dnswatch-token", value) : sessionStorage.removeItem("dnswatch-token");}catch{throw new Error("浏览器无法保存会话令牌，请允许此站点使用会话存储。");}}
  async function api(path, options = {}) {
    const headers = {"Accept":"application/json", ...(options.body ? {"Content-Type":"application/json"} : {})};
    const token = readToken(); if(token) headers.Authorization = `Bearer ${token}`;
    const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),15000);
    let response;
    try {response = await fetch(path,{...options,signal:controller.signal,headers:{...headers,...options.headers},cache:"no-store"});}
    catch(error) {throw new Error(error.name==="AbortError"?"请求超时，请检查管理服务是否正常。":"无法连接管理服务，请确认应用正在运行。");}
    finally {clearTimeout(timeout);}
    let data = null; try {data = await response.json();} catch { /* A proxy may return a non-JSON error page. */ }
    if(!response.ok) {
      let detail = data?.detail;
      if(Array.isArray(detail)) detail = detail.map(item => typeof item === "string" ? item : `${(item.loc || []).slice(1).join(".")}: ${item.msg || "输入不正确"}`).join("；");
      if(typeof detail !== "string") detail = response.status === 401 ? "需要有效的访问令牌，请点击右上角钥匙图标设置。" : `请求失败（${response.status}），请稍后重试。`;
      throw new Error(detail);
    }
    return data;
  }
  function toast(message, error = false) {
    const el = document.createElement("div");el.className = `toast${error ? " error" : ""}`;el.innerHTML = `${icon(error ? "alert" : "check")}<span>${esc(message)}</span>`;$("#toast-container").append(el);setTimeout(() => el.remove(),6000);
  }
  function notice(message = "") {const el = $("#notice");el.textContent=message;el.hidden=!message;}
  function empty(title, message, options = {}) {
    return `<div class="empty-state${options.compact ? " compact" : ""}"><div class="empty-symbol">${icon(options.icon || "layers")}</div><h3>${esc(title)}</h3><p>${esc(message)}</p>${options.action ? `<button class="button button-secondary button-small" data-action="${esc(options.action)}">${icon("plus")}${esc(options.button || "添加")}</button>` : ""}${options.setup ? '<div class="setup-steps"><span><i class="step-circle">1</i>配置企业 DNS</span><span><i class="step-circle">2</i>添加监控域名</span><span><i class="step-circle">3</i>启动持续采集</span></div>' : ""}</div>`;
  }
  function workerWarning() {
    if(state.dashboard?.worker?.online) {
      const job=state.dashboard?.last_job;
      return job?.status==="failed"?`<div class="worker-warning">${icon("alert")}<div><strong>最近一次采集未完成</strong><p>${esc(job.error||"请检查 DNS 配置与网络连通性。下一次采集将按计划继续执行。")}</p></div><button class="button button-quiet button-small" data-action="help">运行帮助 ${icon("arrow")}</button></div>`:"";
    }
    return `<div class="worker-warning">${icon("info")}<div><strong>采集服务暂未在线</strong><p>管理页面可正常使用。启动采集服务后，定时采集与手动扫描将开始执行。${Number(state.dashboard?.queued_jobs)>0?` 当前有 ${esc(state.dashboard.queued_jobs)} 项任务排队。`:""}</p></div><button class="button button-quiet button-small" data-action="help">运行帮助 ${icon("arrow")}</button></div>`;
  }
  function panel(title, body, options = {}) {
    return `<section class="panel"><div class="panel-heading"><div><h2>${options.icon ? icon(options.icon) : ""}${esc(title)}</h2>${options.description ? `<p>${esc(options.description)}</p>` : ""}</div>${options.tools || ""}</div>${body}</section>`;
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
    return `<div class="chart-wrap"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="过去24小时解析观测量及异常数量趋势"><defs><linearGradient id="activity-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8dd2b6" stop-opacity=".22"/><stop offset="1" stop-color="#8dd2b6" stop-opacity=".02"/></linearGradient></defs>${ticks}${paths}${labels}</svg>${max===1&&!activity.some(i=>Number(i.count)) ? '<div class="chart-empty-overlay">首条解析记录到达后，趋势将在这里呈现</div>' : ""}</div>`;
  }
  function observationRows(items) {
    return items.map(o=>`<tr><td>${domainCell(o.domain)}</td><td>${esc(o.resolver_name || "—")}</td><td class="ip-list">${ipChips(o.ips || [])}</td><td>${badge(o.severity)}</td><td><span class="mono">${esc(date(o.checked_at))}</span></td><td><div class="table-actions"><button class="text-button" data-action="evidence" data-id="${safeId(o.id)}">查看证据</button></div></td></tr>`).join("");
  }
  function renderOverview() {
    const d=state.dashboard || {},s=d.summary || {},active=s.enabled_targets || 0, recent=d.recent_observations || [],alerts=d.alerts || [];
    const cards=[
      {name:"监控域名",value:s.targets,unit:"个",foot:`${num(active)} 个持续监控中`,icon:"globe"},
      {name:"24 小时解析观测",value:s.observations_24h,unit:"条",foot:`最近采集：${timeAgo(s.last_scan_at)}`,icon:"activity"},
      {name:"未恢复告警",value:s.open_alerts,unit:"项",foot:`${num(s.high_alerts)} 项高危需关注`,icon:"bell",alert:true},
      {name:"可信解析基线",value:s.baseline_count,unit:"条",foot:"经过验证，持续复核",icon:"shield"},
    ].map(c=>`<div class="stat-card${c.alert ? " stat-alert" : ""}"><div class="stat-top"><span>${esc(c.name)}</span><span class="stat-icon">${icon(c.icon)}</span></div><div class="stat-value${c.alert&&Number(c.value)>0?" has-alert":""}">${num(c.value)}<span class="stat-unit">${esc(c.unit)}</span></div><div class="stat-foot">${c.alert&&Number(c.value)>0 ? '<i class="status-dot offline"></i>' : c.icon==="globe"&&active>0 ? '<i class="status-dot online"></i>' : ""}${esc(c.foot)}</div></div>`).join("");
    const referenceCount=state.resolvers.filter(r=>r.role==="reference"&&r.enabled).length;
    const monitoredCount=state.resolvers.filter(r=>r.role==="monitored"&&r.enabled).length;
    const health=`<div class="security-list">${[
      {icon:"server",name:"独立解析参照",desc:`${num(monitoredCount)} 台被监控 DNS · ${num(referenceCount)} 台参照`,state:referenceCount>=2?"已配置":referenceCount?"建议再加一台":"待配置",ready:referenceCount>=2},
      {icon:"lock",name:"TLS 身份验证",desc:"固定目标 IP · 域名与信任链校验",state:s.observations_24h?"持续检查":"等待采集",ready:!!s.observations_24h},
      {icon:"code",name:"网页内容验证",desc:"稳定特征 · 关键文本 · 跳转目的地",state:state.targets.some(t=>t.expected_text||t.expected_title)?"规则已配置":"可配置规则",ready:state.targets.some(t=>t.expected_text||t.expected_title)},
    ].map(row=>`<div class="security-row"><span class="security-check">${icon(row.icon)}</span><div><strong>${esc(row.name)}</strong><p>${esc(row.desc)}</p></div><span class="security-state${row.ready ? "" : " muted"}">${esc(row.state)}</span></div>`).join("")}</div>`;
    let html=`${workerWarning()}<div class="stats-grid">${cards}</div><div class="learning-banner"><span class="learning-icon">${icon("shield")}</span><div><h3>持续学习变化，逐项验证可信</h3><p>建议用 ${esc(d.learning_days || 30)} 天校准正常变化；学习期间照常检测，历史记录不会自动成为白名单。</p></div><span class="learning-tag">从首日开始监测</span></div>`;
    html+=`<div class="overview-columns">${panel("解析活动",activityChart(d.activity || []),{description:"过去 24 小时的主动观测与异常数量",tools:'<div class="chart-legend"><span class="legend-item"><i class="legend-dot"></i>观测量</span><span class="legend-item"><i class="legend-dot amber"></i>异常</span></div>'})}${panel("验证状态",health,{description:"多项证据共同支撑判断",icon:"shield"})}</div>`;
    html+=panel("最近解析记录",table(["监控域名","解析服务器","返回地址","判定","采集时间",""],observationRows(recent.slice(0,6)),empty("还没有解析记录","配置企业 DNS 和监控域名后，启动采集服务即可开始持续监测。",{icon:"activity",setup:true})),{description:"每次结果均保留原始查询与验证证据",tools:'<button class="text-button" data-action="navigate" data-view="observations">全部记录 →</button>'});
    if(alerts.length) html+=panel("需要关注的事件",`<div class="alert-list">${alerts.slice(0,4).map(a=>`<div class="alert-mini">${badge(a.severity)}<div><strong>${esc(a.domain)}</strong><p>${esc((a.reasons||[])[0] || categoryNames[a.category] || "发现解析异常")}</p></div><button class="text-button" data-action="evidence" data-id="${safeId(a.observation_id)}">查看证据</button></div>`).join("")}</div>`,{tools:'<button class="text-button" data-action="navigate" data-view="alerts">查看告警 →</button>'});
    return html;
  }
  function renderTargets() {
    const items=state.targets.filter(t=>!state.filters.search||String(t.domain).toLowerCase().includes(state.filters.search.toLowerCase()));
    const rows=items.map(t=>`<tr class="${t.enabled?"":"row-disabled"}"><td>${domainCell(t.domain,t.https_path || "/")}</td><td>${badge(t.enabled?"normal":"unknown",t.enabled?"监控中":"已暂停")}</td><td><span class="mono">${esc(t.interval_seconds>=60 ? `${Math.round(t.interval_seconds/60)} 分钟` : `${t.interval_seconds} 秒`)}</span></td><td>${t.expected_title||t.expected_text?'<span class="cell-main">已配置特征</span>':'<span class="text-muted">基础验证</span>'}<div class="cell-sub">${t.allow_private?"允许指定内网目标":"仅公网目标"}</div></td><td><span class="mono">${esc(date(t.last_scan_at))}</span><div class="cell-sub">${esc(timeAgo(t.last_scan_at))}</div></td><td><div class="table-actions"><button class="text-button" data-action="scan" data-id="${safeId(t.id)}">立即扫描</button><button class="text-button" data-action="edit-target" data-id="${safeId(t.id)}">编辑</button><button class="text-button" data-action="toggle-target" data-id="${safeId(t.id)}">${t.enabled?"暂停":"启用"}</button><button class="icon-button" data-action="delete-target" data-id="${safeId(t.id)}" aria-label="删除 ${esc(t.domain)}">${icon("trash")}</button></div></td></tr>`).join("");
    return `${workerWarning()}<div class="section-note">${icon("info")}<span>每个启用的域名会通过所有启用的企业 DNS 采集，并与独立参照交叉验证。学习期内也会检测异常。</span></div>${panel("监控域名",`${searchFilter("搜索域名")} ${table(["域名 / 检测路径","状态","采样间隔","网页验证","最近采集","操作"],rows,empty(state.filters.search?"没有匹配的域名":"从第一个域名开始",state.filters.search?"请调整搜索条件。":"添加关键业务网站或曾出现污染的域名，逐步建立可信基线。",{icon:"globe",...(!state.filters.search?{action:"add-target",button:"添加监控目标"}:{})}))}<div class="table-footer"><span>共 ${num(items.length)} 个目标</span><span>新地址先验证，再进入可信基线</span></div>`,{tools:`<span class="subtle">${num(state.targets.filter(t=>t.enabled).length)} 个已启用</span>`})}`;
  }
  function searchFilter(placeholder) {return `<div class="filters"><div class="filter-field filter-search"><label for="search-filter">搜索</label><input id="search-filter" data-filter="search" type="search" placeholder="${esc(placeholder)}" value="${esc(state.filters.search)}" autocomplete="off"></div></div>`;}
  function severityOptions(selected) {return `<option value="">全部等级</option>${Object.entries(severityNames).map(([v,n])=>`<option value="${v}"${selected===v?" selected":""}>${n}</option>`).join("")}`;}
  function targetOptions(selected) {return `<option value="">全部域名</option>${state.targets.map(t=>`<option value="${safeId(t.id)}"${String(selected)===String(t.id)?" selected":""}>${esc(t.domain)}</option>`).join("")}`;}
  function renderObservations() {
    const filters=`<div class="filters"><div class="filter-field"><label for="target-filter">域名</label><select id="target-filter" data-filter="target_id">${targetOptions(state.filters.target_id)}</select></div><div class="filter-field"><label for="severity-filter">判定</label><select id="severity-filter" data-filter="severity">${severityOptions(state.filters.severity)}</select></div><span class="filter-status-count">最近 ${num(state.observations.length)} 条</span></div>`;
    return `${workerWarning()}${panel("解析观测记录",`${filters}${table(["监控域名","解析服务器","返回地址","判定","采集时间",""],observationRows(state.observations),empty("暂无符合条件的记录","调整筛选条件，或等待采集服务返回新的观测结果。",{icon:"layers"}))}<div class="table-footer"><span>显示最近 100 条匹配记录</span><span>点击查看 DNS、TLS 与网页证据</span></div>`,{description:"主动查询覆盖 A / AAAA 记录，并保留 CNAME 链"})}`;
  }
  function renderAlerts() {
    const filters=`<div class="filters"><div class="filter-field"><label for="alert-status-filter">状态</label><select id="alert-status-filter" data-filter="alert_status"><option value="">全部状态</option>${["open","acknowledged","resolved"].map(v=>`<option value="${v}"${state.filters.alert_status===v?" selected":""}>${statusNames[v]}</option>`).join("")}</select></div><div class="filter-field"><label for="alert-severity-filter">等级</label><select id="alert-severity-filter" data-filter="severity">${severityOptions(state.filters.severity)}</select></div><span class="filter-status-count">${num(state.alerts.length)} 个事件</span></div>`;
    const rows=state.alerts.map(a=>`<tr><td>${badge(a.severity)}</td><td>${domainCell(a.domain,a.resolver_name||"")}</td><td><div class="reason-preview" title="${esc((a.reasons||[]).join("；"))}">${esc((a.reasons||[])[0] || categoryNames[a.category] || "解析异常")}</div><div class="cell-sub">首次 ${esc(date(a.first_seen))}</div></td><td>${badge(a.status,statusNames[a.status])}</td><td><span class="mono">${num(a.occurrences)} 次</span><div class="cell-sub">${esc(timeAgo(a.last_seen))}</div></td><td><div class="table-actions"><button class="text-button" data-action="evidence" data-id="${safeId(a.observation_id)}">查看证据</button>${a.status==="open"?`<button class="text-button" data-action="ack-alert" data-id="${safeId(a.id)}">确认事件</button>`:""}</div></td></tr>`).join("");
    return `<div class="section-note">${icon("shield")}<span>风险等级取决于证据强度与持续性。解析超时、证书过期等可用性问题单独标记；验证未完成不会直接当作污染。</span></div>${panel("告警事件",`${filters}${table(["等级","监控目标","触发原因","事件状态","复现情况","操作"],rows,empty("暂无匹配的告警事件","持续采集后，达到告警条件的异常会聚合到这里。没有告警不代表验证已经完成。",{icon:"shield"}))}`,{description:"相同事件自动聚合，恢复后记录状态变化"})}`;
  }
  function renderBaselines() {
    const items=state.baselines.filter(b=>!state.filters.search||`${b.domain} ${b.ip}`.toLowerCase().includes(state.filters.search.toLowerCase()));
    const rows=items.map(b=>{const expired=b.expires_at&&new Date(b.expires_at).getTime()<Date.now();return `<tr class="${expired?"row-disabled":""}"><td>${domainCell(b.domain,b.resolver_name || "")}</td><td class="mono">${esc(b.ip)}</td><td><span class="baseline-source">${esc(b.source==="manual"?"人工确认":["verified","reference_verified","auto_verified"].includes(b.source)?"交叉验证":b.source || "验证记录")}</span></td><td><span class="mono">${esc(date(b.created_at))}</span></td><td><span class="mono">${esc(date(b.expires_at))}</span>${expired?'<div class="cell-sub">已过期，等待重新验证</div>':""}</td><td><div class="table-actions"><button class="text-button danger" data-action="delete-baseline" data-id="${safeId(b.id)}">移出基线</button></div></td></tr>`;}).join("");
    return `<div class="section-note">${icon("shield")}<span>观测历史与可信基线分开保存。只有经过独立验证或人工确认的地址才会入库；可信地址也会继续检查 TLS 与网页特征。</span></div>${panel("可信解析地址",`${searchFilter("搜索域名或 IP 地址")}${table(["域名 / DNS","可信地址","确认来源","加入时间","有效期至","操作"],rows,empty(state.filters.search?"没有匹配的基线":"尚未建立可信基线",state.filters.search?"请调整搜索条件。":"查看解析记录的证据面板，可将核实过的地址人工批准为可信基线。",{icon:"shield"}))}<div class="table-footer"><span>共 ${num(items.length)} 条基线</span><span>过期后重新验证，避免永久信任</span></div>`,{description:"基线的来源、有效期与对应证据可追溯"})}`;
  }
  function renderResolvers() {
    const rows=state.resolvers.map(r=>`<tr class="${r.enabled?"":"row-disabled"}"><td><div class="cell-main">${esc(r.name)}</div><div class="cell-sub">${r.enabled?"已启用":"已停用"}</div></td><td>${badge(r.role==="reference"?"low":"normal",r.role==="reference"?"独立参照":"企业 DNS")}</td><td><span class="mono">${esc(r.address)}${r.transport==="doh"?"":`:${esc(r.port || 53)}`}</span>${r.transport==="doh"?`<div class="cell-sub mono">${esc(r.doh_url)}</div>`:""}</td><td><span class="baseline-source">${esc((r.transport || "udp").toUpperCase())}</span></td><td><div class="table-actions"><button class="text-button" data-action="edit-resolver" data-id="${safeId(r.id)}">编辑</button><button class="text-button" data-action="toggle-resolver" data-id="${safeId(r.id)}">${r.enabled?"停用":"启用"}</button><button class="icon-button" data-action="delete-resolver" data-id="${safeId(r.id)}" aria-label="删除 ${esc(r.name)}">${icon("trash")}</button></div></td></tr>`).join("");
    return `<div class="section-note">${icon("info")}<span>企业 DNS 用于观察员工实际收到的解析结果。独立参照使用校验证书的 DoH，并固定连接地址，建议配置两家不同服务商。</span></div>${panel("解析服务器",`${table(["服务器名称","用途","地址 / DoH 端点","传输方式","操作"],rows,empty("先连接你的企业 DNS","添加受影响线路使用的 DNS，再配置独立参照用于交叉验证。",{icon:"server",action:"add-resolver",button:"添加 DNS 服务器"}))}<div class="table-footer"><span>${num(state.resolvers.filter(r=>r.role==="monitored"&&r.enabled).length)} 台企业 DNS · ${num(state.resolvers.filter(r=>r.role==="reference"&&r.enabled).length)} 台独立参照</span><span>参照差异本身不能证明污染</span></div>`,{description:"监控与验证使用不同的解析路径"})}`;
  }
  function render() {
    $("#page-title").textContent=names[state.view];$("#breadcrumb-current").textContent=names[state.view];$("#page-description").textContent=descriptions[state.view];
    $("#page-eyebrow").textContent=({overview:"NETWORK INTEGRITY",targets:"MONITORED DOMAINS",observations:"DNS OBSERVATIONS",alerts:"SECURITY EVENTS",baselines:"VERIFIED BASELINES",resolvers:"RESOLVER SETTINGS"})[state.view];
    $$(".nav-item").forEach(el=>{el.classList.toggle("active",el.dataset.view===state.view);el.setAttribute("aria-current",el.dataset.view===state.view?"page":"false");});
    $("#primary-button").hidden=!["overview","targets","resolvers"].includes(state.view);$("#primary-label").textContent=state.view==="resolvers"?"添加 DNS 服务器":"添加监控目标";
    $("#view").innerHTML=({overview:renderOverview,targets:renderTargets,observations:renderObservations,alerts:renderAlerts,baselines:renderBaselines,resolvers:renderResolvers})[state.view]();$("#view").setAttribute("aria-busy","false");
    $("#target-count").textContent=num(state.targets.length);
    const open=Number(state.dashboard?.summary?.open_alerts)||0;$("#alert-count").textContent=num(open);$("#alert-count").hidden=!open;
    const online=!!state.dashboard?.worker?.online;
    $("#sidebar-worker").textContent=online?"采集服务在线":"采集服务离线";$("#sidebar-worker-dot").className=`status-dot ${online?"online":"offline"}`;
    $("#connection-status").innerHTML=`<i class="status-dot ${online?"online":"offline"}"></i><span>${online?"持续监测中":"等待采集"}</span>`;
  }
  async function refresh(quiet = false) {
    if(state.busy) {state.needsRefresh=true;return;}state.busy=true;$("#refresh-button").classList.add("spinning");$("#refresh-button").disabled=true;
    try {
      const current=state.view;
      const params=new URLSearchParams();
      if(current==="observations"){params.set("limit","100");if(state.filters.target_id)params.set("target_id",state.filters.target_id);}
      if(current==="alerts"&&state.filters.alert_status)params.set("status",state.filters.alert_status);
      if(["observations","alerts"].includes(current)&&state.filters.severity)params.set("severity",state.filters.severity);
      const extra=current==="observations" ? `/api/observations?${params}` : current==="alerts" ? `/api/alerts?${params}` : current==="baselines" ? "/api/baselines" : null;
      const [dashboard,targets,resolvers,more]=await Promise.all([api("/api/dashboard"),api("/api/targets"),api("/api/resolvers"),extra?api(extra):Promise.resolve(null)]);
      state.dashboard=dashboard;state.targets=targets?.items||[];state.resolvers=resolvers?.items||[];
      if(current==="observations") state.observations=more?.items||[];if(current==="alerts") state.alerts=more?.items||[];if(current==="baselines") state.baselines=more?.items||[];
      state.loaded=true;notice();if(current===state.view) render();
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
    const changed=state.view!==view;state.view=view;state.filters.search="";
    if(changed) state.filters.severity="";
    if(location.hash!==`#${view}`) history.replaceState(null,"",`#${view}`);
    $("#sidebar").classList.remove("open");$("#mobile-scrim").hidden=true;
    if(state.loaded)render();refresh(true);
  }
  function showModal(title, content) {$("#modal-title").textContent=title;$("#modal-body").innerHTML=content;const modal=$("#modal");if(!modal.open)modal.showModal();fillIcons(modal);}
  const field = (name,label,value="",options={}) => `<div class="form-field"><label for="field-${esc(name)}">${esc(label)}${options.required?'<span class="required">*</span>':""}</label>${options.textarea?`<textarea id="field-${esc(name)}" name="${esc(name)}" ${options.required?"required":""} placeholder="${esc(options.placeholder||"")}" maxlength="${options.maxlength||4000}">${esc(value)}</textarea>`:`<input id="field-${esc(name)}" name="${esc(name)}" type="${options.type||"text"}" value="${esc(value)}" ${options.required?"required":""} ${options.readonly?"readonly":""} ${options.min!==undefined?`min="${options.min}"`:""} ${options.max!==undefined?`max="${options.max}"`:""} placeholder="${esc(options.placeholder||"")}" maxlength="${options.maxlength||1000}" autocomplete="off">`}${options.hint?`<small>${esc(options.hint)}</small>`:""}</div>`;
  const formActions=(label="保存设置")=>`<div class="form-actions"><button type="button" class="button button-secondary" data-action="close-modal">取消</button><button type="submit" class="button button-primary">${esc(label)}</button></div>`;
  function targetForm(id) {
    const t=state.targets.find(t=>String(t.id)===String(id))||{};
    showModal(t.id?"编辑监控目标":"添加监控目标",`<form data-form="target" data-id="${safeId(t.id)}"><div class="modal-body"><p class="form-intro">持续查询域名，并对返回的地址做独立身份验证。</p>${field("domain","监控域名",t.domain,{required:true,placeholder:"www.example.com",hint:"仅填写域名，不包含协议、端口或路径。",maxlength:253})}<div class="form-grid">${field("interval_seconds","采样间隔（秒）",t.interval_seconds||300,{required:true,type:"number",min:30,max:86400,hint:"普通网站建议 300 秒，关键网站可设 60 秒。"})}${field("https_path","HTTPS 检测路径",t.https_path||"/",{required:true,placeholder:"/",hint:"探测固定连接返回 IP 的 443 端口。",maxlength:2048})}</div><div class="form-divider"></div><p class="form-section-title">网页特征（可选）</p>${field("expected_title","预期标题特征",t.expected_title,{placeholder:"例如：企业服务门户",hint:"验证标题中是否包含这段稳定文字。",maxlength:500})}${field("expected_text","预期页面文字",t.expected_text,{textarea:true,placeholder:"选择页面中长期稳定的一小段文字",maxlength:2000})}${field("allowed_redirect_hosts","允许的跳转域名",(t.allowed_redirect_hosts||[]).join("\n"),{textarea:true,placeholder:"login.example.com\nwww.example.com",hint:"最多 20 个域名，一行一个，也可用逗号分隔。跳转仅记录与检查，不自动访问无关主机。",maxlength:6000})}<label class="checkbox-field"><input type="checkbox" name="allow_private"${t.allow_private?" checked":""}><span>允许访问此域名的内网地址<small>仅在确需监控内网站点时启用；环回、链路本地等地址始终禁止。</small></span></label><label class="checkbox-field"><input type="checkbox" name="enabled"${t.enabled!==false?" checked":""}><span>保存后启用持续监控</span></label><div class="form-error" hidden></div></div>${formActions(t.id?"保存更改":"添加目标")}</form>`);
  }
  function resolverForm(id) {
    const r=state.resolvers.find(r=>String(r.id)===String(id))||{};
    showModal(r.id?"编辑 DNS 服务器":"添加 DNS 服务器",`<form data-form="resolver" data-id="${safeId(r.id)}"><div class="modal-body"><p class="form-intro">配置被监控的企业 DNS，或用于交叉验证的独立参照。</p>${field("name","服务器名称",r.name,{required:true,placeholder:"例如：总部 · 供应商线路 DNS",maxlength:80})}<div class="form-grid"><div class="form-field"><label for="field-role">用途<span class="required">*</span></label><select id="field-role" name="role"><option value="monitored"${r.role!=="reference"?" selected":""}>企业 DNS · 被监控</option><option value="reference"${r.role==="reference"?" selected":""}>独立参照 · 可信渠道</option></select></div><div class="form-field"><label for="field-transport">传输方式</label><select id="field-transport" name="transport"><option value="udp"${!r.transport||r.transport==="udp"?" selected":""}>UDP（截断时回退 TCP）</option><option value="tcp"${r.transport==="tcp"?" selected":""}>TCP</option><option value="doh"${r.transport==="doh"?" selected":""}>DoH · HTTPS</option></select></div></div><div class="form-divider"></div>${field("address","服务器 IP / 固定连接 IP",r.address,{required:true,placeholder:"填写 IPv4 或 IPv6 地址",hint:"DoH 使用这个地址建立连接，避免再次通过系统 DNS 解析。"})}${field("port","DNS 端口",r.port||53,{required:true,type:"number",min:1,max:65535,hint:"仅用于 UDP / TCP；DoH 端口由 HTTPS URL 决定。"})}<div id="doh-fields">${field("doh_url","DoH HTTPS 地址",r.doh_url,{type:"url",placeholder:"https://dns.example.com/dns-query",hint:"证书按 URL 中的域名验证；请填写服务商提供的正式端点，仅支持 443 端口。",maxlength:2048})}</div><label class="checkbox-field"><input type="checkbox" name="enabled"${r.enabled!==false?" checked":""}><span>启用此服务器</span></label><div class="form-error" hidden></div></div>${formActions(r.id?"保存更改":"添加服务器")}</form>`);
    const form=$('form[data-form="resolver"]');
    const sync=()=>{const reference=form.elements.role.value==="reference";if(reference)form.elements.transport.value="doh";form.elements.transport.disabled=reference;const doh=form.elements.transport.value==="doh";$("#doh-fields").hidden=!doh;form.elements.doh_url.required=doh;form.elements.port.disabled=doh;};
    form.elements.role.addEventListener("change",sync);form.elements.transport.addEventListener("change",sync);sync();
  }
  function authForm() {showModal("设置访问令牌",`<form data-form="auth"><div class="modal-body"><p class="form-intro">如果服务端配置了管理令牌，请在这里输入。令牌仅保存在当前浏览器会话，不会写入 URL。</p>${field("token","访问令牌",readToken(),{type:"password",hint:"本机未配置认证时可留空。",maxlength:4096})}<div class="form-error" hidden></div></div>${formActions("保存并连接")}</form>`);}
  function showHelp() {showModal("开始使用守望 DNS",`<div class="help-content"><h3>三步开始监测</h3><ol><li>在“DNS 配置”中添加企业内网实际使用的 DNS，建议同时添加两家独立参照。</li><li>添加需要保护的业务域名，配置采样间隔与稳定的网页特征。</li><li>在应用运行环境中启动持续采集服务。</li></ol><pre>python -m dnswatch worker</pre><p>Web 页面负责配置、查询和证据查看；采集服务执行定时检查与手动扫描。每条解析观测包含 A 与 AAAA 两类查询。</p><h3>如何理解验证结果</h3><p>新 IP 首先作为变化观察。TLS 校验、网页特征及独立参照共同提供证据。证书过期、解析超时等故障与疑似污染分开显示。</p><h3>学习与可信基线</h3><p>建议用 30 天观察正常变化，但从首日就检测异常。历史出现过的地址不会直接进入白名单；请在解析证据中核实后批准基线。</p><h3>数据与范围</h3><p>观测记录覆盖本应用主动发出的查询，不能代表全部员工 DNS 请求。本版本不接入微步或其他第三方威胁情报。</p></div><div class="form-actions"><button class="button button-primary" data-action="close-modal">知道了</button></div>`);}
  async function openEvidence(id) {
    if(id===undefined||id===null||id==="")return toast("此事件尚无关联的观测记录。",true);
    $("#evidence-title").textContent="解析证据";$("#evidence-body").innerHTML='<div class="initial-loading"><span class="spinner"></span>正在读取证据…</div>';const drawer=$("#evidence");if(!drawer.open)drawer.showModal();
    try{const data=await api(`/api/observations/${encodeURIComponent(id)}`);state.evidence=data;renderEvidence(data);}catch(error){$("#evidence-body").innerHTML=empty("无法读取这条证据",error.message,{icon:"alert"});}
  }
  function kv(items) {const display=(v)=>Array.isArray(v)?v.map(display).join("、"):typeof v==="object"?JSON.stringify(v):String(v);return `<dl class="evidence-kv">${items.filter(([,v])=>v!==undefined&&v!==null&&v!=="").map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(display(v))}</dd>`).join("")}</dl>`;}
  function renderEvidence(o) {
    const dns=o.dns||{},result=o.result||{},endpoints=o.endpoints||[],references=o.references||[],ips=o.ips||dns.ips||[],reasons=o.reasons||result.reasons||[];
    $("#evidence-title").textContent=o.domain || "解析证据";
    const summary=`<div class="evidence-summary"><div class="domain-name">${icon("globe")}${esc(o.domain)}<span class="evidence-severity">${badge(o.severity||result.severity)}</span></div><div class="evidence-meta"><span>${esc(o.resolver_name||dns.resolver_name||"—")}</span><span>${esc(date(o.checked_at,true))}</span><span>${esc(categoryNames[o.category||result.category]||"观测结果")}</span></div><div class="evidence-signals">${[["DNS",result.signals?.dns],["TLS",result.signals?.tls],["网页特征",result.signals?.content]].map(([label,signal])=>`<span>${esc(label)} ${badge(signalStatus(signal),statusNames[signalStatus(signal)]||"未完成")}</span>`).join("")}</div>${reasons.length?`<ul class="evidence-reasons">${reasons.map(r=>`<li>${esc(r)}</li>`).join("")}</ul>`:""}</div>`;
    const records=dns.records||[];
    const dnsTable=records.length?table(["记录类型","名称","返回值","TTL"],records.map(r=>`<tr><td class="mono">${esc(r.type)}</td><td class="mono">${esc(r.name)}</td><td class="mono">${esc(r.value)}</td><td class="mono">${esc(r.ttl)}</td></tr>`).join("")):"";
    const dnsSection=`<section class="evidence-section"><h3>${icon("layers")}DNS 查询证据</h3><div class="evidence-content">${kv([["查询状态",statusNames[dns.status]||dns.status],["连接方式",dns.transport?.toUpperCase()],["耗时",dns.latency_ms!==undefined?`${Number(dns.latency_ms).toFixed(1)} ms`:null],["异常说明",dns.error]])}</div>${dnsTable}${!records.length?'<div class="evidence-content text-muted">本次查询没有返回地址记录。</div>':""}</section>`;
    const refSection=`<section class="evidence-section"><h3>${icon("server")}独立参照</h3><div class="evidence-content">${references.length?references.map(r=>`<div class="endpoint-block"><div class="endpoint-heading"><span>${esc(r.resolver_name||r.name||"独立参照")}</span>${badge(r.status==="ok"?"pass":r.status==="nxdomain"?"low":"unknown",statusNames[r.status]||r.status)}</div><div class="ip-list">${ipChips(r.ips||[])}</div>${r.error?`<p class="check-reason">${esc(r.error)}</p>`:""}</div>`).join(""): '<p class="check-reason">没有可用的独立参照证据。请配置参照服务，并检查网络连通性。</p>'}</div></section>`;
    const endpointSection=`<section class="evidence-section"><h3>${icon("lock")}TLS 与网页验证</h3><div class="evidence-content">${endpoints.length?endpoints.map(e=>{const tls=e.tls||{},content=e.content||{},assessed=contentDecision(result,e);return `<div class="endpoint-block"><div class="endpoint-heading"><span class="mono">${esc(e.ip)}</span></div><div class="check-row">TLS 身份验证 ${badge(tls.status||"unknown",statusNames[tls.status]||"未完成")}</div>${tls.reason?`<p class="check-reason">${esc(tls.reason)}</p>`:""}${kv([["证书主题",tls.subject],["签发机构",tls.issuer],["有效期至",tls.not_after],["SAN 域名",tls.san],["证书指纹",tls.fingerprint]])}<div class="check-row">网页特征判定 ${badge(assessed,statusNames[assessed]||"未完成")}</div>${content.reason?`<p class="check-reason">${esc(content.reason)}</p>`:""}${assessed==="unknown"&&content.status==="pass"?'<p class="check-reason">页面已获取，但尚缺少可用的业务特征或可信基线，无法确认内容是否符合预期。</p>':""}${kv([["页面获取",statusNames[content.status]||content.status],["页面标题",content.title],["HTTP 状态",content.status_code],["最终地址",content.final_url],["跳转域名",content.redirect_hosts],["脚本来源",content.script_hosts],["表单目标",content.form_hosts],["采集受限",content.truncated?"响应达到大小限制，内容判断可能不完整":null]])}</div>`;}).join(""): '<p class="check-reason">未完成目标 IP 验证。查询无地址、目标受限或网络错误时会保留此状态。</p>'}</div></section>`;
    const stamp=parsedDate(o.checked_at),stale=!stamp||!Number.isFinite(stamp.getTime())||stamp.getTime()<Date.now()-86400000;
    const approve=ips.length?`<div class="approve-box"><h3>人工确认可信基线</h3><p>请先核实该域名确实应解析到这些地址。批准会记录来源和有效期，之后仍会持续验证。仅可批准 24 小时内完整采集、TLS 通过且未发现网页异常的地址。</p>${ips.map(ip=>{const e=endpoints.find(item=>item.ip===ip)||{},eligible=!stale&&(o.status||dns.status)==="ok"&&e.tls?.status==="pass"&&e.content?.status!=="fail"&&contentDecision(result,{...e,ip})!=="fail"&&!e.blocked;return `<div class="approve-line"><span class="mono">${esc(ip)}</span><button class="button button-secondary button-small" data-action="approve-baseline" data-id="${safeId(o.id)}" data-ip="${esc(ip)}"${eligible?"":' disabled title="请重新采集并检查 TLS、网页及查询状态"'}>${eligible?"批准为可信":"暂不满足批准条件"}</button></div>`;}).join("")}</div>`:"";
    const raw=JSON.stringify(o,null,2),rawLimited=raw.length>120000?`${raw.slice(0,120000)}\n…显示已截断，完整记录保存在数据库中。`:raw;
    $("#evidence-body").innerHTML=`${summary}${dnsSection}${refSection}${endpointSection}${approve}<section class="evidence-section"><details><summary>查看原始观测数据</summary><pre>${esc(rawLimited)}</pre></details></section>`;
  }
  function approveForm(id,ip) {showModal("批准可信解析地址",`<form data-form="baseline" data-id="${safeId(id)}"><div class="modal-body"><p class="form-intro">此操作会将当前观测的地址加入可信基线，请先确认业务归属与验证证据。</p>${field("ip","可信地址",ip,{readonly:true,required:true})}${field("expires_days","有效天数",90,{required:true,type:"number",min:1,max:365,hint:"到期后应重新核实，不建议永久信任。"})}<label class="checkbox-field"><input type="checkbox" name="confirmed" required><span>我已核实这个地址属于预期业务服务</span></label><div class="form-error" hidden></div></div>${formActions("确认批准")}</form>`);}
  async function submitForm(event) {
    const form=event.target.closest("form[data-form]");if(!form)return;event.preventDefault();if(!form.reportValidity())return;
    const button=$('button[type="submit"]',form),errorBox=$(".form-error",form);button.disabled=true;errorBox.hidden=true;
    try {
      const data=new FormData(form),kind=form.dataset.form,id=form.dataset.id;
      if(kind==="auth") {const previous=readToken();writeToken(String(data.get("token")||"").trim());try{await api("/api/health");}catch(error){writeToken(previous);throw error;}$("#modal").close();toast("访问设置已更新。");await refresh();return;}
      if(kind==="target") {
        const payload={domain:String(data.get("domain")||"").trim(),interval_seconds:Number(data.get("interval_seconds")),https_path:String(data.get("https_path")||"/").trim(),expected_title:String(data.get("expected_title")||"").trim(),expected_text:String(data.get("expected_text")||"").trim(),allowed_redirect_hosts:String(data.get("allowed_redirect_hosts")||"").split(/[\n,，]/).map(v=>v.trim()).filter(Boolean),allow_private:data.get("allow_private")==="on",enabled:data.get("enabled")==="on"};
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
  async function mutation(action,id,button) {
    const t=state.targets.find(t=>String(t.id)===String(id)),r=state.resolvers.find(r=>String(r.id)===String(id)),b=state.baselines.find(b=>String(b.id)===String(id));
    if(action==="delete-target"&&!confirm(`删除监控目标“${t?.domain||"该域名"}”？该目标将停止采集。`))return;
    if(action==="delete-resolver"&&!confirm(`删除 DNS 服务器“${r?.name||"该服务器"}”？它将不再参与后续采集。`))return;
    if(action==="delete-baseline"&&!confirm(`将 ${b?.ip||"此地址"} 移出可信基线？历史观测仍会保留。`))return;
    button.disabled=true;
    try {
      const encoded=encodeURIComponent(id);
      if(action==="scan") {const job=await api(`/api/targets/${encoded}/scan`,{method:"POST"});toast(state.dashboard?.worker?.online?"扫描已加入队列，采集完成后会自动更新。":"扫描已排队。启动采集服务后将开始执行。");pollJob(job.job_id,t?.domain);}
      else if(action==="ack-alert") {await api(`/api/alerts/${encoded}/ack`,{method:"POST"});toast("事件已确认，后续变化仍会持续记录。");}
      else if(action==="toggle-target") {await api(`/api/targets/${encoded}`,{method:"PATCH",body:JSON.stringify({enabled:!t.enabled})});toast(t.enabled?"监控已暂停。":"监控已启用。");}
      else if(action==="toggle-resolver") {await api(`/api/resolvers/${encoded}`,{method:"PATCH",body:JSON.stringify({enabled:!r.enabled})});toast(r.enabled?"DNS 服务器已停用。":"DNS 服务器已启用。");}
      else if(action==="delete-target") {await api(`/api/targets/${encoded}`,{method:"DELETE"});toast("监控目标已删除。");}
      else if(action==="delete-resolver") {await api(`/api/resolvers/${encoded}`,{method:"DELETE"});toast("DNS 服务器已删除。");}
      else if(action==="delete-baseline") {await api(`/api/baselines/${encoded}`,{method:"DELETE"});toast("地址已移出可信基线。");}
      await refresh(true);
    }catch(error){toast(error.message,true);}finally{button.disabled=false;}
  }
  document.addEventListener("click",(event)=>{
    const nav=event.target.closest("[data-view]");if(nav&&nav.matches(".nav-item")){event.preventDefault();navigate(nav.dataset.view);return;}
    const button=event.target.closest("[data-action]");if(!button)return;const {action,id}=button.dataset;
    if(action==="refresh")refresh();else if(action==="navigate")navigate(button.dataset.view);else if(action==="primary")state.view==="resolvers"?resolverForm():targetForm();else if(action==="add-target")targetForm();else if(action==="edit-target")targetForm(id);else if(action==="add-resolver")resolverForm();else if(action==="edit-resolver")resolverForm(id);else if(action==="auth")authForm();else if(action==="help")showHelp();else if(action==="close-modal")$("#modal").close();else if(action==="close-evidence")$("#evidence").close();else if(action==="evidence")openEvidence(id);else if(action==="approve-baseline")approveForm(id,button.dataset.ip);else if(action==="menu"){$("#sidebar").classList.toggle("open");$("#mobile-scrim").hidden=!$("#sidebar").classList.contains("open");}else mutation(action,id,button);
  });
  document.addEventListener("submit",submitForm);
  document.addEventListener("change",event=>{const field=event.target.closest("[data-filter]");if(!field||field.dataset.filter==="search")return;state.filters[field.dataset.filter]=field.value;refresh(true);});
  let searchTimer;
  document.addEventListener("input",event=>{const field=event.target.closest('[data-filter="search"]');if(!field)return;state.filters.search=field.value;clearTimeout(searchTimer);searchTimer=setTimeout(()=>{const start=field.selectionStart,end=field.selectionEnd;render();const replacement=$('[data-filter="search"]');if(replacement){replacement.focus();replacement.setSelectionRange(start,end);}},180);});
  $("#mobile-scrim").addEventListener("click",()=>{$("#sidebar").classList.remove("open");$("#mobile-scrim").hidden=true;});
  window.addEventListener("hashchange",()=>navigate(location.hash.slice(1)));
  document.addEventListener("visibilitychange",()=>{if(!document.hidden&&!$("#modal").open)refresh(true);});
  fillIcons();const initial=location.hash.slice(1);state.view=names[initial]?initial:"overview";refresh(true);
  setInterval(()=>{if(!document.hidden&&!$("#modal").open&&!$("#evidence").open)refresh(true);},15000);
})();
