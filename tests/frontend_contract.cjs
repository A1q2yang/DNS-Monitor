const fs=require('fs'),vm=require('vm'),assert=require('assert');
const root=require('path').resolve(__dirname,'..')+require('path').sep;
const source=fs.readFileSync(root+'dnswatch/static/app.js','utf8'),html=fs.readFileSync(root+'dnswatch/templates/index.html','utf8');
const loginPage = fs.readFileSync(root + 'dnswatch/templates/login.html', 'utf8');
const loginScript = fs.readFileSync(root + 'dnswatch/static/login.js', 'utf8');
const loginFormMarkup = loginPage.match(/<form\b[^>]*\bid="login-form"[^>]*>/)?.[0];
const loginButtonMarkup = loginPage.match(/<button\b[^>]*\bid="login-submit"[^>]*>/)?.[0];
assert.match(loginFormMarkup, /\bmethod="post"/i, 'Native login fallback must never put credentials in the URL');
assert.match(loginButtonMarkup, /\sdisabled\b/, 'Login starts disabled until the submit handler is attached');
const loginButton = { disabled: true };
let loginHandler;
vm.runInNewContext(loginScript, {
  document: { querySelector: selector => ({
    '#login-form': { addEventListener: (event, handler) => {
      assert.equal(event, 'submit');
      assert.equal(loginButton.disabled, true);
      loginHandler = handler;
    } },
    '#login-error': {},
    '#login-submit': loginButton,
  })[selector] },
});
assert.equal(typeof loginHandler, 'function');
assert.equal(loginButton.disabled, false);
const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);assert.equal(ids.length,new Set(ids).size,'Duplicate static DOM IDs');
const elements=new Map(),calls=[],storage=new Map(),decode=s=>String(s||'').replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&'),attrs=s=>Object.fromEntries([...s.matchAll(/([\w-]+)(?:="([^"]*)")?/g)].map(m=>[m[1],decode(m[2]??'')]));
class Element{
 constructor(){Object.assign(this,{innerHTML:'',textContent:'',hidden:false,disabled:false,open:false,dataset:{},attrs:{},className:'',classList:{add(){},remove(){},toggle(){},contains(){return false}}});}
 setAttribute(k,v){this.attrs[k]=v;}addEventListener(){}append(){}remove(){}focus(){}setSelectionRange(){}showModal(){this.open=true;}close(){this.open=false;}
 querySelector(s){if(s==='.form-error')return this.error||(this.error=new Element());if(s==='button[type="submit"]')return this.submit||(this.submit=new Element());return null;}
 querySelectorAll(){return [];}closest(s){return s==='form[data-form]'?this:null;}reportValidity(){return true;}
}
ids.forEach(id=>elements.set(id,new Element()));
function getForm(kind){const body=elements.get('modal-body').innerHTML,opener=body.match(/<form([^>]*)>/);if(!opener)return null;const a=attrs(opener[1]);if(a['data-form']!==kind)return null;const form=new Element();form.dataset={form:kind,id:a['data-id']||''};form.elements={};
 for(const m of body.matchAll(/<input\b([^>]*)>/g)){const a=attrs(m[1]);if(a.name)form.elements[a.name]=Object.assign(new Element(),{name:a.name,value:a.value||'',type:a.type||'text',checked:Object.hasOwn(a,'checked'),disabled:Object.hasOwn(a,'disabled')});}
 for(const m of body.matchAll(/<textarea\b([^>]*)>([\s\S]*?)<\/textarea>/g)){const a=attrs(m[1]);if(a.name)form.elements[a.name]=Object.assign(new Element(),{name:a.name,value:decode(m[2]),type:'textarea'});}
 for(const m of body.matchAll(/<select\b([^>]*)>([\s\S]*?)<\/select>/g)){const a=attrs(m[1]),opts=[...m[2].matchAll(/<option([^>]*)>([\s\S]*?)<\/option>/g)].map(m=>attrs(m[1])),selected=opts.find(o=>Object.hasOwn(o,'selected'))||opts[0];if(a.name)form.elements[a.name]=Object.assign(new Element(),{name:a.name,value:selected?.value||'',type:'select'});}
 return form;
}
const doc={hidden:false,querySelector(s){if(s.startsWith('#')){const id=s.slice(1);if(!elements.has(id))elements.set(id,new Element());return elements.get(id);}return s==='form[data-form="resolver"]'?getForm('resolver'):null;},querySelectorAll(){return [];},addEventListener(){},createElement(){return new Element();}};
class FakeFormData{constructor(form){this.data=new Map(Object.values(form.elements).filter(e=>!e.disabled&&(e.type!=='checkbox'||e.checked)).map(e=>[e.name,e.type==='checkbox'?'on':e.value]));}get(k){return this.data.get(k)??null;}}
const now=new Date().toISOString(),target={id:1,domain:'example.com',interval_seconds:300,https_path:'/',expected_title:'Example',expected_text:'',allowed_redirect_hosts:[],allow_private:false,enabled:true,last_scan_at:now},resolver={id:1,name:'企业 DNS',address:'10.0.0.53',port:53,role:'monitored',transport:'udp',doh_url:'',enabled:true},reference={id:2,name:'参照 DNS',address:'1.1.1.1',port:53,role:'reference',transport:'doh',doh_url:'https://cloudflare-dns.com/dns-query',enabled:true};
const observation={id:3,target_id:1,domain:'example.com',resolver_id:1,resolver_name:'企业 DNS',checked_at:now,status:'ok',severity:'medium',category:'suspected_pollution',ips:['93.184.216.34'],reasons:['页面缺少已配置的关键内容'],dns:{status:'ok',transport:'udp',latency_ms:2,records:[{type:'A',name:'example.com',value:'93.184.216.34',ttl:300}]},references:[{resolver_name:'参照 DNS',status:'ok',ips:['93.184.216.34']}],endpoints:[{ip:'93.184.216.34',tls:{status:'pass',subject:'example.com'},content:{status:'pass',title:'<img src=x onerror=alert(1)>',status_code:200}}],result:{severity:'medium',signals:{dns:{status:'pass'},tls:{status:'pass'},content:{status:'fail'}},per_ip:{'93.184.216.34':{tls:'pass',content:'fail'}}}},dashboard={summary:{targets:1,enabled_targets:1,observations_24h:1,open_alerts:1,high_alerts:1,baseline_count:1,last_scan_at:now},activity:[{hour:now.slice(0,13),count:1,anomalies:1}],recent_observations:[observation],alerts:[],worker:{online:true,heartbeat:now},learning_days:30};
observation.signals={dns:{status:'pass'},tls:{status:'pass'},content:{status:'fail'}};observation.official={status:'pass',source:'microsoft365',outside_count:0,stale:false};observation.skipped_count=2;observation.candidate_count=1;observation.baseline_eligible=true;observation.content_similarity=0.91;observation.structure_similarity=0.97;
dashboard.signal_coverage={observations:1,dns:{pass:1},tls:{pass:1},content:{fail:1},official:{pass:1},skipped_total:2};dashboard.notifications_pending=1;
const alert={id:5,target_id:1,resolver_id:1,domain:'example.com',resolver_name:'企业 DNS',severity:'high',status:'open',category:'suspected_pollution',reasons:['同一 IP 同时出现独立参照分歧和 TLS 身份异常'],first_seen:now,last_seen:now,occurrences:2,observation_id:3,streak_signature:'streak',streak_count:2,notification_status:'sent',notification_attempts:1,notification_error:null,signals:{dns:{status:'fail'},tls:{status:'pass'},content:{status:'pass'}},official:{status:'fail',source:'microsoft365',outside_count:1,stale:false}};Object.assign(alert,{trigger_observation_id:3,peak_observation_id:3,monitoring_state:'unverified',latest_observation_id:4,recovery_progress:{count:0,required:3}});dashboard.alerts=[alert];
resolver.health={queries:10,ok:9,failed:1,avg_latency_ms:12.5,last_checked_at:now};resolver.independent=true;reference.health={queries:5,ok:4,failed:1,avg_latency_ms:20,last_checked_at:now};reference.independent=false;
async function fetchStub(path,options={}){calls.push({path,options});let data={},status=200;
 if(path==='/api/dashboard')data=dashboard;
 else if(path==='/api/targets')data=options.method?JSON.parse(options.body):{items:[target]};
 else if(path==='/api/resolvers')data=options.method?JSON.parse(options.body):{items:[resolver,reference]};
 else if(path.startsWith('/api/observations?')){const u=new URL(path,'http://localhost');assert(!u.searchParams.has('target_id')||u.searchParams.get('target_id')!=='','empty target filter');data={items:[observation]};}
 else if(path==='/api/observations/3')data=observation;
 else if(path==='/api/auth/password'&&JSON.parse(options.body).current_password==='wrong'){data={detail:'当前密码不正确'};status=422;}
 else if(path==='/api/baselines/preview')data={items:[{observation_id:3,ip:'93.184.216.34',domain:'example.com',status:'eligible'},{observation_id:4,ip:'1.1.1.1',domain:'example.com',status:'blocked',reason:'已有更新的采样'}]};
 else if(path==='/api/baselines/batch')data={approved:0,skipped:1,items:[{observation_id:3,ip:'93.184.216.34',domain:'example.com',status:'blocked',reason:'已有更新的采样'}]};
 else if(path==='/api/auth/session')data={user:{id:1,username:'admin',role:'admin'},csrf:'csrf-test'};
 else if(path==='/api/users')data={items:[{id:1,username:'admin',role:'admin',enabled:true,created_at:now,last_login_at:now},{id:2,username:'viewer',role:'viewer',enabled:true,created_at:now,last_login_at:null}]};
 else if(path==='/api/notifications/settings')data={settings:{enabled:false,host:'',port:25,security:'starttls',username:'',sender:'',recipients:[],template:'card',min_severity:'low'},templates:{classic:{name:'经典表格',description:'x'},card:{name:'告警卡片',description:'y'},compact:{name:'紧凑摘要',description:'z'}},password_configured:false};
 else if(path==='/api/ranges')data={sources:[{source:'microsoft365',name:'Microsoft 365',url:'https://endpoints.office.com/',count:93,fetched_at:now,stale:false,configured:true}]};
 else if(path.startsWith('/api/alerts?'))data={items:[alert]};
 else if(path==='/api/baselines')data=options.method?{}:{items:[{id:1,domain:'example.com',ip:'93.184.216.34',source:'reference_verified',created_at:now,expires_at:now}]};
 else if(path==='/api/baselines/candidates')data={items:[{observation_id:3,domain:'example.com',resolver_name:'企业 DNS',ip:'93.184.216.34',checked_at:now,severity:'low',official:{status:'pass'},skipped_count:0,reasons:['candidate']}]};
 else if(path.startsWith('/api/notifications?'))data={items:[{id:1,alert_id:5,domain:'example.com',resolver_name:'企业 DNS',event:'opened',severity:'high',status:'sent',attempts:1,last_error:null,created_at:now,sent_at:now}]};
 else if(path==='/api/health')data={status:'ok'};
 return{ok:status<400,status,json:async()=>data};}
const context={document:doc,window:{addEventListener(){}},location:{hash:''},history:{replaceState(){}},sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},fetch:fetchStub,AbortController,URLSearchParams,FormData:FakeFormData,setTimeout(){return 1;},clearTimeout(){},setInterval(){return 1;},queueMicrotask,confirm:()=>true,console};context.globalThis=context;
vm.createContext(context);vm.runInContext(source.replace(/\}\)\(\);\s*$/,'globalThis.hooks={state,render,refresh,navigate,targetForm,resolverForm,passwordForm,userForm,resetPasswordForm,submitForm,renderEvidence,openEvidence,activityChart,alertDetail,strategyDetails,detectionHelp,primaryAction,visibleObservations,reviewBaseline,infoHelp,signalTrendChart};})();'),context);
(async()=>{
 await new Promise(resolve=>setImmediate(resolve));const h=context.hooks;assert(h.state.loaded,'Initial dashboard loads');
 for(const view of ['overview','targets','observations','alerts','baselines','resolvers','settings','users']){h.state.view=view;await h.refresh();assert(elements.get('view').innerHTML.length>50,view+' renders');}
 h.state.view='settings';await h.refresh();
 assert(elements.get('view').innerHTML.includes('data-form="smtp"'),'SMTP settings form renders');
 h.state.view='users';await h.refresh();
 assert(elements.get('view').innerHTML.includes('用户账号')&&elements.get('view').innerHTML.includes('添加用户'),'user management renders');
 h.userForm();let userForm=getForm('user');userForm.elements.username.value='noc-user';userForm.elements.password.value='strong-password-123';await h.submitForm({target:userForm,preventDefault(){}});assert(calls.some(c=>c.path==='/api/users'&&c.options.method==='POST'&&JSON.parse(c.options.body).username==='noc-user'),'user create submits');
 h.state.user={id:2,username:'viewer',role:'viewer'};h.state.view='targets';h.render();assert(!elements.get('view').innerHTML.includes('data-action="edit-target"')&&!elements.get('view').innerHTML.includes('data-action="scan"'),'viewer target actions hidden');assert(elements.get('nav-settings').hidden&&elements.get('nav-users').hidden,'viewer admin nav hidden');h.state.user={id:1,username:'admin',role:'admin'};h.state.view='settings';h.render();
 assert(elements.get('view').innerHTML.includes('通知队列'),'notification history panel renders');
 assert(elements.get('view').innerHTML.includes('data-action="detection-help"'),'detection help renders');
 h.state.view='observations';h.state.filters.target_id='';await h.refresh();assert(calls.some(c=>c.path==='/api/observations?limit=100'));assert(elements.get('view').innerHTML.includes('批量批准为可信地址'),'observations offer batch review');assert(elements.get('view').innerHTML.includes('signal-chip'),'observation signal chips render');
 h.state.filters.target_id='1';h.state.filters.severity='medium';await h.refresh();assert(calls.some(c=>c.path==='/api/observations?limit=100&target_id=1&severity=medium'));
 h.state.view='baselines';await h.refresh();const baselineView=elements.get('view').innerHTML;assert(baselineView.includes('baseline-ip'),'baseline IP chips grouped');assert(baselineView.includes('data-action="delete-baseline-group"'),'group baseline removal present');assert(baselineView.includes('data-action="baseline-tab"'),'baseline tabs render');
 h.state.baselineTab='candidates';h.render();assert(elements.get('view').innerHTML.includes('候选地址')&&elements.get('view').innerHTML.includes('批准为可信'),'candidate tab renders');
 h.state.baselineTab='official';h.render();assert(elements.get('view').innerHTML.includes('CIDR 数量'),'official range tab renders');h.state.baselineTab='ips';
 h.state.view='overview';await h.refresh();assert(elements.get('view').innerHTML.includes('检测覆盖'),'overview coverage renders');
 h.alertDetail(5);assert(elements.get('modal-body').innerHTML.includes('0/3 次完整正常采样')&&elements.get('modal-body').innerHTML.includes('当前状态待验证'),'alert detail renders');elements.get('modal').close();
 h.strategyDetails(1);assert(elements.get('modal-body').innerHTML.includes('正文相似度阈值'),'strategy drawer renders');elements.get('modal').close();
 h.detectionHelp();assert(elements.get('modal-body').innerHTML.includes('TLS 身份'),'detection help renders');elements.get('modal').close();
 h.renderEvidence(observation);const evidence=elements.get('evidence-body').innerHTML;assert(evidence.includes('<summary>判定参数</summary>'),'decision parameters are available on demand');assert(evidence.includes('<summary>证书详情</summary>'),'certificate details are folded');assert(evidence.includes('网页特征判定 <span class="badge badge-fail">异常'));assert(evidence.includes('&lt;img src=x onerror=alert(1)&gt;'));assert(!evidence.includes('[object Object]'));assert(evidence.includes('暂不满足批准条件'));assert(!evidence.includes('<img src=x onerror'));
 h.targetForm(1);assert(elements.get('modal-body').innerHTML.includes('maxlength="2000"'));assert(elements.get('modal-body').innerHTML.includes('name="ip_families"'),'address family setting present');
 let form=getForm('target');form.elements.domain.value='new.example.com';form.elements.expected_text.value='Stable text';await h.submitForm({target:form,preventDefault(){}});assert(calls.some(c=>c.path==='/api/targets/1'&&JSON.parse(c.options.body).expected_text==='Stable text'));
 h.resolverForm(2);form=getForm('resolver');await h.submitForm({target:form,preventDefault(){}});const payload=JSON.parse(calls.filter(c=>c.path==='/api/resolvers/2').at(-1).options.body);assert.equal(payload.port,53);assert.equal(payload.transport,'doh');assert.equal(payload.doh_url,'https://cloudflare-dns.com/dns-query');
 h.passwordForm();form=getForm('password');form.elements.current_password.value='old-password';form.elements.new_password.value='new-password-123';form.elements.confirm_password.value='new-password-123';await h.submitForm({target:form,preventDefault(){}});assert(calls.some(c=>c.path==='/api/auth/password'&&JSON.parse(c.options.body).new_password==='new-password-123'));
 // Critical behavior under the compact layout: next step, hidden values, filtering and unsaved input.
 h.state.view='overview';h.state.resolvers=[];h.state.targets=[];
 assert.equal(h.primaryAction().action,'add-resolver');
 h.state.resolvers=[resolver];assert.equal(h.primaryAction().action,'add-target');
 h.state.targets=[target];h.state.dashboard.worker.online=false;assert.equal(h.primaryAction().action,'help');
 h.state.dashboard.worker.online=true;assert.equal(h.primaryAction().action,'view-targets');
 h.state.view='targets';h.targetForm(1);
 const compactForm=elements.get('modal-body').innerHTML;
 assert(compactForm.includes('<summary>网页特征（可选）</summary>'));
 assert(compactForm.includes('<summary>高级检测设置</summary>'));
 assert(!compactForm.includes('<details class="form-group" open'),'advanced fields start folded');
 assert(compactForm.includes('name="strict_assets" checked'),'collapsed policy preserves default value');
 assert(compactForm.includes('aria-describedby="field-domain-requirement"'),'requirements are associated with input');
 h.passwordForm();assert(elements.get('modal-body').innerHTML.includes('minlength="10"'),'password minimum uses valid HTML constraint');elements.get('modal').close();
 const helper=h.infoHelp('示例','<script>unsafe</script>');
 assert(helper.includes('aria-expanded="false"')&&helper.includes('role="tooltip" hidden'));
 assert(helper.includes('&lt;script&gt;unsafe&lt;/script&gt;'));
 const hidden={...observation,id:4,signals:{content:{status:'pass'}}};
 h.state.view='observations';h.state.observations=[observation,hidden];h.state.filters.signal='content_fail';
 assert.deepEqual(Array.from(h.visibleObservations(),o=>o.id),[3]);
 await h.reviewBaseline({addresses:[{observation_id:3,ip:'93.184.216.34'},{observation_id:4,ip:'1.1.1.1'}]},new Element());
 assert(elements.get('modal-body').innerHTML.includes('已有更新的采样'));
 const baselineForm=getForm('baseline');
 await h.submitForm({target:baselineForm,preventDefault(){}});
 assert.deepEqual(JSON.parse(calls.filter(c=>c.path==='/api/baselines/batch').at(-1).options.body).addresses,[{observation_id:3,ip:'93.184.216.34'}]);
 assert(elements.get('modal-body').innerHTML.includes('未加入 1 个'));elements.get('modal').close();
 h.passwordForm();const wrong=getForm('password');wrong.elements.current_password.value='wrong';wrong.elements.new_password.value=wrong.elements.confirm_password.value='new-password-123';
 await h.submitForm({target:wrong,preventDefault(){}});
 assert.equal(wrong.error.textContent,'当前密码不正确');assert(elements.get('modal').open);elements.get('modal').close();
 assert.equal([...html.matchAll(/data-action="auth"/g)].length,1,'single self-service password entry');
 h.userForm(2);assert(!getForm('user').elements.password,'editing user does not expose reset');
 h.resetPasswordForm(2);assert(getForm('reset-password').elements.password,'reset has a separate action');
 elements.get('modal').close();
 h.state.view='settings';h.state.smtpDirty=true;
 const callCount=calls.length,oldMarkup=elements.get('view').innerHTML;
 await h.refresh(true);assert.equal(calls.length,callCount,'polling pauses while settings are being edited');
 assert.equal(elements.get('view').innerHTML,oldMarkup,'unsaved form is preserved');h.state.smtpDirty=false;
 for(const view of ['overview','targets','observations','alerts','baselines','resolvers','settings']){
  h.state.view=view;h.render();const markup=elements.get('view').innerHTML;
  assert(!markup.includes('class="section-note"')&&!markup.includes('class="learning-banner"'),'no permanent teaching banners');
 }
 assert(!html.includes('page-description')&&!html.includes('page-eyebrow'),'page chrome omits redundant descriptions');
 const originalFetch=context.fetch,pendingEvidence=new Map();
 context.fetch=path=>new Promise(resolve=>pendingEvidence.set(path,resolve));
 const firstEvidence=h.openEvidence(11),secondEvidence=h.openEvidence(12);
 const reply=domain=>({ok:true,status:200,json:async()=>({domain,ips:[],dns:{},result:{}})});
 pendingEvidence.get('/api/observations/12')(reply('second.example'));
 await secondEvidence;assert.equal(h.state.evidence.domain,'second.example');
 pendingEvidence.get('/api/observations/11')(reply('first.example'));
 await firstEvidence;assert.equal(h.state.evidence.domain,'second.example','late response cannot replace current evidence');
 context.fetch=originalFetch;elements.get('evidence').close();

 const chart=h.activityChart(dashboard.activity);assert(!chart.includes('T'+now.slice(11,13)),'Hour keys must be converted to display times');assert(chart.includes('观测量'));assert(chart.includes('class="chart-volume"'));assert(!h.activityChart([]).includes('class="chart-volume"'));
 const signalTimeline=h.signalTrendChart([{hour:now.slice(0,13),dns_fail:2,tls_fail:0}]);
 assert(signalTimeline.includes('signal-hour failed'));assert(signalTimeline.includes('signal-hour recorded'));assert(signalTimeline.includes('signal-hour missing'));assert(signalTimeline.includes('小时明细'));
 console.log('Frontend source/DOM contract checks passed: session bootstrap, eight views, user management, signal chips, coverage, baseline tabs, alert detail, strategy drawer, SMTP settings, notification history, official ranges, per-IP verdicts, escaping, forms, password form, contextual help, next-step actions, folded fields, explicit approval preview, unsaved SMTP edits, evidence request ordering.');
})().catch(error=>{console.error(error);process.exitCode=1;});
