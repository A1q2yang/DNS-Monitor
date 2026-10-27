const fs=require('fs'),vm=require('vm'),assert=require('assert');
const root=require('path').resolve(__dirname,'..')+require('path').sep;
const source=fs.readFileSync(root+'dnswatch/static/app.js','utf8'),html=fs.readFileSync(root+'dnswatch/templates/index.html','utf8');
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
const observation={id:3,target_id:1,domain:'example.com',resolver_id:1,resolver_name:'企业 DNS',checked_at:now,status:'ok',severity:'medium',category:'suspected_pollution',ips:['93.184.216.34'],reasons:['页面缺少已配置的关键内容'],dns:{status:'ok',transport:'udp',latency_ms:2,records:[{type:'A',name:'example.com',value:'93.184.216.34',ttl:300}]},references:[{resolver_name:'参照 DNS',status:'ok',ips:['93.184.216.34']}],endpoints:[{ip:'93.184.216.34',tls:{status:'pass',subject:'example.com'},content:{status:'pass',title:'<img src=x onerror=alert(1)>',status_code:200}}],result:{severity:'medium',signals:{dns:{status:'pass'},tls:{status:'pass'},content:{status:'fail'}},per_ip:{'93.184.216.34':{tls:'pass',content:'fail'}}}},dashboard={summary:{targets:1,enabled_targets:1,observations_24h:1,open_alerts:0,high_alerts:0,baseline_count:0,last_scan_at:now},activity:[{hour:now.slice(0,13),count:1,anomalies:1}],recent_observations:[observation],alerts:[],worker:{online:true,heartbeat:now},learning_days:30};
let healthFail=false;
async function fetchStub(path,options={}){calls.push({path,options});let data={},status=200;
 if(path==='/api/dashboard')data=dashboard;
 else if(path==='/api/targets')data=options.method?JSON.parse(options.body):{items:[target]};
 else if(path==='/api/resolvers')data=options.method?JSON.parse(options.body):{items:[resolver,reference]};
 else if(path.startsWith('/api/observations?')){const u=new URL(path,'http://localhost');assert(!u.searchParams.has('target_id')||u.searchParams.get('target_id')!=='','empty target filter');data={items:[observation]};}
 else if(path==='/api/observations/3')data=observation;
 else if(path.startsWith('/api/alerts?'))data={items:[]};
 else if(path==='/api/baselines')data=options.method?{}:{items:[{id:1,domain:'example.com',ip:'93.184.216.34',source:'reference_verified',created_at:now,expires_at:now}]};
 else if(path==='/api/health'){if(healthFail){status=401;data={detail:'请输入有效的访问令牌'};}else data={status:'ok'};}
 return{ok:status<400,status,json:async()=>data};}
const context={document:doc,window:{addEventListener(){}},location:{hash:''},history:{replaceState(){}},sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},fetch:fetchStub,AbortController,URLSearchParams,FormData:FakeFormData,setTimeout(){return 1;},clearTimeout(){},setInterval(){return 1;},queueMicrotask,confirm:()=>true,console};context.globalThis=context;
vm.createContext(context);vm.runInContext(source.replace(/\}\)\(\);\s*$/,'globalThis.hooks={state,render,refresh,navigate,targetForm,resolverForm,authForm,submitForm,renderEvidence,openEvidence,activityChart};})();'),context);
(async()=>{
 await new Promise(resolve=>setImmediate(resolve));const h=context.hooks;assert(h.state.loaded,'Initial dashboard loads');
 for(const view of ['overview','targets','observations','alerts','baselines','resolvers']){h.state.view=view;await h.refresh();assert(elements.get('view').innerHTML.length>50,view+' renders');}
 h.state.view='observations';h.state.filters.target_id='';await h.refresh();assert(calls.some(c=>c.path==='/api/observations?limit=100'));
 h.state.filters.target_id='1';h.state.filters.severity='medium';await h.refresh();assert(calls.some(c=>c.path==='/api/observations?limit=100&target_id=1&severity=medium'));
 h.renderEvidence(observation);const evidence=elements.get('evidence-body').innerHTML;assert(evidence.includes('网页特征判定 <span class="badge badge-fail">异常'));assert(evidence.includes('&lt;img src=x onerror=alert(1)&gt;'));assert(!evidence.includes('[object Object]'));assert(evidence.includes('暂不满足批准条件'));assert(!evidence.includes('<img src=x onerror'));
 h.targetForm(1);assert(elements.get('modal-body').innerHTML.includes('maxlength="2000"'));
 let form=getForm('target');form.elements.domain.value='new.example.com';form.elements.expected_text.value='Stable text';await h.submitForm({target:form,preventDefault(){}});assert(calls.some(c=>c.path==='/api/targets/1'&&JSON.parse(c.options.body).expected_text==='Stable text'));
 h.resolverForm(2);form=getForm('resolver');await h.submitForm({target:form,preventDefault(){}});const payload=JSON.parse(calls.filter(c=>c.path==='/api/resolvers/2').at(-1).options.body);assert.equal(payload.port,53);assert.equal(payload.transport,'doh');assert.equal(payload.doh_url,'https://cloudflare-dns.com/dns-query');
 storage.set('dnswatch-token','previous-valid');h.authForm();form=getForm('auth');form.elements.token.value='wrong';healthFail=true;await h.submitForm({target:form,preventDefault(){}});assert.equal(storage.get('dnswatch-token'),'previous-valid');assert.equal(form.error.textContent,'请输入有效的访问令牌');assert.equal(elements.get('modal').open,true);
 healthFail=false;form.elements.token.value='replacement';await h.submitForm({target:form,preventDefault(){}});assert.equal(storage.get('dnswatch-token'),'replacement');assert.equal(elements.get('modal').open,false);
 const chart=h.activityChart(dashboard.activity);assert(!chart.includes('T'+now.slice(11,13)),'Hour keys must be converted to display times');assert(chart.includes('观测量'));assert(chart.includes('stroke="#4aab93"'));
 console.log('Frontend source/DOM contract checks passed: six views, empty/selected query filters, per-IP verdicts, escaping, target and DoH forms, token rejection rollback, accepted-token refresh, UTC hour chart.');
})().catch(error=>{console.error(error);process.exitCode=1;});
