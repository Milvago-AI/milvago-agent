import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {startSafariBackground} from './safari-background.js';
import {factoryCatalog} from './detection-factory.js';
const A='ab'.repeat(32),B='cd'.repeat(32),D='11111111-1111-4111-8111-111111111111',CAPTURE='22222222-2222-4222-8222-222222222222',ROW='33333333-3333-4333-8333-333333333333';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const sender=()=>({id:'synthetic-extension',tab:{id:7},frameId:0,documentId:D,url:'https://chatgpt.com/c/'+D});
function policy(flags=''){
 const control=flags.includes('3'),inspection=!!flags;
 return {version:4,revision:1,expires_at:new Date(Date.now()+89000).toISOString(),signed_expires_at:'2000-01-01T00:00:00Z',config:{
  collection:{enabled:true,store_content:false,store_file_names:false},services:[{id:'chatgpt',enabled:true,domains:['chatgpt.com'],mode:'observe'}],model_access:[],
  dlp_control:{enabled:control,journal:true,fingerprint:A},browser_control:{schema:1,tool:'safari',request_custody:false,content_services:control?[0]:[],dlp_services:control?[0]:[],dlp_inspection_services:inspection?[0]:[],target_flags:flags?[[0,flags]]:[]}}};
}
function fixture({initial=policy(),stored={},catalogHook,frameHook,scripting=false,failDnr=false,nativeAvailable=true,catalog=factoryCatalog,autoStart=true}={}){
 const local=structuredClone(stored.local||{}),session=structuredClone(stored.session||{}),calls=[],listeners={},registrations=[],scripts=[],updates=[];
 let active=initial,authority=A,rules=[],available=nativeAvailable,failRules=failDnr,afterRules,contextReply,statusWrite,alarmsCreated=0;
 const listen=(name,fn)=>{registrations.push([name,fn]);listeners[name]=fn;};
 const api={runtime:{id:'synthetic-extension',getURL:path=>'safari-web-extension://synthetic-extension/'+path.replace(/^\//,''),getManifest:()=>({version:'0.7.44',content_scripts:[]}),
  onMessage:{addListener:fn=>listen('message',fn)},async sendNativeMessage(_,request){
   calls.push(structuredClone(request));if(!available){throw Error('synthetic local Agent unavailable');}
   if(request.op==='browser_context'){const captured=authority;if(contextReply){const reply=await contextReply(captured);if(reply!==undefined){return reply;}}return {ok:true,browser_authority:captured};}
   if(request.op==='policy_v3'){return {ok:true,browser_authority:authority,policy:structuredClone(active)};}
   if(request.browser_authority!==authority){throw Error('synthetic context changed');}
   if(request.op==='catalog'){if(catalogHook){await catalogHook();}return {ok:true,catalog,revision:1,catalog_state:'ok',expires_at:new Date(Date.now()+60000).toISOString()};}
   if(request.op==='detector_health'){return {ok:true,accepted_health_ids:[request.batch.id]};}
   if(request.op==='event_v2'){return {ok:true,id:ROW,durable:true};}
   if(request.op==='event_receipt'){return {ok:true,delivery_id:request.delivery_id,durable:false};}
   if(request.op==='event_complete'){return {ok:true,applied:true};}
   throw Error('unexpected synthetic native operation');
  }},storage:{get managed(){throw Error('Safari has no managed pin');},local:{async get(){return structuredClone(local);},async set(value){if(Object.hasOwn(value,'status')&&statusWrite){await statusWrite(value);}Object.assign(local,structuredClone(value));}},
   session:{async setAccessLevel(value){assert.deepEqual(value,{accessLevel:'TRUSTED_CONTEXTS'});},async get(){return structuredClone(session);},async set(value){Object.assign(session,structuredClone(value));}}},
  webNavigation:{async getFrame(){if(frameHook){await frameHook();}return {documentId:D,url:sender().url};},onCommitted:{addListener:fn=>listen('committed',fn)}},
  tabs:{onRemoved:{addListener:fn=>listen('removed',fn)},async query(){return scripting?[{id:7,url:sender().url}]:[];}},
  alarms:{onAlarm:{addListener:fn=>listen('alarm',fn)},create(name,options){if(name==='safari-policy-deadline'){return;}alarmsCreated++;assert.equal(name,'safari-policy');assert.equal(options.periodInMinutes,1);}},
  webRequest:{onBeforeRequest:{addListener(fn,filter,options){assert.deepEqual(options,[]);listen('before',fn);}},onHeadersReceived:{addListener:fn=>listen('headers',fn)},onErrorOccurred:{addListener:fn=>listen('error',fn)}},
  declarativeNetRequest:{async getDynamicRules(){return structuredClone(rules);},async updateDynamicRules(update){updates.push(structuredClone(update));if(failRules){throw Error('synthetic rules unavailable');}rules=rules.filter(rule=>!update.removeRuleIds.includes(rule.id));rules.push(...structuredClone(update.addRules));await afterRules?.();}},
 };
 if(scripting){api.scripting={async getRegisteredContentScripts(){return [];},async unregisterContentScripts(){},async registerContentScripts(value){scripts.push(...value.map(row=>row.js));},async executeScript(value){scripts.push(value.files);}};}
 const controller=autoStart?startSafariBackground(api):null;
 return {api,controller,local,session,calls,listeners,registrations,scripts,updates,get alarmsCreated(){return alarmsCreated;},get rules(){return rules;},set policy(value){active=value;},get policy(){return active;},set authority(value){authority=value;},set available(value){available=value;},set failDnr(value){failRules=value;},set afterRules(value){afterRules=value;},set contextReply(value){contextReply=value;},set statusWrite(value){statusWrite=value;}};
}
async function bound(f){assert.equal(await f.controller.ready,true);const reply=await f.controller.handle({type:'safari-policy'},sender());assert.equal(reply.ok,true);return reply;}
const event=(binding,more={})=>({type:'safari-event',binding,capture_id:CAPTURE,event:{kind:'navigation',characters:0,...more}});
async function settled(f){for(let i=0;i<100&&!f.calls.some(call=>call.op==='detector_health');i++){await tick();}await tick();}
test('Safari entry boots the actual background graph once through the Safari namespace',async()=>{
 const original=Object.getOwnPropertyDescriptor(globalThis,'browser'),f=fixture({autoStart:false});
 try{globalThis.browser=f.api;const entry=await import('./safari-entry.js?synthetic-entry');assert.equal(await entry.safariBackground.ready,true);
  await settled(f);assert.ok(f.listeners.message);assert.ok(f.listeners.before);const registrations=[...f.registrations],alarms=f.alarmsCreated,count=f.calls.length,renewing=entry.safariBackground.refresh();
  assert.equal(f.registrations.filter(([name])=>name==='message').length,1);assert.equal(f.registrations.filter(([name])=>name==='removed').length,2);assert.equal(alarms,1);
  assert.equal((await import('./safari-entry.js?synthetic-entry')).safariBackground,entry.safariBackground);await renewing;
  // A live controller may finish detached work or renew policy during an import.
  assert.ok(f.calls.length>count);assert.deepEqual(f.registrations,registrations);assert.equal(f.alarmsCreated,alarms);
  assert.ok(f.calls.some(call=>call.op==='browser_context'));assert.equal(f.calls.some(call=>['inspect','submit'].includes(call.op)),false);
 }finally{if(original){Object.defineProperty(globalThis,'browser',original);}else{delete globalThis.browser;}}
});
test('Safari entry cannot silently fall back to a Chromium native channel',async()=>{
 const original=Object.getOwnPropertyDescriptor(globalThis,'browser'),chrome=Object.getOwnPropertyDescriptor(globalThis,'chrome');let called=false;
 try{delete globalThis.browser;globalThis.chrome={runtime:{sendNativeMessage(){called=true;}}};await assert.rejects(import('./safari-entry.js?synthetic-missing-api'));assert.equal(called,false);
 }finally{if(original){Object.defineProperty(globalThis,'browser',original);}else{delete globalThis.browser;}if(chrome){Object.defineProperty(globalThis,'chrome',chrome);}else{delete globalThis.chrome;}}
});
test('Safari background composes the actual native policy cache document fence and detection runtime',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);assert.equal(reply.tool,'safari');assert.equal(reply.request_custody,false);assert.equal(reply.browser_authority,undefined);
 assert.deepEqual(Object.keys(reply.policy.config).sort(),['collection','services']);reply.policy.config.collection.enabled=false;
 const res=await f.controller.handle(event(reply.binding,{url:sender().url,correlation_id:D}),sender());assert.equal(res.ok,true);const sent=f.calls.find(call=>call.op==='event_v2');assert.ok(sent);assert.equal(sent.browser_authority,A);assert.equal(sent.tool,'safari');assert.equal(sent.event.action,'observed');assert.deepEqual(sent.event.labels,[]);
 assert.equal(sent.event.url,'https://chatgpt.com');assert.equal(sent.event.conversation_id,undefined);assert.equal(sent.event.correlation_id,undefined);
 assert.ok(f.calls.some(call=>call.op==='catalog'));assert.equal(JSON.stringify(f.session).includes('/c/'),false);
});
test('Safari background refuses all inspection submission and applied control routes locally',async()=>{
 const f=fixture();await bound(f);await settled(f);const before=f.calls.length;
 for(const type of ['inspect','submit','broker_event','enforcement','dlp_enforcement','__proto__']){assert.equal((await f.controller.handle({type,status:'applied'},sender())).ok,false);}
 assert.equal(f.calls.length,before);
});
test('Safari background rejects unsolicited text filenames images and invented prevention evidence',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);
 for(const input of [{prompt:'synthetic-secret'},{files:['synthetic.txt']},{prompt:{image:'synthetic'}},{characters:{image:'synthetic'}},{action:'blocked'},{decision_reason:'keyword'},{model:'invented'}, {characters_known:false,characters:1}]){
  assert.equal((await f.controller.handle(event(reply.binding,{kind:'prompt',...input}),sender())).ok,false);
 }
 for(const capture_id of [CAPTURE+'\n','22222222-2222-6222-8222-222222222222','22222222-2222-7222-8222-222222222222',{image:'synthetic'}]){
  assert.equal((await f.controller.handle({...event(reply.binding),capture_id},sender())).ok,false);
 }
 assert.equal(f.local.detectorPending?.length||0,0);assert.equal(f.calls.some(call=>call.op==='event_v2'),false);
});
test('Safari background permitted text travels once to the Agent and never enters browser persistence',async()=>{
 const p=policy();p.config.collection.store_content=true;const f=fixture({initial:p}),reply=await bound(f);await settled(f);
 assert.equal((await f.controller.handle(event(reply.binding,{kind:'response',characters:24,response:'synthetic-content-secret'}),sender())).ok,true);
 assert.equal(f.calls.find(call=>call.op==='event_v2').event.response,'synthetic-content-secret');assert.equal(JSON.stringify({local:f.local,session:f.session}).includes('synthetic-content-secret'),false);
});
test('Safari background refuses a document from the previous enrollment after native context rotation',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);f.authority=B;await f.controller.refresh();
 assert.equal((await f.controller.handle(event(reply.binding),sender())).ok,false);assert.equal((await f.controller.handle({type:'safari-policy'},sender())).ok,false);
 assert.equal(f.session.safariDocuments.documents[0].authority,A);assert.equal(f.calls.some(call=>call.op==='event_v2'),false);
});
test('Safari background consent withdrawal invalidates old policy bindings before any event write',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);const p=policy();p.revision=2;p.config.collection.enabled=false;f.policy=p;await f.controller.refresh();
 assert.equal((await f.controller.handle(event(reply.binding),sender())).ok,false);
 const fresh=await f.controller.handle({type:'safari-policy',binding:reply.binding},sender());assert.equal(fresh.ok,true);assert.equal(fresh.policy.config.collection.enabled,false);
 assert.equal((await f.controller.handle(event(fresh.binding),sender())).ok,false);assert.equal(f.calls.some(call=>call.op==='event_v2'),false);
});
test('Safari background worker restart preserves document context fences rather than rebinding stored pages',async()=>{
 const first=fixture();await bound(first);await settled(first);
 const next=fixture({stored:{local:first.local,session:first.session}});next.authority=B;assert.equal(await next.controller.ready,true);assert.equal((await next.controller.handle({type:'safari-policy'},sender())).ok,false);
});
test('Safari background distinguishes inspection only requirements from unavailable transmission control',async()=>{
 const observe=fixture({initial:policy('1')});await bound(observe);await settled(observe);assert.equal(observe.local.status.content_control,'off');assert.equal(observe.local.status.dlp_inspection,'unavailable');assert.deepEqual(observe.rules,[]);
 const block=fixture({initial:policy('3')});await bound(block);await settled(block);assert.equal(block.local.status.content_control,'unavailable');assert.ok(block.rules.some(rule=>rule.condition.requestDomains?.includes('chatgpt.com')));
 assert.equal(block.calls.some(call=>['inspect','enforcement','dlp_enforcement'].includes(call.op)),false);
});
test('Safari background exposes a failed seal and never claims policy readiness after browser rule refusal',async()=>{
 const f=fixture({failDnr:true});assert.equal(await f.controller.ready,false);await tick();assert.equal(f.local.status.connected,false);assert.equal(f.local.seal_failed,true);
 assert.equal((await f.controller.handle({type:'safari-policy'},sender())).ok,false);
});
test('Safari redirects only blocked top-level requests to a real extension resource and removes the rules on withdrawal',async()=>{
 const p=policy();p.config.services[0].mode='block';p.config.services[0].domains=['chatgpt.com','other.example.test'];
 const f=fixture({initial:p});assert.equal(await f.controller.ready,true);await settled(f);
 const redirects=f.rules.filter(rule=>rule.action.type==='redirect');
 assert.equal(redirects.length,2);
 for(const host of p.config.services[0].domains){
  const matches=f.rules.filter(rule=>rule.condition.requestDomains?.includes(host));
  assert.equal(matches.length,3);
  const notice=matches.find(rule=>rule.action.type==='redirect');
  assert.deepEqual(notice.condition.resourceTypes,['main_frame']);
  assert.deepEqual(notice.action.redirect,{extensionPath:'/blocked.html'});
  const fallback=matches.find(rule=>rule.action.type==='block'&&!rule.condition.resourceTypes);
  assert.ok(fallback.priority<notice.priority);
  assert.deepEqual(fallback.condition,{requestDomains:[host]});
  assert.ok(matches.some(rule=>rule.action.type==='block'&&rule.condition.resourceTypes?.includes('main_frame')&&rule.priority<notice.priority));
 }
 assert.equal(f.calls.some(call=>call.op==='event_v2'||call.op==='enforcement'),false);
 const next=structuredClone(p);next.revision++;next.config.services[0].mode='observe';f.policy=next;
 await f.controller.refresh();await tick();assert.deepEqual(f.rules,[]);
});
function redirectPolicy(destination){
 const p=policy();Object.assign(p.config.services[0],{mode:'redirect',redirect_url:destination});return p;
}
function noticeSender(url){return {id:sender().id,url,frameId:0,tab:{id:7}};}
const noticeMessage={type:'safari-redirect'};
test('Safari redirects via a policy-bound internal page without passing a request body or the original URL',async()=>{
 const target='https://approved.example.test/choice',f=fixture({initial:redirectPolicy(target)});
 assert.equal(await f.controller.ready,true);await settled(f);
 const rules=f.rules.filter(r=>r.condition.requestDomains?.includes('chatgpt.com'));
 const notice=rules.find(r=>r.action.type==='redirect');
 assert.ok(notice);assert.deepEqual(notice.condition.resourceTypes,['main_frame']);
 // On WebKit a regex substitution can run even outside requestDomains.
 const match=new RegExp(notice.condition.regexFilter,'i');
 for(const address of ['https://chatgpt.com/','https://a.b.chatgpt.com:8443/path?q=1','http://chatgpt.com./']){
  assert.equal(match.exec(address)?.[0],address);
 }
 for(const address of ['https://notchatgpt.com/','https://chatgptXcom/','http://chatgpt.com.example.test/',
  'https://chatgpt.com@other.test/','http://127.0.0.1:8000/chatgpt.com/','https://other.test/?url=https://chatgpt.com/']){
  assert.equal(match.test(address),false);
 }
 const url=notice.action.redirect.regexSubstitution;
 assert.ok(url.startsWith(f.api.runtime.getURL('/blocked.html')+'?route='));
 assert.ok(!JSON.stringify(rules).includes('approved.example.test'));
 assert.ok(rules.some(r=>r.action.type==='block'&&r.priority<notice.priority&&!r.condition.resourceTypes));
 for(const invalid of [sender(),{...noticeSender(url),frameId:1},{...noticeSender(url),tab:undefined},{...noticeSender(url),tab:{id:-1}},
  {...noticeSender(url),id:'unrelated'},noticeSender(url+'#other'),noticeSender(url+'x')]){
  assert.equal((await f.controller.handle(noticeMessage,invalid)).ok,false);
 }
 assert.equal((await f.controller.handle({...noticeMessage,url:target},noticeSender(url))).ok,false);
 assert.deepEqual(await f.controller.handle(noticeMessage,noticeSender(url)),{ok:true,destination:target});
 await f.controller.refresh();
 assert.equal((await f.controller.handle(noticeMessage,noticeSender(url))).ok,false);
 const renewed=f.rules.find(r=>r.action.type==='redirect').action.redirect.regexSubstitution;
 assert.deepEqual(await f.controller.handle(noticeMessage,noticeSender(renewed)),{ok:true,destination:target});
 f.policy=policy();await f.controller.refresh();
 assert.equal((await f.controller.handle(noticeMessage,noticeSender(renewed))).ok,false);
 assert.deepEqual(f.rules,[]);
});
test('Safari refuses a redirect when the policy changes during the authority check',async()=>{
 const f=fixture({initial:redirectPolicy('https://approved.example.test/')});
 assert.equal(await f.controller.ready,true);await settled(f);
 const url=f.rules.find(r=>r.action.type==='redirect').action.redirect.regexSubstitution;
 f.contextReply=async()=>{f.contextReply=null;f.policy=policy();await f.controller.refresh();};
 assert.equal((await f.controller.handle(noticeMessage,noticeSender(url))).ok,false);
 assert.deepEqual(f.rules,[]);
});
test('Safari refuses an uninstalled rule set even if WebKit resolves the update',async()=>{
 const f=fixture({initial:redirectPolicy('https://approved.example.test/'),autoStart:false});
 f.api.declarativeNetRequest.updateDynamicRules=async()=>{};
 const controller=startSafariBackground(f.api);
 assert.equal(await controller.ready,false);await tick();
 assert.equal(f.local.status.connected,false);assert.equal(f.local.seal_failed,true);
});
test('Safari accepts reordered rules and object keys but rejects a changed rule on readback',async()=>{
 const f=fixture({initial:redirectPolicy('https://approved.example.test/'),autoStart:false});
 const dnr=f.api.declarativeNetRequest,read=dnr.getDynamicRules;
 let altered=false;
 dnr.getDynamicRules=async()=>{
  const rows=(await read()).reverse().map(rule=>Object.fromEntries(Object.entries(rule).reverse()));
  if(altered&&rows.length){rows[0].priority++;}
  return rows;
 };
 const controller=startSafariBackground(f.api);
 assert.equal(await controller.ready,true);await settled(f);
 altered=true;await assert.rejects(controller.refresh());await tick();
 assert.equal(f.local.status.connected,false);assert.equal(f.local.seal_failed,true);
});
test('Safari overlapping service domains cannot issue a redirect past a block',async()=>{
 const p=redirectPolicy('https://approved.example.test/');
 p.config.services.push({id:'other',domains:['sub.chatgpt.com'],enabled:true,mode:'block'});
 const f=fixture({initial:p});assert.equal(await f.controller.ready,true);
 const pages=f.rules.filter(rule=>rule.action.type==='redirect');
 assert.equal(pages.length,2);
 for(const rule of pages){assert.deepEqual(rule.action.redirect,{extensionPath:'/blocked.html'});}
});
test('Safari gives mandatory controls and loss of authority a main-frame block without competing redirects',async()=>{
 for(const mode of ['redirect','block']){
  const p=policy('3');Object.assign(p.config.services[0],{mode,redirect_url:'https://approved.example.test/'});
  const f=fixture({initial:p});assert.equal(await f.controller.ready,true);
  assert.equal(f.rules.some(rule=>rule.action.type==='redirect'),false);
  assert.ok(f.rules.some(rule=>rule.priority===200&&rule.condition.requestDomains?.includes('chatgpt.com')&&rule.condition.resourceTypes?.includes('main_frame')));
 }
 const f=fixture({initial:redirectPolicy('https://approved.example.test/')});
 assert.equal(await f.controller.ready,true);await settled(f);
 const page=f.rules.find(rule=>rule.action.type==='redirect').action.redirect.regexSubstitution;
 f.available=false;await assert.rejects(f.controller.refresh());
 assert.equal((await f.controller.handle(noticeMessage,noticeSender(page))).ok,false);
 assert.ok(f.rules.every(rule=>rule.action.type==='block'));
 assert.ok(f.rules.some(rule=>rule.condition.requestDomains?.includes('chatgpt.com')&&rule.condition.resourceTypes?.includes('main_frame')));
});
test('Safari notice discards stale replies and never redirects embedded pages or other browsers',async()=>{
 const script=readFileSync(new URL('./blocked.js',import.meta.url),'utf8');
 const target='https://approved.example.test/choice';
 for(const [scheme,embedded,changed,destination,requests,success] of [
  ['chrome-extension:',false,false,target,0,false],['moz-extension:',false,false,target,0,false],
  ['webkit-extension:',true,false,target,0,false],['webkit-extension:',false,true,target,1,false],
  ['webkit-extension:',false,false,'https://other.example.test/?data=1',1,false],
  ['safari-web-extension:',false,false,target,1,true],['webkit-extension:',false,false,target,1,true]]){
  const calls=[],visits=[],meta=[],window={};window.top=embedded?{}:window;
  const location={protocol:scheme,search:'?route='+D,href:scheme+'//synthetic/blocked.html?route='+D,replace:url=>visits.push(url)};
  const document={documentElement:{},getElementById:()=>({}),createElement:()=>({}),head:{append:item=>meta.push(item.content)}};
  const browser={runtime:{async sendMessage(message){calls.push(message.type);if(changed){location.href+='#changed';}return {ok:true,destination};}}};
  runInNewContext(script,{window,document,location,browser,navigator:{language:'en'},URL,URLSearchParams});
  await tick();assert.equal(calls.length,requests);assert.deepEqual(visits,success?[target]:[]);
  assert.deepEqual(meta,success?['no-referrer']:[]);
 }
});
test('Safari never forwards an unsafe, looping or unavailable destination',async()=>{
 for(const dest of ['http://example.test/','https://user@example.test/','https://example.test:443/','https://example.test:/',
  'https://other.example.test/?text=private','https://example.test/#secret','https://chatgpt.com./','https://sub.chatgpt.com/',
  'https://api.openai.com/','https://claude.ai/','javascript:void(0)',{image:'fixture'}]){
  const p=redirectPolicy(dest);p.config.services.push({id:'claude',domains:['claude.ai'],enabled:true,mode:'block'});
  const f=fixture({initial:p});assert.equal(await f.controller.ready,true);
  const notices=f.rules.filter(r=>r.action.type==='redirect'&&r.condition.requestDomains?.includes('chatgpt.com'));
  assert.equal(notices.length,1);assert.deepEqual(notices[0].action.redirect,{extensionPath:'/blocked.html'});
 }
 const f=fixture({initial:redirectPolicy('https://approved.example.test/')});assert.equal(await f.controller.ready,true);
 const url=f.rules.find(r=>r.action.type==='redirect').action.redirect.regexSubstitution;
 f.authority=B;
 assert.equal((await f.controller.handle(noticeMessage,noticeSender(url))).ok,false);
});
test('Safari background repeated local failures retain bounded duplicate free closed rules',async()=>{
 const f=fixture({nativeAvailable:false});assert.equal(await f.controller.ready,false);await tick();const size=f.rules.length;assert.ok(size>0);
 for(let n=0;n<3;n++){await assert.rejects(f.controller.refresh());}assert.equal(f.rules.length,size);
 f.available=true;await f.controller.refresh();assert.equal((await f.controller.handle({type:'safari-policy'},sender())).ok,true);
});
test('Safari background local policy renewal never waits for a stalled catalog reporting pass',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({catalogHook:async()=>{entered=true;await gate;}});assert.equal(await f.controller.ready,true);
 while(!entered){await tick();}const fresh=policy();fresh.revision=2;f.policy=fresh;const renewed=await f.controller.refresh();assert.equal(renewed.policy.revision,2);release();await settled(f);
});
test('Safari background dynamic and existing tab injection both select the compatible Safari collector',async()=>{
 const f=fixture({scripting:true});await bound(f);await settled(f);assert.ok(f.scripts.length>=2);for(const files of f.scripts){assert.deepEqual(files,['adapters.js','restored-view.js','capture.js','safari-control.js','safari-capture.js']);}
});
test('Safari background an enrollment change during a browser document proof refuses the stale request',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({frameHook:async()=>{entered=true;await gate;}});assert.equal(await f.controller.ready,true);
 const old=f.controller.handle({type:'safari-policy'},sender());while(!entered){await tick();}f.authority=B;await f.controller.refresh();release();assert.equal((await old).ok,false);assert.equal(f.session.safariDocuments,undefined);
});
test('Safari background message work stays bounded until the original operations drain',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({frameHook:async()=>{entered=true;await gate;}});assert.equal(await f.controller.ready,true);await settled(f);
 const pending=Array.from({length:8},()=>f.controller.handle({type:'safari-policy'},sender()));while(!entered){await tick();}
 assert.deepEqual(await f.controller.handle({type:'safari-policy'},sender()),{ok:false,reason:'safari_browser_busy'});release();await Promise.all(pending);
});

test('Safari background a native refusal after rule replacement retains the previous protected domains',async()=>{
 const initial=policy('3');initial.config.services[0].domains=['old-protected.example.test'];const f=fixture({initial});assert.equal(await f.controller.ready,true);await settled(f);
 const next=policy();next.revision=2;next.config.services[0].domains=['new-service.example.test'];f.policy=next;f.afterRules=()=>{f.available=false;};
 await assert.rejects(f.controller.refresh());await tick();assert.equal(f.local.status.connected,false);
 assert.ok(f.rules.some(rule=>rule.condition.requestDomains?.includes('old-protected.example.test')),'failed refresh reopened an old protected domain');
});
test('Safari background an unknown DOM measurement never becomes a known zero character count',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);
 assert.equal((await f.controller.handle(event(reply.binding,{kind:'response',characters:0,characters_known:false}),sender())).ok,true);
 assert.equal(f.calls.find(call=>call.op==='event_v2').event.characters_known,false);
});
test('Safari background observed context loss outside refresh immediately closes published readiness and rules',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);f.authority=B;
 assert.equal((await f.controller.handle(event(reply.binding),sender())).ok,false);
 for(let n=0;n<100&&f.local.status?.connected!==false;n++){await tick();}
 assert.equal(f.local.status.connected,false);assert.ok(f.rules.some(rule=>rule.condition.requestDomains?.includes('chatgpt.com')));
});

test('Safari background a late old authority failure cannot seal a newer publication',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);let release,entered=false,first=true;const gate=new Promise(resolve=>{release=resolve;});
 f.contextReply=async captured=>{if(first){first=false;entered=true;await gate;return {ok:true,browser_authority:captured};}};
 const old=f.controller.handle(event(reply.binding),sender());while(!entered){await tick();}f.authority=B;await f.controller.refresh();release();assert.equal((await old).ok,false);
 await tick();assert.equal(f.local.status.connected,true);assert.deepEqual(f.rules,[]);
});
test('Safari background serialized closure cannot overwrite a subsequently renewed policy',async()=>{
 const f=fixture(),reply=await bound(f);await settled(f);let release,entered=false,first=true;const gate=new Promise(resolve=>{release=resolve;});
 f.afterRules=async()=>{if(first){first=false;entered=true;await gate;}};f.authority=B;
 assert.equal((await f.controller.handle(event(reply.binding),sender())).ok,false);while(!entered){await tick();}
 let done=false;const fresh=f.controller.refresh().then(value=>{done=true;return value;});for(let i=0;i<5;i++){await tick();}assert.equal(done,false);
 release();assert.equal((await fresh).authority,B);await tick();assert.equal(f.local.status.connected,true);assert.deepEqual(f.rules,[]);
});
test('Safari background status storage delays neither policy renewal nor the latest queued status',async()=>{
 const f=fixture();await bound(f);await settled(f);let release,entered=false,first=true;const gate=new Promise(resolve=>{release=resolve;});
 f.statusWrite=async()=>{if(first){first=false;entered=true;await gate;}};let p=policy();p.revision=2;f.policy=p;assert.equal((await f.controller.refresh()).policy.revision,2);
 while(!entered){await tick();}p=policy();p.revision=3;f.policy=p;assert.equal((await f.controller.refresh()).policy.revision,3);release();
 for(let i=0;i<100&&f.local.status.revision!==3;i++){await tick();}assert.equal(f.local.status.revision,3);
});

test('Safari background a clock fault observed by shared replay closes the published policy immediately',async t=>{
 const f=fixture(),reply=await bound(f);await settled(f);assert.equal((await f.controller.handle(event(reply.binding),sender())).ok,true);
 const realNow=Date.now.bind(Date);t.mock.method(Date,'now',()=>realNow()+2000);
 // The real runtime schedules replay after DOM admission. Unlike presence it
 // reads getPolicy without requesting a new native lease when that read closes.
 await new Promise(resolve=>setTimeout(resolve,3150));
 assert.equal(f.local.status.connected,false);assert.ok(f.rules.some(rule=>rule.condition.requestDomains?.includes('chatgpt.com')));
});

// Source-local latency model; not a measurement of the native VM.
test('Safari policy roundtrip fits the collector deadline with bounded native authority reads',async t=>{
 const f=fixture(),binding=(await bound(f)).binding;await settled(f);for(let i=0;i<20;i++){await tick();}
 let elapsed=0,reads=0;const wall=Date.now.bind(Date),mono=performance.now.bind(performance);
 t.mock.method(Date,'now',()=>wall()+elapsed);t.mock.method(performance,'now',()=>mono()+elapsed);
 f.contextReply=async captured=>{reads++;elapsed+=1500;return {ok:true,browser_authority:captured};};
 const reply=await f.controller.handle({type:'safari-policy',binding},sender());
 assert.equal(reply.ok,true);assert.equal(reply.binding,binding);
 assert.ok(elapsed<8000,`policy-only document proof required ${reads} native reads / ${elapsed} simulated milliseconds; collector deadline is8000`);
});

test('Safari first document policy roundtrip fits the collector deadline with bounded native authority reads',async t=>{
 const f=fixture();assert.equal(await f.controller.ready,true);await settled(f);for(let i=0;i<20;i++){await tick();}
 let elapsed=0,reads=0;const wall=Date.now.bind(Date),mono=performance.now.bind(performance);
 t.mock.method(Date,'now',()=>wall()+elapsed);t.mock.method(performance,'now',()=>mono()+elapsed);
 f.contextReply=async captured=>{reads++;elapsed+=1500;return {ok:true,browser_authority:captured};};
 const reply=await f.controller.handle({type:'safari-policy'},sender());
 assert.equal(reply.ok,true);assert.ok(reply.binding);
 assert.ok(elapsed<8000,`first document proof required ${reads} native reads / ${elapsed} simulated milliseconds; collector deadline is8000`);
});

test('Safari background every document route refuses enrollment rotation during frame proof',async()=>{
 for(const type of ['safari-policy','safari-catalog','safari-event']){
  let rotate=false,f;f=fixture({frameHook:async()=>{if(rotate){f.authority=B;}}});const binding=(await bound(f)).binding;await settled(f);rotate=true;
  const message=type==='safari-event'?event(binding):{type,binding};assert.equal((await f.controller.handle(message,sender())).ok,false);
  assert.equal(f.calls.some(call=>call.op==='event_v2'),false);assert.equal(f.session.safariDocuments.documents[0].authority,A);
 }
});
test('Safari background native proof after document storage cannot rebind an old enrollment',async()=>{
 const f=fixture();assert.equal(await f.controller.ready,true);await settled(f);const store=f.api.storage.session.set;
 f.api.storage.session.set=async value=>{await store(value);if(Object.hasOwn(value,'safariDocuments')){f.authority=B;}};
 assert.equal((await f.controller.handle({type:'safari-policy'},sender())).ok,false);
 const original=structuredClone(f.session.safariDocuments.documents);assert.equal(original.length,1);assert.equal(original[0].authority,A);
 await f.controller.refresh();assert.equal((await f.controller.handle({type:'safari-policy'},sender())).ok,false);
 assert.deepEqual(f.session.safariDocuments.documents,original);assert.equal(f.calls.some(call=>call.op==='event_v2'),false);
});

// A source-local model of the complete route, not a native latency measurement.
test('Safari event acknowledgement fits the collector deadline including native delivery',async t=>{
 const f=fixture(),binding=(await bound(f)).binding;await settled(f);for(let i=0;i<20;i++){await tick();}
 let elapsed=0;const operations=[],wall=Date.now.bind(Date),mono=performance.now.bind(performance),send=f.api.runtime.sendNativeMessage.bind(f.api.runtime);
 t.mock.method(Date,'now',()=>wall()+elapsed);t.mock.method(performance,'now',()=>mono()+elapsed);
 t.mock.method(f.api.runtime,'sendNativeMessage',async(application,request)=>{operations.push(request.op);elapsed+=1500;return send(application,request);});
 const reply=await f.controller.handle(event(binding,{kind:'prompt',characters:1}),sender());
 t.diagnostic(JSON.stringify({simulated_elapsed_ms:elapsed,operations,native_latency_measured:false}));
 assert.equal(reply.ok,true);assert.equal(reply.delivery_id,CAPTURE);
 assert.equal(operations.filter(op=>op==='event_v2').length,1);
 assert.ok(elapsed<8000,`event acknowledgement required ${operations.length} native calls / ${elapsed} simulated milliseconds; collector deadline is8000`);
});

test('Safari event route refuses enrollment rotation at native admission before any event write',async()=>{
 const f=fixture(),binding=(await bound(f)).binding;await settled(f);let reads=0;
 f.contextReply=async captured=>{if(++reads===2){f.authority=B;return {ok:true,browser_authority:B};}return {ok:true,browser_authority:captured};};
 assert.equal((await f.controller.handle(event(binding,{kind:'prompt',characters:1}),sender())).ok,false);
 assert.equal(f.calls.some(call=>call.op==='event_v2'),false);
});

test('Safari event route refuses a publication changed during native admission without sending content',async()=>{
 const f=fixture(),binding=(await bound(f)).binding;await settled(f);let reads=0,release,entered=false;
 const gate=new Promise(resolve=>{release=resolve;});
 f.contextReply=async captured=>{if(++reads===2){entered=true;await gate;}return {ok:true,browser_authority:captured};};
 const pending=f.controller.handle(event(binding,{kind:'prompt',characters:1}),sender());while(!entered){await tick();}
 const next=policy();next.revision=2;next.config.collection.enabled=false;f.policy=next;
 try{await f.controller.refresh();}finally{release();}
 assert.equal((await pending).ok,false);assert.equal(f.calls.some(call=>call.op==='event_v2'),false);
 assert.equal(f.local.status.revision,2);assert.equal(f.local.status.connected,true);
});

test('Safari event route rejects a late receipt after withdrawal and retains no prompt in browser storage',async()=>{
 const initial=policy();initial.config.collection.store_content=true;
 const f=fixture({initial}),binding=(await bound(f)).binding;await settled(f);const send=f.api.runtime.sendNativeMessage.bind(f.api.runtime);let changed=false;
 f.api.runtime.sendNativeMessage=async(application,request)=>{
  const result=await send(application,request);
  if(request.op==='event_v2'&&!changed){changed=true;const next=policy();next.revision=2;next.config.collection.enabled=false;f.policy=next;await f.controller.refresh();}
  return result;
 };
 const text='synthetic-private-prompt';assert.equal((await f.controller.handle(event(binding,{kind:'prompt',characters:text.length,prompt:text}),sender())).ok,false);
 await settled(f);assert.equal(f.calls.filter(call=>call.op==='event_v2').length,1);assert.equal(JSON.stringify([f.local,f.session]).includes(text),false);
 assert.equal(f.local.status.revision,2);assert.equal(f.local.status.connected,true);
});

async function leaseFixture(t,{signed=6000,alarmFailure=false}={}){
 const wall=Date.now(),mono=performance.now(),timers=[],alarms=[];
 let elapsed=0;
 t.mock.method(Date,'now',()=>wall+elapsed);
 t.mock.method(performance,'now',()=>mono+elapsed);
 const schedule=globalThis.setTimeout;
 t.mock.method(globalThis,'setTimeout',(fn,ms,...rest)=>{
  if(ms!==signed&&![89000,1,250,1000,4000].includes(ms)){return schedule(fn,ms,...rest);}
  const timer={fn,ms};timers.push(timer);return timer;
 });
 const initial=policy();initial.version=5;initial.issued_at=new Date(wall).toISOString();
 initial.signed_expires_at=new Date(wall+signed).toISOString();
 const f=fixture({initial,autoStart:false});
 f.api.alarms.create=(name,options)=>{
  if(name==='safari-policy'){return;}
  alarms.push([name,options.when]);
  if(alarmFailure){return Promise.reject(Error('synthetic alarm unavailable'));}
 };
 const agent=startSafariBackground(f.api);
 assert.equal(await agent.ready,true);await settled(f);
 assert.deepEqual(alarms,[['safari-policy-deadline',wall+Math.min(signed,89000)]]);
 return {f,agent,timers,advance:value=>{elapsed=value;},wake:()=>f.listeners.alarm({name:'safari-policy-deadline'})};
}
test('Safari seals a signed deadline before a native refresh even when the wake alarm fails',async t=>{
 const {f,timers,advance,wake}=await leaseFixture(t,{alarmFailure:true});
 const calls=f.calls.length,updates=f.updates.length;
 assert.equal(timers[0].ms,6000);advance(5999);timers[0].fn();await tick();
 assert.equal(f.local.status.connected,true);assert.equal(timers[1].ms,1);
 advance(6000);timers[1].fn();wake();await tick();
 assert.equal(f.calls.length,calls);assert.equal(f.updates.length,updates+1);
 assert.equal(f.local.status.connected,false);assert.equal(f.local.seal_failed,false);
 assert.ok(f.rules.some(r=>r.condition.requestDomains?.includes('chatgpt.com')&&r.condition.resourceTypes?.includes('main_frame')));
 assert.ok(f.rules.every(r=>r.action.type==='block'));
});
test('Safari checks the earlier local deadline on wake and reports a failed rule replacement',async t=>{
 const {f,agent,advance,wake}=await leaseFixture(t,{signed:150000});
 f.failDnr=true;advance(89000);wake();await tick();
 assert.equal(f.local.status.revision,0);assert.equal(f.local.seal_failed,true);
 f.failDnr=false;f.policy=policy();await agent.refresh();await tick();
 assert.equal(f.local.status.connected,true);assert.equal(f.local.seal_failed,false);
});
test('Safari late timer and wake callbacks cannot withdraw a renewed policy',async t=>{
 const {f,agent,timers,advance,wake}=await leaseFixture(t);
 advance(5000);f.policy=policy();f.policy.revision=2;await agent.refresh();await tick();
 const updates=f.updates.length;advance(6000);timers[0].fn();wake();await tick();
 assert.equal(f.local.status.revision,2);assert.equal(f.local.status.connected,true);assert.equal(f.updates.length,updates);
});
test('Safari expires the published lease while a native renewal is outstanding',async t=>{
 const {f,agent,timers,advance}=await leaseFixture(t);
 let release,entered;
 const started=new Promise(resolve=>{entered=resolve;}),gate=new Promise(resolve=>{release=resolve;});
 f.contextReply=async()=>{entered();await gate;};f.policy=policy();f.policy.revision=2;
 const renewal=agent.refresh();await started;advance(6000);timers[0].fn();await tick();
 assert.equal(f.local.status.connected,false);assert.equal(f.local.seal_failed,false);assert.ok(f.rules.length);
 release();await renewal;await tick();assert.equal(f.local.status.revision,2);assert.deepEqual(f.rules,[]);
});

test('Safari retries a transient deadline seal locally while the agent is unavailable',async t=>{
 const {f,timers,advance,wake}=await leaseFixture(t);
 const calls=f.calls.length,updates=f.updates.length;
 f.available=false;f.failDnr=true;advance(6000);wake();await tick();
 assert.equal(f.local.seal_failed,true);assert.equal(f.local.status.connected,false);
 assert.equal(timers[1]?.ms,250);f.failDnr=false;advance(6250);timers[1].fn();await tick();
 assert.equal(f.calls.length,calls);assert.equal(f.updates.length,updates+2);
 assert.equal(f.local.seal_failed,false);assert.equal(f.local.status.connected,false);assert.equal(f.local.status.revision,0);
 assert.ok(f.rules.some(r=>r.condition.requestDomains?.includes('chatgpt.com')&&r.condition.resourceTypes?.includes('main_frame')));
 assert.ok(f.rules.every(r=>r.action.type==='block'));assert.equal(timers.length,2);
});
test('Safari caps local retries after a persistent WebKit error and preserves the failure signal',async t=>{
 const {f,timers,advance,wake}=await leaseFixture(t);
 f.failDnr=true;advance(6000);wake();await tick();
 const calls=f.calls.length,count=f.updates.length;
 for(const [index,ms] of [250,1000,4000].entries()){
  const retry=timers[index+1];assert.equal(retry?.ms,ms);
  retry.fn();wake();await tick();
  assert.equal(f.local.seal_failed,true);assert.equal(f.local.status.connected,false);
 }
 assert.equal(timers.length,4);assert.equal(f.updates.length,count+3);assert.equal(f.calls.length,calls);
});
test('Safari discards a late seal retry after successful policy renewal',async t=>{
 const {f,agent,timers,advance,wake}=await leaseFixture(t);
 f.failDnr=true;advance(6000);wake();await tick();const retry=timers[1];assert.equal(retry?.ms,250);
 f.failDnr=false;f.policy=policy();f.policy.revision=2;await agent.refresh();await tick();
 const updates=f.updates.length;retry.fn();await tick();
 assert.equal(f.updates.length,updates);assert.equal(f.local.status.revision,2);
 assert.equal(f.local.status.connected,true);assert.equal(f.local.seal_failed,false);assert.deepEqual(f.rules,[]);
});
test('Safari retries a failed refresh seal with the candidate domains and no extra policy request',async t=>{
 const {f,agent,timers}=await leaseFixture(t);
 f.policy=policy();f.policy.config.services[0].domains.push('candidate.example.test');f.failDnr=true;
 await assert.rejects(agent.refresh());await tick();
 assert.equal(f.local.seal_failed,true);assert.equal(timers[1]?.ms,250);
 const calls=f.calls.length;f.failDnr=false;timers[1].fn();await tick();
 assert.equal(f.calls.length,calls);assert.equal(f.local.seal_failed,false);assert.equal(f.local.status.connected,false);
 assert.ok(f.rules.some(r=>r.condition.requestDomains?.includes('candidate.example.test')&&r.condition.resourceTypes?.includes('main_frame')));
});

test('Safari keeps a confirmed local block visible when the delayed native refresh is rejected',async t=>{
 const {f,agent,advance,wake}=await leaseFixture(t);
 f.available=false;advance(6000);wake();await tick();
 assert.equal(f.local.seal_failed,false);assert.equal(f.local.status.connected,false);
 const statuses=[];f.statusWrite=async row=>{statuses.push([row.status.connected,row.seal_failed]);};
 await assert.rejects(agent.refresh());await tick();
 assert.deepEqual(statuses,[[false,false]]);
});

test('Safari ignores the old retry while WebKit confirms a replacement and the agent checks its context',async t=>{
 const {f,agent,timers,advance,wake}=await leaseFixture(t);
 f.failDnr=true;advance(6000);wake();await tick();
 const retry=timers[1];assert.equal(retry?.ms,250);
 let release,entered;
 const started=new Promise(resolve=>{entered=resolve;}),gate=new Promise(resolve=>{release=resolve;});
 f.failDnr=false;f.policy=policy();f.policy.revision=2;
 const previous=f.updates.length;
 f.contextReply=async()=>{if(f.updates.length>previous){entered();await gate;}};
 const renewal=agent.refresh();await started;
 const count=f.updates.length;retry.fn();await tick();release();
 await renewal;await tick();
 assert.equal(f.updates.length,count);assert.equal(f.local.status.revision,2);
 assert.equal(f.local.status.connected,true);assert.equal(f.local.seal_failed,false);assert.deepEqual(f.rules,[]);
});
