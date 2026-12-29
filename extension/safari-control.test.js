import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {JSDOM} from 'jsdom';
import {startSafariBackground} from './safari-background.js';
import {factoryCatalog} from './detection-factory.js';
const A='ab'.repeat(32),D='11111111-1111-4111-8111-111111111111',ROW='33333333-3333-4333-8333-333333333333',RECEIPT='44444444-4444-4444-8444-444444444444';
const CHAT='https://chatgpt.com/backend-api/f/conversation';
const sender=()=>({id:'synthetic-extension',tab:{id:7},frameId:0,documentId:D,url:'https://chatgpt.com/c/'+D});
const settle=()=>new Promise(resolve=>setTimeout(resolve,20));
function policy({page=true,model=false}={}){
 return {version:5,revision:1,issued_at:new Date().toISOString(),expires_at:new Date(Date.now()+89000).toISOString(),signed_expires_at:new Date(Date.now()+600000).toISOString(),config:{
  collection:{enabled:true,store_content:false,store_file_names:false},services:[{id:'chatgpt',enabled:true,domains:['chatgpt.com'],mode:'observe'}],
  model_access:model?[{platform_id:'chatgpt',channel:'browser',mode:'denylist',models:['synthetic']}]:[],
  dlp_control:{enabled:true,journal:true,fingerprint:A},browser_control:{schema:1,tool:'safari',request_custody:false,content_services:[0],dlp_services:[0],dlp_inspection_services:[0],target_flags:[[0,'3']],...(page?{page_control:true}:{})}}};
}
async function background(initial=policy(),inspect=text=>({ok:true,action:'observe',text,labels:[]})){
 const calls=[],registered=[],reloaded=[],told=[];let rules=[],session={},failGuard=false;
 const none={addListener(){}};
 const api={runtime:{id:'synthetic-extension',getURL:path=>'safari-web-extension://synthetic-extension/'+path.replace(/^\//,''),getManifest:()=>({version:'0.7.44',content_scripts:[]}),onMessage:none,
  async sendNativeMessage(_,request){
   calls.push(structuredClone(request));
   if(request.op==='browser_context'){return {ok:true,browser_authority:A};}
   if(request.op==='policy_v3'){return {ok:true,browser_authority:A,policy:structuredClone(initial)};}
   if(request.op==='catalog'){return {ok:true,catalog:factoryCatalog,revision:1,catalog_state:'ok',expires_at:new Date(Date.now()+60000).toISOString()};}
   if(request.op==='safari_inspect'){return inspect(request.text);}
   if(request.op==='safari_submit'){return {ok:true,action:'observe',text:request.text,recording_required:true,durable:true,delivery_id:request.delivery_id,id:ROW};}
   if(request.op==='safari_confirm'){return {ok:true,applied:true};}
   if(request.op==='detector_health'){return {ok:true,accepted_health_ids:[request.batch.id]};}
   return {ok:true,id:ROW,durable:true,applied:true,delivery_id:request.delivery_id};
  }},
  storage:{local:{async get(){return {};},async set(){}},session:{async setAccessLevel(){},async get(){return structuredClone(session);},async set(value){Object.assign(session,structuredClone(value));}}},
  webNavigation:{async getFrame(){return {documentId:D,url:sender().url};},onCommitted:none},
  tabs:{onRemoved:none,async query(){return [{id:7,url:sender().url},{id:8,url:'https://unrelated.example.invalid/'}];},async reload(id){reloaded.push(id);},async sendMessage(id,message){told.push(message);}},
  alarms:{onAlarm:none,create(){}},webRequest:{onBeforeRequest:none,onHeadersReceived:none,onErrorOccurred:none},
  scripting:{async getRegisteredContentScripts(){return [];},async unregisterContentScripts(){},async executeScript(){},async registerContentScripts(rows){if(failGuard){throw Error('world unavailable');}registered.push(...rows);}},
  declarativeNetRequest:{async getDynamicRules(){return structuredClone(rules);},async updateDynamicRules(update){rules=rules.filter(rule=>!update.removeRuleIds.includes(rule.id));rules.push(...structuredClone(update.addRules));}},
 };
 const controller=startSafariBackground(api);await controller.ready;await settle();
 const bound=await controller.handle({type:'safari-policy'},sender());
 const ask=(message,from=sender())=>controller.handle({type:'safari-control',binding:bound.binding,message},from);
 const chat=(text,extra={})=>ask({type:'request',url:CHAT,method:'POST',body:{kind:'text',text:JSON.stringify({action:'next',messages:[{author:{role:'user'},content:{content_type:'text',parts:[text]}}],model:'auto',...extra})}});
 const submit=(text,approval_id)=>ask({type:'submit',text,upload:false,event:{kind:'prompt',action:'observed',characters:text.length,labels:[],url:sender().url},...(approval_id?{approval_id}:{})});
 return {controller,bound,ask,chat,submit,calls,registered,reloaded,told,rules:()=>rules,breakGuard(){failGuard=true;}};
}
const closed=(rules,host)=>rules.some(rule=>rule.priority===200&&rule.condition.requestDomains?.includes(host));

test('page control opens only a build and site that support it',async()=>{
 const on=await background();
 assert.equal(on.bound.page_control,true);assert.equal(on.bound.request_custody,false);
 assert.equal(closed(on.rules(),'chatgpt.com'),false);assert.equal(closed(on.rules(),'api.openai.com'),true);
 const guard=on.registered.find(row=>row.id==='milvago-safari-page-guard');
 assert.equal(guard.world,'MAIN');assert.deepEqual(guard.matches,['https://chatgpt.com/*']);assert.deepEqual(on.reloaded,[7]);
 for(const options of [{page:false},{model:true}]){
  const off=await background(policy(options));
  assert.equal(closed(off.rules(),'chatgpt.com'),true);assert.equal(off.bound.page_control,undefined);
  assert.equal((await off.ask({type:'inspect',text:'synthetic',upload:false})).ok,false);
  assert.ok(!off.calls.some(call=>call.op==='safari_inspect'));
 }
});
function observingPolicy(){
 const p=policy();
 Object.assign(p.config.browser_control,{content_services:[],dlp_services:[],dlp_inspection_services:[],target_flags:[]});
 p.config.dlp_control.enabled=false;
 return p;
}
test('an observing Safari tab checks the Agent before sending across a policy transition',async()=>{
 const active=observingPolicy(),page=await background(active);
 assert.equal(page.bound.page_control,undefined);
 assert.deepEqual(page.registered[0].matches,['https://chatgpt.com/*']);
 const request={type:'safari-passive',binding:page.bound.binding};
 assert.equal((await page.controller.handle(request,sender())).allow,true);
 for(const message of [{...request,binding:ROW},{...request,text:'synthetic'},{...request,body:{kind:'none'}}]){
  assert.equal((await page.controller.handle(message,sender())).ok,false);
 }
 assert.equal((await page.controller.handle(request,{...sender(),frameId:2})).ok,false);
 Object.assign(active,policy(),{revision:2});
 assert.equal((await page.controller.handle(request,sender())).ok,false);
 await settle();
 assert.deepEqual(page.reloaded,[7,7]);
 const next=await page.controller.handle({type:'safari-policy'},sender());
 assert.equal(next.page_control,true);
 assert.equal((await page.controller.handle({...request,binding:next.binding},sender())).ok,false);
 Object.assign(active,observingPolicy(),{revision:3});
 await page.controller.refresh();await settle();
 assert.deepEqual(page.reloaded,[7,7,7]);
 const off=await page.controller.handle({type:'safari-policy'},sender());
 assert.equal((await page.controller.handle(request,sender())).ok,false);
 assert.equal((await page.controller.handle({...request,binding:off.binding},sender())).allow,true);
 assert.ok(!page.calls.some(call=>call.op==='safari_inspect'||call.op==='safari_submit'));
});
test('a passive gate refuses changed controls even with the same revision',async()=>{
 const active=observingPolicy(),page=await background(active);
 Object.assign(active,policy());
 assert.equal((await page.controller.handle({type:'safari-passive',binding:page.bound.binding},sender())).ok,false);
});
test('a send leaves only with its approved text, once',async()=>{
 const page=await background();
 assert.equal((await page.chat('never inspected')).allow,false);
 assert.equal((await page.submit('approved text')).ok,true);
 assert.equal((await page.chat('another text')).allow,false);
 assert.equal((await page.chat('approved text')).allow,true);
 assert.equal((await page.chat('approved text')).allow,false);
 assert.ok(page.told.every(message=>message.type==='model-blocked'));
});
test('another document never spends an approval',async()=>{
 const page=await background();await page.submit('approved text');
 const other={...sender(),documentId:'55555555-5555-4555-8555-555555555555'};
 const reply=await page.ask({type:'request',url:CHAT,method:'POST',body:{kind:'text',text:'{}'}},other);
 assert.notEqual(reply.allow,true);
});
test('a masked draft needs its confirmation before it can be submitted',async()=>{
 const page=await background(policy(),()=>({ok:true,action:'review',text:'write to [EMAIL]',labels:['email'],confirmation:true,dlp_receipt:RECEIPT,reason:'Synthetic'}));
 const reply=await page.ask({type:'inspect',text:'write to a@example.invalid',upload:false});
 assert.equal(reply.text,'write to [EMAIL]');
 assert.equal((await page.submit(reply.text,RECEIPT)).ok,false);
 assert.equal((await page.ask({type:'dlp-confirmed',receipt:RECEIPT})).applied,true);
 assert.equal((await page.submit(reply.text,RECEIPT)).ok,true);
 assert.equal((await page.submit(reply.text,RECEIPT)).ok,false);
 assert.equal((await page.chat('write to a@example.invalid')).allow,false);
});
test('odd messages are refused without reaching the Agent',async()=>{
 const page=await background();
 const before=page.calls.filter(call=>call.op.startsWith('safari_')).length;
 for(const message of [null,[],{type:'unknown'},{type:'inspect',text:{image:'synthetic'},upload:false},{type:'inspect',text:'x'.repeat(32769),upload:false},{type:'inspect',text:'x',upload:'yes'},
  {type:'submit',text:'x',upload:false,event:'image'},{type:'submit',text:'x',upload:true,event:{},files:[{name:'plain.png',size:1}]},{type:'paste',text:new Array(3)},{type:'paste-confirm',token:'x'},{type:'dlp-confirmed',receipt:RECEIPT},
  {type:'request',url:'not a url',method:'POST',body:{kind:'none'}},{type:'request',url:CHAT,method:'post it',body:{kind:'none'}},{type:'request',url:CHAT,method:'POST',body:null}]){
  const reply=await page.ask(message);assert.notEqual(reply.ok&&reply.allow!==false,true,JSON.stringify(message));
 }
 assert.equal(page.calls.filter(call=>call.op.startsWith('safari_')).length,before);
});
test('an unreadable or oversized conversation body is refused',async()=>{
 const page=await background();await page.submit('approved text');
 for(const body of [{kind:'unreadable'},{kind:'bytes',data:Buffer.from([0x1f,0x8b,8,0,1,2,3]).toString('base64')},{kind:'text',text:'x'.repeat(1024*1024+1)}]){
  assert.equal((await page.ask({type:'request',url:CHAT,method:'POST',body})).allow,false);
 }
});

function page(verdict,inspect=true){
 const dom=new JSDOM('<!doctype html><body></body>',{url:'https://chatgpt.com/',runScripts:'outside-only'}),win=dom.window,sent=[],asked=[];
 win.fetch=async request=>{sent.push(['fetch',typeof request==='string'?request:request.url]);return 'response';};
 win.Request=Request;win.ReadableStream=ReadableStream;
 win.XMLHttpRequest.prototype.send=function(body){sent.push(['xhr',body]);};
 win.navigator.sendBeacon=()=>{sent.push(['beacon']);return true;};
 win.eval(readFileSync(new URL('./safari-page-guard.js',import.meta.url),'utf8'));
 if(inspect){win.document.addEventListener('milvago-page-inspecting',event=>event.preventDefault());}
 win.document.addEventListener('milvago-page-request',event=>{const request=JSON.parse(event.detail);asked.push(request);const allow=verdict(request);
  if(allow!==undefined){win.document.dispatchEvent(new win.CustomEvent('milvago-page-verdict',{detail:JSON.stringify({id:request.id,allow})}));}});
 return {win,sent,asked};
}
test('the installed page scripts hold the first send after the Agent switches from observation to control',async()=>{
 const active=observingPolicy(),runtime=await background(active);
 const guard=page(()=>undefined,false),{win}=guard;
 try{
  win.eval(readFileSync(new URL('./safari-control.js',import.meta.url),'utf8'));
  const bridge=win.MilvagoSafariControlFactory(win.document,win.location,message=>runtime.controller.handle(structuredClone(message),sender()));
  assert.equal(bridge.accept(runtime.bound),false);
  const send=()=>win.fetch(CHAT,{method:'POST',body:'synthetic'});
  assert.equal(await send(),'response');
  Object.assign(active,policy(),{revision:2});
  await assert.rejects(send(),/Load failed/);
  assert.deepEqual(guard.sent,[['fetch',CHAT]]);
  assert.ok(guard.asked.every(item=>item.passive===true&&!Object.hasOwn(item,'body')));
  assert.ok(!JSON.stringify(runtime.calls).includes('synthetic'));
 }finally{win.close();}
});
test('the observing gate sends no URL or body through the document',async()=>{
 const guard=page(()=>true,false);
 await guard.win.fetch(CHAT,{method:'POST',body:'synthetic'});
 const xhr=new guard.win.XMLHttpRequest();xhr.open('POST','/x');xhr.send('synthetic');
 guard.win.navigator.sendBeacon('/beacon','synthetic');await settle();
 assert.equal(guard.asked.length,3);
 for(const item of guard.asked){assert.deepEqual(item,{id:item.id,passive:true});}
});
test('the page guard holds fetch, XHR and beacons until a verdict',async()=>{
 const denied=page(()=>false);
 await assert.rejects(denied.win.fetch(CHAT,{method:'POST',body:'secret'}),/Load failed/);
 const xhr=new denied.win.XMLHttpRequest();let failed=0;xhr.onerror=()=>{failed++;};xhr.open('POST','/backend-api/x');xhr.send('secret');
 denied.win.navigator.sendBeacon('/beacon','secret');await settle();
 assert.equal(failed,1);assert.deepEqual(denied.sent,[]);assert.equal(denied.asked.length,3);
 const sync=new denied.win.XMLHttpRequest();sync.open('POST','/x',false);assert.throws(()=>sync.send('secret'));
 const allowed=page(()=>true);
 await allowed.win.fetch(CHAT,{method:'POST',body:'approved'});
 const next=new allowed.win.XMLHttpRequest();next.open('PUT','/x');next.send('approved');await settle();
 assert.deepEqual(allowed.sent,[['fetch',CHAT],['xhr','approved']]);
 assert.deepEqual(allowed.asked[0].body,{kind:'text',text:'approved'});
});
test('the page guard leaves reads alone and names files without their content',async()=>{
 const guard=page(()=>true);
 await guard.win.fetch('https://chatgpt.com/read');assert.equal(guard.asked.length,0);
 const form=new guard.win.FormData();form.append('note','text');form.append('file',new guard.win.File(['synthetic content'],'a.txt'));
 const xhr=new guard.win.XMLHttpRequest();xhr.open('POST','/upload');xhr.send(form);await settle();
 assert.deepEqual(guard.asked[0].body,{kind:'form',fields:{note:['text'],file:['a.txt']}});
});
test('a guard without an answer refuses the send',async()=>{
 const guard=page(()=>undefined);guard.win.setTimeout=task=>{task();return 0;};
 await assert.rejects(guard.win.fetch(CHAT,{method:'POST',body:'secret'}),/Load failed/);assert.deepEqual(guard.sent,[]);
});
test('an aborted request is not sent by a late verdict',async()=>{
 const guard=page(()=>undefined),xhr=new guard.win.XMLHttpRequest();xhr.open('POST','/x');xhr.send('late');xhr.abort();
 guard.win.document.dispatchEvent(new guard.win.CustomEvent('milvago-page-verdict',{detail:JSON.stringify({id:guard.asked[0].id,allow:true})}));
 await settle();assert.deepEqual(guard.sent,[]);
});

function bridge(replies){
 const dom=new JSDOM('<!doctype html><body></body>',{url:'https://chatgpt.com/',runScripts:'outside-only'}),win=dom.window,sent=[],verdicts=[];
 win.MilvagoAdapters={applyCatalog(){}};let capture;win.MilvagoCapture={start:(_,__,send)=>{capture=send;return {};}};
 win.eval(readFileSync(new URL('./safari-control.js',import.meta.url),'utf8'));
 win.document.addEventListener('milvago-page-verdict',event=>verdicts.push(JSON.parse(event.detail)));
 const control=win.MilvagoSafariControlFactory(win.document,win.location,async message=>{sent.push(message);return replies(message);});
 const ask=id=>win.document.dispatchEvent(new win.CustomEvent('milvago-page-request',{detail:JSON.stringify({id,url:CHAT,method:'POST',body:{kind:'none'}})}));
 return {win,control,sent,verdicts,ask,capture:()=>capture};
}
test('sends asked before the policy wait for it, and are refused without one',async()=>{
 const observing=bridge(()=>({ok:true,allow:true}));observing.ask('a');assert.deepEqual(observing.verdicts,[]);
 assert.equal(observing.control.accept({ok:true,binding:D}),false);await settle();
 assert.deepEqual(structuredClone(observing.sent),[{type:'safari-passive',binding:D}]);
 assert.deepEqual(observing.verdicts,[{id:'a',allow:true}]);
 const lost=bridge(()=>({ok:true}));lost.ask('b');lost.control.refuse();assert.deepEqual(lost.verdicts,[{id:'b',allow:false}]);
 const controlled=bridge(message=>message.type==='safari-control'?{ok:true,allow:message.message.url===CHAT}:{ok:true});
 controlled.ask('c');assert.equal(controlled.control.accept({ok:true,page_control:true,binding:D}),true);await settle();
 assert.deepEqual(controlled.verdicts,[{id:'c',allow:true}]);
});
test('a passive gate refuses a missing or invalid answer',async()=>{
 for(const reply of [()=>{throw Error('offline');},()=>undefined,()=>({ok:true}),()=>({allow:true}),()=>({ok:true,allow:'true'})]){
  const tab=bridge(reply);
  tab.control.accept({ok:true,binding:D});tab.ask('pending');await settle();
  assert.deepEqual(tab.verdicts,[{id:'pending',allow:false}]);
  tab.win.close();
 }
});
test('a late passive reply never releases a send after the document changes mode',async()=>{
 let complete;
 const p=bridge(message=>message.type==='safari-passive'?new Promise(resolve=>{complete=resolve;}):{ok:true});
 p.control.accept({ok:true,binding:D});p.ask('old');
 p.control.accept({ok:true,page_control:true,binding:ROW});complete({ok:true,allow:true});await settle();
 assert.deepEqual(p.verdicts,[{id:'old',allow:false}]);
});
test('no draft is inspected while the page guard is absent',async()=>{
 const page=bridge(message=>message.type==='safari-control'?{ok:true,action:'observe'}:{ok:true});
 page.control.accept({ok:true,page_control:true,binding:D});await settle();
 const reply=await page.capture()({type:'inspect',text:'x',upload:false});
 assert.equal(reply.ok,false);assert.ok(!page.sent.some(message=>message.message?.type==='inspect'));
 page.win.document.addEventListener('milvago-page-ping',()=>page.win.document.dispatchEvent(new page.win.CustomEvent('milvago-page-pong')));
 assert.equal((await page.capture()({type:'inspect',text:'x',upload:false})).ok,true);
});

test('a masked value comes back to the page only once sent, and only to it',async()=>{
 const page=await background(policy(),()=>({ok:true,action:'review',text:'Pay [CODE]',labels:['custom'],masked:[{token:'[CODE]',value:'synthetic-7731'}]}));
 const restoration={url:sender().url,chat:D,fresh:false,seen:[]};
 const checked=await page.ask({type:'inspect',text:'Pay synthetic-7731',upload:false,restoration});
 assert.equal(checked.text,'Pay [CODE]');assert.equal(checked.masked,undefined);
 assert.ok(page.calls.find(call=>call.op==='safari_inspect').restoration.from>0);
 assert.deepEqual((await page.ask({type:'restored',restoration})).values,[]);
 assert.equal((await page.ask({type:'submit',text:'Pay [CODE]',upload:false,restoration,event:{kind:'prompt',action:'observed',characters:10,labels:[],url:sender().url}})).ok,true);
 assert.deepEqual((await page.ask({type:'restored',restoration})).values,[{token:'[CODE]',value:'synthetic-7731'}]);
 assert.deepEqual((await page.ask({type:'restored',restoration:{...restoration,url:'https://claude.ai/'}})).values,[]);
 assert.ok(!JSON.stringify(page.calls.filter(call=>call.op!=='safari_inspect')).includes('7731'));
});
