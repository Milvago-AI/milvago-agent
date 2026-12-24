import test from 'node:test';
import assert from 'node:assert/strict';
import {safariTransport} from './safari-transport.js';
import {detectionRuntime} from './detection-runtime.js';
const A='ab'.repeat(32),B='cd'.repeat(32),ID='11111111-1111-4111-8111-111111111111',ROW='22222222-2222-4222-8222-222222222222';
const domain='ai.example.invalid',sender={url:'https://'+domain+'/',tab:{id:7},documentId:'document-a'};
const metadata={provider:domain,source:'browser',tool:'safari',kind:'prompt',action:'observed',characters:0,characters_known:true,labels:[],catalog_revision:1};
function fixture({authority=A,pending=[],health,seen=[],contextReply}={}){
 const applied=[],calls=[],local={detectorPending:structuredClone(pending),...(health?{detectorHealth:structuredClone(health)}:{})},session={detectionSeen:structuredClone(seen)};
 globalThis.MilvagoAdapters={resolve:()=>({id:'synthetic'}),applyCatalog:value=>applied.push(structuredClone(value))};
 const policy={revision:1,expires_at:'2099-01-01T00:00:00Z',config:{collection:{enabled:true},discovery:{enabled:false},services:[{enabled:true,domains:[domain]}]}};
 const api={
  runtime:{getManifest:()=>({version:'0.5.8',content_scripts:[]}),async sendNativeMessage(_,request){
   calls.push(structuredClone(request));
   if(request.op==='browser_context'){
    const snapshot=authority;
    if(contextReply){const reply=await contextReply(snapshot);if(reply!==undefined){return reply;}}
    return {ok:true,browser_authority:snapshot};
   }
   if(request.browser_authority!==authority){throw Error('stale');}
   if(request.op==='catalog'){return {ok:true,revision:1,catalog:{providers:[]},catalog_state:'ok'};}
   if(request.op==='detector_health'){return {ok:true,accepted_health_ids:[request.batch.id]};}
   if(request.op==='event_receipt'){return {ok:true,delivery_id:request.delivery_id,durable:false};}
   if(request.op==='event_v2'){return {ok:true,id:ROW};}
   throw Error('unexpected operation');
  }},
  storage:{get managed(){throw Error('Safari must not use managed storage');},local:{async get(){return structuredClone(local);},async set(value){Object.assign(local,structuredClone(value));}},
   session:{async get(){return structuredClone(session);},async set(value){Object.assign(session,structuredClone(value));}}},
 };
 const transport=safariTransport(api);
 const runtime=detectionRuntime(api,transport.request,'safari',()=>policy,undefined,undefined,transport.readAuthority);
 return {runtime,calls,local,session,applied,setAuthority(value){authority=value;}};
}
test('Safari composes the real detection runtime and native transport without a managed pin',async()=>{
 const f=fixture();await f.runtime.refresh();
 assert.ok(f.calls.some(request=>request.op==='catalog'));
 for(const request of f.calls.filter(request=>request.op!=='browser_context')){
  assert.equal(request.browser_authority,A);assert.equal(Object.hasOwn(request,'authority'),false);assert.equal(request.tool,'safari');
 }
});
test('Safari retires pending observations and health from an earlier enrollment without rebinding',async()=>{
 const time=new Date().toISOString(),old={authority:A,id:ID,event:metadata,identity:'7|document-a|synthetic',source:'dom',at:0,attempted:true};
 const row={id:ROW,authority:A,tool:'safari',extension_version:'0.5.8',catalog_revision:1,catalog_state:'ok',window_start:time,window_end:time,providers:[],candidates:[]};
 const f=fixture({authority:B,pending:[old],health:{health:{authority:A,start:time,end:time,revision:1,state:'ok',providers:{},candidates:{}},outbox:[row]}});
 await f.runtime.refresh();
 assert.deepEqual(f.local.detectorPending,[]);assert.deepEqual(f.local.detectorHealth.outbox,[]);
 assert.equal(f.calls.some(request=>['event_v2','event_receipt','event_complete'].includes(request.op)),false);
 assert.equal(f.calls.some(request=>request.batch?.id===ROW),false);
 assert.ok(f.calls.every(request=>!request.browser_authority||request.browser_authority===B));
});
test('Safari rejects legacy unbound tab enrichment after enrollment rotation',async()=>{
 const old={tab:7,provider:domain,at:Date.now(),model:'synthetic-old-model',effort:'high',conversation_id:'conversation-a'};
 const f=fixture({authority:B,seen:[old]});
 await f.runtime.dom({provider:domain,source:'browser',tool:'safari',kind:'response',action:'observed',characters:0,labels:[],conversation_id:'conversation-a'},sender,{});
 const event=f.calls.find(request=>request.op==='event_v2')?.event;
 assert.ok(event);assert.equal(event.model,undefined);assert.equal(event.effort,undefined);
});
test('Safari retains tab enrichment only for its original native enrollment context',async()=>{
 const old={tab:7,authority:A,provider:domain,at:Date.now(),model:'synthetic-current-model',conversation_id:'conversation-a'};
 const f=fixture({seen:[old]});
 await f.runtime.dom({provider:domain,source:'browser',tool:'safari',kind:'response',action:'observed',characters:0,labels:[],conversation_id:'conversation-a'},sender,{});
 const event=f.calls.find(request=>request.op==='event_v2')?.event;
 assert.ok(event);assert.equal(event.model,'synthetic-current-model');
});

test('Safari an older catalog digest cannot erase observations from a newer enrollment',async t=>{
 const f=fixture();let entered=false,release;
 const gate=new Promise(resolve=>{release=resolve;}),digest=crypto.subtle.digest.bind(crypto.subtle);
 t.mock.method(crypto.subtle,'digest',async(...args)=>{const first=!entered;entered=true;const result=await digest(...args);if(first){await gate;}return result;});
 const older=f.runtime.refresh().then(()=>null,error=>error);
 while(!entered){await new Promise(resolve=>setImmediate(resolve));}
 f.setAuthority(B);await f.runtime.refresh();
 await f.runtime.dom({provider:domain,source:'browser',tool:'safari',kind:'navigation',action:'observed',characters:0,labels:[]},sender,{});
 const before=structuredClone(f.local.detectorHealth),applied=f.applied.length;
 assert.equal(before.health.authority,B);assert.equal(before.health.providers.synthetic.navigations,1);
 release();const result=await older;
 assert.deepEqual(f.local.detectorHealth.health,before.health);assert.deepEqual(f.local.detectorHealth.outbox,before.outbox);
 assert.equal(f.applied.length,applied);assert.ok(result instanceof Error);
});

test('Safari a late native context reply cannot erase a newer document observation',async t=>{
 let afterDigest=false,gated=false,entered=false,release;const gate=new Promise(resolve=>{release=resolve;});
 const digest=crypto.subtle.digest.bind(crypto.subtle);
 t.mock.method(crypto.subtle,'digest',async(...args)=>{const result=await digest(...args);afterDigest=true;return result;});
 const f=fixture({contextReply:async snapshot=>{if(afterDigest&&!gated){gated=true;entered=true;await gate;return {ok:true,browser_authority:snapshot};}}});
 const older=f.runtime.refresh().then(()=>null,error=>error);
 while(!entered){await new Promise(resolve=>setImmediate(resolve));}
 f.setAuthority(B);
 await f.runtime.dom({provider:domain,source:'browser',tool:'safari',kind:'navigation',action:'observed',characters:0,labels:[]},sender,{});
 const before=structuredClone(f.local.detectorHealth);assert.equal(before.health.authority,B);
 release();const result=await older;
 assert.deepEqual(f.local.detectorHealth.health,before.health);assert.deepEqual(f.local.detectorHealth.outbox,before.outbox);assert.ok(result instanceof Error);
});

test('Safari a standalone replay cannot retire a preparation from a newer native context',async()=>{
 let count=0,entered=false,release;const gate=new Promise(resolve=>{release=resolve;});
 const f=fixture({contextReply:async snapshot=>{if(++count===2){entered=true;await gate;return {ok:true,browser_authority:snapshot};}}});
 const older=f.runtime.replay().then(()=>null,error=>error);
 while(!entered){await new Promise(resolve=>setImmediate(resolve));}
 f.setAuthority(B);const id=await f.runtime.prepareSubmit({...metadata},sender);
 const before=structuredClone(f.local.detectorPending);
 assert.equal(before.length,1);assert.equal(before[0].id,id);assert.equal(before[0].authority,B);
 release();const result=await older;
 assert.deepEqual(f.local.detectorPending,before);assert.ok(result instanceof Error);
});
