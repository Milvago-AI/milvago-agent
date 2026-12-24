import test from 'node:test';
import assert from 'node:assert/strict';
import {safariTransport} from './safari-transport.js';
const A='01'.repeat(32),B='02'.repeat(32),ID='11111111-1111-4111-8111-111111111111';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(handler){
 let current=A,mono=0,wall=0,sequence=0;
 const timers=new Map(),calls=[];
 const api={runtime:{async sendNativeMessage(host,input){
  assert.equal(host,'ai.milvago.browser');calls.push(structuredClone(input));
  if(handler){const answer=await handler(input,{get current(){return current;},set current(value){current=value;}});if(answer!==undefined){return answer;}}
  if(input.op==='browser_context'){return {ok:true,browser_authority:current};}
  if(input.op==='policy_v3'){return {ok:true,browser_authority:current,policy:{revision:1}};}
  return {ok:true,id:ID,delivery_id:input.delivery_id,durable:true};
 }},get storage(){throw new Error('Safari must not emulate managed storage');}};
 const transport=safariTransport(api,{monotonic:()=>mono,wall:()=>wall,setTimer:fn=>{timers.set(++sequence,fn);return sequence;},clearTimer:id=>timers.delete(id)});
 return {transport,calls,set current(value){current=value;},advance(m,w=m){mono+=m;wall+=w;},expire(){const held=[...timers.values()];timers.clear();for(const fn of held){fn();}},get timers(){return timers.size;}};
}
test('Safari native context is private and protected requests preserve the original fence',async()=>{
 const f=fixture();assert.equal(await f.transport.readAuthority(),A);
 const request={op:'event_v2',tool:'safari',event:{kind:'prompt'},delivery_id:ID,authority:A};
 const reply=await f.transport.request(request);assert.equal(reply.id,ID);
 assert.deepEqual(f.calls.map(call=>call.op),['browser_context','browser_context','event_v2','browser_context']);
 assert.equal(f.calls[2].browser_authority,A);assert.equal(f.calls[2].tool,'safari');
 assert.equal(Object.hasOwn(f.calls[2],'authority'),false);assert.equal(request.authority,A);assert.equal(f.timers,0);
});
test('Safari refuses stale authority before any event write and never adopts a new context',async()=>{
 const f=fixture();f.current=B;
 await assert.rejects(f.transport.request({op:'event_v2',authority:A,delivery_id:ID,event:{}}));
 assert.deepEqual(f.calls.map(call=>call.op),['browser_context']);
});
test('Safari never retries an ambiguous durable write after a context rotation',async()=>{
 const f=fixture((input,state)=>{if(input.op==='event_v2'){state.current=B;return {ok:true,id:ID};}});
 await assert.rejects(f.transport.request({op:'event_v2',authority:A,delivery_id:ID,event:{}}));
 assert.deepEqual(f.calls.map(call=>call.op),['browser_context','event_v2','browser_context']);
});
test('Safari policy and receipt lookups use the native context without managed storage',async()=>{
 const f=fixture();const policy=await f.transport.policy();assert.equal(policy.browser_authority,A);
 const receipt=await f.transport.request({op:'event_receipt',authority:A,delivery_id:ID});
 assert.equal(receipt.delivery_id,ID);assert.equal(receipt.durable,true);
 const other=fixture((input,state)=>{if(input.op==='policy_v3'){state.current=B;return {ok:true,browser_authority:A,policy:{revision:1}};}});
 await assert.rejects(other.transport.policy());
});
test('Safari rejects malformed context replies including arrays that resemble a digest',async()=>{
 for(const browser_authority of [null,1,{},[A],'AB'.repeat(32),'x'.repeat(64),A+'\n']){
  const f=fixture(()=>({ok:true,browser_authority}));
  await assert.rejects(f.transport.readAuthority());
 }
 const f=fixture(()=>({ok:true,browser_authority:A,credential:'synthetic'}));await assert.rejects(f.transport.readAuthority());
});
test('Safari refuses privileged routes foreign browsers images cycles and oversized frames locally',async()=>{
 let getterCalls=0;const cycle={};cycle.self=cycle;const accessor={};Object.defineProperty(accessor,'image',{enumerable:true,get(){getterCalls++;return 'synthetic';}});
 const bad=[
  {op:'inspect',authority:A},{op:'broker_event',authority:A},{op:'__proto__',authority:A},
  {op:'catalog',tool:'chrome',authority:A},{op:'catalog',authority:{image:'synthetic'}},
  {op:'catalog',authority:A,caller:{uid:0}},{op:'event_v2',authority:A,event:'image',delivery_id:ID},
  {op:'event_v2',authority:A,event:{text:'x'.repeat(128*1024)},delivery_id:ID},
  {op:'event_v2',authority:A,event:{number:NaN},delivery_id:ID},
  {op:'event_v2',authority:A,event:cycle,delivery_id:ID},{op:'event_v2',authority:A,event:accessor,delivery_id:ID},
  {op:'event_receipt',authority:A,delivery_id:[ID]},{op:'event_receipt',authority:A,delivery_id:ID+'\n'},
 ];
 for(const input of bad){const f=fixture();await assert.rejects(f.transport.request(input));assert.equal(f.calls.length,0);}
 assert.equal(getterCalls,0);
});
test('Safari one deadline includes serialization context checks and the final native reply',async()=>{
 for(const advance of [[8000,8000],[-1,-1],[1,1002]]){
  let f;f=fixture(input=>{if(input.op==='event_v2'){f.advance(...advance);return {ok:true,id:ID};}});
  await assert.rejects(f.transport.request({op:'event_v2',authority:A,delivery_id:ID,event:{}}));
  assert.deepEqual(f.calls.map(call=>call.op),['browser_context','event_v2']);
 }
});
test('Safari timed out native calls retain all slots until the original promises drain',async()=>{
 let stall=true;const releases=[];const f=fixture(input=>input.op==='browser_context'&&stall?new Promise(resolve=>releases.push(resolve)):undefined);
 const held=Array.from({length:8},()=>f.transport.readAuthority().catch(error=>error));
 await tick();assert.equal(f.calls.length,8);assert.equal(releases.length,8);
 f.expire();assert.ok((await Promise.all(held)).every(error=>error instanceof Error));
 await assert.rejects(f.transport.readAuthority());assert.equal(f.calls.length,8);
 stall=false;for(const release of releases){release({ok:true,browser_authority:A});}await tick();
 assert.equal(await f.transport.readAuthority(),A);assert.equal(f.calls.length,9);assert.equal(f.timers,0);
});
test('Safari a late event result never starts another RPC or retries the write',async()=>{
 let finish;const f=fixture(input=>input.op==='event_v2'?new Promise(resolve=>{finish=resolve;}):undefined);
 const held=f.transport.request({op:'event_v2',authority:A,delivery_id:ID,event:{}}).catch(error=>error);
 await tick();assert.equal(typeof finish,'function');f.expire();assert.ok(await held instanceof Error);
 finish({ok:true,id:ID});await tick();
 assert.deepEqual(f.calls.map(call=>call.op),['browser_context','event_v2']);
});

test('Safari never exposes the native framework error details',async()=>{
 const f=fixture(()=>{throw new Error('synthetic-private-framework-detail');});
 await assert.rejects(f.transport.readAuthority(),error=>error.message==='Safari native operation refused');
});

test('Safari accepts a bounded large native catalogue while retaining smaller request graph limits',async()=>{
 const services=Array.from({length:128},(_,i)=>({id:`service-${i}`,enabled:true,mode:'observe',domains:Array.from({length:32},(_,j)=>`d${j}.s${i}.test`)}));
 const policy={config:{services,browser_control:{schema:1,tool:'safari',request_custody:false,
  content_services:services.map((_,i)=>i),dlp_services:services.map((_,i)=>i),dlp_inspection_services:services.map((_,i)=>i),
  target_flags:services.map((_,i)=>[i,'3'.repeat(32)])}}};
 assert.ok(new TextEncoder().encode(JSON.stringify(policy)).length<128*1024);
 const f=fixture(input=>input.op==='policy_v3'?{ok:true,browser_authority:A,policy}:undefined);
 assert.deepEqual((await f.transport.policy()).policy,policy);
 const request=fixture();await assert.rejects(request.transport.request({op:'event_v2',authority:A,delivery_id:ID,event:policy}));
 assert.equal(request.calls.length,0);
 const oversized=fixture(input=>input.op==='policy_v3'?{ok:true,browser_authority:A,policy:{text:'€'.repeat(60000)}}:undefined);
 await assert.rejects(oversized.transport.policy());
});
