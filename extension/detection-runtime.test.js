import test from 'node:test';
import assert from 'node:assert/strict';
import {detectionRuntime} from './detection-runtime.js';
test('runtime keeps no browser session queue',async()=>{
 let sessionRead=false;globalThis.MilvagoAdapters={resolve:()=>null,applyCatalog:()=>{}};
 const api={runtime:{getManifest:()=>({version:'0.5.0',content_scripts:[]})},storage:{local:{async get(){return {}},async set(){}},session:{async get(){sessionRead=true;return{}},async set(){sessionRead=true;}}}};
 const runtime=detectionRuntime(api,async()=>({ok:true}),'browser',()=>({config:{}}));
 await runtime.refresh();assert.equal(sessionRead,false);
});
test('catalog request remains a service operation',async()=>{
 globalThis.MilvagoAdapters={resolve:()=>null,applyCatalog:()=>{}};const calls=[];
 const api={runtime:{getManifest:()=>({version:'0.5.0',content_scripts:[]})},storage:{local:{async get(){return {}},async set(){}}}};
 const runtime=detectionRuntime(api,async request=>{calls.push(request);return {ok:true,catalog:{providers:[]},revision:1};},'browser',()=>({config:{}}));
 await runtime.refresh();assert.deepEqual(calls[0],{op:'catalog',tool:'browser',authority:null});
});

test('runtime uses a private native authority reader without managed storage',async()=>{
 globalThis.MilvagoAdapters={resolve:()=>null,applyCatalog:()=>{}};const authority='ab'.repeat(32),calls=[];
 const local={async get(){return{};},async set(){}};
 const storage={local,get managed(){throw new Error('Managed storage must not establish Safari authority');}};
 const api={runtime:{getManifest:()=>({version:'0.5.0',content_scripts:[]})},storage};
 const runtime=detectionRuntime(api,async request=>{calls.push(request);return request.op==='catalog'?{ok:true,catalog:{providers:[]},revision:1}:{ok:true,accepted_health_ids:[request.batch?.id]};},
  'safari',()=>({config:{}}),undefined,undefined,async()=>authority);
 await runtime.refresh();assert.equal(calls[0].op,'catalog');assert.equal(calls[0].authority,authority);
 for(const request of calls){assert.equal(request.authority,authority);}
});
test('runtime a native context rotation refuses the catalog before adoption or event replay',async()=>{
 globalThis.MilvagoAdapters={resolve:()=>null,applyCatalog:()=>{throw new Error('Stale catalog must not be adopted');}};
 let authority='ab'.repeat(32);const calls=[];
 const api={runtime:{getManifest:()=>({version:'0.5.0',content_scripts:[]})},storage:{local:{async get(){return{};},async set(){}}}};
 const runtime=detectionRuntime(api,async request=>{calls.push(request);authority='cd'.repeat(32);return {ok:true,catalog:{providers:[]},revision:1};},
  'safari',()=>({config:{}}),undefined,undefined,async()=>authority);
 await assert.rejects(runtime.refresh(),/browser authority changed/);assert.equal(calls.length,1);
});
