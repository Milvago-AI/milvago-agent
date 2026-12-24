import test from 'node:test';
import assert from 'node:assert/strict';
import {safariLanguage,safariCopy,safariStatus} from './safari-popup-status.js';
import {startSafariPopup} from './safari-popup.js';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const fresh=()=>({connected:true,updated_at:new Date(Date.now()).toISOString(),expires_at:new Date(Date.now()+60000).toISOString()});
function fixture({get,send}={}){
 const elements=new Map(),listeners=new Map();let interval,reads=0,calls=0;
 for(const id of ['status','refresh','title','agent-label','scope-label','scope','usage']){elements.set(id,{textContent:'',disabled:false,addEventListener:(name,fn)=>listeners.set(name,fn),removeEventListener:name=>listeners.delete(name)});}
 const document={documentElement:{},querySelector:selector=>elements.get(selector.slice(1))};
 const api={storage:{local:{async get(keys){reads++;assert.deepEqual(keys,['status','seal_failed']);return get?get():{status:fresh(),seal_failed:false};}}},runtime:{async sendMessage(message){calls++;assert.deepEqual(message,{type:'refresh'});return send?send():{ok:true};}}};
 const controller=startSafariPopup(api,document,'fr-FR',{setInterval(fn,ms){assert.equal(ms,1000);interval=fn;return 1;},clearInterval(id){assert.equal(id,1);interval=null;}});
 return {controller,elements,listeners,document,advance:()=>interval?.(),get reads(){return reads;},get calls(){return calls;},text:()=>elements.get('status').textContent};
}
test('Safari popup uses four complete locales with safe fallback copies',()=>{
 const keys=Object.keys(safariCopy('en')).sort();for(const language of ['en','fr','es','pt-BR']){assert.deepEqual(Object.keys(safariCopy(language)).sort(),keys);for(const value of Object.values(safariCopy(language))){assert.equal(typeof value,'string');assert.ok(value.trim());}}
 for(const [input,expected]of [['fr-CA','fr'],['es-MX','es'],['pt-PT','pt-BR'],['en-GB','en'],[undefined,'en'],[{image:'synthetic'},'en']]){assert.equal(safariLanguage(input),expected);}
 const value=safariCopy('fr');value.title='foreign';assert.notEqual(safariCopy('fr').title,'foreign');assert.deepEqual(safariCopy('__proto__'),safariCopy('en'));
});
test('Safari popup status distinguishes local policy from unavailable controls without prevention claims',()=>{
 const value=fresh();Object.assign(value,{content_control:'unavailable',dlp_inspection:'unavailable',model_control:'unavailable'});
 for(const language of ['en','fr','es','pt-BR']){const t=safariCopy(language),text=safariStatus(value,true,language);for(const key of ['connected','content','inspection','model','seal']){assert.ok(text.includes(t[key]));}assert.equal(text.includes('<'),false);}
 assert.equal(safariStatus({connected:'true'},false,'en'),safariCopy('en').unavailable);
});
test('Safari popup rejects expired future malformed or overlong status leases',()=>{
 const now=100000,t=safariCopy('en'),valid={connected:true,updated_at:new Date(now-1000).toISOString(),expires_at:new Date(now+60000).toISOString()};
 assert.equal(safariStatus(valid,false,'en',now),t.connected);
 for(const extra of [{updated_at:{}},{expires_at:{image:'synthetic'}},{updated_at:new Date(now+1).toISOString()},{expires_at:new Date(now).toISOString()},{expires_at:new Date(now+90001).toISOString()},{updated_at:new Date(now-90000).toISOString()},{updated_at:'x'.repeat(65)}]){assert.equal(safariStatus({...valid,...extra},false,'en',now),t.expired);}
 assert.equal(safariStatus(valid,false,'en',NaN),t.expired);
});
test('Safari popup starts with one policy refresh and renders only local text',async()=>{
 const f=fixture();try{await f.controller.refresh();await tick();await f.controller.show();assert.equal(f.calls,1);assert.equal(f.document.documentElement.lang,'fr');assert.equal(f.text(),safariCopy('fr').connected);assert.equal(f.elements.get('refresh').disabled,false);}finally{f.controller.dispose();}
});
test('Safari popup policy refresh stays single flight until its original promise drains',async()=>{
 let release;const gate=new Promise(resolve=>{release=resolve;}),f=fixture({send:()=>gate});
 try{const pending=f.controller.refresh();for(let n=0;n<100;n++){assert.equal(f.controller.refresh(),pending);f.advance();}await tick();assert.equal(f.calls,1);assert.equal(f.reads,0);assert.equal(f.elements.get('refresh').disabled,true);
  release({ok:true});await pending;await tick();await f.controller.show();assert.equal(f.calls,1);assert.equal(f.text(),safariCopy('fr').connected);
 }finally{release({ok:true});f.controller.dispose();}
});
test('Safari popup a failed refresh cannot display a stale successful policy as current',async()=>{
 const f=fixture({send:async()=>{throw Error('synthetic native failure <foreign>');}});
 try{await f.controller.refresh();await tick();await f.controller.show();assert.equal(f.text(),safariCopy('fr').unavailable);assert.equal(f.text().includes('foreign'),false);assert.equal(f.elements.get('refresh').disabled,false);}finally{f.controller.dispose();}
});
test('Safari popup storage reads stay single flight and disposal prevents late document writes',async()=>{
 let release;const gate=new Promise(resolve=>{release=resolve;}),f=fixture({get:()=>gate});
 try{await f.controller.refresh();await tick();const pending=f.controller.show();for(let n=0;n<100;n++){assert.equal(f.controller.show(),pending);f.advance();}await tick();assert.equal(f.reads,1);
  const before=f.text();f.controller.dispose();release({status:fresh(),seal_failed:true});await pending;await tick();assert.equal(f.text(),before);assert.equal(f.listeners.has('click'),false);await f.controller.refresh();assert.equal(f.calls,1);
 }finally{release({status:fresh()});f.controller.dispose();}
});
