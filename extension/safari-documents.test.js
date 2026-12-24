import test from 'node:test';
import assert from 'node:assert/strict';
import {safariDocuments} from './safari-documents.js';
const A='ab'.repeat(32),B='cd'.repeat(32),D='11111111-1111-4111-8111-111111111111',E='22222222-2222-4222-8222-222222222222';
const sender=()=>({id:'synthetic-extension',tab:{id:7},frameId:0,documentId:D,url:'https://ai.example.test/thread/private-sentinel'});
const snapshot=(authority=A,revision=1)=>({authority,policy:{version:4,revision,config:{services:[{enabled:true,domains:['ai.example.test']}],collection:{enabled:true},private:'synthetic-secret-not-for-storage'}}});
function fixture({stored={},active=snapshot(),frame,failRead=false}={}){
 const session=structuredClone(stored),access=[];let failWrite=false,onWrite,current=active,currentFrame={documentId:D,url:sender().url};
 const api={runtime:{id:'synthetic-extension'},storage:{session:{async setAccessLevel(value){access.push(value);},async get(){if(failRead){throw Error('synthetic read refusal');}return structuredClone(session);},async set(value){if(failWrite){throw Error('synthetic write refusal');}Object.assign(session,structuredClone(value));onWrite?.();}}},webNavigation:{async getFrame(details){assert.equal(details.frameId,0);return frame?frame(details):structuredClone(currentFrame);}}};
 const documents=safariDocuments(api,async expected=>{if(expected!==current){throw Error('synthetic policy rotation');}});
 return {documents,session,access,get active(){return current;},set active(value){current=value;},set frame(value){currentFrame=value;},set failWrite(value){failWrite=value;},set onWrite(value){onWrite=value;}};
}
test('Safari document binding stores only private context fences and survives worker restart',async()=>{
 const f=fixture(),token=await f.documents.bind(sender(),f.active);assert.match(token,/^[0-9a-f-]{36}$/);assert.deepEqual(f.access,[{accessLevel:'TRUSTED_CONTEXTS'}]);
 assert.equal(await f.documents.requireBound(sender(),token,f.active),f.active);
 const bytes=JSON.stringify(f.session);for(const secret of ['synthetic-secret','private-sentinel','thread/']){assert.equal(bytes.includes(secret),false);}
 const restart=fixture({stored:f.session});assert.equal(await restart.documents.bind(sender(),restart.active,token),token);await restart.documents.requireBound(sender(),token,restart.active);
});
test('Safari document context never rebinds an old page to a new enrollment even after restart',async()=>{
 const f=fixture(),token=await f.documents.bind(sender(),f.active);f.active=snapshot(B);
 for(const previous of [undefined,token]){await assert.rejects(f.documents.bind(sender(),f.active,previous));}
 await assert.rejects(f.documents.requireBound(sender(),token,f.active));
 const restarted=fixture({stored:f.session,active:snapshot(B)});await assert.rejects(restarted.documents.bind(sender(),restarted.active));
});
test('Safari document policy changes rotate tokens but local lease renewals preserve them',async()=>{
 const f=fixture(),token=await f.documents.bind(sender(),f.active);f.active=snapshot();f.active.policy.expires_at='2099-01-01T00:00:00Z';
 assert.equal(await f.documents.bind(sender(),f.active,token),token);
 f.active=snapshot(A,2);await assert.rejects(f.documents.requireBound(sender(),token,f.active));const resumed=await f.documents.bind(sender(),f.active);
 const next=await f.documents.bind(sender(),f.active,token);assert.equal(next,resumed);assert.notEqual(next,token);await assert.rejects(f.documents.requireBound(sender(),token,f.active));await f.documents.requireBound(sender(),next,f.active);
});
test('Safari document token cannot cross a tab document origin or policy perimeter',async()=>{
 const f=fixture(),token=await f.documents.bind(sender(),f.active);
 for(const change of [s=>s.tab.id=8,s=>s.documentId=E,s=>s.url='https://other.example.test/',s=>s.frameId=1]){
  const s=sender();change(s);await assert.rejects(f.documents.requireBound(s,token,f.active));
 }
 f.active=snapshot();f.active.policy.config.services[0].enabled=false;await assert.rejects(f.documents.requireBound(sender(),token,f.active));
});
test('Safari document binding refuses malformed browser sender identities and locations',async()=>{
 const mutations=[s=>s.id='other-extension',s=>delete s.id,s=>s.tab.id=-1,s=>s.tab.id=1.5,s=>s.tab.id='7',s=>s.frameId=1,s=>delete s.documentId,
  s=>s.documentId={image:'synthetic'},s=>s.documentId=D+'\n',s=>s.url='http://ai.example.test/',s=>s.url='https://user:synthetic@ai.example.test/',s=>s.url='https://ai.example.test:444/',s=>s.url={image:'synthetic'}];
 for(const mutate of mutations){const f=fixture(),s=sender();mutate(s);await assert.rejects(f.documents.bind(s,f.active));assert.equal(f.session.safariDocuments,undefined);}
});
test('Safari document binding requires the current browser frame proof without a fallback',async()=>{
 for(const frame of [{url:sender().url},{documentId:E,url:sender().url},{documentId:D,url:'https://other.example.test/'},{documentId:D+'\n',url:sender().url}]){
  const f=fixture({frame:async()=>frame});await assert.rejects(f.documents.bind(sender(),f.active));assert.equal(f.session.safariDocuments,undefined);
 }
});
test('Safari document persistence refusal rolls back tokens and never admits a missing record',async()=>{
 const f=fixture();f.failWrite=true;await assert.rejects(f.documents.bind(sender(),f.active));assert.equal(f.session.safariDocuments,undefined);
 f.failWrite=false;const token=await f.documents.bind(sender(),f.active),before=structuredClone(f.session);f.active=snapshot(A,2);f.failWrite=true;
 await assert.rejects(f.documents.bind(sender(),f.active,token));assert.deepEqual(f.session,before);f.active=snapshot();await f.documents.requireBound(sender(),token,f.active);
});
test('Safari document storage read failure or corruption never falls back to an empty authority map',async()=>{
 const valid=fixture();await valid.documents.bind(sender(),valid.active);const original=valid.session;
 const malformed=[{safariDocuments:{schema:2,documents:[]}},{safariDocuments:{schema:1,documents:[],extra:true}},
  {safariDocuments:{schema:1,documents:[{image:'synthetic'}]}},{safariDocuments:{schema:1,documents:[...original.safariDocuments.documents,...original.safariDocuments.documents]}},
  {safariDocuments:{schema:1,documents:[{...original.safariDocuments.documents[0],authority:A+'\n'}]}}];
 for(const stored of malformed){const f=fixture({stored});await assert.rejects(f.documents.bind(sender(),f.active));assert.deepEqual(f.session,stored);}
 const failed=fixture({failRead:true});await assert.rejects(failed.documents.bind(sender(),failed.active));
});
test('Safari document capacity refuses new records until browser owned cleanup releases capacity',async()=>{
 const f=fixture();for(let tab=0;tab<128;tab++){const s=sender();s.tab.id=tab;await f.documents.bind(s,f.active);}
 const extra=sender();extra.tab.id=128;await assert.rejects(f.documents.bind(extra,f.active));assert.equal(f.session.safariDocuments.documents.length,128);
 await f.documents.removed(7);await f.documents.bind(extra,f.active);assert.equal(f.session.safariDocuments.documents.length,128);
});
test('Safari navigation invalidates an in flight document proof before queued cleanup',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});
 const f=fixture({frame:async()=>{entered=true;await gate;return {documentId:D,url:sender().url};}});
 const pending=f.documents.bind(sender(),f.active).then(()=>null,e=>e);while(!entered){await new Promise(resolve=>setImmediate(resolve));}
 const cleanup=f.documents.navigated({tabId:7,frameId:0,documentId:E});release();assert.ok(await pending instanceof Error);await cleanup;assert.equal(f.session.safariDocuments,undefined);
});
test('Safari a retired document cannot rebind after navigation and a new document may enroll',async()=>{
 const f=fixture(),old=await f.documents.bind(sender(),f.active);await f.documents.navigated({tabId:7,frameId:0,documentId:E});
 f.active=snapshot(B);f.frame={documentId:E,url:sender().url};await assert.rejects(f.documents.bind(sender(),f.active));await assert.rejects(f.documents.requireBound(sender(),old,f.active));
 const current=sender();current.documentId=E;const token=await f.documents.bind(current,f.active);await f.documents.requireBound(current,token,f.active);
});
test('Safari an enrollment change during document persistence preserves the old fence rather than rebinding',async()=>{
 const f=fixture(),old=f.active;f.onWrite=()=>{f.active=snapshot(B);};await assert.rejects(f.documents.bind(sender(),old));assert.equal(f.session.safariDocuments.documents[0].authority,A);
 f.onWrite=undefined;await assert.rejects(f.documents.bind(sender(),f.active));
});
test('Safari concurrent document bootstraps share one committed token and missing storage never adopts a caller token',async()=>{
 const f=fixture(),tokens=await Promise.all([f.documents.bind(sender(),f.active),f.documents.bind(sender(),f.active)]);assert.equal(tokens[0],tokens[1]);assert.equal(f.session.safariDocuments.documents.length,1);
 const empty=fixture();await assert.rejects(empty.documents.bind(sender(),empty.active,tokens[0]));assert.equal(empty.session.safariDocuments,undefined);
});
test('Safari a restored document retains its enrollment fence after navigation and worker restart',async()=>{
 const f=fixture();await f.documents.bind(sender(),f.active);await f.documents.navigated({tabId:7,frameId:0,documentId:E});
 f.active=snapshot(B);f.frame={documentId:D,url:sender().url};await assert.rejects(f.documents.bind(sender(),f.active));
 const restored=fixture({stored:f.session,active:snapshot(B)});await assert.rejects(restored.documents.bind(sender(),restored.active));
});
test('Safari document work is bounded while tab cleanup keeps separate capacity',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});
 const f=fixture({frame:async()=>{entered=true;await gate;return {documentId:D,url:sender().url};}});
 const pending=Array.from({length:8},()=>f.documents.bind(sender(),f.active).then(()=>null,e=>e));while(!entered){await new Promise(resolve=>setImmediate(resolve));}
 await assert.rejects(f.documents.bind(sender(),f.active));const cleanup=f.documents.removed(7);release();await Promise.all(pending);await cleanup;
 assert.equal(f.session.safariDocuments.documents.length,0);
});
test('Safari policy resynchronization recovers a lost rotation reply without authorizing an old event',async()=>{
 const f=fixture(),old=await f.documents.bind(sender(),f.active);f.active={...f.active,policy:{...f.active.policy,revision:2}};
 const issued=await f.documents.bind(sender(),f.active,old),restart=fixture({stored:f.session,active:f.active});
 assert.equal(await restart.documents.bind(sender(),restart.active,old),issued);await assert.rejects(restart.documents.requireBound(sender(),old,restart.active));await restart.documents.requireBound(sender(),issued,restart.active);
 restart.active=snapshot(B);await assert.rejects(restart.documents.bind(sender(),restart.active,old));
});
test('Safari policy resynchronization recovers a lost initial reply followed by a policy change',async()=>{
 const f=fixture();const unacknowledged=await f.documents.bind(sender(),f.active);f.active={...f.active,policy:{...f.active.policy,revision:2}};
 const fresh=await f.documents.bind(sender(),f.active);assert.notEqual(fresh,unacknowledged);await assert.rejects(f.documents.requireBound(sender(),unacknowledged,f.active));await f.documents.requireBound(sender(),fresh,f.active);
 const empty=fixture();await assert.rejects(empty.documents.bind(sender(),empty.active,unacknowledged));
});
