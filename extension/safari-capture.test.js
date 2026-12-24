import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import {webcrypto,randomUUID} from 'node:crypto';
import {safariDocuments} from './safari-documents.js';
const source=await readFile(new URL('./safari-capture.js',import.meta.url),'utf8');
const TOKEN='11111111-1111-4111-8111-111111111111',NEXT='22222222-2222-4222-8222-222222222222';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
// This fixture models DOM ownership and mutation delivery, not a CSS engine.
// Selector correctness and Safari DOM behavior need a real browser qualification.
class Node {
 constructor(kind,text='',id){this.kind=kind;this.nodeType=kind==='text'?3:1;this.children=[];this.parentElement=null;this.isConnected=true;this.id=id;this.busy=false;
  if(kind==='text'){this.nodeValue=text;}else if(kind==='editor'){this.value=text;}else if(text){this.append(new Node('text',text));}}
 append(node){node.parentElement=this;this.children.push(node);return node;}
 get textContent(){return this.nodeType===3?this.nodeValue:this.children.map(child=>child.textContent).join('');}
 get isContentEditable(){return this.editable==='false'?false:['','true','plaintext-only'].includes(this.editable)?true:this.parentElement?.isContentEditable===true;}
 matches(selector){return selector.split(',').some(raw=>{
  const s=raw.trim();
  if(s==='article[role="article"][data-transcript-row="true"]'){return this.kind==='claude-row';}
  if(s.startsWith('article[data-of="')){return this.kind==='claude-row'&&s==='article[data-of="'+this.rowId?.toLowerCase()+'" i]';}
  if(s==='ol[data-conversation-transcript]'){return this.kind==='transcript';}
  if(s==='li[data-message-role]'){return !!this.transcriptRole;}
  if(s==='li[data-message-role="user"]'||s==='li[data-message-role="assistant"]'){return s==='li[data-message-role="'+this.transcriptRole+'"]';}
  if(s.startsWith('[id="')){return s==='[id="'+this.elementId+'"]';}
  if(s==='[data-user-message-bubble] [data-user-message-copy]'){return this.kind==='message-copy'&&this.parentElement?.kind==='bubble';}
  if(s==='[data-assistant-markdown-root]'){return this.kind==='markdown';}
  if(s==='textarea'||s==='[contenteditable="true"]'){return this.kind==='editor';}
  if(s==='input'){return false;}if(s==='button[data-send]'){return this.kind==='send';}if(s==='form'){return this.kind==='form';}
  if(s==='[data-message-author-role="user"]'||s==='[data-message-role="user"]'||s==='[data-testid="user-message"]'){return this.kind==='prompt';}
  if(s==='[data-role="assistant"]'){return this.kind==='response'||this.assistant===true;}if(s==='[data-message-id]'){return !!this.id;}
  if(['img','canvas','video','audio','iframe','object','embed','input[type="file"]'].includes(s)){return this.kind==='media';}
  if(['[hidden]','[inert]','[aria-hidden="true"]'].includes(s)){return !!this.hidden;}return false;
 });}
 closest(selector){for(let node=this;node;node=node.parentElement){if(node.matches?.(selector)){return node;}}return null;}
 contains(node){for(let item=node;item;item=item.parentElement){if(item===this){return true;}}return false;}
 querySelectorAll(selector){return descendants(this).filter(node=>node.nodeType===1&&node.matches(selector));}
 querySelector(selector){return this.querySelectorAll(selector)[0]||null;}
 getAttribute(key){if(key==='data-of'){return this.rowId??null;}if(key==='data-perf-row'){return this.rowRole??null;}if(key==='data-perf-row-streaming'){return this.rowStreaming??null;}if(key==='id'){return this.elementId??null;}if(key==='data-message-complete'){return this.complete??null;}return key==='data-message-id'?this.id||null:null;}
}
function descendants(root){return root.children.flatMap(child=>[child,...descendants(child)]);}
function fixture({version=4,enabled=true,store=false,sendHook,digestHook}={}){
 let time=0,sequence=0,reads=0;const digesting=new Set(),timers=new Map(),calls=[],listeners=new Map(),windowListeners=new Map(),form=new Node('form'),editor=form.append(new Node('editor','synthetic prompt')),button=form.append(new Node('send'));
 const body=new Node('body');body.append(form);const location={href:'https://ai.example.test/chat/thread-a'};
 const policy={version,revision:1,expires_at:new Date(90000).toISOString(),config:{collection:{enabled,store_content:store,store_file_names:false},services:[{enabled:true,domains:['ai.example.test']}]}};
 const adapter={id:'synthetic',domain:'ai.example.test',editor:'textarea',send:'button[data-send]',response:'[data-role="assistant"]'};
 const A={resolve:()=>adapter,context:value=>{const url=new URL(value);return {provider:url.hostname,...(url.pathname.startsWith('/chat/')?{conversation_id:url.pathname.slice(6)}:{})};},
  read:node=>{reads++;return typeof node.value==='string'?node.value:node.textContent;},answer:node=>{reads++;return typeof node.value==='string'?node.value:node.textContent;},layout:value=>value.replace(/\s+/g,' ').trim(),responseBusy:(_a,node)=>node.busy};
 const win={addEventListener:(name,fn)=>windowListeners.set(name,fn),removeEventListener:name=>windowListeners.delete(name),performance:{now:()=>time},crypto:{subtle:{async digest(...args){if(digestHook){await digestHook(...args);}const task=webcrypto.subtle.digest(...args);digesting.add(task);try{return await task;}finally{digesting.delete(task);}}},randomUUID},getComputedStyle:node=>({display:node.hidden?'none':node.display||'block',visibility:node.visibility||'visible',contentVisibility:node.contentVisibility||'visible'}),
  setTimeout(fn,delay){timers.set(++sequence,{fn,at:time+delay});return sequence;},clearTimeout:id=>timers.delete(id),setInterval(fn,delay){timers.set(++sequence,{fn,at:time+delay,interval:delay});return sequence;},clearInterval:id=>timers.delete(id),
  MutationObserver:class {constructor(fn){this.callback=fn;}observe(){}disconnect(){}}};
 const document={defaultView:win,querySelectorAll:selector=>body.querySelectorAll(selector),querySelector:selector=>body.querySelector(selector),
  createTreeWalker(root,mask){const values=descendants(root).filter(node=>(node.nodeType===1?1:4)&mask);let i=0;return {nextNode:()=>values[i++]||null};},
  addEventListener(type,fn,options){assert.equal(options.passive,true);listeners.set(type,fn);},removeEventListener(type){listeners.delete(type);}};
 class ClockDate extends Date {static now(){return time;}}
 const sandbox={MilvagoAdapters:A,Date:ClockDate,TextEncoder,Uint8Array,URL};vm.runInNewContext(source,sandbox);
 const controller=sandbox.MilvagoSafariCapture.start(document,location,async message=>{
  calls.push(structuredClone(message));if(sendHook){const reply=await sendHook(message);if(reply!==undefined){return reply;}}
  if(message.type==='safari-policy'){return {ok:true,tool:'safari',request_custody:false,binding:TOKEN,policy:structuredClone(policy)};}
  if(message.type==='safari-event'){return {ok:true,delivery_id:message.capture_id};}throw Error('Unexpected collector operation');
 });
 // The simulated clock must not outrun crypto submitted to Node's real worker
 // pool. Hooks that deliberately hold a digest still remain under test control.
 async function idle(){for(let i=0;i<12;i++){await tick();await Promise.allSettled([...digesting]);}}
 async function advance(ms){const end=time+ms;let count=0;
  while(true){const due=[...timers].filter(([,value])=>value.at<=end).sort((a,b)=>a[1].at-b[1].at)[0];if(!due){break;}if(++count>2000){throw Error('Fixture timer bound');}
   const [id,value]=due;time=value.at;if(value.interval){value.at+=value.interval;}else{timers.delete(id);}value.fn();await idle();
  }time=end;await idle();
 }
 function added(kind,text,id=randomUUID()){
  const node=body.append(new Node(kind,text,id));controller.observe([{target:body,addedNodes:[node]}]);return node;
 }
 function gesture(){controller.handle({type:'click',isTrusted:true,target:button,preventDefault(){throw Error('Passive collector intercepted');},stopImmediatePropagation(){throw Error('Passive collector intercepted');}});}
 return {controller,document,win,body,editor,button,adapter,policy,location,calls,listeners,windowListeners,idle,advance,added,gesture,Node,get reads(){return reads;},turnEvents:()=>calls.filter(message=>message.type==='safari-event'&&message.event.kind!=='navigation'),close(){controller.dispose();}};
}
async function ready(f){await f.controller.refresh();await f.idle();assert.equal(f.controller.diagnostics().ready,true);}
async function prompt(f,text='synthetic prompt'){f.editor.value=text;f.gesture();f.added('prompt',text);await f.advance(350);await f.controller.flush();await f.idle();}
test('Safari collector waits for a private document binding and never reads historical content on startup',async()=>{
 let release;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({sendHook:async message=>{if(message.type==='safari-policy'){await gate;}}});
 try{f.body.append(new Node('response','synthetic historical secret'));f.gesture();assert.equal(f.reads,0);assert.equal(f.turnEvents().length,0);release();await ready(f);await f.advance(1500);assert.equal(f.reads,0);assert.equal(f.turnEvents().length,0);}finally{f.close();}
});
test('Safari collector never records a send gesture or changes the editor before a rendered user turn',async()=>{
 const f=fixture();try{await ready(f);f.gesture();await f.advance(2000);assert.equal(f.turnEvents().length,0);assert.equal(f.editor.value,'synthetic prompt');assert.ok(f.listeners.has('click'));}finally{f.close();}
});
test('Safari collector confirms only the rendered prompt matching the observed draft',async()=>{
 const f=fixture({store:true});try{await ready(f);f.gesture();f.added('prompt','synthetic historical mismatch');await f.advance(350);assert.equal(f.turnEvents().length,0);
 f.added('prompt','synthetic prompt');await f.advance(350);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().length,1);assert.equal(f.turnEvents()[0].event.prompt,'synthetic prompt');assert.equal(f.turnEvents()[0].binding,TOKEN);assert.equal(f.turnEvents()[0].event.action,undefined);}finally{f.close();}
});
test('Safari collector observes prompt and response with one exchange identity without native inspection',async()=>{
 const f=fixture({store:true});try{await ready(f);await prompt(f);f.added('response','synthetic reply');await f.advance(1100);await f.controller.flush();await f.idle();
 assert.equal(f.turnEvents().length,2);assert.deepEqual(f.turnEvents().map(row=>row.event.kind),['prompt','response']);assert.equal(f.turnEvents()[0].event.correlation_id,f.turnEvents()[1].event.correlation_id);assert.notEqual(f.turnEvents()[0].capture_id,f.turnEvents()[1].capture_id);assert.equal(f.turnEvents()[1].event.response,'synthetic reply');assert.ok(f.calls.every(row=>['safari-policy','safari-event'].includes(row.type)));}finally{f.close();}
});
test('Safari collector retains an immediate response rendered before prompt acknowledgement',async()=>{
 const f=fixture({store:true});try{await ready(f);f.gesture();f.added('prompt','synthetic prompt');f.added('response','immediate synthetic reply');await f.advance(1500);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().length,2);}finally{f.close();}
});
test('Safari collector metadata mode never sends text filenames draft hashes or models',async()=>{
 const f=fixture();try{await ready(f);await prompt(f,'synthetic secret text');f.added('response','synthetic answer secret');await f.advance(1100);await f.controller.flush();await f.idle();
 assert.equal(f.turnEvents().length,2);const sent=JSON.stringify(f.turnEvents());for(const word of ['synthetic secret','answer secret','hash','model','files']){assert.equal(sent.includes(word),false);}assert.equal(f.turnEvents()[0].event.characters,21);}finally{f.close();}
});
test('Safari collector disabled collection does not read or queue a draft',async()=>{
 const f=fixture({enabled:false});try{await ready(f);f.gesture();f.added('prompt','synthetic prompt');await f.advance(1500);assert.equal(f.reads,0);assert.equal(f.turnEvents().length,0);assert.equal(f.controller.diagnostics().turns,0);}finally{f.close();}
});
test('Safari collector policy token rotation discards pending observations without rebinding',async()=>{
 let rotated=false;const f=fixture({sendHook:message=>message.type==='safari-policy'&&rotated?{ok:true,tool:'safari',request_custody:false,binding:NEXT,policy:structuredClone(f.policy)}:undefined});
 try{await ready(f);f.gesture();f.added('prompt','synthetic prompt');rotated=true;await f.controller.refresh();await f.advance(1500);assert.equal(f.turnEvents().length,0);assert.equal(f.controller.diagnostics().turns,0);}finally{f.close();}
});
test('Safari collector retains its original token through failure and never bootstraps the same page afresh',async()=>{
 let refused=false;const f=fixture({sendHook:message=>message.type==='safari-policy'&&refused?{ok:false}:undefined});
 try{await ready(f);refused=true;await f.controller.refresh();refused=false;await f.controller.refresh();const policies=f.calls.filter(row=>row.type==='safari-policy');assert.equal(policies[0].binding,undefined);assert.ok(policies.slice(1).every(row=>row.binding===TOKEN));}finally{f.close();}
});
test('Safari collector navigation cannot move an old conversation observation into another one',async()=>{
 const f=fixture({store:true});try{await ready(f);f.gesture();f.added('prompt','synthetic prompt');f.location.href='https://ai.example.test/chat/thread-b';f.controller.navigation();await f.advance(1500);assert.equal(f.turnEvents().length,0);assert.equal(f.controller.diagnostics().turns,0);}finally{f.close();}
});
test('Safari collector first conversation assignment keeps the exchange identity',async()=>{
 const f=fixture({store:true});try{f.location.href='https://ai.example.test/';await ready(f);await prompt(f);f.location.href='https://ai.example.test/chat/new-thread';f.controller.navigation();f.added('response','synthetic reply');await f.advance(1100);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().length,2);assert.equal(f.turnEvents()[0].event.correlation_id,f.turnEvents()[1].event.correlation_id);}finally{f.close();}
});
test('Safari collector permits two identical exchanges and does not duplicate a rendered response replacement',async()=>{
 const f=fixture();try{await ready(f);await prompt(f);const id=randomUUID();f.added('response','same answer',id);await f.advance(1100);await f.controller.flush();await f.idle();f.added('response','same answer',id);await f.advance(1100);await prompt(f);f.added('response','same answer');await f.advance(1100);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().length,4);assert.notEqual(f.turnEvents()[0].capture_id,f.turnEvents()[2].capture_id);}finally{f.close();}
});
test('Safari collector images oversized drafts and synthetic gestures cannot fabricate prompt text',async()=>{
 const f=fixture({store:true});try{await ready(f);f.editor.value='€'.repeat(20000);f.gesture();f.added('prompt',f.editor.value);await f.advance(1100);assert.equal(f.turnEvents().length,0);
 f.editor.value='synthetic prompt';f.controller.handle({type:'click',isTrusted:false,target:f.button});f.added('prompt','synthetic prompt');await f.advance(1100);assert.equal(f.turnEvents().length,0);}finally{f.close();}
});
test('Safari collector consent withdrawal before settled observation prevents any raw text transmission',async()=>{
 const f=fixture({store:true});try{await ready(f);f.gesture();f.added('prompt','synthetic prompt');f.policy.config.collection.enabled=false;await f.controller.refresh();await f.advance(1500);assert.equal(f.turnEvents().length,0);}finally{f.close();}
});
test('Safari collector work queues stay bounded under repeated gestures and DOM mutations',async()=>{
 const f=fixture();try{await ready(f);for(let i=0;i<100;i++){f.gesture();f.added('prompt','unmatched synthetic message');}const d=f.controller.diagnostics();assert.ok(d.turns<=8);assert.ok(d.nodes<=16);assert.ok(d.jobs<=8);assert.equal(f.turnEvents().length,0);}finally{f.close();}
});
test('Safari collector disposed documents cannot observe or revive from a late policy response',async()=>{
 let release;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({sendHook:async message=>{if(message.type==='safari-policy'){await gate;}}});
 f.close();release();await f.idle();assert.equal(f.controller.diagnostics().ready,false);f.gesture();assert.equal(f.turnEvents().length,0);
});

test('Safari collector a delayed digest cannot cause overlapping flushes or duplicate capture delivery',async()=>{
 let block=false,entered=0,release;const gate=new Promise(resolve=>{release=resolve;});
 const f=fixture({digestHook:async()=>{if(block){entered++;await gate;}}});
 try{await ready(f);f.gesture();await f.idle();block=true;f.added('prompt','synthetic prompt');await f.advance(350);assert.equal(entered,1);
 f.controller.observe([{target:f.body,addedNodes:[]}]);await f.advance(350);release();await f.idle();await f.controller.flush();await f.idle();assert.equal(entered,1);assert.equal(f.turnEvents().length,1);}finally{release();f.close();}
});
test('Safari collector distinct concurrent drafts match their own rendered prompts',async()=>{
 const f=fixture({store:true});try{await ready(f);f.editor.value='first synthetic prompt';f.gesture();f.editor.value='second synthetic prompt';f.gesture();
 f.added('prompt','first synthetic prompt');f.added('prompt','second synthetic prompt');await f.advance(350);await f.controller.flush();await f.idle();
 assert.deepEqual(f.turnEvents().map(row=>row.event.prompt),['first synthetic prompt','second synthetic prompt']);}finally{f.close();}
});
test('Safari collector never guesses which pending exchange an ambiguous response belongs to',async()=>{
 const f=fixture({store:true});try{await ready(f);await prompt(f,'first synthetic prompt');await prompt(f,'second synthetic prompt');
 f.added('response','unattributed synthetic answer');await f.advance(1100);await f.controller.flush();await f.idle();
 assert.equal(f.turnEvents().filter(row=>row.event.kind==='prompt').length,2);assert.equal(f.turnEvents().filter(row=>row.event.kind==='response').length,0);}finally{f.close();}
});
test('Safari collector expired unconfirmed gestures cannot permanently exhaust turn capacity',async()=>{
 const f=fixture();try{await ready(f);for(let i=0;i<8;i++){f.gesture();}await f.advance(31000);await prompt(f,'fresh synthetic prompt');assert.equal(f.turnEvents().length,1);}finally{f.close();}
});
test('Safari collector rerendered baseline message identities never become a fresh identical exchange',async()=>{
 const f=fixture({store:true});try{await ready(f);const oldPrompt=new Node('prompt','synthetic prompt',randomUUID()),oldAnswer=new Node('response','private historical answer',randomUUID());f.body.append(oldPrompt);f.body.append(oldAnswer);
 f.gesture();oldPrompt.isConnected=false;oldAnswer.isConnected=false;f.body.children=f.body.children.filter(node=>node!==oldPrompt&&node!==oldAnswer);
 f.added('prompt','synthetic prompt',oldPrompt.id);f.added('response','private historical answer',oldAnswer.id);await f.advance(1500);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().length,0);}finally{f.close();}
});
test('Safari collector policy refresh can resume its own document after a committed token response was lost',async()=>{
 const session={},nativeSender={id:'synthetic-extension',tab:{id:7},frameId:0,documentId:TOKEN,url:'https://ai.example.test/chat/thread-a'};
 let nativePolicy,lost=false;
 const api={runtime:{id:'synthetic-extension'},storage:{session:{async setAccessLevel(){},async get(){return structuredClone(session);},async set(value){Object.assign(session,structuredClone(value));}}},webNavigation:{async getFrame(){return {documentId:TOKEN,url:nativeSender.url};}}};
 let snapshot;
 const documents=safariDocuments(api,async expected=>{if(expected!==snapshot){throw Error('synthetic stale snapshot');}});
 const f=fixture({sendHook:async message=>{if(message.type!=='safari-policy'){return;}
  const token=await documents.bind(nativeSender,snapshot,message.binding);if(lost){throw Error('synthetic lost policy reply');}
  return {ok:true,tool:'safari',request_custody:false,binding:token,policy:structuredClone(nativePolicy)};
 }});
 try{nativePolicy=f.policy;snapshot={authority:'ab'.repeat(32),policy:nativePolicy};await ready(f);const previous=session.safariDocuments.documents[0].token;
 nativePolicy={...f.policy,revision:2};snapshot={authority:'ab'.repeat(32),policy:nativePolicy};lost=true;await f.controller.refresh();assert.equal(f.controller.diagnostics().ready,false);lost=false;
 await f.controller.refresh();assert.equal(f.controller.diagnostics().ready,true);assert.notEqual(session.safariDocuments.documents[0].token,previous);
 await assert.rejects(documents.requireBound(nativeSender,previous,snapshot));}finally{f.close();}
});

test('Safari collector page suspension drops pending content and resume revalidates the retained document binding',async()=>{
 const f=fixture({store:true});try{await ready(f);f.gesture();f.added('prompt','synthetic prompt');f.windowListeners.get('pagehide')({persisted:true});const reads=f.reads;
 f.gesture();await f.advance(1500);assert.equal(f.turnEvents().length,0);assert.equal(f.reads,reads);assert.equal(f.controller.diagnostics().ready,false);
 f.windowListeners.get('pageshow')({persisted:true});await f.idle();await ready(f);await prompt(f,'new resumed prompt');assert.equal(f.turnEvents().length,1);assert.equal(f.turnEvents()[0].event.prompt,'new resumed prompt');assert.ok(f.calls.filter(row=>row.type==='safari-policy').slice(1).every(row=>row.binding===TOKEN));}finally{f.close();}
});
test('Safari collector a late old event refusal cannot close a freshly renewed policy snapshot',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({sendHook:async message=>{if(message.type==='safari-event'&&message.event.kind!=='navigation'&&!entered){entered=true;await gate;return {ok:false};}}});
 try{await ready(f);await prompt(f);assert.equal(entered,true);await f.controller.refresh();release();await f.idle();assert.equal(f.controller.diagnostics().ready,true);assert.equal(f.controller.diagnostics().jobs,0);}finally{release();f.close();}
});
test('Safari collector a rendered turn without a stable identity remains unavailable instead of guessing history',async()=>{
 const f=fixture({store:true});try{await ready(f);f.gesture();const node=f.body.append(new Node('prompt','synthetic prompt'));f.controller.observe([{target:f.body,addedNodes:[node]}]);await f.advance(1500);assert.equal(f.turnEvents().length,0);assert.equal(f.controller.diagnostics().reason,'message_identity_unavailable');}finally{f.close();}
});
test('Safari collector rechecks a reused DOM message identity before admission and after digest waits',async()=>{
 for(const duringDigest of [false,true]){for(const mutation of ['id','role','parent']){
  let block=false,entered=false,release;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({store:true,digestHook:async()=>{if(block){entered=true;await gate;}}});
  try{await ready(f);f.gesture();await f.idle();block=duringDigest;if(mutation==='parent'){f.body.id=randomUUID();}
   const node=f.added('prompt','synthetic prompt',mutation==='parent'?null:randomUUID());if(duringDigest){await f.advance(350);assert.equal(entered,true);}
   if(mutation==='id'){node.id=randomUUID();}else if(mutation==='role'){node.kind='response';}else{f.body.id=randomUUID();}
   if(!duringDigest){await f.advance(350);}release();await f.idle();await f.controller.flush();await f.idle();assert.equal(f.turnEvents().length,0);
  }finally{release();f.close();}
 }}
});
test('Safari collector lease expiry with multiple pending turns cannot throw during pruning',async()=>{
 const f=fixture();try{await ready(f);await prompt(f,'first synthetic prompt');await prompt(f,'second synthetic prompt');assert.equal(f.controller.diagnostics().turns,2);
 await f.advance(90001);f.gesture();await f.controller.flush();assert.equal(f.controller.diagnostics().ready,false);assert.equal(f.controller.diagnostics().turns,0);}finally{f.close();}
});

test('Safari collector a full delivery queue resumes pending rendered observations after it drains',async()=>{
 let release,entered=false;const gate=new Promise(resolve=>{release=resolve;});const f=fixture({sendHook:async message=>{if(message.type==='safari-event'&&message.event.kind!=='navigation'&&!entered){entered=true;await gate;}}});
 try{await ready(f);for(let i=0;i<4;i++){f.editor.value='synthetic prompt '+i;f.gesture();f.added('prompt',f.editor.value);await f.advance(350);f.added('response','synthetic reply '+i);await f.advance(1300);}
 f.editor.value='last synthetic prompt';f.gesture();f.added('prompt',f.editor.value);await f.advance(350);assert.equal(f.controller.diagnostics().jobs,8);release();await f.idle();await f.advance(350);await f.idle();assert.equal(f.turnEvents().length,9);assert.equal(f.controller.diagnostics().jobs,0);}finally{release();f.close();}
});

test('Safari collector a composer labelled as an assistant cannot expose the next unsent draft',async()=>{
 const f=fixture({store:true});try{await ready(f);await prompt(f);f.editor.value='private unsent draft';f.editor.assistant=true;f.editor.id=randomUUID();
 f.controller.observe([{target:f.editor,addedNodes:[]}]);await f.advance(1300);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().filter(row=>row.event.kind==='response').length,0);assert.equal(JSON.stringify(f.turnEvents()).includes('private unsent'),false);}finally{f.close();}
});
test('Safari collector a response container becoming editable before admission cannot expose draft content',async()=>{
 const f=fixture({store:true});try{await ready(f);await prompt(f);const node=f.added('response','synthetic answer');const editable=node.append(new Node('editor','private unsent draft'));editable.append(new Node('text','private unsent draft'));
 await f.advance(1300);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().filter(row=>row.event.kind==='response').length,0);assert.equal(JSON.stringify(f.turnEvents()).includes('private unsent'),false);}finally{f.close();}
});
test('Safari collector empty plaintext-only and inherited editability cannot enter rendered observations',async()=>{
 for(const kind of ['prompt','response']){for(const mode of ['','true','plaintext-only','inherited']){
  const f=fixture({store:true});try{await ready(f);if(kind==='response'){await prompt(f);}else{f.gesture();}
  const node=f.added(kind,kind==='prompt'?'synthetic prompt':'private editable draft');
  if(mode==='inherited'){f.body.editable='';}else{node.editable=mode;}
  await f.advance(1300);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().filter(row=>row.event.kind===kind).length,0,kind+' '+mode);
  assert.equal(JSON.stringify(f.turnEvents()).includes('private editable draft'),false);
  }finally{f.close();}
 }}
});
test('Safari collector a prompt becoming editable while its digest waits cannot be admitted',async()=>{
 let hold=false,release;const gate=new Promise(resolve=>{release=resolve;}),f=fixture({store:true,digestHook:async()=>{if(hold){await gate;}}});
 try{await ready(f);f.gesture();await f.idle();const node=f.added('prompt','synthetic prompt');hold=true;await f.advance(350);node.editable='plaintext-only';release();await f.idle();await f.controller.flush();assert.equal(f.turnEvents().length,0);}finally{release();f.close();}
});
test('Safari collector duplicate pending message identities refuse both ambiguous observations',async()=>{
 for(const kind of ['prompt','response']){const f=fixture({store:true});try{await ready(f);
  if(kind==='response'){await prompt(f);}else{f.editor.value='synthetic first';f.gesture();f.editor.value='synthetic second';f.gesture();}
  const id=randomUUID(),first=f.body.append(new Node(kind,kind==='prompt'?'synthetic first':'synthetic answer one',id)),second=f.body.append(new Node(kind,kind==='prompt'?'synthetic second':'synthetic answer two',id));
  f.controller.observe([{target:f.body,addedNodes:[first,second]}]);await f.advance(1300);await f.controller.flush();await f.idle();
  assert.equal(f.turnEvents().filter(row=>row.event.kind===kind).length,0,kind);assert.equal(f.controller.diagnostics().reason,'message_identity_changed');
 }finally{f.close();}}
});
test('Safari collector an identity becoming historical during a digest wait cannot be admitted',async()=>{
 let hold=false,release;const gate=new Promise(resolve=>{release=resolve;}),f=fixture({digestHook:async()=>{if(hold){await gate;}}});
 try{await ready(f);f.gesture();await f.idle();f.added('prompt','synthetic prompt');hold=true;await f.advance(350);f.editor.value='synthetic next';f.gesture();release();await f.idle();await f.controller.flush();assert.equal(f.turnEvents().length,0);}finally{release();f.close();}
});
test('Safari collector changed prompt text during a digest wait must settle again before admission',async()=>{
 for(const notify of [true,false]){
  let hold=false,release;const gate=new Promise(resolve=>{release=resolve;}),f=fixture({store:true,digestHook:async()=>{if(hold){await gate;}}});
  try{await ready(f);f.gesture();await f.idle();const node=f.added('prompt','synthetic prompt');hold=true;await f.advance(350);node.children[0].nodeValue='unrelated replacement';
   if(notify){f.controller.observe([{target:node.children[0],addedNodes:[]}]);}release();await f.idle();await f.advance(1500);await f.controller.flush();
   assert.equal(f.turnEvents().length,0,'mutation notification '+notify);
  }finally{release();f.close();}
 }
});
test('Safari collector hidden messages and messages under hidden ancestors never expose retained content',async()=>{
 for(const kind of ['prompt','response']){for(const mode of ['hidden','display','visibility','contentVisibility','ancestor']){
  const f=fixture({store:true});try{await ready(f);if(kind==='response'){await prompt(f);}else{f.gesture();}
   const node=f.added(kind,kind==='prompt'?'synthetic prompt':'private hidden history');
   if(mode==='hidden'){node.hidden=true;}else if(mode==='ancestor'){const parent=f.body.append(new Node('container'));parent.display='none';parent.append(node);}else{node[mode]=mode==='display'?'none':'hidden';}
   await f.advance(1500);await f.controller.flush();await f.idle();assert.equal(f.turnEvents().filter(row=>row.event.kind===kind).length,0,kind+' '+mode);
   assert.equal(JSON.stringify(f.turnEvents()).includes('private hidden history'),false);
  }finally{f.close();}
 }}
});

test('Safari reports one metadata-only visit per authorized document and retries the same capture ID',async()=>{
 let attempts=0;
 const f=fixture({store:true,sendHook:message=>{
  if(message.event?.kind==='navigation'&&++attempts===1){return {ok:false};}
 }});
 try{
  await f.idle();await f.controller.refresh();await f.idle();await f.controller.refresh();await f.idle();
  const visits=f.calls.filter(message=>message.event?.kind==='navigation');
  assert.equal(visits.length,2);
  assert.equal(visits[0].capture_id,visits[1].capture_id);
  assert.notEqual(visits[0].capture_id,visits[0].binding);
  assert.deepEqual(visits[0].event,{kind:'navigation',url:'https://ai.example.test',characters:0,characters_known:true});
  assert.equal(f.reads,0);
 }finally{f.close();}
});
test('Safari does not report a visit when collection is disabled',async()=>{
 const f=fixture({enabled:false});
 try{await f.idle();await f.controller.refresh();await f.idle();assert.equal(f.calls.some(message=>message.type==='safari-event'),false);}
 finally{f.close();}
});


function transcriptMessage(parent,role,text,id=randomUUID()){
 const item=parent.append(new Node(role==='user'?'prompt':'response'));
 item.elementId=id;item.transcriptRole=role;
 item.append(new Node('heading','interface attribution'));
 const body=role==='user'?item.append(new Node('bubble')).append(new Node('message-copy',text)):item.append(new Node('markdown',text));
 item.append(new Node('actions','interface actions'));
 return {item,body};
}
test('ChatGPT Safari transcript pairs a fresh UUID prompt with its completed answer body',async()=>{
 for(const store of [false,true]){
  const f=fixture({store});try{
   f.adapter.id='chatgpt';const list=f.body.append(new Node('transcript'));await ready(f);
   transcriptMessage(list,'user','historical private message');f.gesture();
   const prompt=transcriptMessage(list,'user','synthetic prompt','018fcf2a-0287-7df1-a513-cb9a636b936b'),answer=transcriptMessage(list,'assistant','synthetic reply');
   f.controller.observe([{target:list,addedNodes:[prompt.item,answer.item]}]);
   await f.advance(1550);assert.deepEqual(f.turnEvents().map(m=>m.event.kind),['prompt']);
   answer.item.complete='';f.controller.observe([{target:answer.item,addedNodes:[]}]);await f.advance(1500);
   const events=f.turnEvents().map(m=>m.event);assert.deepEqual(events.map(e=>e.kind),['prompt','response']);
   assert.equal(events[0].correlation_id,events[1].correlation_id);
   assert.deepEqual(events.map(e=>e.characters),[16,15]);
   assert.equal(events[0].prompt,store?'synthetic prompt':undefined);assert.equal(events[1].response,store?'synthetic reply':undefined);
  }finally{f.close();}
 }
});
test('ChatGPT Safari refuses ambiguous transcript identities and prompt bodies',async()=>{
 for(const fault of ['duplicate-id','bad-id','wrong-owner','duplicate-body','hidden','missing-body']){
  const f=fixture({store:true});try{
   f.adapter.id='chatgpt';const list=f.body.append(new Node('transcript'));await ready(f);f.gesture();
   const {item,body}=transcriptMessage(list,'user','synthetic prompt');
   if(fault==='duplicate-id'){transcriptMessage(list,'user','other message',item.elementId);}
   if(fault==='bad-id'){item.elementId='ordinal-1';}
   if(fault==='wrong-owner'){list.kind='ordinary-list';}
   if(fault==='duplicate-body'){body.parentElement.append(new Node('message-copy','other content'));}
   if(fault==='hidden'){body.hidden=true;}
   if(fault==='missing-body'){body.kind='ordinary-text';}
   f.controller.observe([{target:list,addedNodes:[item]}]);await f.advance(1500);assert.deepEqual(f.turnEvents(),[],fault);
  }finally{f.close();}
 }
});

function claudeFixture(options){
 const f=fixture(options);
 f.adapter.id='claude';f.adapter.domain='claude.ai';f.location.href='https://claude.ai/chat/test-thread';
 f.policy.config.services[0].domains=['claude.ai'];
 function row(kind,text,id=randomUUID(),role=kind==='prompt'?'human':'assistant'){
  const article=f.body.append(new Node('claude-row'));article.rowId=id;article.rowRole=role;article.rowStreaming='false';
  const unit=article.append(new Node(kind,text));f.controller.observe([{target:f.body,addedNodes:[article]}]);
  return {article,unit};
 }
 return {f,row};
}
test('Safari Claude metadata accepts unique role-bound row UUIDs and emits no transcript text',async()=>{
 const {f,row}=claudeFixture();try{
  await ready(f);f.gesture();const user=row('prompt','synthetic prompt');await f.advance(400);
  const readsAfterPrompt=f.reads;
  const answer=row('response','synthetic reply');answer.article.rowStreaming='true';await f.advance(1300);
  assert.deepEqual(f.turnEvents().map(x=>x.event.kind),['prompt']);
  answer.article.rowStreaming=null;await f.advance(1300);assert.equal(f.turnEvents().length,1);
  answer.article.rowStreaming='false';f.controller.observe([{target:answer.article,addedNodes:[]}]);await f.advance(1400);await f.idle();
  const events=f.turnEvents().map(x=>x.event);
  assert.equal(f.reads,readsAfterPrompt,'a Claude metadata response must not be read');
  assert.deepEqual(events.map(x=>x.kind),['prompt','response']);
  assert.ok(events.every(e=>e.characters===0&&e.characters_known===false&&!('prompt' in e)&&!('response' in e)));
  assert.equal(events[0].correlation_id,events[1].correlation_id);
  for(const value of [user.article.rowId,answer.article.rowId,'synthetic prompt','synthetic reply']){
   assert.equal(JSON.stringify(events).includes(value),false);
  }
  row('response','synthetic reply',answer.article.rowId);await f.advance(1800);assert.equal(f.turnEvents().length,2);
 }finally{f.close();}
});
test('Safari Claude refuses ambiguous, invalid, historical, or role-mismatched metadata identities',async()=>{
 for(const fault of ['duplicate','two-units','malformed','role','history','content','filenames','policy-change','role-change']){
  const {f,row}=claudeFixture({store:fault==='content'});try{
   await ready(f);const id=randomUUID();
   if(fault==='filenames'){f.policy.config.collection.store_file_names=true;await f.controller.refresh();}
   if(fault==='history'){row('prompt','synthetic prompt',id);}
   f.gesture();
   const user=row('prompt','synthetic prompt',fault==='malformed'?'arbitrary':id,fault==='role'?'assistant':'human');
   if(fault==='duplicate'){row('prompt','synthetic prompt',id.toUpperCase());}
   if(fault==='two-units'){const extra=user.article.append(new Node('prompt','synthetic prompt'));f.controller.observe([{target:user.article,addedNodes:[extra]}]);}
   if(fault==='policy-change'){f.policy.config.collection.store_content=true;await f.controller.refresh();}
   if(fault==='role-change'){user.article.rowRole='assistant';f.controller.observe([{target:user.article,addedNodes:[]}]);}
   await f.advance(1800);await f.idle();
   assert.equal(f.turnEvents().length,0,fault);
   assert.ok(user.unit.isConnected);
  }finally{f.close();}
 }
});

test('Safari Claude discards a pending metadata exchange on a same-binding privacy change',async()=>{
 const {f,row}=claudeFixture();try{
  await ready(f);f.gesture();row('prompt','synthetic prompt');await f.advance(450);
  assert.deepEqual(f.turnEvents().map(x=>x.event.kind),['prompt']);
  f.policy.config.collection.store_content=true;await f.controller.refresh();
  f.added('response','must remain private');await f.advance(1500);await f.idle();
  assert.deepEqual(f.turnEvents().map(x=>x.event.kind),['prompt']);
 }finally{f.close();}
});

test('Safari collector accepts the limited v5 content projection',async()=>{
 const f=fixture({version:5});
 try{await ready(f);await prompt(f);assert.equal(f.turnEvents().length,1);}
 finally{f.close();}
});
