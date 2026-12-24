// A masked value shown again in an answer: whose it is, how long it lives, what the page can learn.
import test from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
globalThis.crypto??=webcrypto;
globalThis.browser={runtime:{id:'synthetic-extension',onMessage:{addListener(){},removeListener(){}}},storage:{local:{get:async()=>({}),set:async()=>{}}}};
await import('./adapters.js');await import('./restored-view.js');await import('./capture.js');
const {restoredValues,restoredHours}=await import('./restored-values.js');
const {exactTextDigest}=await import('./model-access.js');
const A='FR76 3000 6000 0112 3456 7890 189',B='DE89 3704 0044 0532 0130 00';
const ID='6aa99383-dd04-83ea-88fb-50a164a3820d',OTHER='7bb99383-dd04-83ea-88fb-50a164a3820d';
const CHAT='00000000-0000-4000-8000-000000000001',CHAT2='00000000-0000-4000-8000-000000000002';
const policy=hours=>({config:{collection:{enabled:true,...(hours===undefined?{}:{restored_value_hours:hours})}}});
const sender=(tab=1)=>({tab:{id:tab},frameId:0,url:'https://chatgpt.com/'});
const at=(id,chat=CHAT,extra={})=>({url:'https://chatgpt.com/'+(id?'c/'+id:''),chat,fresh:!id,seen:[],...extra});
function memory(initial={}){const data={...initial};return {data,api:{storage:{session:{async get(key){return {[key]:data[key]};},async set(value){Object.assign(data,structuredClone(value));},async remove(key){delete data[key];}}}}};}
const reply=(...masked)=>({ok:true,action:'observe',masked:masked.map(([token,value])=>({token,value}))});
async function exchange(store,text,masked,place,{tab=1,type='inspect',hours}={}){
 const message={type,text,restoration:place},p=policy(hours);
 const asked=await store.request(message,sender(tab),p),answer=reply(...masked);
 await store.absorb(answer,message,sender(tab),p);
 assert.equal(answer.masked,undefined,'the page script never receives the values with the inspection');
 return asked;
}
const show=(store,place,tab=1,hours)=>store.values({type:'restored',restoration:place},sender(tab),policy(hours));
const send=(store,text,place,tab=1)=>store.commit({type:'submit',text,restoration:place},sender(tab),policy());

test('two values in two messages keep their own marker, before and after the conversation is named',async()=>{
 const store=restoredValues(memory().api);
 assert.deepEqual(await exchange(store,A,[['[IBAN]',A]],at()),{known:[],from:0});
 assert.deepEqual(await show(store,at()),[],'nothing is shown before the send');
 await send(store,'Pay [IBAN]',at());
 assert.deepEqual(await show(store,at(ID)),[{token:'[IBAN]',value:A}]);
 const asked=await exchange(store,B,[['[IBAN2]',B]],at(ID));
 assert.deepEqual(asked,{known:[['[IBAN]',exactTextDigest(A)]],from:0});
 assert.ok(!JSON.stringify(asked).includes('3000'),'the agent is told a digest, not the earlier value');
 await send(store,'Then [IBAN2]',at(ID));
 assert.deepEqual(await show(store,at(ID)),[{token:'[IBAN]',value:A},{token:'[IBAN2]',value:B}]);
});
test('another conversation, tab, provider or malformed place receives nothing',async()=>{
 const store=restoredValues(memory().api);
 await exchange(store,A,[['[IBAN]',A]],at());await send(store,'[IBAN]',at());
 assert.deepEqual(await show(store,at(),2),[]);assert.deepEqual(await show(store,at(undefined,CHAT2)),[]);assert.deepEqual(await show(store,at(OTHER,CHAT2)),[]);
 for(const place of [null,'image.png',{url:'https://claude.ai/',chat:CHAT},{url:'javascript:1',chat:CHAT},{url:'https://chatgpt.com/',chat:'x'},{url:{},chat:CHAT}]){assert.deepEqual(await show(store,place),[]);}
 assert.deepEqual(await store.values({type:'restored',restoration:at()},{tab:{id:1},url:'https://evil.example/'},policy()),[]);
 assert.equal((await show(store,at())).length,1);
});
test('a marker typed by hand or already in an answer is never given to a value',async()=>{
 const store=restoredValues(memory().api);
 await send(store,'Write a letter with [IBAN]',at());
 const asked=await exchange(store,A,[['[IBAN3]',A]],at(ID,CHAT,{seen:['[IBAN2]','not a marker',7]}));
 assert.deepEqual(asked.known,[['[IBAN]',''],['[IBAN2]','']]);
 await send(store,'[IBAN3]',at(ID));
 assert.deepEqual(await show(store,at(ID)),[{token:'[IBAN3]',value:A}]);
});
test('a conversation whose earlier markers are forgotten starts far from them',async()=>{
 const asked=await exchange(restoredValues(memory().api),A,[],at(ID));
 assert.ok(asked.from>=20000&&asked.from<100000);
});
test('a paste kept out of the draft follows its send; a marker removed from the draft does not',async()=>{
 const store=restoredValues(memory().api);
 await exchange(store,A,[['[IBAN]',A]],at(),{type:'paste'});await exchange(store,'x [IBAN2]',[['[IBAN2]',B]],at());
 await exchange(store,'x',[],at());await send(store,'x',at());
 assert.deepEqual(await show(store,at()),[{token:'[IBAN]',value:A}]);
});
test('two tabs of one conversation do not take each other’s markers',async()=>{
 const store=restoredValues(memory().api);await send(store,'hello',at());await show(store,at(ID));
 await exchange(store,A,[['[IBAN]',A]],at(ID));
 const asked=await exchange(store,B,[['[IBAN2]',B]],at(ID,CHAT2),{tab:2});assert.equal(asked.known[0][0],'[IBAN]');
 await send(store,'[IBAN2]',at(ID,CHAT2),2);
 assert.deepEqual(await show(store,at(ID)),[{token:'[IBAN2]',value:B}],'the other tab’s draft is not sent yet');
});
test('the policy decides how long: hours, a shorter duration at once, zero, and an older server',async t=>{
 assert.equal(restoredHours(policy()),24);assert.equal(restoredHours(policy(0)),0);for(const bad of [-1,25,1.5,'8',null]){assert.equal(restoredHours(policy(bad)),0);}
 t.mock.timers.enable({apis:['Date'],now:1_800_000_000_000});
 const kept=memory(),store=restoredValues(kept.api);
 await exchange(store,A,[['[IBAN]',A]],at());await send(store,'[IBAN]',at());
 t.mock.timers.tick(2*3600000);
 assert.equal((await show(store,at(),1,4)).length,1);assert.equal((await show(store,at(),1,1)).length,0);
 await new Promise(r=>setImmediate(r));assert.ok(!JSON.stringify(kept.data).includes('3000'),'an expired value leaves the browser’s memory');
 assert.deepEqual((await exchange(store,B,[],at())).known,[['[IBAN]','']],'its marker stays taken');
 assert.equal(await store.request({type:'inspect',text:B,restoration:at()},sender(),policy(0)),undefined);
 await new Promise(r=>setImmediate(r));assert.equal(kept.data.restored,undefined);
});
test('a worker restart keeps the values, a tampered store does not get in',async()=>{
 const kept=memory();const first=restoredValues(kept.api);await exchange(first,A,[['[IBAN]',A]],at());await send(first,'[IBAN]',at());await new Promise(r=>setImmediate(r));
 assert.equal((await show(restoredValues(kept.api),at())).length,1);
 kept.data.restored[0][1].rows[0].value=B;assert.deepEqual(await show(restoredValues(kept.api),at()),[]);
 for(const bad of [7,'x',[[1,2]],[['k',null]],[['k',{at:1,rows:'x'}]]].map(restored=>({restored}))){
  try{assert.deepEqual(await show(restoredValues(memory(bad).api),at()),[]);}catch(error){assert.fail(JSON.stringify(bad)+' '+error);}
 }
});
test('five hundred markers and huge values stay bounded',async()=>{
 const kept=memory(),store=restoredValues(kept.api);
 await exchange(store,'x',Array.from({length:500},(_,i)=>[`[N${i+1}]`,'v'+i]),at(),{type:'paste'});await send(store,'x',at());
 assert.ok((await show(store,at())).length<=128);assert.ok((await store.request({type:'paste',text:'z',restoration:at()},sender(),policy())).from>=20000);
 await exchange(store,'y',[['[BIG]','z'.repeat(5000)]],at(),{type:'paste'});await send(store,'y',at());
 assert.ok(!(await show(store,at())).some(row=>row.token==='[BIG]'));
 for(let i=0;i<90;i++){const chat=`00000000-0000-4000-8000-${String(i).padStart(12,'0')}`;await exchange(store,'x',Array.from({length:256},(_,n)=>[`[N${n}]`,'é'.repeat(200)+n]),at(undefined,chat),{type:'paste'});}
 await new Promise(r=>setImmediate(r));assert.ok(JSON.stringify(kept.data).length<=1.1*1024*1024);
});

// The display. `attachShadow` is closed: the tests keep the root the module gets.
function page(html){
 const dom=new JSDOM('<main>'+html+'</main>',{url:'https://chatgpt.com/',pretendToBeVisual:true}),{window}=dom,roots=new Map(),native=window.Element.prototype.attachShadow;
 window.Element.prototype.attachShadow=function(options){assert.equal(options.mode,'closed');const root=native.call(this,options);roots.set(this,root);return root;};
 let busy=false;const view=globalThis.MilvagoRestoredView.create({document:window.document,response:'.answer',busy:()=>busy,t:value=>value,theme:()=>null});
 return {window,document:window.document,roots,view,busy(value){busy=value;},shown:()=>[...window.document.querySelectorAll('*')].filter(node=>roots.has(node)).map(node=>roots.get(node).querySelector('.value').dataset.value),close(){view.dispose();window.close();}};
}
const settle=(ms=250)=>new Promise(resolve=>setTimeout(resolve,ms));
test('known markers of a finished answer are shown, in text, tables and code; nothing else is',async()=>{
 const p=page('<p id="mine">[IBAN]</p><div class="answer"><p>Pay [IBAN] and [IBAN2], not [IBAN9].</p><table><tr><td>[IBAN]</td></tr></table><code>x=[IBAN]</code><textarea>[IBAN]</textarea><div contenteditable="true">[IBAN]</div></div>');
 try{
  p.view.set([{token:'[IBAN]',value:A},{token:'[IBAN2]',value:'<img src=x onerror=alert(1)>'}]);
  assert.deepEqual(p.shown(),[A,'<img src=x onerror=alert(1)>',A,A]);
  assert.equal(p.document.querySelector('img'),null);assert.equal(p.document.querySelector('.answer p').textContent,'Pay [IBAN] and [IBAN2], not [IBAN9].');
  assert.ok(!p.document.documentElement.outerHTML.includes('3000'),'the page finds no value in its document');
  assert.ok([...p.roots.values()].every(root=>!root.textContent.includes('3000')),'and none as text, which window.find() would reach');
  assert.equal(p.document.getElementById('mine').childNodes.length,1);
  p.view.set([]);assert.deepEqual(p.shown(),[]);assert.equal(p.document.querySelector('.answer p').childNodes.length,1);
 }finally{p.close();}
});
test('an answer being written waits; one the page rewrites is never doubled',async()=>{
 const p=page('<div class="answer"><p>Use [IBAN] now</p></div>');
 try{
  p.busy(true);p.view.set([{token:'[IBAN]',value:A}]);assert.deepEqual(p.shown(),[]);
  p.busy(false);await settle(1100);assert.deepEqual(p.shown(),[A]);
  const paragraph=p.document.querySelector('p'),own=paragraph.firstChild;
  own.data='Rewritten [IBAN] twice [IBAN]';await settle();
  assert.equal(paragraph.textContent,'Rewritten [IBAN] twice [IBAN]');assert.equal(p.shown().length,2);
  own.remove();await settle();assert.equal(paragraph.textContent,'');
  p.document.querySelector('.answer').innerHTML='<p>[IBAN]</p>';await settle();assert.deepEqual(p.shown(),[A]);
 }finally{p.close();}
});
test('hover and keyboard explain, only a real click copies',async()=>{
 const p=page('<div class="answer">[IBAN]</div>'),copied=[];
 try{
  Object.defineProperty(p.window.navigator,'clipboard',{value:{writeText:async value=>{copied.push(value);}}});
  p.view.set([{token:'[IBAN]',value:A}]);const [host,root]=[...p.roots][0],value=root.querySelector('.value');
  value.dispatchEvent(new p.window.FocusEvent('focusin',{bubbles:true}));
  const tip=root.querySelector('.tip');assert.equal(tip.hidden,false);assert.match(tip.textContent,/sécurisée par Milvago.*reçu \[IBAN\]/s);
  tip.querySelector('button').click();await settle(20);assert.deepEqual(copied,[]);
  value.dispatchEvent(new p.window.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));assert.equal(tip.hidden,true);
  assert.equal(host.shadowRoot,null);
 }finally{p.close();}
});
test('the capture shows the value and still records the marker, once',async()=>{
 const dom=new JSDOM('<form><textarea id="mobile-composer-prompt"></textarea><button type="submit">Send</button></form><ul id="thread"></ul>',{url:'https://chatgpt.com/',pretendToBeVisual:true}),doc=dom.window.document;
 Object.defineProperty(dom.window.crypto,'subtle',{value:webcrypto.subtle});dom.window.crypto.randomUUID??=()=>webcrypto.randomUUID();
 doc.querySelector('form').addEventListener('submit',e=>e.preventDefault());
 const events=[],asked=[],current={config:{collection:{enabled:true,store_content:true},services:[{enabled:true,domains:['chatgpt.com']}]}};let sent=false;
 const controller=globalThis.MilvagoCapture.start(doc,dom.window.location,async msg=>{
  asked.push(msg);
  if(msg.type==='policy'){return {ok:true,policy:current};}if(msg.type==='inspect'){return {ok:true,action:'observe',text:msg.text};}
  if(msg.type==='submit'){sent=true;return {ok:true,action:'observe',text:msg.text,durable:true,recording_required:true,authority:'a'.repeat(64),delivery_id:CHAT};}
  if(msg.type==='restored'){return {ok:true,values:sent?[{token:'[IBAN]',value:A}]:[]};}
  if(msg.type==='event'){events.push(msg.event);return {ok:true};}return {ok:true};
 });
 try{
  await new Promise(r=>setImmediate(r));
  const editor=doc.querySelector('textarea');await globalThis.MilvagoAdapters.write(editor,'Pay [IBAN]');
  await controller.handle({type:'click',target:doc.querySelector('button'),isTrusted:true,preventDefault(){},stopImmediatePropagation(){}});
  doc.getElementById('thread').innerHTML='<li data-message-role="assistant"><div data-message-author-role="assistant">Paid to [IBAN] today</div></li>';
  await settle(3000);
  const answers=events.filter(e=>e.kind==='response');assert.equal(answers.length,1);assert.equal(answers[0].response,'Paid to [IBAN] today');
  assert.ok(doc.querySelector('#thread span'),'the marker is replaced on screen');assert.ok(!JSON.stringify(events).includes('3000')&&!doc.documentElement.outerHTML.includes('3000'));
  const places=asked.filter(m=>['inspect','submit'].includes(m.type)&&!m.observation).map(m=>m.restoration.chat);assert.equal(new Set(places).size,1);
  assert.ok(asked.filter(m=>m.observation).every(m=>m.restoration===undefined));
 }finally{controller.dispose();dom.window.close();}
});
test('every value text exists in the four languages and every package carries the modules',async()=>{
 const source=await readFile(new URL('./capture.js',import.meta.url),'utf8');
 for(const text of ['Information secured by Milvago.','Información protegida por Milvago.','Informação protegida pela Milvago.','Copy the value','Copiar el valor','Copiar o valor']){assert.ok(source.includes(text),text);}
 // The list may live beside the build script.
 const build=await readFile(new URL('./build-editions.js',import.meta.url),'utf8')+await readFile(new URL('./runtime-files.js',import.meta.url),'utf8').catch(()=>''),safari=await readFile(new URL('./safari-package.js',import.meta.url),'utf8');
 for(const name of ['restored-values.js','restored-view.js']){assert.ok(build.includes(name)&&safari.includes(name),name);}
});
