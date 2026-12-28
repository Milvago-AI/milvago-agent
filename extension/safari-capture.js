// Observed DOM turns never confer request custody. Provider selectors and
// message identity semantics require browser qualification before activation.
(() => {
 const USER='[data-message-author-role="user"],[data-message-role="user"],[data-testid="user-message"]';
 const MAX_TEXT=32768,MAX_TURNS=8,MAX_NODES=16,MAX_JOBS=8,TURN_MS=30000,RESPONSE_MS=210000;
 const transcriptUUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
 const uuid=value=>typeof value==='string'&&value.length===36&&/^[0-9a-f]{8}-[0-9a-f]{4}-[1-578][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
 function start(document,location,send){
  const win=document.defaultView,A=()=>globalThis.MilvagoAdapters,encoder=new TextEncoder();
  if(!win||!A()?.resolve(location.href)){return null;}
  let active=null,binding,refreshing=null,disposed=false,suspended=false,observer,timer,policyTimer,sending=false,flushing=null,flushRequested=false,rpcActive=0,epoch={},reason=null;
  const turns=[],nodes=new Map(),jobs=[],finished=new Set();
  const mono=()=>win.performance.now(),wall=()=>Date.now();
  function context(){return A().context(location.href);}
  let place=context();
  const samePlace=(left,right)=>!!left&&!!right&&left.provider===right.provider&&left.conversation_id===right.conversation_id;
  function clearPending(){turns.length=0;nodes.clear();jobs.length=0;epoch={};}
  function stop(why){active=null;reason=why;clearPending();}
  function current(){
   if(!active||suspended){return null;}
   const elapsed=mono()-active.mono,wallElapsed=wall()-active.wall;
   if(!Number.isFinite(elapsed)||!Number.isFinite(wallElapsed)||elapsed<0||wallElapsed<0||Math.abs(elapsed-wallElapsed)>1000
    ||Math.max(elapsed,wallElapsed)>=active.duration||Date.parse(active.policy.expires_at)<=wall()){stop('policy_expired');return null;}
   return active;
  }
  function rpc(message){
   if(disposed||rpcActive>=2){return Promise.reject(new Error('Safari collector unavailable'));}
   rpcActive++;const started=wall(),began=mono();let timeout;
   const check=()=>{const w=wall()-started,m=mono()-began;if(disposed||w<0||m<0||Math.max(w,m)>=8000||Math.abs(w-m)>1000){throw new Error('Safari collector expired');}};
   const task=Promise.resolve().then(()=>{check();return send(message);}).then(reply=>{check();return reply;}).finally(()=>{rpcActive--;win.clearTimeout(timeout);});
   void task.catch(()=>{});
   return Promise.race([task,new Promise((_,reject)=>{timeout=win.setTimeout(()=>reject(new Error('Safari collector expired')),8000);})]).finally(()=>win.clearTimeout(timeout));
  }
  let visit=null;
  async function reportVisit(snapshot){
   if(!visit||visit.binding!==snapshot.token){
    visit={binding:snapshot.token,id:win.crypto.randomUUID(),sending:false,delivered:false};
   }
   const attempt=visit;
   if(attempt.sending||attempt.delivered||current()!==snapshot){return;}
   attempt.sending=true;
   try{
    const event={kind:'navigation',url:new URL(location.href).origin,characters:0,characters_known:true};
    const reply=await rpc({type:'safari-event',binding:snapshot.token,capture_id:attempt.id,event});
    attempt.delivered=reply?.ok===true&&uuid(reply.delivery_id);
   }finally{attempt.sending=false;}
  }
  async function refresh(){
   if(disposed||suspended){return null;}if(refreshing){return refreshing;}
   const own=epoch;
   const task=(async()=>{
    try{
     const reply=await rpc({type:'safari-policy',...(binding?{binding}:{})}),p=reply?.policy,now=wall(),began=mono(),duration=Date.parse(p?.expires_at)-now;
     if(disposed||epoch!==own){return null;}
     if(reply?.ok!==true||reply.request_custody!==false||reply.tool!=='safari'||!uuid(reply.binding)||![2,3,4,5].includes(p?.version)
      ||!Number.isSafeInteger(p.revision)||!Array.isArray(p.config?.services)||p.config.services.length>128||typeof p.config.collection?.enabled!=='boolean'
      ||!Number.isFinite(duration)||duration<=0||duration>90000){throw new Error('Invalid Safari policy');}
     // A controlled document records its own sends: observing them too would count them twice.
     if(globalThis.MilvagoSafariControl?.accept(reply)){dispose();return null;}
     const target=context();if(!target||!p.config.services.some(s=>s?.enabled===true&&Array.isArray(s.domains)&&s.domains.includes(target.provider))){throw new Error('Safari provider unavailable');}
     const previous=active?.policy.config.collection;
     if(binding&&(binding!==reply.binding||previous&&(previous.store_content!==p.config.collection.store_content
      ||previous.store_file_names!==p.config.collection.store_file_names))){clearPending();}
     binding=reply.binding;active={policy:p,token:binding,wall:now,mono:began,duration};reason=null;
     if(!p.config.collection.enabled){clearPending();}
     else{void reportVisit(active).catch(()=>{});}
     return active;
    }catch{globalThis.MilvagoSafariControl?.refuse();if(!disposed&&epoch===own){stop('policy_unavailable');}return null;}
   })();refreshing=task;void task.finally(()=>{if(refreshing===task){refreshing=null;}}).catch(()=>{});return task;
  }
  function navigation(){
   const next=context();if(samePlace(place,next)){return;}
   // Assignment of the first conversation ID belongs to the pending exchange.
   // Switching an already named conversation never transfers its observations.
   if(place&&next&&place.provider===next.provider&&!place.conversation_id&&next.conversation_id&&turns.length){
    for(const turn of turns){if(!turn.place.conversation_id){turn.place=next;}}
   }else{clearPending();finished.clear();}
   place=next;
  }
  function boundedText(node,answer=false){
   try{
    if(!node?.isConnected){return null;}
    if(typeof node.value==='string'){
     if(node.value.length>MAX_TEXT||encoder.encode(node.value).length>MAX_TEXT){return null;}
    }else{
     const walker=document.createTreeWalker(node,5);let child=node,visited=0,bytes=0;
     while(child){
      if(++visited>4096){return null;}
      if(child.nodeType===1&&child.matches?.('img,canvas,video,audio,iframe,object,embed,input[type="file"]')){return null;}
      if(child.nodeType===3){const text=child.nodeValue;if(typeof text!=='string'||text.length>MAX_TEXT){return null;}bytes+=encoder.encode(text).length;if(bytes>MAX_TEXT){return null;}}
      child=walker.nextNode();
     }
    }
    const text=answer?A().answer(node):A().read(node);
    return typeof text==='string'&&text.length<=MAX_TEXT&&encoder.encode(text).length<=MAX_TEXT?text:null;
   }catch{return null;}
  }
  async function digest(text){return Array.from(new Uint8Array(await win.crypto.subtle.digest('SHA-256',encoder.encode(A().layout(text)))),v=>v.toString(16).padStart(2,'0')).join('');}
  function visible(node){
   try{
    if(!node?.isConnected){return false;}
    let ancestor=node,depth=0;
    for(;ancestor&&depth<64;ancestor=ancestor.parentElement,depth++){
     if(ancestor.matches?.('[hidden],[inert],[aria-hidden="true"]')){return false;}
     const style=win.getComputedStyle?.(ancestor);
     if(style&&(style.display==='none'||['hidden','collapse'].includes(style.visibility)||style.contentVisibility==='hidden')){return false;}
    }
    return !ancestor;
   }catch{return false;}
  }
  function editorFor(event,adapter){
   if(event.type==='keydown'){return event.target.matches?.(adapter.editor)?event.target:null;}
   const control=event.target.closest?.(adapter.send);if(!control){return null;}
   let candidates=[...document.querySelectorAll(adapter.editor)];if(candidates.length>8){return null;}
   candidates=candidates.filter(visible);candidates=candidates.filter(node=>!candidates.some(parent=>parent!==node&&parent.contains(node)));
   const form=control.closest('form');if(form){candidates=candidates.filter(node=>form.contains(node));}
   return candidates.length===1?candidates[0]:null;
  }
  // ChatGPT's Safari transcript gives each role-bearing list item a UUID.
  // The headings and action buttons beside its message body are interface text.
  function transcriptItem(node,kind,adapter){
   const role=kind==='prompt'?'user':'assistant';
   return adapter.id==='chatgpt'&&node.matches?.('li[data-message-role="'+role+'"]')
    &&node.parentElement?.matches?.('ol[data-conversation-transcript]');
  }
  function messageKey(node,kind,adapter){
   if(transcriptItem(node,kind,adapter)){
    const id=node.getAttribute('id');
    if(typeof id!=='string'||id.length!==36||!transcriptUUID.test(id)||document.querySelectorAll('[id="'+id+'"]').length!==1){return null;}
    return kind+'|'+id.toLowerCase();
   }
   const stable=node.getAttribute?.('data-message-id')||node.closest?.('[data-message-id]')?.getAttribute('data-message-id');
   if(typeof stable==='string'&&stable.length>0&&stable.length<=200){return kind+'|'+stable;}
   // Claude's transcript row identifies the rendered turn independently of the
   // element containing its body. Use this representation only for metadata.
   const collection=active?.policy.config.collection;
   if(adapter.id!=='claude'||adapter.domain!=='claude.ai'||collection?.store_content!==false||collection.store_file_names!==false){return null;}
   const row=node.closest?.('article[role="article"][data-transcript-row="true"]');
   if(row?.getAttribute('data-perf-row')!==(kind==='prompt'?'human':'assistant')){return null;}
   const units=row.querySelectorAll(kind==='prompt'?USER:adapter.response);
   if(units.length!==1||units[0]!==node){return null;}
   const id=row.getAttribute('data-of');
   if(typeof id!=='string'||id.length!==36||!transcriptUUID.test(id)){return null;}
   if(document.querySelectorAll('article[data-of="'+id.toLowerCase()+'" i]').length!==1){return null;}
   return 'claude-metadata|'+kind+'|'+id.toLowerCase();
  }
  function messageText(entry){
   let node=entry.node;
   if(transcriptItem(node,entry.kind,entry.adapter)){
    const selector=entry.kind==='prompt'?'[data-user-message-bubble] [data-user-message-copy]':'[data-assistant-markdown-root]';
    const bodies=node.querySelectorAll(selector);
    if(bodies.length!==1||bodies[0].closest('li[data-message-role]')!==node||!rendered(bodies[0])){return null;}
    node=bodies[0];
   }
   return boundedText(node,entry.kind==='response');
  }
  function prune(){
   if(!current()){return;}
   for(let i=turns.length-1;i>=0;i--){if(!liveTurn(turns[i])||turns[i].answered){turns.splice(i,1);}}
   for(const [node,entry]of nodes){
    if(!node.isConnected||entry.kind==='response'&&(!liveTurn(entry.turn)||entry.turn.answered)
     ||entry.kind==='prompt'&&!entry.candidates.some(turn=>liveTurn(turn)&&!turn.observed)){nodes.delete(node);}
   }
  }
  function handle(event){
   if(disposed||event?.isTrusted!==true||event.isComposing||event.defaultPrevented||event.repeat||!['click','keydown'].includes(event.type)){return;}
   if(event.type==='keydown'&&(event.key!=='Enter'||event.shiftKey||event.ctrlKey||event.altKey||event.metaKey)){return;}
   navigation();prune();const snapshot=current(),adapter=A().resolve(location.href);if(!snapshot?.policy.config.collection.enabled||!adapter||!place){return;}
   try{
    const editor=editorFor(event,adapter);if(!editor||!visible(editor)){return;}
    const text=boundedText(editor);if(text===null||!text.trim()){reason='unsupported_prompt_unit';return;}
    const baseline=[...document.querySelectorAll(USER+','+adapter.response)];if(baseline.length>512||turns.length>=MAX_TURNS){reason='collector_capacity';return;}
    for(const node of baseline){
     const kind=node.matches(USER)?'prompt':'response',key=messageKey(node,kind,adapter);
     if(key){if(finished.size>=1024&&!finished.has(key)){reason='collector_capacity';return;}finished.add(key);}
    }
    const turn={id:win.crypto.randomUUID(),prompt:win.crypto.randomUUID(),response:win.crypto.randomUUID(),hash:digest(text),place:{...place},token:snapshot.token,
     began:mono(),wall:wall(),baseline:new WeakSet(baseline),observed:false,answered:false};
    // The draft is only a transient pairing input. Nothing is sent from this
    // gesture; a new rendered user turn must confirm it first.
    void turn.hash.catch(()=>{});turns.push(turn);
   }catch{reason='collector_unavailable';}
  }
  function liveTurn(turn){
   if(!turn){return false;}
   const m=mono()-turn.began,w=wall()-turn.wall;
   return turns.includes(turn)&&current()?.token===turn.token&&samePlace(turn.place,place)&&m>=0&&w>=0&&Math.abs(m-w)<=1000&&Math.max(m,w)<(turn.observed?RESPONSE_MS:TURN_MS);
  }
  function rootFor(node,selector){
   let root=node?.nodeType===1?node:node?.parentElement,result=null;
   for(let depth=0;root&&depth<32;depth++,root=root.parentElement){if(root.matches?.(selector)){result=root;}}
   return result;
  }
  function rendered(node){
   try{
    if(node?.nodeType!==1||!visible(node)){return false;}
    const walker=document.createTreeWalker(node,1);let child=node,visited=0;
    // A rendered message must not include the next unsent draft, even when
    // editability is inherited or changes while a digest is pending.
    while(child){
     if(++visited>4096||child.isContentEditable===true||child.matches?.('input,textarea,select')){return false;}
     child=walker.nextNode();
    }
    return true;
   }catch{return false;}
  }
  function entryCurrent(entry){
   try{return entry.node.isConnected&&messageKey(entry.node,entry.kind,entry.adapter)===entry.key&&entry.node.matches(entry.kind==='prompt'?USER:entry.adapter.response)&&rendered(entry.node);}catch{return false;}
  }
  function identityFault(){clearPending();reason='message_identity_changed';}
  function consider(node,kind,adapter){
   if(nodes.has(node)){const before=nodes.get(node);if(!entryCurrent(before)){identityFault();return;}before.changed=mono();before.version={};return;}
   if(!node?.isConnected||nodes.size>=MAX_NODES||!rendered(node)){return;}
   const key=messageKey(node,kind,adapter);
   if(!key){reason='message_identity_unavailable';return;}if(finished.has(key)){return;}
   if([...nodes.values()].some(entry=>entry.key===key)){identityFault();return;}
   if(kind==='prompt'){
    const candidates=turns.filter(turn=>liveTurn(turn)&&!turn.observed&&!turn.baseline.has(node));
    if(candidates.length){nodes.set(node,{node,kind,candidates,adapter,key,changed:mono(),began:mono(),version:{}});}
    return;
   }
   // Without a qualified DOM link, neither FIFO nor LIFO can identify which
   // of two outstanding prompts produced an answer. Refuse that association.
   const candidates=turns.filter(turn=>liveTurn(turn)&&!turn.answered);
   if(candidates.length!==1){if(candidates.length){reason='association_unavailable';}return;}
   const turn=candidates[0];if(turn.baseline.has(node)){return;}
   if(!turn.observed&&![...nodes.values()].some(entry=>entry.kind==='prompt'&&entry.candidates.includes(turn))){return;}
   nodes.set(node,{node,kind,turn,adapter,key,changed:mono(),began:mono(),version:{}});
  }
  function observe(records){
   if(disposed||!current()?.policy.config.collection.enabled||!turns.length){return;}navigation();prune();
   const adapter=A().resolve(location.href);if(!adapter){return;}let visited=0;
   if([...nodes.values()].some(entry=>!entryCurrent(entry))){identityFault();return;}
   try{
    if(records.length>32){clearPending();reason='collector_capacity';return;}
    const users=new Set(),answers=new Set();
    function keep(set,node){if(!node){return;}if(set.size>=MAX_NODES&&!set.has(node)){throw new Error('DOM role bound');}set.add(node);}
    const inspect=node=>{if(++visited>4096){throw new Error('DOM observation bound');}keep(users,rootFor(node,USER));keep(answers,rootFor(node,adapter.response));};
    for(const record of records){
     inspect(record.target);
     for(const root of record.addedNodes||[]){inspect(root);const walker=document.createTreeWalker(root,1);let child;while((child=walker.nextNode())){inspect(child);}}
    }
    // Mutation batches may contain both sides of an immediate exchange.
    for(const node of users){consider(node,'prompt',adapter);}for(const node of answers){consider(node,'response',adapter);}
    schedule();
   }catch{clearPending();reason='collector_capacity';}
  }
  function schedule(){if(!timer&&!disposed){timer=win.setTimeout(()=>{timer=null;void flush().catch(()=>{});},300);}}
  async function enqueue(entry,text,known,snapshot){
   if(jobs.length>=MAX_JOBS){reason='collector_capacity';return false;}
   const metadataOnly=entry.key.startsWith('claude-metadata|');
   if(metadataOnly){
    if(snapshot.policy.config.collection.store_content!==false||snapshot.policy.config.collection.store_file_names!==false){return false;}
    known=false;
   }
   const event={kind:entry.kind,url:metadataOnly?(context()?.url||new URL(location.href).origin):location.href,
    characters:known?[...text].length:0,characters_known:known,correlation_id:entry.turn.id};
   if(known&&snapshot.policy.config.collection.store_content===true){event[entry.kind]=text;}
   jobs.push({token:snapshot.token,capture:entry.kind==='prompt'?entry.turn.prompt:entry.turn.response,event});
   void drain();return true;
  }
  function flush(){
   flushRequested=true;if(flushing){return flushing;}
   const task=(async()=>{while(flushRequested&&!disposed){flushRequested=false;await processNodes();}})();
   flushing=task;void task.finally(()=>{flushing=null;if(flushRequested&&!disposed){void flush().catch(()=>{});}}).catch(()=>{});return task;
  }
  async function processNodes(){
   if(disposed){return;}navigation();prune();if(!nodes.size){return;}
   const own=epoch,snapshot=await refresh();if(!snapshot||epoch!==own||!snapshot.policy.config.collection.enabled){return;}
   const entries=[...nodes].sort((left,right)=>(left[1].kind==='prompt'?0:1)-(right[1].kind==='prompt'?0:1));
   for(const [node,entry]of entries){
    if(disposed||epoch!==own||current()?.token!==snapshot.token){return;}
    if(nodes.get(node)!==entry||!node.isConnected){nodes.delete(node);continue;}
    if(!entryCurrent(entry)){identityFault();return;}
    if(finished.has(entry.key)){nodes.delete(node);continue;}
    if(entry.kind==='response'&&(!liveTurn(entry.turn)||entry.turn.answered)){nodes.delete(node);continue;}
    if(entry.kind==='response'&&!entry.turn.observed){schedule();continue;}
    const metadataAnswer=entry.kind==='response'&&entry.key.startsWith('claude-metadata|');
    const quiet=mono()-entry.changed,busy=entry.kind==='response'&&(A().responseBusy(entry.adapter,node,document)
     ||metadataAnswer&&node.closest('article[role="article"][data-transcript-row="true"]').getAttribute('data-perf-row-streaming')!=='false'
     ||transcriptItem(node,entry.kind,entry.adapter)&&!['','true'].includes(node.getAttribute('data-message-complete')));
    if((quiet<(entry.kind==='prompt'?300:1000)||busy)&&mono()-entry.began<RESPONSE_MS){schedule();continue;}
    const version=entry.version,text=metadataAnswer?null:messageText(entry);
    if(entry.kind==='prompt'){
     if(text===null){nodes.delete(node);reason='unsupported_prompt_unit';continue;}
     const hash=await digest(text),candidates=entry.candidates.filter(turn=>liveTurn(turn)&&!turn.observed),hashes=await Promise.all(candidates.map(turn=>turn.hash));
     if(disposed||epoch!==own||current()?.token!==snapshot.token){return;}
     if(!entryCurrent(entry)){identityFault();return;}
     // Native mutation delivery and SHA complete independently. Recheck both
     // the observation generation and its bounded value before admission.
     if(entry.version!==version||messageText(entry)!==text){entry.changed=mono();entry.version={};schedule();continue;}
     const matches=candidates.filter((turn,index)=>hashes[index]===hash&&liveTurn(turn)&&!turn.observed);
     if(matches.length!==1){nodes.delete(node);if(matches.length){reason='association_unavailable';}continue;}entry.turn=matches[0];
    }
    if(finished.size>=1024&&!finished.has(entry.key)){stop('collector_capacity');return;}
    if(!entryCurrent(entry)){identityFault();return;}
    if(finished.has(entry.key)){nodes.delete(node);continue;}
    if(await enqueue(entry,text,text!==null&&!busy,snapshot)){
     if(disposed||epoch!==own||current()?.token!==snapshot.token||nodes.get(node)!==entry){return;}
     if(entry.kind==='prompt'){entry.turn.observed=true;}else{entry.turn.answered=true;}
     nodes.delete(node);finished.add(entry.key);
    }
   }
   prune();
  }
  async function drain(){
   if(sending||disposed){return;}sending=true;
   try{
    while(jobs.length&&!disposed){
     const job=jobs[0],own=epoch,snapshot=current();if(!snapshot||snapshot.token!==job.token||!snapshot.policy.config.collection.enabled){jobs.shift();continue;}
     try{
      const reply=await rpc({type:'safari-event',binding:job.token,capture_id:job.capture,event:job.event});
      if(reply?.ok!==true||!uuid(reply.delivery_id)){throw new Error('Safari delivery refused');}
      if(jobs[0]===job){jobs.shift();}
     }catch{if(jobs[0]===job){jobs.shift();}if(epoch===own&&active===snapshot){stop('delivery_unavailable');return;}}
    }
   }finally{sending=false;if(!disposed&&nodes.size&&current()){schedule();}}
  }
  const watch={subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['aria-busy','data-is-streaming','data-message-streaming','data-message-author-role','data-message-role','data-testid','data-message-id','id','data-message-complete','data-user-message-copy','data-user-message-bubble','data-assistant-markdown-root','data-of','data-perf-row','data-perf-row-streaming','data-transcript-row','role','contenteditable']};
  function hide(){suspended=true;stop('document_suspended');observer?.disconnect();win.clearTimeout(timer);timer=null;}
  function show(){
   if(disposed){return;}suspended=false;observer?.observe(document,watch);const own=epoch;
   const resume=()=>{if(!disposed&&!suspended&&epoch===own){void refresh();}};
   if(refreshing){void refreshing.finally(resume).catch(()=>{});}else{resume();}
  }
  function dispose(){disposed=true;clearPending();observer?.disconnect();win.clearTimeout(timer);win.clearInterval(policyTimer);for(const type of ['click','keydown']){document.removeEventListener(type,handle,true);}win.removeEventListener('pagehide',hide);win.removeEventListener('pageshow',show);}
  for(const type of ['click','keydown']){document.addEventListener(type,handle,{capture:true,passive:true});}
  observer=new win.MutationObserver(observe);observer.observe(document,watch);
  win.addEventListener('pagehide',hide);win.addEventListener('pageshow',show);
  policyTimer=win.setInterval(()=>{navigation();prune();void refresh();},30000);void refresh();
  return Object.freeze({handle,observe,flush,refresh,navigation,dispose,diagnostics:()=>({ready:!!current(),reason,turns:turns.length,nodes:nodes.size,jobs:jobs.length,rpc_active:rpcActive})});
 }
 globalThis.MilvagoSafariCapture={start};
 const api=globalThis.browser||globalThis.chrome;
 if(api?.runtime&&globalThis.document&&globalThis.window?.top===globalThis.window){
  if(globalThis.__milvagoSafariCapture){void globalThis.__milvagoSafariCapture.refresh();}
  else{globalThis.__milvagoSafariCapture=start(document,location,message=>api.runtime.sendMessage(message));}
 }
})();
