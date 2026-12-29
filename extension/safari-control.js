// Runs the shared capture flow in Safari and carries the page guard's questions to
// the background. Loaded before safari-capture.js, which hands over the first policy.
(()=>{
 const REQUEST='milvago-page-request',VERDICT='milvago-page-verdict',PING='milvago-page-ping',PONG='milvago-page-pong';
 const RELOAD='Extension mise à jour : rechargez la page pour envoyer.',HELD=64;
 // Only questions are asked twice: a submission or a confirmation has effects.
 const REPEATABLE=new Set(['inspect','paste','request','restored']),SENDS=new Set(['inspect','submit','paste']);
 function create(document,location,send){
  const win=document.defaultView;let phase='waiting',binding,running=null;const held=[];
  function answer(id,allow){document.dispatchEvent(new win.CustomEvent(VERDICT,{detail:JSON.stringify({id,allow})}));}
  function guarded(){
   let seen=false;const pong=()=>{seen=true;};
   document.addEventListener(PONG,pong);document.dispatchEvent(new win.CustomEvent(PING));document.removeEventListener(PONG,pong);
   return seen;
  }
  async function policy(){
   const reply=await send({type:'safari-policy',...(binding?{binding}:{})});
   if(reply?.ok!==true||reply.page_control!==true||typeof reply.binding!=='string'){return {ok:false};}
   binding=reply.binding;return {ok:true,policy:reply.policy,tool:'safari'};
  }
  async function call(message){
   if(message.type==='policy'){return policy();}
   // Without the page guard an approval would protect nothing.
   if(SENDS.has(message.type)&&message.observation!==true&&!guarded()){return {ok:false,reason:RELOAD};}
   const once=()=>send({type:'safari-control',binding,message});
   let reply=await once();
   // A new policy retires the document's binding: take the current one and ask again.
   if(reply?.ok!==true&&reply?.reason==='safari_browser_unavailable'&&REPEATABLE.has(message.type)&&(await policy()).ok){reply=await once();}
   if(typeof reply?.reason==='string'&&reply.reason.startsWith('safari_')){return {ok:false};}
   return reply||{ok:false};
  }
  async function decide(request){
   let reply=null;try{reply=await call({type:'request',url:request.url,method:request.method,body:request.body});}catch{/* refused below */}
   answer(request.id,reply?.ok===true&&reply.allow===true);
  }
  // Observation never forwards the draft. Recheck even in an old tab and
  // discard late replies after a transition to a different document policy.
  async function passive(id){
   const token=binding;
   let reply;
   try{reply=await send({type:'safari-passive',binding:token});}catch{/* refused below */}
   answer(id,phase==='open'&&binding===token&&reply?.ok===true&&reply.allow===true);
  }
  document.addEventListener('milvago-page-inspecting',event=>{if(phase==='control'){event.preventDefault();}});
  function settle(request){
   if(phase==='open'){void passive(request.id);}
   else if(phase==='control'&&request.passive===true){answer(request.id,false);}
   else if(phase==='control'){void decide(request);}
   else if(['waiting','starting'].includes(phase)&&held.length<HELD){held.push(request);}
   else{answer(request.id,false);}
  }
  function release(){for(const request of held.splice(0)){settle(request);}}
  document.addEventListener(REQUEST,event=>{
   let request;try{request=JSON.parse(event.detail);}catch{return;}
   if(typeof request?.id==='string'){settle(request);}
  });
  // True when this document is controlled here: the observing collector then stands down.
  function accept(reply){
   if(phase==='control'||phase==='starting'){return true;}
   if(reply.page_control!==true){binding=reply.binding;phase='open';release();return false;}
   phase='starting';binding=reply.binding;
   void (async()=>{
    try{const answered=await send({type:'safari-catalog',binding});globalThis.MilvagoAdapters.applyCatalog(answered?.catalog);}catch{/* bundled selectors */}
    running=globalThis.MilvagoCapture.start(document,location,call);
    phase=running?'control':'closed';
    release();
   })().catch(()=>{phase='closed';release();});
   return true;
  }
  function refuse(){if(phase==='open'){phase='waiting';binding=undefined;}for(const request of held.splice(0)){answer(request.id,false);}}
  return Object.freeze({accept,refuse,call,phase:()=>phase});
 }
 globalThis.MilvagoSafariControlFactory=create;
 const api=globalThis.browser||globalThis.chrome;
 if(api?.runtime&&globalThis.document&&globalThis.window?.top===globalThis.window){
  globalThis.MilvagoSafariControl||=create(document,location,message=>api.runtime.sendMessage(message));
 }
})();
