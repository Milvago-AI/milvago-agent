// Safari offers no blocking webRequest, so sends are held in the page's own world
// until the background has compared them with the text the person approved.
// This is cooperative: the page shares this world and can see these events. It
// catches accidental leaks, never a hostile page, a worker or an embedded frame.
(()=>{
 const win=globalThis.window,document=win?.document;
 if(!document||win.top!==win||win.__milvagoPageGuard){return;}
 Object.defineProperty(win,'__milvagoPageGuard',{value:true});
 const REQUEST='milvago-page-request',VERDICT='milvago-page-verdict',PING='milvago-page-ping',PONG='milvago-page-pong';
 const READS=new Set(['GET','HEAD','OPTIONS']),LIMIT=1024*1024,WAIT_MS=15000;
 const nativeFetch=win.fetch,NativeRequest=win.Request,xhr=win.XMLHttpRequest.prototype;
 const nativeOpen=xhr.open,nativeSend=xhr.send,nativeAbort=xhr.abort;
 const waiting=new Map();
 document.addEventListener(VERDICT,event=>{
  let reply;try{reply=JSON.parse(event.detail);}catch{return;}
  const done=waiting.get(reply?.id);if(done){waiting.delete(reply.id);done(reply.allow===true);}
 });
 document.addEventListener(PING,()=>document.dispatchEvent(new win.CustomEvent(PONG)));
 // No answer is a refusal: a silent extension must not become an open door.
 const inspecting=()=>!document.dispatchEvent(new win.CustomEvent('milvago-page-inspecting',{cancelable:true}));
 function ask(url,method,body){
  return new Promise(resolve=>{
   const id=win.crypto.randomUUID(),timer=win.setTimeout(()=>{waiting.delete(id);resolve(false);},WAIT_MS);
   waiting.set(id,allow=>{win.clearTimeout(timer);resolve(allow);});
   const message=body===undefined?{id,passive:true}:{id,url,method,body};
   document.dispatchEvent(new win.CustomEvent(REQUEST,{detail:JSON.stringify(message)}));
  });
 }
 function bytes(view){
  if(!view.length){return {kind:'none'};}
  if(view.length>LIMIT){return {kind:'unreadable'};}
  let out='';for(let at=0;at<view.length;at+=8192){out+=String.fromCharCode(...view.subarray(at,at+8192));}
  return {kind:'bytes',data:win.btoa(out)};
 }
 function fields(entries){
  const out={};let size=0;
  // Same view as a blocking webRequest: a file is known by its name, never its content.
  for(const [key,value] of entries){
   const text=typeof value==='string'?value:String(value?.name||'');size+=key.length+text.length;
   if(size>LIMIT||['__proto__','constructor','prototype'].includes(key)){return {kind:'unreadable'};}
   (out[key]||=[]).push(text);
  }
  return {kind:'form',fields:out};
 }
 function describe(body){
  if(body===undefined||body===null){return {kind:'none'};}
  if(body instanceof win.FormData||body instanceof win.URLSearchParams){return fields(body);}
  if(ArrayBuffer.isView(body)){return bytes(new Uint8Array(body.buffer,body.byteOffset,body.byteLength));}
  if(Object.prototype.toString.call(body)==='[object ArrayBuffer]'){return bytes(new Uint8Array(body));}
  if(body instanceof win.Blob||body instanceof win.ReadableStream||body instanceof win.Document){return {kind:'unreadable'};}
  const text=String(body);return text.length>LIMIT?{kind:'unreadable'}:{kind:'text',text};
 }
 async function send(request,described){
  if(!(await ask(request.url,request.method,await described))){throw new win.TypeError('Load failed');}
  return Reflect.apply(nativeFetch,win,[request]);
 }
 win.fetch=function fetch(input,init){
  const wrapped=input instanceof NativeRequest;
  const method=String(init?.method??(wrapped?input.method:'GET')).toUpperCase();
  if(READS.has(method)){return Reflect.apply(nativeFetch,this,arguments);}
  // The copy is taken before waiting, so what is sent is what was described.
  let request,described;
  try{
   if(!inspecting()){return send(new NativeRequest(input,init));}
   described=init?.body!==undefined&&init.body!==null?describe(init.body):null;
   request=new NativeRequest(input,init);
   described||=wrapped?request.clone().arrayBuffer().then(raw=>bytes(new Uint8Array(raw))):{kind:'none'};
  }catch(error){return Promise.reject(error);}
  return send(request,described);
 };
 const opened=new WeakMap();
 xhr.open=function open(method,url,async=true){
  const result=Reflect.apply(nativeOpen,this,arguments.length<3?[method,url]:arguments);
  opened.set(this,{method:String(method).toUpperCase(),url:new win.URL(String(url),document.baseURI).href,async:async!==false,sent:false});
  return result;
 };
 xhr.abort=function abort(){const state=opened.get(this);if(state){state.aborted=true;}return Reflect.apply(nativeAbort,this,[]);};
 xhr.send=function send(body){
  const state=opened.get(this);
  if(!state||READS.has(state.method)){return Reflect.apply(nativeSend,this,arguments);}
  // A synchronous send cannot wait for a verdict.
  if(!state.async){throw new win.DOMException('Load failed','NetworkError');}
  if(state.sent){throw new win.DOMException('The object is in an invalid state.','InvalidStateError');}
  state.sent=true;
  let copy=body;
  if(ArrayBuffer.isView(body)){copy=new Uint8Array(body.buffer,body.byteOffset,body.byteLength).slice();}
  else if(Object.prototype.toString.call(body)==='[object ArrayBuffer]'){copy=body.slice(0);}
  void ask(state.url,state.method,inspecting()?describe(copy):undefined).then(allow=>{
   if(opened.get(this)!==state||state.aborted){return;}
   if(allow){Reflect.apply(nativeSend,this,[copy]);return;}
   for(const type of ['error','loadend']){this.dispatchEvent(new win.ProgressEvent(type));}
  }).catch(()=>{});
 };
 if(win.navigator.sendBeacon){
  win.navigator.sendBeacon=function sendBeacon(url,data){
   const target=new win.URL(String(url),document.baseURI),same=target.origin===win.location.origin;
   const request=new NativeRequest(target.href,{method:'POST',body:data??undefined,keepalive:true,credentials:'include',mode:same?'same-origin':'no-cors'});
   void send(request,inspecting()?describe(data):undefined).catch(()=>{});return true;
  };
 }
})();
