const LIMIT_MS=8000,FRAME_LIMIT=128*1024,MAX_ACTIVE=8;
const AUTHORITY=/^[0-9a-f]{64}$/,UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-578][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const validAuthority=value=>typeof value==='string'&&value.length===64&&AUTHORITY.test(value);
const validUUID=value=>typeof value==='string'&&value.length===36&&UUID.test(value);
let active=0;
const refused=()=>new Error('Safari native operation refused');
function frame(value,reply=false){
 // Replies are already byte-bounded by the authenticated native transport. A
 // large service catalogue may exceed the smaller untrusted request graph.
 const nodeLimit=reply?FRAME_LIMIT/2:4096,arrayLimit=reply?FRAME_LIMIT/2:2048;
 const stack=new Set();let nodes=0,units=0;
 function walk(item,depth){
  if(++nodes>nodeLimit||depth>32){throw refused();}
  if(item===null||typeof item==='boolean'){return;}
  if(typeof item==='number'){if(!Number.isFinite(item)){throw refused();}return;}
  if(typeof item==='string'){units+=item.length;if(units>FRAME_LIMIT){throw refused();}return;}
  if(typeof item!=='object'||stack.has(item)){throw refused();}
  const array=Array.isArray(item),prototype=Object.getPrototypeOf(item);
  if(array?prototype!==Array.prototype:prototype!==Object.prototype&&prototype!==null){throw refused();}
  const descriptors=Object.getOwnPropertyDescriptors(item),keys=Reflect.ownKeys(descriptors);
  if(keys.length>(array?arrayLimit+1:256)||keys.some(key=>typeof key!=='string')){throw refused();}
  stack.add(item);
  for(const key of keys){
   if(array&&key==='length'){continue;}
   const descriptor=descriptors[key];
   if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value')||array&&!/^(0|[1-9][0-9]*)$/.test(key)){throw refused();}
   units+=key.length;if(units>FRAME_LIMIT){throw refused();}walk(descriptor.value,depth+1);
  }
  if(array&&keys.length!==item.length+1){throw refused();}
  stack.delete(item);
 }
 walk(value,0);
 const encoded=JSON.stringify(value);
 if(new TextEncoder().encode(encoded).length>FRAME_LIMIT){throw refused();}
 return JSON.parse(encoded);
}
function object(value){return !!value&&typeof value==='object'&&!Array.isArray(value);}
function authorityReply(reply){
 if(!object(reply)||Object.keys(reply).some(key=>!['ok','browser_authority'].includes(key))
  ||reply.ok!==true||!validAuthority(reply.browser_authority)){throw refused();}
 return reply.browser_authority;
}
// Safari sends this call only to its own native appex; the first argument is ignored.
// The native code authenticates the Agent independently of all JavaScript fields.
export function safariTransport(api,{monotonic=()=>performance.now(),wall=()=>Date.now(),setTimer=setTimeout,clearTimer=clearTimeout}={}){
 function run(work,guard=()=>{}){
  const began=monotonic(),started=wall();
  if(!Number.isFinite(began)||!Number.isFinite(started)||active>=MAX_ACTIVE){return Promise.reject(refused());}
  active++;let expired=false,timer,rejectTimeout;
  function check(){
   const elapsed=monotonic()-began,wallElapsed=wall()-started;
   if(expired||!Number.isFinite(elapsed)||!Number.isFinite(wallElapsed)||elapsed<0||wallElapsed<0
    ||Math.max(elapsed,wallElapsed)>=LIMIT_MS||Math.abs(elapsed-wallElapsed)>1000){expired=true;throw refused();}
   guard();
  }
  const timeout=new Promise((_,reject)=>{rejectTimeout=reject;});
  try{timer=setTimer(()=>{expired=true;rejectTimeout(refused());},LIMIT_MS);}
  catch{active--;return Promise.reject(refused());}
  const task=Promise.resolve().then(()=>{check();return work(check);}).finally(()=>{active--;clearTimer(timer);});
  // A timed-out native promise can still own an in-flight RPC. Its slot is released
  // only when that task drains; the timeout cannot authorize a later RPC or retry.
  void task.catch(()=>{});
  return Promise.race([task,timeout]).finally(()=>clearTimer(timer));
 }
 async function rpc(message,check){
  check();const input=frame(message);check();
  let value;try{value=await api.runtime.sendNativeMessage('ai.milvago.browser',input);}catch{throw refused();}
  check();const reply=frame(value,true);check();
  if(!object(reply)||reply.ok!==true){throw refused();}
  return reply;
 }
 const context=async check=>authorityReply(await rpc({op:'browser_context',tool:'safari'},check));
 return Object.freeze({
  readAuthority:()=>run(context),
  policy:()=>run(async check=>{
   const reply=await rpc({op:'policy_v3',tool:'safari'},check);
   if(!validAuthority(reply.browser_authority)||reply.browser_authority!==await context(check)){throw refused();}
   check();return reply;
  }),
  request:(message,guard)=>run(async check=>{
   const input=frame(message);
   if(!object(input)||input.tool!==undefined&&input.tool!=='safari'){throw refused();}
   const routes={
    catalog:['op','tool','authority'],
    event_v2:['op','tool','authority','event','delivery_id'],
    event_receipt:['op','tool','authority','delivery_id'],
    event_complete:['op','tool','authority','delivery_id','completion'],
    detector_health:['op','tool','authority','batch'],
    safari_inspect:['op','tool','authority','provider','text','upload','observation','restoration'],
    safari_submit:['op','tool','authority','provider','text','upload','event','delivery_id','approval_id'],
    safari_confirm:['op','tool','authority','delivery_id'],
    safari_cancelled:['op','tool','authority','delivery_id'],
   };
   const fields=typeof input.op==='string'&&Object.hasOwn(routes,input.op)?routes[input.op]:null;
   if(!fields||Object.keys(input).some(key=>!fields.includes(key))||!validAuthority(input.authority)){throw refused();}
   if(['event_v2','event_receipt','event_complete','safari_submit','safari_confirm','safari_cancelled'].includes(input.op)&&!validUUID(input.delivery_id)){throw refused();}
   if(['safari_inspect','safari_submit'].includes(input.op)&&(typeof input.provider!=='string'||typeof input.text!=='string'||typeof input.upload!=='boolean')
    ||input.approval_id!==undefined&&!validUUID(input.approval_id)){throw refused();}
   for(const [op,key]of [['event_v2','event'],['safari_submit','event'],['event_complete','completion'],['detector_health','batch']]){
    if(input.op===op&&!object(input[key])){throw refused();}
   }
   const expected=input.authority;delete input.authority;
   input.tool='safari';input.browser_authority=expected;
   if(expected!==await context(check)){throw refused();}
   const reply=await rpc(input,check);
   if(expected!==await context(check)){throw refused();}
   check();return reply;
  },guard),
 });
}
