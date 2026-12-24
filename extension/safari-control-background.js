import {eventForPolicy,trustedProvider} from './policy.js';
import {networkPlatform,requestDecision,exactTextDigest,textDigest,lineParts} from './model-access.js';
import {restoredValues} from './restored-values.js';
import {wireFacts} from './detection.js';
// Safari's counterpart of the approvals kept by background.js. The page is persistent
// here, so nothing is written to storage and a restart drops every approval.
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-58][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,DIGEST=/^[0-9a-f]{64}$/,LABEL=/^[a-z0-9_-]{1,64}$/i;
const LIFETIME={send:10000,file:30*60*1000,paste:30*60*1000},REVIEW_MS=10*60*1000,REPEAT_MS=120000,PER_TAB=32,TABS=64,RECEIPTS=256;
const TEXT_LIMIT=32768,BODY_LIMIT=1024*1024;
const encoder=new TextEncoder();
const refused=()=>new Error('Safari page control unavailable');
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const uuid=value=>typeof value==='string'&&UUID.test(value);
const validFile=file=>object(file)&&typeof file.name==='string'&&DIGEST.test(file.name)&&Number.isSafeInteger(file.size)&&file.size>=0;
const bounded=text=>typeof text==='string'&&text.length<=TEXT_LIMIT&&encoder.encode(text).length<=TEXT_LIMIT;
const textFields=text=>({exact:exactTextDigest(text),digest:textDigest(text),bytes:encoder.encode(text).length});
function requestBody(body){
 if(!object(body)){throw refused();}
 if(body.kind==='none'){return undefined;}
 if(body.kind==='text'&&typeof body.text==='string'&&body.text.length<=BODY_LIMIT){return {raw:[{bytes:encoder.encode(body.text).buffer}]};}
 if(body.kind==='bytes'&&typeof body.data==='string'&&body.data.length<=2*BODY_LIMIT){return {raw:[{bytes:Uint8Array.from(atob(body.data),char=>char.charCodeAt(0)).buffer}]};}
 if(body.kind==='form'&&object(body.fields)&&Object.values(body.fields).every(list=>Array.isArray(list)&&list.every(value=>typeof value==='string'))){return {formData:body.fields};}
 return {error:'unreadable'};
}
export function safariControl(api,native,detection){
 // The agent and this extension ship in the same application: no older agent to spare here.
 const restored=restoredValues(api);
 const approvals=new Map(),pending=new Map(),confirmed=new Map(),told=new Map(),bindings=new WeakMap();
 // Renewing a lease changes the snapshot object, not what was inspected.
 function bindingOf(snapshot){
  let value=bindings.get(snapshot);
  if(!value){value=exactTextDigest(JSON.stringify([snapshot.authority,snapshot.policy.version,snapshot.policy.revision,snapshot.policy.config]));bindings.set(snapshot,value);}
  return value;
 }
 const place=(sender,snapshot)=>({tab:sender.tab.id,document:sender.documentId,binding:bindingOf(snapshot)});
 const same=(entry,sender,snapshot)=>!!entry&&entry.expires>Date.now()&&entry.tab===sender.tab.id&&entry.document===sender.documentId&&entry.binding===bindingOf(snapshot);
 function remember(map,id,entry){
  const now=Date.now();for(const [key,value] of map){if(value.expires<=now){map.delete(key);}}
  if(map.size>=RECEIPTS){map.delete(map.keys().next().value);}map.set(id,entry);
 }
 function approve(sender,snapshot,fields,kind){
  const tab=sender.tab.id,platform=networkPlatform(sender.url)?.id;if(!platform){throw refused();}
  if(!approvals.has(tab)&&approvals.size>=TABS){approvals.delete(approvals.keys().next().value);}
  const now=Date.now(),kept=(approvals.get(tab)||[]).filter(entry=>entry.expires>now&&(kind!=='send'||entry.kind!=='send'));
  kept.push({...fields,kind,platform,...place(sender,snapshot),expires:now+(fields.pending?REVIEW_MS:LIFETIME[kind])});
  approvals.set(tab,kept.slice(-PER_TAB));
 }
 async function inspect(message,context,upload){
  const {sender,snapshot,rpc}=context;
  if(!bounded(message.text)||typeof upload!=='boolean'){return {ok:false};}
  const restoration=message.observation===true?undefined:await restored.request(message,sender,snapshot.policy);
  const reply=await rpc('safari_inspect',{provider:trustedProvider(sender.url),text:message.text,upload,...(restoration?{restoration}:{}),...(message.observation===true?{observation:true}:{})});
  await restored.absorb(reply,message,sender,snapshot.policy);
  if(message.observation!==true&&reply.confirmation===true){
   if(!uuid(reply.dlp_receipt)){throw refused();}
   remember(pending,reply.dlp_receipt,{...place(sender,snapshot),expires:Date.now()+REVIEW_MS});
  }
  return reply;
 }
 // One inspection unit only. Pastes above 32 KiB are refused, as elsewhere under dedicated DLP.
 async function paste(message,context){
  const text=typeof message.text==='string'?message.text.replaceAll(/\r\n?/g,'\n'):null;
  if(!bounded(text)){return {ok:false,reason:'Le texte collé dépasse la limite du contrôle local. Collez-le en plusieurs fois.'};}
  const reply=await inspect({type:'paste',text,restoration:message.restoration},context,false);
  if(reply.ok!==true||!['observe','review','block','redirect'].includes(reply.action)||typeof reply.text!=='string'){return {ok:false};}
  if(['block','redirect'].includes(reply.action)){return reply;}
  const labels=(Array.isArray(reply.labels)?reply.labels:[]).filter(label=>typeof label==='string'&&LABEL.test(label)).slice(0,16);
  const receipts=reply.confirmation===true?[reply.dlp_receipt]:[],token=crypto.randomUUID();
  approve(context.sender,context.snapshot,{...textFields(reply.text),pending:token,confirmations:receipts},'paste');
  return {ok:true,action:reply.action,text:reply.text,labels,token,...(receipts.length?{confirmation:true,dlp_receipts:receipts,reason:reply.reason}:{})};
 }
 function confirmPaste(message,{sender,snapshot}){
  const entry=uuid(message.token)&&(approvals.get(sender.tab.id)||[]).find(row=>row.pending===message.token);
  if(!same(entry,sender,snapshot)||entry.confirmations.some(id=>!same(confirmed.get(id),sender,snapshot))){return {ok:false};}
  for(const id of entry.confirmations){confirmed.delete(id);}
  delete entry.pending;entry.expires=Date.now()+LIFETIME.paste;return {ok:true};
 }
 async function decide(message,context,confirm){
  const id=message.receipt;if(!uuid(id)){return {ok:false};}
  const known=pending.get(id);pending.delete(id);
  if(!confirm){confirmed.delete(id);return context.rpc('safari_cancelled',{delivery_id:id});}
  if(!same(known,context.sender,context.snapshot)){return {ok:false};}
  const reply=await context.rpc('safari_confirm',{delivery_id:id});
  if(reply.applied!==true){return {ok:false};}
  remember(confirmed,id,{...place(context.sender,context.snapshot),expires:Date.now()+REVIEW_MS});return reply;
 }
 async function submit(message,context){
  const {sender,snapshot,rpc}=context,policy=snapshot.policy,files=message.files===undefined?[]:message.files;
  if(!bounded(message.text)||typeof message.upload!=='boolean'||!object(message.event)||!Array.isArray(files)||files.length>20||!files.every(validFile)){return {ok:false};}
  if(message.approval_id!==undefined){
   const known=uuid(message.approval_id)&&confirmed.get(message.approval_id);
   if(!same(known,sender,snapshot)){return {ok:false};}confirmed.delete(message.approval_id);
  }
  const provider=trustedProvider(sender.url),recording=policy.config.collection.enabled===true||policy.config.dlp_control?.journal===true;
  const input={...message.event,kind:'prompt',action:'observed',characters:Array.from(message.text).length,prompt:message.text};
  const event=recording?eventForPolicy(input,sender.url,'safari',policy,true):{tool:'safari',provider,source:'browser'};
  if(!event){return {ok:false};}
  const delivery_id=recording?await detection.prepareSubmit(event,sender,snapshot.authority):crypto.randomUUID();
  try{
   const reply=await rpc('safari_submit',{provider,text:message.text,upload:message.upload,event,delivery_id,...(message.approval_id?{approval_id:message.approval_id}:{})});
   if(reply.action!=='observe'||reply.text!==message.text){return {ok:false,reason:'Le texte doit être contrôlé de nouveau.'};}
   if(reply.recording_required!==false&&(reply.durable!==true||reply.delivery_id!==delivery_id||!uuid(reply.id))){return {ok:false,reason:'Événement non conservé.'};}
   if(recording){await detection.confirmSubmit(delivery_id,sender,message.text);}
   // Set last, just before the page replays the send: a refused submission approves nothing.
   context.check();
   approve(sender,snapshot,{...textFields(message.text),parts:lineParts(message.text)},'send');
   if(message.upload){for(const file of files){approve(sender,snapshot,{name:file.name,size:file.size},'file');}}
   await restored.commit(message,sender,policy);
   return {ok:true,authority:snapshot.authority,action:reply.action,text:reply.text,durable:reply.durable,recording_required:reply.recording_required,delivery_id};
  }finally{if(recording){detection.releaseSubmit(delivery_id);}}
 }
 async function event(message,context){
  const {sender,snapshot}=context,value=eventForPolicy(message.event,sender.url,'safari',snapshot.policy);if(!value){return {ok:false};}
  const capture_id=uuid(message.event.capture_id)?message.event.capture_id:crypto.randomUUID();
  return detection.dom(value,sender,{...(DIGEST.test(message.event.fingerprint||'')?{fingerprint:message.event.fingerprint}:{}),capture_id},snapshot.authority);
 }
 function report(message,context,decision){
  const {sender,snapshot,rpc}=context,now=Date.now();
  // Pages retry a refused request on their own: tell and record it once.
  const key=[sender.documentId,decision.reason,exactTextDigest(JSON.stringify([message.url.split('?')[0],message.body]))].join('|'),last=told.get(key);
  if(decision.quiet||last!==undefined&&now-last<REPEAT_MS){return;}
  if(told.size>=RECEIPTS){told.delete(told.keys().next().value);}told.set(key,now);
  void api.tabs.sendMessage(sender.tab.id,{type:'model-blocked',reason:decision.reason,revision:decision.revision})?.catch?.(()=>{});
  if(!snapshot.policy.config.collection.enabled){return;}
  const record={provider:decision.provider,url:'https://'+decision.provider,source:'browser',tool:'safari',kind:'prompt',action:'blocked',characters:0,labels:[],
   policy_revision:snapshot.policy.revision,platform_id:decision.platform_id,decision_reason:decision.reason};
  void rpc('event_v2',{event:record,delivery_id:crypto.randomUUID()}).catch(()=>{});
 }
 // The decision is the one background.js takes on a blocking webRequest, on the same facts.
 function request(message,context){
  const {sender,snapshot}=context;
  if(typeof message.url!=='string'||message.url.length>8192||typeof message.method!=='string'||!/^[A-Z]{1,16}$/.test(message.method)){throw refused();}
  const url=new URL(message.url),body=requestBody(message.body);
  const details={requestId:crypto.randomUUID(),tabId:sender.tab.id,frameId:0,documentId:sender.documentId,documentUrl:sender.url,initiator:new URL(sender.url).origin,
   url:url.href,method:message.method,type:'xmlhttprequest',...(body?{requestBody:body}:{})};
  const platform=networkPlatform(details.url)||networkPlatform(details.initiator);if(!platform){throw refused();}
  const catalog=detection.catalog(),wire=wireFacts(details,catalog,url);wire.keys=catalog?.heuristics?.keys;
  const usable=(approvals.get(sender.tab.id)||[]).filter(entry=>!entry.pending&&entry.platform===platform.id&&same(entry,sender,snapshot));
  const decision=requestDecision(details,snapshot.policy,wire,usable);
  if(decision?.reason){report(message,context,decision);return {ok:true,allow:false};}
  if(decision?.approved){approvals.set(sender.tab.id,(approvals.get(sender.tab.id)||[]).filter(entry=>!decision.consumed?.includes(entry)));}
  return {ok:true,allow:true};
 }
 async function handle(message,sender,snapshot,check){
  if(!object(message)){throw refused();}
  const context={sender,snapshot,check,async rpc(op,fields){
   const reply=await native.request({op,tool:'safari',authority:snapshot.authority,...fields},check);check();return reply;
  }};
  switch(message.type){
   case 'inspect':return inspect(message,context,message.upload);
   case 'restored':{const values=await restored.values(message,sender,snapshot.policy);check();return {ok:true,values};}
   case 'paste':return paste(message,context);
   case 'paste-confirm':return confirmPaste(message,context);
   case 'dlp-confirmed':return decide(message,context,true);
   case 'dlp-cancelled':return decide(message,context,false);
   case 'submit':return submit(message,context);
   case 'event':return event(message,context);
   case 'request':return request(message,context);
   default:throw refused();
  }
 }
 return Object.freeze({handle,removed(tab){approvals.delete(tab);}});
}
