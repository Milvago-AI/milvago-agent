import {trustedProvider} from './policy.js';
import {exactTextDigest} from './model-access.js';
// What each masked marker stands for, conversation by conversation, so that the person
// sees their own value again in the answer. Browser memory only (`storage.session`, out of
// reach of content scripts), for as long as the policy allows, never past the browser's end.
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-58][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,DIGEST=/^[0-9a-f]{64}$/;
const DEFAULT_HOURS=24,MAX_TOKENS=128,MAX_CHATS=64,MAX_STORED=1024*1024,MAX_VALUE=512,SEEN=64;
const MARKER=/\[[^\[\]\r\n]{1,158}\]/gu;
const marker=value=>typeof value==='string'&&value.length<=160&&new TextEncoder().encode(value).length<=160&&/^\[[^\[\]\r\n]+\]$/u.test(value);
export const markersIn=text=>[...new Set(text.match(MARKER)||[])].filter(marker).slice(0,SEEN);
/** Hours a value may be shown again. Absent from an older server's policy: the default. */
export function restoredHours(policy){
 const hours=policy?.config?.collection?.restored_value_hours;
 if(hours===undefined){return DEFAULT_HOURS;}
 return Number.isInteger(hours)&&hours>=0&&hours<=DEFAULT_HOURS?hours:0;
}
export function restoredValues(api){
 // chat key -> {at, rows}. A row: {token, hash, value, at, tab}. `tab` is set while the marker is
 // only in a draft; a row without value is a marker that must not be given to another value.
 const chats=new Map(),session=api.storage?.session;
 let saving=session?Promise.resolve().then(()=>session.get('restored')).then(restore,()=>{}):Promise.resolve();
 const ready=saving;
 function storedRow(row,now){
  if(!row||!marker(row.token)||!(row.hash===''||DIGEST.test(row.hash))||!Number.isFinite(row.at)||row.at>now){return null;}
  if(row.value!==null&&(typeof row.value!=='string'||exactTextDigest(row.value)!==row.hash)){return null;}
  return {token:row.token,hash:row.hash,value:row.value,at:row.at,...(Number.isSafeInteger(row.tab)?{tab:row.tab}:{}),...(row.pasted===true?{pasted:true}:{})};
 }
 function restore(stored){
  const now=Date.now();if(!Array.isArray(stored?.restored)){return;}
  for(const [key,chat] of stored.restored.slice(-MAX_CHATS)){
   if(typeof key!=='string'||key.length>256||!Array.isArray(chat?.rows)||!Number.isFinite(chat.at)){continue;}
   chats.set(key,{at:chat.at,partial:chat.partial===true,rows:chat.rows.slice(0,MAX_TOKENS).map(row=>storedRow(row,now)).filter(Boolean)});
  }
 }
 function save(){
  // The approvals share this quota: conversations without a value go first, then the oldest.
  const holds=chat=>chat.rows.some(row=>row.value!==null)?1:0;
  const oldest=[...chats].sort((a,b)=>holds(a[1])-holds(b[1])||a[1].at-b[1].at);let size=JSON.stringify(oldest).length;
  while(oldest.length>MAX_CHATS||oldest.length&&size>MAX_STORED){const [key,chat]=oldest.shift();chats.delete(key);size-=JSON.stringify([key,chat]).length+1;}
  if(!session){return;}
  const rows=[...chats];saving=saving.then(()=>rows.length?session.set({restored:rows}):session.remove('restored')).catch(()=>{});
 }
 function sweep(policy){
  const hours=restoredHours(policy),limit=Date.now()-hours*3600000;let changed=false;
  if(!hours){if(chats.size){chats.clear();save();}return false;}
  for(const chat of chats.values()){for(const row of chat.rows){if(row.value!==null&&row.at<=limit){row.value=null;row.hash='';changed=true;}}}
  if(changed){save();}
  return true;
 }
 // The page script names its place; the browser vouches for the tab and the provider.
 function place(message,sender){
  const at=message?.restoration,provider=trustedProvider(sender?.url),tab=sender?.tab?.id;
  if(!at||!UUID.test(at.chat||'')||typeof at.url!=='string'||at.url.length>8192||!provider||trustedProvider(at.url)!==provider||!Number.isSafeInteger(tab)){return null;}
  const context=globalThis.MilvagoAdapters.context(at.url),id=context?.conversation_id;
  const draft=tab+'|'+at.chat,key=id?context.provider+'|'+id:draft;
  // The conversation just received its identifier: what this same exchange sent follows it.
  if(id&&chats.has(draft)){const moved=chats.get(draft);chats.delete(draft);const chat=chats.get(key);if(!chat){chats.set(key,moved);}else{for(const row of moved.rows){put(chat,row);}}save();}
  return {key,tab,known:!!id,seen:Array.isArray(at.seen)?at.seen.filter(marker).slice(0,SEEN):[],fresh:at.fresh===true};
 }
 function put(chat,row){
  const held=chat.rows.find(r=>r.token===row.token);
  if(!held){chat.rows.push(row);if(chat.rows.length>MAX_TOKENS){chat.rows.splice(Math.max(0,chat.rows.findIndex(r=>r.value===null&&r!==row)),1);chat.partial=true;}return;}
  if(held.hash!==row.hash){held.hash='';held.value=null;delete held.tab;return;}// Two meanings: shown as neither.
  if(row.tab===undefined){delete held.tab;}
  if(row.value!==null){held.value=row.value;held.at=row.at;}
 }
 async function context(message,sender,policy){
  await ready;if(!sweep(policy)){return null;}
  const at=place(message,sender);if(!at){return null;}
  let chat=chats.get(at.key);
  // Markers this conversation used before may be forgotten (browser closed): start well past them.
  // Merely looking at a conversation creates nothing.
  if(!chat&&message.type==='restored'){return null;}
  if(!chat){chat={at:Date.now(),partial:at.known||!at.fresh,rows:[]};chats.set(at.key,chat);}
  chat.at=Date.now();
  if(message.type!=='restored'){for(const token of at.seen){if(!chat.rows.some(row=>row.token===token)){put(chat,{token,hash:'',value:null,at:Date.now()});}}}
  return {...at,chat};
 }
 /** What the agent needs to number the next markers, or undefined when nothing is to be restored. */
 async function request(message,sender,policy){
  const at=await context(message,sender,policy);if(!at){return undefined;}
  // A marker taken out of the draft before it was sent is free again.
  if(message.type==='inspect'){at.chat.rows=at.chat.rows.filter(row=>row.tab!==at.tab||row.pasted||message.text.includes(row.token));}
  if(at.chat.partial&&!at.chat.from){at.chat.from=20000+crypto.getRandomValues(new Uint32Array(1))[0]%80000;}
  return {known:at.chat.rows.map(row=>[row.token,row.hash]),from:at.chat.partial?at.chat.from:0};
 }
 /** Takes the values out of the agent's answer: the page script never receives them this way. */
 async function absorb(reply,message,sender,policy){
  const masked=reply?.masked;if(reply){delete reply.masked;}
  if(!Array.isArray(masked)||!masked.length||!['observe','review'].includes(reply.action)){return;}
  const at=await context(message,sender,policy);if(!at){return;}
  if(masked.length>=MAX_TOKENS){at.chat.partial=true;}// The agent may have numbered more than it says.
  for(const entry of masked.slice(0,MAX_TOKENS)){
   if(!marker(entry?.token)){continue;}
   const value=typeof entry.value==='string'&&new TextEncoder().encode(entry.value).length<=MAX_VALUE?entry.value:null;
   const hash=value===null?'':exactTextDigest(value),held=at.chat.rows.find(row=>row.token===entry.token);
   if(held&&held.hash===hash&&held.tab===undefined){if(value!==null){held.value=value;held.at=Date.now();}continue;}
   put(at.chat,{token:entry.token,hash,value,at:Date.now(),tab:at.tab,...(message.type==='paste'?{pasted:true}:{})});
  }
  save();
 }
 /** The send was approved: from now on an answer may carry these markers. */
 async function commit(message,sender,policy){
  const at=await context(message,sender,policy);if(!at){return;}
  for(const row of at.chat.rows){if(row.tab===at.tab&&(row.pasted||message.text.includes(row.token))){delete row.tab;delete row.pasted;}}
  for(const token of markersIn(message.text)){if(!at.chat.rows.some(row=>row.token===token)){put(at.chat,{token,hash:'',value:null,at:Date.now()});}}
  save();
 }
 async function values(message,sender,policy){
  const at=await context(message,sender,policy);
  return at?at.chat.rows.filter(row=>row.tab===undefined&&row.value!==null).map(({token,value})=>({token,value})):[];
 }
 return Object.freeze({request,absorb,commit,values,sweep:async policy=>{await ready;sweep(policy);}});
}
