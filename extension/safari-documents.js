const KEY='safariDocuments',LIMIT=128,MAX_BYTES=128*1024;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,DIGEST=/^[0-9a-f]{64}$/;
const refused=()=>new Error('Safari document unavailable');
const uuid=value=>typeof value==='string'&&value.length===36&&UUID.test(value);
const digest=value=>typeof value==='string'&&value.length===64&&DIGEST.test(value);
function location(value){
 if(typeof value!=='string'||value.length>8192){throw refused();}
 const url=new URL(value),domain=url.hostname.replace(/\.+$/,'');
 if(url.protocol!=='https:'||url.username||url.password||url.port||!domain.includes('.')){throw refused();}
 return {origin:'https://'+domain,domain};
}
const keyOf=(tab,document)=>tab+'|'+document;
const validTab=value=>Number.isSafeInteger(value)&&value>=0;
function validRow(row){
 if(!row||typeof row!=='object'||Array.isArray(row)||Object.keys(row).length!==6
  ||!['tab','document','origin','authority','policy','token'].every(key=>Object.hasOwn(row,key))
  ||!validTab(row.tab)||!uuid(row.document)||row.document!==row.document.toLowerCase()
  ||!uuid(row.token)||!digest(row.authority)
  ||!digest(row.policy)){throw refused();}
 if(location(row.origin).origin!==row.origin||row.origin.length>261){throw refused();}
 return Object.freeze({...row});
}
function encoded(rows){
 const value={schema:1,documents:[...rows.values()]};
 if(value.documents.length>LIMIT||new TextEncoder().encode(JSON.stringify(value)).length>MAX_BYTES){throw refused();}
 return value;
}
// The browser-owned document ID, not a nonce nominated by a page, anchors this
// fence. Persisted records never acquire a different enrollment authority.
export function safariDocuments(api,checkSnapshot){
 const storage=api.storage?.session,watchers=new Map(),hashes=new WeakMap(),cleanups=new Map();
 let rows=new Map(),serial=Promise.resolve(),pending=0;
 const ready=(async()=>{
  if(!storage||!api.webNavigation?.getFrame){throw refused();}
  if(storage.setAccessLevel){await storage.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});}
  const stored=(await storage.get(KEY))[KEY];if(stored===undefined){return;}
  if(!stored||typeof stored!=='object'||Array.isArray(stored)||Object.keys(stored).length!==2||stored.schema!==1||!Array.isArray(stored.documents)
   ||stored.documents.length>LIMIT){throw refused();}
  const loaded=new Map();
  for(const value of stored.documents){const row=validRow(value),key=keyOf(row.tab,row.document);if(loaded.has(key)){throw refused();}loaded.set(key,row);watchers.set(row.tab,{});}
  encoded(loaded);rows=loaded;
 })();void ready.catch(()=>{});
 function run(work){
  if(pending>=8){return Promise.reject(refused());}
  pending++;const task=serial.then(()=>ready).then(work).finally(()=>{pending--;});serial=task.catch(()=>{});return task;
 }
 async function save(next){await storage.set({[KEY]:encoded(next)});rows=next;}
 function senderPlace(sender){
  if(sender?.id!==api.runtime.id||sender.frameId!==0||!validTab(sender.tab?.id)||!uuid(sender.documentId)){throw refused();}
  return {...location(sender.url),tab:sender.tab.id,document:sender.documentId.toLowerCase()};
 }
 function policyKey(snapshot){
  if(!snapshot||typeof snapshot!=='object'||!digest(snapshot.authority)){throw refused();}
  let promise=hashes.get(snapshot);
  if(!promise){promise=crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify([snapshot.authority,snapshot.policy.version,snapshot.policy.revision,snapshot.policy.config])))
   .then(value=>Array.from(new Uint8Array(value),byte=>byte.toString(16).padStart(2,'0')).join(''));hashes.set(snapshot,promise);}
  return promise;
 }
 async function inDocument(sender,snapshot,work){
  const place=senderPlace(sender),old=watchers.get(place.tab),epoch=old||{};if(!old){watchers.set(place.tab,epoch);}
  function live(){if(watchers.get(place.tab)!==epoch){throw refused();}}
  async function check(){live();await checkSnapshot(snapshot);live();}
  try{
   await check();const frame=await api.webNavigation.getFrame({tabId:place.tab,frameId:0});live();
   if(!uuid(frame?.documentId)||frame.documentId.toLowerCase()!==place.document||location(frame.url).origin!==place.origin){throw refused();}
   if(!snapshot.policy.config.services.some(service=>service.enabled===true&&service.domains.includes(place.domain))){throw refused();}
   const policy=await policyKey(snapshot);await check();
   const result=await work(place,policy,check);await check();return result;
  }finally{
   if(watchers.get(place.tab)===epoch&&![...rows.values()].some(row=>row.tab===place.tab)){watchers.delete(place.tab);}
  }
 }
 async function bind(sender,snapshot,previous){
  if(previous!==undefined&&!uuid(previous)){throw refused();}
  return run(()=>inDocument(sender,snapshot,async(place,policy,check)=>{
   const key=keyOf(place.tab,place.document),before=rows.get(key);
   if(before){
    if(before.authority!==snapshot.authority||before.origin!==place.origin){throw refused();}
    if(before.policy===policy){return before.token;}
    // This is a policy query in a browser-proven, already enrolled document,
    // not an event authorization. A lost reply must be resumable with an old
    // or missing token; requireBound still accepts only the current one.
   }else if(previous!==undefined||rows.size>=LIMIT){throw refused();}
   const row=validRow({tab:place.tab,document:place.document,origin:place.origin,authority:snapshot.authority,policy,token:crypto.randomUUID()});
   const next=new Map(rows);next.set(key,row);await check();await save(next);return row.token;
  }));
 }
 async function requireBound(sender,token,snapshot){
  if(!uuid(token)){throw refused();}
  return run(()=>inDocument(sender,snapshot,async(place,policy)=>{
   const row=rows.get(keyOf(place.tab,place.document));
   if(!row||row.token!==token||row.authority!==snapshot.authority||row.origin!==place.origin||row.policy!==policy){throw refused();}
   return snapshot;
  }));
 }
 function invalidate(tab){if(watchers.has(tab)){watchers.set(tab,{});}}
 function removed(tab){
  if(!validTab(tab)){return Promise.reject(refused());}
  invalidate(tab);if(cleanups.has(tab)){return cleanups.get(tab);}
  if(cleanups.size>=LIMIT){return Promise.reject(refused());}
  // Cleanup has separate bounded capacity, so queued page calls cannot prevent
  // the browser from freeing fences when their entire tab has been destroyed.
  const task=serial.then(()=>ready).then(async()=>{
   const next=new Map([...rows].filter(([,row])=>row.tab!==tab));
   if(next.size!==rows.size){await save(next);}watchers.delete(tab);
  }).finally(()=>{cleanups.delete(tab);});
  cleanups.set(tab,task);serial=task.catch(()=>{});return task;
 }
 function navigated(details){
  if(details?.frameId!==0){return Promise.resolve();}
  if(!validTab(details.tabId)){return Promise.reject(refused());}
  invalidate(details.tabId);
  // A navigation can put the old document into BFCache, not destroy it. Its
  // enrollment fence survives until the tab closes; capacity never evicts it.
  return Promise.resolve();
 }
 return Object.freeze({bind,requireBound,navigated,removed});
}
