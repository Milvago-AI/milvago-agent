import {safariTransport} from './safari-transport.js';
import {safariPolicyState} from './safari-policy.js';
import {safariDocuments} from './safari-documents.js';
import {safariControl} from './safari-control-background.js';
import {detectionRuntime} from './detection-runtime.js';
import {eventForPolicy,networkRules,trustedProvider} from './policy.js';
import {apiHosts,ruleFor,hostOf,networkPlatform} from './model-access.js';
import {blockedTab,keptWhenSealed} from './model-rules.js';
import {factoryCatalog} from './detection-factory.js';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-58][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const uuid=value=>typeof value==='string'&&value.length===36&&UUID.test(value);
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const refused=()=>new Error('Safari browser operation unavailable');
const fields=(value,allowed)=>object(value)&&Object.keys(value).every(key=>allowed.includes(key));
const domain=value=>typeof value==='string'&&value.length<=253&&value.includes('.')&&value.split('.').every(label=>label.length>=1&&label.length<=63&&!/[^a-z0-9-]/.test(label)&&label[0]!=='-'&&!label.endsWith('-'));
// Sites kept open under control, their sends held in the page. Only where the Agent was
// built for it, and never where a rule needs what the page guard cannot establish.
function pageDomains(snapshot){
 const config=snapshot.policy.config,open=new Set();if(config.browser_control?.page_control!==true){return open;}
 for(const target of snapshot.requirements){
  const service=config.services[target.service],host=service.domains[target.domain];
  if((target.control||target.legacy)&&target.broker_supported&&!ruleFor(snapshot.policy,service.id)&&!['block','redirect'].includes(service.mode)
   &&!Object.hasOwn(apiHosts,host)&&globalThis.MilvagoAdapters.resolve('https://'+host+'/')){open.add(host);}
 }
 return open;
}
// An observing tab can still be open when the Agent receives a new rule.
// Install the gate before then, without giving it permission to inspect.
function passiveDomains(snapshot,pages){
 const result=new Set(),config=snapshot.policy.config;
 if(config.browser_control?.page_control!==true){return result;}
 const closed=new Set(guardedDomains(snapshot,pages));
 for(const service of config.services){
  if(!service.enabled||['block','redirect'].includes(service.mode)){continue;}
  for(const host of service.domains){
   if(domain(host)&&!pages.has(host)&&!closed.has(host)&&!Object.hasOwn(apiHosts,host)
    &&globalThis.MilvagoAdapters.resolve('https://'+host+'/')){result.add(host);}
  }
 }
 return result;
}
function guardedDomains(snapshot,pages=pageDomains(snapshot)){
 const selected=new Set();
 for(const target of snapshot.requirements){if(target.control||target.legacy){const host=snapshot.policy.config.services[target.service].domains[target.domain];if(!pages.has(host)){selected.add(host);}}}
 // Another site calling a provider's API directly runs no page guard.
 if(pages.size){for(const host of Object.keys(apiHosts)){selected.add(host);}}
 for(const service of snapshot.policy.config.services){if(service.enabled&&ruleFor(snapshot.policy,service.id)){for(const host of service.domains){selected.add(host);}}}
 if([...selected].some(host=>!domain(host))){throw refused();}
 return [...selected];
}
function closedRules(domains){return domains.length?[
 {priority:200,action:{type:'block'},condition:{requestDomains:domains}},
 {priority:200,action:{type:'block'},condition:{initiatorDomains:domains}},
 ]:[];}
// WebKit can return the same rule with different object key ordering.
function ruleKey(rule){
 return JSON.stringify(rule,(_,value)=>object(value)?Object.fromEntries(Object.keys(value).sort().map(key=>[key,value[key]])):value);
}
// WebKit retains dynamic rules across background restarts, with the local
// IDs assigned by replace(). Recover only the plain platform block shapes
// emitted by platformBlockRules. Never interpret stored regular expressions,
// redirects, browser storage or status as an authenticated policy.
function retainedPlatforms(rules){
 const blocks=[];
 for(const {priority,action,condition} of rules){
  if(priority!==150||action?.type!=='block'||!fields(action,['type'])){continue;}
  const types=condition?.resourceTypes;
  if(!Array.isArray(types)||types[0]!=='main_frame'||types[1]!=='sub_frame'){continue;}
  if(types.length===4&&types[2]==='xmlhttprequest'&&types[3]==='websocket'&&fields(condition,['requestDomains','resourceTypes'])){
   const names=condition.requestDomains;
   if(!Array.isArray(names)||!names.length||names.length%2){continue;}
   if(names.every((name,i)=>i%2?name===names[i-1]+'.':domain(name))){
    blocks.push({domains:names.filter((_,i)=>!(i%2)),paths:[]});
   }
   continue;
  }
  if(types.length!==2||!fields(condition,['urlFilter','resourceTypes'])||typeof condition.urlFilter!=='string'){continue;}
  // The host and root-dot forms are emitted together. The matcher covers
  // both. A final separator marks an exact path, otherwise it is a prefix.
  const part=condition.urlFilter.match(/^\|\|([a-z0-9.-]{1,253})(\/[A-Za-z0-9/_.*-]{0,255})(\^?)$/);
  if(!part||!domain(part[1])){continue;}
  const path=part[2]+(part[3]?'':'*');
  if(path.length<=256){blocks.push({domains:[part[1]],paths:[path]});}
 }
 return blocks;
}
function destinationFor(policy,service){
 const raw=service.redirect_url;
 // Preserve the server's restrictions, including explicitly written default ports.
 if(typeof raw!=='string'||raw.length>2048||!/^https:\/\/[a-z0-9.-]+(?:\/|$)/i.test(raw)||/[\s\x00-\x1f\x7f\\?#]/.test(raw)){return null;}
 let url;try{url=new URL(raw);}catch{return null;}
 const host=hostOf(url),platform=networkPlatform(url.href);
 if(!domain(host)||url.hostname!==host||url.protocol!=='https:'||url.port||url.username||url.password||blockedTab(policy,url.href)){return null;}
 if(policy.config.services.some(other=>other.enabled&&['block','redirect'].includes(other.mode)
  &&(other.id===platform?.id||other.id===apiHosts[host]||other.domains.some(d=>host===d||host.endsWith('.'+d))))){return null;}
 return url.href;
}
const overlaps=(host,other)=>host===other||host.endsWith('.'+other)||other.endsWith('.'+host);
function safariNetworkRules(api,policy,guarded){
 // WebKit can prefer a redirect over a higher-priority block. Never install
 // competing redirects for hosts covered by mandatory controls.
 const base=networkRules(policy);
 const protectedHosts=new Set(guarded);
 for(const {priority,action,condition} of base){
  if(priority<=1||action.type!=='block'){continue;}
  for(const name of condition.requestDomains||[]){protectedHosts.add(name.replace(/\.$/,''));}
  const pathHost=condition.urlFilter?.match(/^\|\|([^/]+)\//)?.[1];
  if(pathHost){protectedHosts.add(pathHost.replace(/\.$/,''));}
 }
 const protectedHost=host=>{
  for(const other of protectedHosts){if(overlaps(host,other)){return true;}}
  return false;
 };
 // WebKit treats a query in extensionPath as part of the filename.
 const notice={type:'redirect',redirect:{extensionPath:'/blocked.html'}};
 const rules=base.filter(rule=>rule.action.type!=='redirect'||!rule.condition.requestDomains?.some(protectedHost)).map(rule=>{
  if(rule.priority!==1||!rule.condition.requestDomains){return rule;}
  if(rule.action.type==='redirect'&&rule.action.redirect?.extensionPath?.startsWith('/blocked.html?service=')){
   return {...rule,priority:3,action:notice};
  }
  // An existing page can still load images and other resources after a
  // policy change. Cover every request below the main-frame notice.
  if(rule.action.type==='block'){return {...rule,condition:{requestDomains:rule.condition.requestDomains}};}
  return rule;
 });
 const routes=new Map();
 for(const service of policy.config.services){
  if(!service.enabled||!['block','redirect'].includes(service.mode)){continue;}
  if(!service.domains.length||!service.domains.every(domain)){throw refused();}
  if(service.mode==='block'){continue;}
  const destination=destinationFor(policy,service);
  const canRedirect=destination&&!protectedHost(new URL(destination).hostname);
  for(const host of new Set(service.domains)){
   rules.push({priority:1,action:{type:'block'},condition:{requestDomains:[host]}});
   if(protectedHost(host)){continue;}
   const condition={requestDomains:[host],resourceTypes:['main_frame']};
   let action=notice;
   // A direct WebKit redirect can forward POST bodies even with requestMethods
   // restricted to GET. Only the extension page can start a fresh navigation.
   const overlap=policy.config.services.some(other=>other!==service&&other.enabled&&['block','redirect'].includes(other.mode)
    &&other.domains.some(d=>overlaps(host,d)));
   if(canRedirect&&!overlap){
    const page=api.runtime.getURL('/blocked.html')+'?route='+crypto.randomUUID();
    routes.set(page,destination);
    // WebKit can apply regexSubstitution without enforcing requestDomains.
    // Match the entire URL so neither prefix nor suffix survives substitution.
    condition.regexFilter='^https?://([a-z0-9-]+\\.)*'+host.replaceAll('.','\\.')+'\\.?(:[0-9]+)?/.*$';
    action={type:'redirect',redirect:{regexSubstitution:page}};
   }
   rules.push({priority:3,action,condition});
  }
 }
 return {rules,routes};
}
function contentPolicy(policy){return {version:policy.version,revision:policy.revision,expires_at:policy.expires_at,
 config:{collection:structuredClone(policy.config.collection),services:structuredClone(policy.config.services)}};}
const PAGE_GUARD='milvago-safari-page-guard';
// This entry uses only the Safari native appex. Page control never becomes an applied
// control report: the page's own world is not a request custody.
export function startSafariBackground(api){
 const native=safariTransport(api),cache=safariPolicyState(native);
 let published=null,refreshing=null,pending=0,detecting=null,statusRunning=null,nextStatus=null;
 let dnrSerial=Promise.resolve(),dnrTicket={},sealing=null,closeRequested=false,sealTimer;
 const baseDomains=new Set([...factoryCatalog.providers.flatMap(provider=>[...provider.domains,...(provider.aliases||[])]),...Object.keys(apiHosts)]);
 let knownDomains=baseDomains,publishedRoutes=new Map(),platformRules=null;
 function policy(){
  const current=cache.current();
  if(published&&!current){closePublished(published);}
  // A freshly authenticated candidate has not acquired its browser rule set yet.
  return current===published?published?.policy||null:null;
 }
 async function checkSnapshot(snapshot){
  if(published!==snapshot){throw refused();}
  try{await cache.requireCurrent(snapshot);}
  catch{if(published===snapshot&&(!refreshing||!cache.current())){closePublished(snapshot);}throw refused();}
  if(published!==snapshot){throw refused();}
 }
 async function authorityReader(expectedPolicy){
  const snapshot=published;if(!snapshot||expectedPolicy!==undefined&&expectedPolicy!==snapshot.policy){throw refused();}
  checkDocumentSnapshot(snapshot);return snapshot.authority;
 }
 function checkDocumentSnapshot(snapshot){
  const current=cache.current();
  if(!snapshot||published!==snapshot||current!==snapshot){
   if(snapshot&&published===snapshot&&!current){closePublished(snapshot);}
   throw refused();
  }
 }
 // Document checks fence browser navigation, storage and local publication.
 // Each route authenticates the Agent before and after that proof; native
 // round trips at every intermediate check can exceed the page's deadline.
 const documents=safariDocuments(api,checkDocumentSnapshot);
 // Local reads bind runtime bookkeeping to the published lease. The native
 // transport authenticates the original enrollment before and after every RPC;
 // repeating those RPCs at each local step can consume the collector deadline.
 function detectionRequest(message){
  const snapshot=published;
  const guard=()=>{checkDocumentSnapshot(snapshot);if(message.authority!==snapshot.authority){throw refused();}};
  guard();return native.request(message,guard);
 }
 const detection=detectionRuntime(api,detectionRequest,'safari',policy,async()=>{await ensure();return policy();},undefined,authorityReader);
 const control=safariControl(api,native,detection);
 // The guard is registered before the rules that open its sites are installed.
 let armed='',controlledPages=new Set(),retry=null;
 const siteKey=sites=>[...sites].sort().join('|');
 async function armPages(pages,mode){
  const key=siteKey(pages);
  if(retry&&retry.key===key&&retry.mode===mode){return {key,reload:pages,ids:retry.ids};}
  retry=null;
  if(key===armed){return {key,reload:new Set()};}
  // Only a published rule set can finish arming. After an interrupted
  // replacement, recheck WebKit and reload even if the old policy returns.
  armed=null;
  const ids=(await api.scripting.getRegisteredContentScripts()).filter(script=>script.id===PAGE_GUARD).map(script=>script.id);
  if(ids.length){await api.scripting.unregisterContentScripts({ids});}
  if(pages.size){
   await api.scripting.registerContentScripts([{id:PAGE_GUARD,matches:[...pages].map(host=>'https://'+host+'/*'),js:['safari-page-guard.js'],runAt:'document_start',allFrames:false,world:'MAIN',persistAcrossSessions:false}]);
  }
  return {key,reload:pages};
 }
 // A document opened before its guard existed has unguarded sends: start it again.
 async function reloadPages(pages,key,mode,ids,receipt,snapshot){
  if(!pages.size){return;}
  // A mode change can reuse the registration. Until it commits, a rollback
  // must also revisit documents that have already switched to the new mode.
  armed=null;
  const targeted=tab=>{try{return pages.has(hostOf(new URL(tab.url)));}catch{return false;}};
  let live=true,timer;
  const current=()=>live&&dnrTicket===receipt&&cache.current()===snapshot;
  async function reload(){
   const tabs=await api.tabs.query({});
   if(!current()){throw refused();}
   // A closed tab must not prevent the other documents from receiving their guard.
   // Keep only unresolved tab IDs in memory while this registration stays in place.
   const pending=new Set(tabs.filter(tab=>ids?ids.has(tab.id):targeted(tab)).map(tab=>tab.id));
   retry={key,mode,ids:pending};
   await Promise.all([...pending].map(async id=>{
    try{
     if(!Number.isSafeInteger(id)||id<0){return;}
     const tab=await api.tabs.get(id);
     if(!current()||tab.id!==id||!targeted(tab)||tab.pendingUrl&&tab.pendingUrl!==tab.url){return;}
     await api.tabs.reload(id);
     if(live){pending.delete(id);}
    }catch{/* Reconcile against a fresh tab list below. */}
   }));
   if(!current()){throw refused();}
   if(pending.size&&(await api.tabs.query({})).some(tab=>pending.has(tab.id)&&(!tab.url||targeted(tab)))){throw refused();}
  }
  try{
   await Promise.race([reload(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(refused()),4000);})]);
  }finally{
   live=false;clearTimeout(timer);
  }
 }
 async function install(previous,unique){
  const addRules=[...unique.values()].map((rule,index)=>({...rule,id:index+1}));
  await api.declarativeNetRequest.updateDynamicRules({removeRuleIds:[...new Set([...previous.map(rule=>rule.id),...addRules.map(rule=>rule.id)])],addRules});
  const installed=await api.declarativeNetRequest.getDynamicRules();
  const expected=new Set(addRules.map(ruleKey));
  if(installed.length!==addRules.length||installed.some(rule=>!expected.delete(ruleKey(rule)))||expected.size){throw refused();}
  return installed;
 }
 function replace(rules,{snapshot,mayRun=()=>true}={}){
  clearTimeout(sealTimer);sealTimer=undefined;
  const receipt={};dnrTicket=receipt;
  const task=dnrSerial.then(async()=>{
   if(!mayRun()){throw refused();}
   let previous=await api.declarativeNetRequest.getDynamicRules();if(!mayRun()){throw refused();}
   const unique=new Map();
   // Retain restrictions on loss of authority, never old redirect pages.
   // A candidate can replace the dynamic rules before the final native
   // check fails. Preserve the last confirmed platform restrictions too.
   if(platformRules===null){platformRules=previous.filter(r=>r.priority===150&&r.action.type==='block');}
   const retained=!snapshot?[...previous.filter(rule=>rule.action.type==='block'),...platformRules]:[];
   for(const {id,...value} of [...retained,...rules]){
    unique.set(ruleKey(value),value);
    // An untyped WebKit block does not cover top-level navigations.
    if(value.action.type==='block'&&!value.condition.resourceTypes){
     const navigation={...value,condition:{...value.condition,resourceTypes:['main_frame']}};
     unique.set(ruleKey(navigation),navigation);
    }
   }
   if(snapshot){
    // If any restriction would disappear, leave a durable block-only set
    // in WebKit while checking the native context. A restart can then
    // recover both sides of the transition without storing a policy.
    const transition=new Map();
    for(const {id,...value} of previous){
     if(value.action.type==='block'){transition.set(ruleKey(value),value);}
    }
    if([...transition.keys()].some(key=>!unique.has(key))){
     for(const [key,value] of unique){if(value.action.type==='block'){transition.set(key,value);}}
     previous=await install(previous,transition);
     if(dnrTicket!==receipt){throw refused();}
     await cache.requireCurrent(snapshot);
    }
    if(dnrTicket!==receipt||cache.current()!==snapshot){throw refused();}
   }
   await install(previous,unique);
   return receipt;
  });dnrSerial=task.catch(()=>{});return task;
 }
 function flushStatus(){
  if(statusRunning){return;}
  const task=Promise.resolve().then(async()=>{while(nextStatus){const value=nextStatus;nextStatus=null;try{await api.storage.local.set(value);}catch{/* Status is never collection authority. */}}});
  statusRunning=task;void task.finally(()=>{statusRunning=null;if(nextStatus){flushStatus();}}).catch(()=>{});
 }
 function status(snapshot,sealFailed=false){
  const content=!!snapshot?.requirements.some(target=>target.control||target.legacy),inspection=!!snapshot?.requirements.some(target=>target.inspection);
  const model=!!snapshot?.policy.config.services.some(service=>service.enabled&&ruleFor(snapshot.policy,service.id));
  nextStatus={seal_failed:sealFailed,status:{connected:!!snapshot,mode:snapshot?'authorized':'blocked',managed:false,
   revision:snapshot?.policy.revision||0,expires_at:snapshot?.policy.expires_at||null,content_control:content?'unavailable':'off',
   content_control_reason:content?'unverified_web_transport':null,dlp_inspection:inspection?'unavailable':'off',model_control:model?'unavailable':'off',updated_at:new Date().toISOString()}};
  flushStatus();
 }
 // Retry only the local block rules. A replacement takes ownership of
 // the queue immediately, even while its native confirmation is pending.
 const sealDelays=[250,1000,4000];
 async function seal(domains,attempt=0){
  const task=replace(closedRules(domains),{mayRun:()=>published===null});
  const ticket=dnrTicket;
  let failed=false;
  try{await task;}catch{failed=true;}
  if(published||ticket!==dnrTicket){return;}
  status(null,failed);
  if(!failed||attempt>=sealDelays.length){return;}
  sealTimer=setTimeout(()=>{
   if(!published&&ticket===dnrTicket){void seal(domains,attempt+1);}
  },sealDelays[attempt]);
  sealTimer?.unref?.();
 }
 function drainSeals(){
  if(sealing){return;}
  const task=(async()=>{
   while(closeRequested){
    closeRequested=false;if(published){continue;}
    await seal([...knownDomains]);
   }
  })();sealing=task;void task.finally(()=>{sealing=null;if(closeRequested){drainSeals();}}).catch(()=>{});
 }
 // A native refresh can be delayed. Seal the rules already in WebKit
 // independently of the next native request or page event.
 let deadlineTimer;
 function cancelDeadline(){
  clearTimeout(deadlineTimer);deadlineTimer=undefined;
 }
 function checkDeadline(snapshot){
  if(!snapshot||published!==snapshot){return;}
  cancelDeadline();
  const delay=cache.remaining(snapshot);
  if(!delay){closePublished(snapshot);return;}
  deadlineTimer=setTimeout(()=>checkDeadline(snapshot),Math.ceil(delay));
  deadlineTimer?.unref?.();
 }
 function armDeadline(snapshot){
  // The named alarm can wake a suspended background. Delivery can be
  // late or belong to an old lease, so always check the published clocks.
  try{
   const alarm=api.alarms.create('safari-policy-deadline',{when:Date.parse(snapshot.policy.expires_at)});
   void Promise.resolve(alarm).catch(()=>{});
  }catch{/* An active background still has its timer. */}
  checkDeadline(snapshot);
  if(published!==snapshot){throw refused();}
 }
 function closePublished(snapshot){
  if(published!==snapshot){return;}
  cancelDeadline();published=null;publishedRoutes.clear();status(null,true);closeRequested=true;drainSeals();
 }
 function observeLater(){
  if(detecting){return;}
  const task=detection.refresh();detecting=task;void task.catch(()=>{});void task.finally(()=>{if(detecting===task){detecting=null;}}).catch(()=>{});
 }
 // A history change can enter a blocked platform without a network request.
 // Keep only the last applied restrictions across a loss of contact. The tab
 // can move while Safari answers, so recheck its current destination locally.
 let platformPolicy=null;
 const checkingTabs=new Map();
 async function checkTab(id,url){
  if(!platformPolicy||!Number.isSafeInteger(id)||id<0||typeof url!=='string'){return;}
  if(!blockedTab(platformPolicy,url)){checkingTabs.delete(id);return;}
  if(checkingTabs.has(id)){return;}
  const ticket={};checkingTabs.set(id,ticket);
  try{
   const tab=await api.tabs.get(id);
   if(checkingTabs.get(id)!==ticket||tab?.id!==id||!platformPolicy||!blockedTab(platformPolicy,tab.url)
    ||tab.pendingUrl&&tab.pendingUrl!==tab.url){return;}
   await api.tabs.update(id,{url:api.runtime.getURL('/blocked.html')});
  }finally{if(checkingTabs.get(id)===ticket){checkingTabs.delete(id);}}
 }
 function changed(id,url){void checkTab(id,url).catch(()=>{});}
 async function applyTabs(blocks,startupTicket){
  checkingTabs.clear();
  platformPolicy=Array.isArray(blocks)&&blocks.length?{config:{blocked_platforms:blocks}}:null;
  const current=platformPolicy;
  if(!current){return;}
  const relevant=()=>platformPolicy===current&&(!startupTicket||startupTicket===dnrTicket);
  // WebKit can miss history notifications when restoring a tab. Bound these
  // extra local reads to the first policy request, never a normal refresh.
  for(const delay of startupTicket?[0,500,1000,2000,4000]:[0]){
   if(!relevant()){return;}
   if(delay){
    await new Promise(resolve=>{const timer=setTimeout(resolve,delay);timer?.unref?.();});
    if(!relevant()){return;}
   }
   const tabs=await api.tabs.query({});
   if(!relevant()){return;}
   for(const tab of tabs){if(blockedTab(current,tab.url)){changed(tab.id,tab.url);}}
  }
 }
 // A history change needs no network request. Recover only the tab blocks
 // already in WebKit while the first native policy is still outstanding.
 // A rule replacement takes precedence even before publication completes.
 async function restoreTabs(){
  const ticket=dnrTicket;
  const rules=await api.declarativeNetRequest.getDynamicRules();
  if(ticket!==dnrTicket||published||platformPolicy){return;}
  const blocks=retainedPlatforms(rules);
  if(blocks.length){await applyTabs(blocks,ticket);}
 }
 api.tabs.onUpdated?.addListener((id,change)=>changed(id,change?.url));
 api.webNavigation.onHistoryStateUpdated?.addListener(details=>{
  if(details.frameId===0){changed(details.tabId,details.url);}
 });
 function refresh(){
  if(refreshing){return refreshing;}
  const task=(async()=>{
   const candidateDomains=new Set(baseDomains);
   try{
    const snapshot=await cache.refresh(),pages=pageDomains(snapshot),domains=guardedDomains(snapshot,pages);
    for(const service of snapshot.policy.config.services){if(service.enabled){for(const host of service.domains){if(domain(host)){candidateDomains.add(host);}}}}
    const {rules,routes}=safariNetworkRules(api,snapshot.policy,domains);
    rules.push(...closedRules(domains));
    const passive=passiveDomains(snapshot,pages);
    const mode=siteKey(pages);
    const {key,reload,ids}=await armPages(new Set([...pages,...passive]),mode);
    for(const host of pages){if(!controlledPages.has(host)){reload.add(host);}}
    for(const host of controlledPages){if(passive.has(host)){reload.add(host);}}
    const receipt=await replace(rules,{snapshot});
    await reloadPages(reload,key,mode,ids,receipt,snapshot);
    retry=null;
    await cache.requireCurrent(snapshot);
    if(dnrTicket!==receipt){throw refused();}
    knownDomains=candidateDomains;publishedRoutes=routes;published=snapshot;armDeadline(snapshot);
    platformRules=rules.filter(keptWhenSealed);
    void applyTabs(platformRules.length?snapshot.policy.config.blocked_platforms:null).catch(()=>{});
    controlledPages=pages;armed=key;
    status(snapshot);observeLater();return snapshot;
   }catch{
    // A late refusal can follow a confirmed local seal. Do not report
    // another failure just because the agent is still unavailable.
    if(published){status(null,true);}
    cancelDeadline();published=null;publishedRoutes.clear();
    await seal([...new Set([...knownDomains,...candidateDomains])]);
    if(!platformPolicy&&platformRules?.length){void applyTabs(retainedPlatforms(platformRules)).catch(()=>{});}
    throw refused();
   }
  })();refreshing=task;void task.catch(()=>{});void task.finally(()=>{if(refreshing===task){refreshing=null;}}).catch(()=>{});return task;
 }
 async function ensure(){
  if(!policy()){await refresh();}
  const snapshot=published;await checkSnapshot(snapshot);return snapshot;
 }
 function eventInput(input,active){
  if(!fields(input,['kind','url','characters','characters_known','prompt','response','files','correlation_id'])||!['navigation','prompt','response'].includes(input.kind)
   ||!Number.isSafeInteger(input.characters)||input.characters<0||input.characters>32768||input.characters_known!==undefined&&typeof input.characters_known!=='boolean'
   ||input.url!==undefined&&(typeof input.url!=='string'||input.url.length>8192)||input.correlation_id!==undefined&&(typeof input.correlation_id!=='string'||(!input.correlation_id.length||input.correlation_id.length>200||/[^a-zA-Z0-9_-]/.test(input.correlation_id)))){throw refused();}
  for(const body of ['prompt','response']){if(Object.hasOwn(input,body)&&(!active.config.collection.store_content||input.kind!==body||typeof input[body]!=='string'||new TextEncoder().encode(input[body]).length>32768)){throw refused();}}
  if(input.files!==undefined&&(!active.config.collection.store_file_names||input.kind!=='prompt'||!Array.isArray(input.files)||input.files.length>20
   ||input.files.some(name=>typeof name!=='string'||!name.length||name.length>200||/[\x00-\x1f\x7f]/.test(name)))){throw refused();}
  if(input.characters_known===false&&input.characters!==0){throw refused();}
  return {...input,action:'observed',labels:[]};
 }
 async function route(message,sender){
  if(!object(message)){throw refused();}
  if(message.type==='safari-redirect'){
   const snapshot=published,destination=publishedRoutes.get(sender?.url);
   if(!fields(message,['type'])||!snapshot||!destination||sender.id!==api.runtime.id||sender.frameId!==0
    ||!Number.isSafeInteger(sender.tab?.id)||sender.tab.id<0){throw refused();}
   await checkSnapshot(snapshot);
   if(publishedRoutes.get(sender.url)!==destination){throw refused();}
   return {ok:true,destination};
  }
  if(message.type==='refresh'){
   if(!fields(message,['type'])||sender?.id!==api.runtime.id||sender.tab||typeof sender.url!=='string'||!sender.url.startsWith(api.runtime.getURL(''))){throw refused();}
   await refresh();return {ok:true};
  }
  const shapes={'safari-passive':['type','binding'],'safari-policy':['type','binding'],'safari-catalog':['type','binding'],'safari-event':['type','binding','event','capture_id'],'safari-control':['type','binding','message']};
  if(!Object.hasOwn(shapes,message.type)||!fields(message,shapes[message.type])||!trustedProvider(sender?.url)){throw refused();}
  // A held request is decided on local state: a native round trip each would stall the page.
  const snapshot=pageRequest(message)&&policy()?published:await ensure();
  if(message.type==='safari-policy'){
   const binding=await documents.bind(sender,snapshot,message.binding);await checkSnapshot(snapshot);
   const controlled=pageDomains(snapshot).has(hostOf(new URL(sender.url)));
   return {ok:true,binding,policy:controlled?snapshot.policy:contentPolicy(snapshot.policy),tool:'safari',request_custody:false,...(controlled?{page_control:true}:{})};
  }
  await documents.requireBound(sender,message.binding,snapshot);checkDocumentSnapshot(snapshot);
  if(message.type==='safari-passive'){
   const host=hostOf(new URL(sender.url));
   if(!passiveDomains(snapshot,pageDomains(snapshot)).has(host)){throw refused();}
   // Read the Agent now. A cached browser lease can outlive a policy change.
   // This read must never replace a published snapshot or extend its deadline.
   const probe=safariPolicyState(native),latest=await probe.refresh();
   checkDocumentSnapshot(snapshot);
   if(latest.authority!==snapshot.authority||latest.policy.version!==snapshot.policy.version
    ||latest.policy.revision!==snapshot.policy.revision||!passiveDomains(latest,pageDomains(latest)).has(host)){
    void refresh().catch(()=>{});
    throw refused();
   }
   await documents.requireBound(sender,message.binding,snapshot);
   checkDocumentSnapshot(snapshot);
   if(probe.current()!==latest){throw refused();}
   return {ok:true,allow:true};
  }
  if(message.type==='safari-catalog'){await checkSnapshot(snapshot);return {ok:true,catalog:detection.catalog()};}
  if(message.type==='safari-control'){
   if(!pageDomains(snapshot).has(hostOf(new URL(sender.url)))){throw refused();}
   return control.handle(message.message,sender,snapshot,()=>checkDocumentSnapshot(snapshot));
  }
  if(!uuid(message.capture_id)||!snapshot.policy.config.collection.enabled){throw refused();}
  const input=eventInput(message.event,snapshot.policy);
  if(input.kind==='navigation'){
   input.url=new URL(sender.url).origin;
   delete input.correlation_id;
  }
  const event=eventForPolicy(input,sender.url,'safari',snapshot.policy);
  if(!event){throw refused();}event.characters_known=input.kind==='navigation'||input.characters_known!==false;
  const result=await detection.dom(event,sender,{capture_id:message.capture_id},snapshot.authority);
  await documents.requireBound(sender,message.binding,snapshot);await checkSnapshot(snapshot);return result;
 }
 const pageRequest=message=>message?.type==='safari-control'&&message.message?.type==='request';
 // One at a time: the document fence admits few callers, and a page sends in bursts.
 let requests=Promise.resolve(),asked=0;
 function handleRequest(message,sender){
  if(asked>=64){return Promise.resolve({ok:false,reason:'safari_browser_busy'});}
  asked++;const task=requests.then(()=>route(message,sender)).catch(()=>({ok:false,reason:'safari_browser_unavailable'})).finally(()=>{asked--;});
  requests=task;return task;
 }
 function handle(message,sender){
  if(pageRequest(message)){return handleRequest(message,sender);}
  if(pending>=8){return Promise.resolve({ok:false,reason:'safari_browser_busy'});}
  pending++;return Promise.resolve().then(()=>route(message,sender)).catch(()=>({ok:false,reason:'safari_browser_unavailable'})).finally(()=>{pending--;});
 }
 api.runtime.onMessage.addListener((message,sender,respond)=>{void handle(message,sender).then(respond).catch(()=>{});return true;});
 api.webNavigation.onCommitted.addListener(details=>{void documents.navigated(details).catch(()=>{});});
 api.tabs.onRemoved.addListener(tab=>{checkingTabs.delete(tab);control.removed(tab);void documents.removed(tab).catch(()=>{});});
 api.alarms.onAlarm.addListener(alarm=>{
  if(alarm.name==='safari-policy-deadline'){checkDeadline(published);}
  if(alarm.name==='safari-policy'){checkDeadline(published);void refresh().catch(()=>{});}
 });
 api.alarms.create('safari-policy',{periodInMinutes:1});
 void restoreTabs().catch(()=>{});
 const ready=refresh().then(()=>true,()=>false);
 return Object.freeze({ready,refresh,handle});
}
