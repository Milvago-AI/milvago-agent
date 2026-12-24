import {validPolicy,browserLease} from './policy.js';
const AUTHORITY=/^[0-9a-f]{64}$/,LEASE_MS=90000;
const refused=()=>new Error('Safari policy unavailable');
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
function brokerDomain(domain){
 return typeof domain==='string'&&domain.length<=100&&domain.includes('.')&&domain.split('.').every(label=>label.length>=1&&label.length<=63&&!/[^a-z0-9-]/.test(label)&&label[0]!=='-'&&!label.endsWith('-'));
}
function equalIndices(value,expected){return Array.isArray(value)&&value.length===expected.length&&value.every((item,i)=>Number.isSafeInteger(item)&&item===expected[i]);}
// These are requirements supplied by the Agent, never successful inspection or
// permission. In particular flag 9 means unavailable observation, not a block.
export function safariRequirements(policy){
 const config=policy?.config,services=config?.services,control=config?.browser_control;
 if(!Array.isArray(services)||services.length>128||!object(control)||control.schema!==1||control.tool!=='safari'||control.request_custody!==false
  ||Object.keys(control).some(key=>!['schema','tool','request_custody','content_services','dlp_services','dlp_inspection_services','target_flags','page_control'].includes(key))
  ||Object.hasOwn(control,'page_control')&&control.page_control!==true
  ||!Array.isArray(control.target_flags)||control.target_flags.length>services.length){throw refused();}
 const owners=new Map();
 for(let i=0;i<services.length;i++){
  const service=services[i];if(!object(service)||typeof service.enabled!=='boolean'||!Array.isArray(service.domains)||service.domains.some(domain=>typeof domain!=='string')){throw refused();}
  if(service.enabled){for(const domain of service.domains){if(!owners.has(domain)){owners.set(domain,i);}}}
 }
 const content=[],dlp=[],inspection=[],targets=[];let previous=-1;
 for(const row of control.target_flags){
  if(!Array.isArray(row)||row.length!==2){throw refused();}
  const [index,hex]=row;
  if(!Number.isSafeInteger(index)||index<=previous||index>=services.length||!services[index].enabled||typeof hex!=='string'
   ||hex.length!==services[index].domains.length||!/^[0-9a-f]+$/.test(hex)){throw refused();}
  previous=index;const mask=Number.parseInt([...hex].find(digit=>digit!=='0')||'0',16)&7;const seen=new Set();let any=false,hasContent=false,hasDlp=false,hasInspection=false;
  for(let j=0;j<hex.length;j++){
   const bits=Number.parseInt(hex[j],16),domain=services[index].domains[j],owned=owners.get(domain)===index&&!seen.has(domain);seen.add(domain);
   if(bits===0){if(owned){throw refused();}continue;}
   if(!owned||!(bits&7)||(bits&7)!==mask||(bits&2)&&!(bits&1)||!!(bits&8)===brokerDomain(domain)){throw refused();}
   any=true;hasContent||=!!(bits&6);hasDlp||=!!(bits&2);hasInspection||=!!(bits&1);
   targets.push(Object.freeze({service:index,domain:j,inspection:!!(bits&1),control:!!(bits&2),legacy:!!(bits&4),broker_supported:!(bits&8)}));
  }
  if(!any){throw refused();}
  if(hasContent){content.push(index);}if(hasDlp){dlp.push(index);}if(hasInspection){inspection.push(index);}
 }
 if(!equalIndices(control.content_services,content)||!equalIndices(control.dlp_services,dlp)||!equalIndices(control.dlp_inspection_services,inspection)){throw refused();}
 const dlpControl=config.dlp_control;
 if((policy.version>=4||dlpControl!==undefined)&&(!object(dlpControl)||typeof dlpControl.enabled!=='boolean'
  ||dlpControl.enabled!==(dlp.length>0)||typeof dlpControl.journal!=='boolean'||typeof dlpControl.fingerprint!=='string'||dlpControl.fingerprint.length!==64||!AUTHORITY.test(dlpControl.fingerprint))){throw refused();}
 return Object.freeze(targets);
}
function freeze(value){if(value&&typeof value==='object'){for(const child of Object.values(value)){freeze(child);}Object.freeze(value);}return value;}
// Policy stays in this worker, together with its native context and original
// clocks. Renewing the Agent's local lease is independent of network freshness.
export function safariPolicyState(transport,{wall=()=>Date.now(),monotonic=()=>performance.now()}={}){
 let active=null,ticket=null;
 // During a refresh the browser may still enforce the previous snapshot.
 // Its deadline is independent of the candidate being authenticated.
 function remaining(snapshot){
  const now=wall(),mono=monotonic(),elapsed=mono-snapshot.mono,wallElapsed=now-snapshot.wall;
  if(!Number.isFinite(now)||!Number.isFinite(mono)||elapsed<0||wallElapsed<0||Math.abs(elapsed-wallElapsed)>1000){return 0;}
  return Math.max(0,snapshot.duration-Math.max(elapsed,wallElapsed));
 }
 function current(){
  if(!active){return null;}
  if(!remaining(active)){active=null;ticket=null;return null;}
  return active;
 }
 async function refresh(){
  const own={};ticket=own;
  try{
   const reply=await transport.policy();if(ticket!==own){throw refused();}
   const now=wall(),mono=monotonic(),policy=reply?.policy,duration=Date.parse(policy?.expires_at)-now;
   if(!object(reply)||reply.ok!==true||typeof reply.browser_authority!=='string'||reply.browser_authority.length!==64||!AUTHORITY.test(reply.browser_authority)
    ||!object(policy)||![2,3,4,5].includes(policy.version)||!validPolicy(policy,now)||!Number.isFinite(now)||!Number.isFinite(mono)||duration<=0||duration>LEASE_MS){throw refused();}
   const requirements=safariRequirements(policy),leased=browserLease(policy);
   // The transport produced a JSON copy; copy again before retaining so callers
   // holding a mock or an adapter reply cannot later mutate the active policy.
   active=Object.freeze({policy:freeze(structuredClone(leased)),requirements,authority:reply.browser_authority,wall:now,mono,duration:Date.parse(leased.expires_at)-now,ticket:own});
   return active;
  }catch(error){if(ticket===own){active=null;}throw refused();}
 }
 async function requireCurrent(expected){
  const before=current();if(!before||expected!==undefined&&expected!==before){throw refused();}
  let authority;
  try{authority=await transport.readAuthority();}
  catch{if(current()===before){active=null;if(ticket===before.ticket){ticket=null;}}throw refused();}
  // An old reply may not clear or adopt a newer refresh's policy.
  if(current()!==before){throw refused();}
  if(authority!==before.authority){active=null;ticket=null;throw refused();}
  return before;
 }
 return Object.freeze({current,remaining,refresh,requireCurrent,async read(){const before=current()||await refresh();return requireCurrent(before);}});
}
