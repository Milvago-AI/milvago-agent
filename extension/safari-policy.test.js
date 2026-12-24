import test from 'node:test';
import assert from 'node:assert/strict';
import {safariRequirements,safariPolicyState} from './safari-policy.js';
const A='ab'.repeat(32),B='cd'.repeat(32);
function policy(){return {version:4,revision:1,expires_at:new Date(90000).toISOString(),signed_expires_at:new Date(-1000).toISOString(),config:{dlp_control:{enabled:true,journal:true,fingerprint:A},collection:{enabled:true},services:[{id:'synthetic',enabled:true,domains:['ai.example.test']}],browser_control:{schema:1,tool:'safari',request_custody:false,content_services:[0],dlp_services:[0],dlp_inspection_services:[0],target_flags:[[0,'3']]}}};}
function fixture(){let now=0,mono=0,authority=A,next=policy();const transport={async policy(){return {ok:true,browser_authority:authority,policy:next};},async readAuthority(){return authority;}};const state=safariPolicyState(transport,{wall:()=>now,monotonic:()=>mono});return {state,transport,setTime(w,m=w){now=w;mono=m;},set authority(v){authority=v;},set policy(v){next=v;}};}
test('Safari policy consumer distinguishes unavailable inspection from required control',()=>{
 const p=policy();p.config.services[0].domains=['a'.repeat(50)+'.'+'b'.repeat(49)+'.test'];
 for(const [flags,control]of [['9',false],['b',true]]){p.config.browser_control.target_flags=[[0,flags]];p.config.browser_control.content_services=control?[0]:[];p.config.browser_control.dlp_services=control?[0]:[];p.config.dlp_control.enabled=control;
  const [target]=safariRequirements(p);assert.equal(target.inspection,true);assert.equal(target.control,control);assert.equal(target.broker_supported,false);assert.equal(target.legacy,false);}
});
test('Safari policy consumer refuses malformed noncanonical flags and mismatched summaries',()=>{
 const mutations=[p=>p.config.browser_control.request_custody=true,p=>p.config.browser_control.schema=2,p=>p.config.browser_control.tool='chrome',p=>p.config.browser_control.extra=true,
  p=>p.config.browser_control.target_flags=[[0,'B']],p=>p.config.browser_control.target_flags=[[0,'03']],p=>p.config.browser_control.target_flags=[[0,'2']],p=>p.config.browser_control.target_flags=[[0,'8']],
  p=>p.config.browser_control.target_flags=[[0,'b']],p=>p.config.browser_control.target_flags=[[1,'3']],p=>p.config.browser_control.target_flags=[[-1,'3']],p=>p.config.browser_control.target_flags=[[0,'3'],[0,'3']],
  p=>p.config.browser_control.content_services=[],p=>p.config.browser_control.dlp_services=[0,0],p=>p.config.browser_control.dlp_inspection_services=['0'],p=>p.config.services[0].enabled=false,p=>p.config.dlp_control.enabled=false,p=>delete p.config.dlp_control,p=>p.config.dlp_control.fingerprint='invalid'];
 for(const mutate of mutations){const p=policy();mutate(p);assert.throws(()=>safariRequirements(p));}
});
test('Safari policy consumer preserves original indices and first enabled exact domain ownership',()=>{
 const p=policy();p.config.services.push({id:'second',enabled:true,domains:['ai.example.test','second.example.test','second.example.test']});
 Object.assign(p.config.browser_control,{content_services:[0,1],dlp_services:[0,1],dlp_inspection_services:[0,1],target_flags:[[0,'3'],[1,'030']]});
 const targets=safariRequirements(p);assert.equal(targets.length,2);assert.equal(targets[1].domain,1);
 p.config.browser_control.target_flags[1][1]='333';assert.throws(()=>safariRequirements(p));
});
test('Safari policy consumer accepts maximum compact targets without widening service scope',()=>{
 const p=policy();p.config.services=Array.from({length:128},(_,i)=>({id:`s${i}`,enabled:true,domains:Array.from({length:32},(_,j)=>`d${j}.s${i}.test`)}));
 const ids=p.config.services.map((_,i)=>i);Object.assign(p.config.browser_control,{content_services:ids,dlp_services:ids,dlp_inspection_services:ids,target_flags:ids.map(i=>[i,'3'.repeat(32)])});
 assert.equal(safariRequirements(p).length,4096);
 p.config.services.push({enabled:true,domains:['extra.test']});assert.throws(()=>safariRequirements(p));
});
test('Safari policy cache honors the local lease after admitted network policy expiry',async()=>{
 const f=fixture();const active=await f.state.read();assert.equal(active.authority,A);assert.ok(Date.parse(active.policy.signed_expires_at)<0);
 f.setTime(89999);assert.equal(f.state.current(),active);f.setTime(90000);assert.equal(f.state.current(),null);
 f.setTime(89999);assert.equal(f.state.current(),null);
});
test('Safari policy cache is immutable and never exposes mutable native reply ownership',async()=>{
 const f=fixture(),p=policy();f.policy=p;const active=await f.state.refresh();p.config.services[0].domains[0]='other.test';assert.equal(active.policy.config.services[0].domains[0],'ai.example.test');
 assert.throws(()=>{active.policy.config.collection.enabled=false;});assert.throws(()=>{active.requirements[0].control=false;});
});
test('Safari policy cache closes on backward clocks excessive drift and overlong local leases',async()=>{
 for(const [wall,mono]of [[-1,1],[1,-1],[1002,0],[0,1002],[90000,90000]]){const f=fixture();await f.state.refresh();f.setTime(wall,mono);assert.equal(f.state.current(),null);}
 for(const expires of [0,90001,NaN]){const f=fixture(),p=policy();p.expires_at=Number.isFinite(expires)?new Date(expires).toISOString():'invalid';f.policy=p;await assert.rejects(f.state.refresh());assert.equal(f.state.current(),null);}
});
test('Safari policy context rotation invalidates the old cache without adopting the new authority',async()=>{
 const f=fixture(),old=await f.state.read();f.authority=B;await assert.rejects(f.state.requireCurrent(old));assert.equal(f.state.current(),null);
 const fresh=await f.state.read();assert.equal(fresh.authority,B);await assert.rejects(f.state.requireCurrent(old));assert.equal(f.state.current(),fresh);
});
test('Safari an older policy refresh cannot replace or erase a newer native context',async()=>{
 const f=fixture();let release;const held=new Promise(resolve=>{release=resolve;});let first=true;
 f.transport.policy=async()=>{if(first){first=false;await held;return {ok:true,browser_authority:A,policy:policy()};}return {ok:true,browser_authority:B,policy:policy()};};
 const old=f.state.refresh().then(()=>null,e=>e),fresh=await f.state.refresh();release();assert.ok(await old instanceof Error);assert.equal(f.state.current(),fresh);assert.equal(fresh.authority,B);
});
test('Safari a late authority check cannot erase the policy installed by a newer refresh',async()=>{
 const f=fixture();const old=await f.state.refresh();let release;f.transport.readAuthority=()=>new Promise(resolve=>{release=resolve;});
 const check=f.state.requireCurrent(old).then(()=>null,e=>e);f.authority=B;const fresh=await f.state.refresh();release(A);assert.ok(await check instanceof Error);assert.equal(f.state.current(),fresh);
});
test('Safari policy refresh failure cannot keep an unverified policy active',async()=>{
 const f=fixture();await f.state.refresh();f.transport.policy=async()=>{throw Error('synthetic');};await assert.rejects(f.state.refresh());assert.equal(f.state.current(),null);
});
test('Safari a policy refresh begun before an observed clock fault cannot reopen the closed cache',async()=>{
 const f=fixture();await f.state.refresh();let release;f.transport.policy=()=>new Promise(resolve=>{release=resolve;});
 const pending=f.state.refresh().then(()=>null,e=>e);f.setTime(1002,0);assert.equal(f.state.current(),null);f.setTime(0,0);
 release({ok:true,browser_authority:A,policy:policy()});assert.ok(await pending instanceof Error);assert.equal(f.state.current(),null);
 f.transport.policy=async()=>({ok:true,browser_authority:A,policy:policy()});assert.equal((await f.state.read()).authority,A);
});
test('Safari a refused native context check closes only the policy it checked',async()=>{
 const f=fixture();await f.state.refresh();f.transport.readAuthority=async()=>{throw Error('synthetic refusal');};
 await assert.rejects(f.state.requireCurrent());assert.equal(f.state.current(),null);
 f.transport.readAuthority=async()=>A;await f.state.refresh();let reject;
 f.transport.readAuthority=()=>new Promise((_,no)=>{reject=no;});const pending=f.state.requireCurrent().then(()=>null,e=>e);
 f.authority=B;const fresh=await f.state.refresh();reject(Error('late synthetic refusal'));assert.ok(await pending instanceof Error);assert.equal(f.state.current(),fresh);
});
test('Safari a service requirement cannot omit or weaken another domain owned by that same service',()=>{
 for(const flags of ['30','31']){
  const p=policy();p.config.services[0].domains.push('second.example.test');p.config.browser_control.target_flags=[[0,flags]];assert.throws(()=>safariRequirements(p));
 }
});

test('Safari v5 verifies DLP and clips the content lease to the signed expiry',async()=>{
 const f=fixture(),p=policy();
 p.version=5;p.issued_at=new Date(-1000).toISOString();p.signed_expires_at=new Date(30000).toISOString();
 p.config.services[0].mode='block';f.policy=p;
 const snapshot=await f.state.refresh();
 assert.equal(Date.parse(snapshot.policy.expires_at),30000);
 f.setTime(30000);assert.equal(f.state.current(),null);
 f.setTime(0);delete p.config.dlp_control;await assert.rejects(f.state.refresh());
});
