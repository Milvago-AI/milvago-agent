import test from 'node:test';import assert from 'node:assert/strict';import {trustedProvider,networkRules} from './policy.js';
test('browser sender cannot impersonate an AI provider with a suffix or user info',()=>{assert.equal(trustedProvider('https://chatgpt.com/'),'chatgpt.com');for(const u of ['https://chatgpt.com.other.test/','https://chatgpt.com@other.test/','http://chatgpt.com/']){assert.equal(trustedProvider(u),null);}});
test('expired policies cannot replace restrictions',()=>{assert.throws(()=>networkRules({version:1,revision:2,expires_at:'2000-01-01T00:00:00Z',rules:[]}));});
test('network restrictions remain within explicitly granted provider scope',()=>{const r=networkRules({version:1,revision:1,expires_at:'2099-01-01T00:00:00Z',rules:[{enabled:true,action:'block',domain:'chatgpt.com'},{enabled:true,action:'block',domain:'example.test'},{enabled:false,action:'block',domain:'claude.ai'}]});assert.equal(r.length,2);for(const rule of r){assert.deepEqual(rule.condition.requestDomains,['chatgpt.com']);}});

test('global service restrictions seal API destinations without a model rule or blocking permission',()=>{
 for(const mode of ['block','redirect']){
  const p={version:3,revision:1,expires_at:'2099-01-01T00:00:00Z',config:{model_access:[],services:[{id:'chatgpt',enabled:true,mode,domains:['chatgpt.com']},{id:'claude',enabled:true,mode,domains:['claude.ai']}]}};
  const domains=networkRules(p).flatMap(r=>r.condition.requestDomains);
  assert.ok(domains.includes('api.openai.com'));assert.ok(domains.includes('api.anthropic.com'));
 }
});

function hybridPolicy(){
 const now=Date.now();
 return {version:5,revision:14,issued_at:new Date(now-1000).toISOString(),
  expires_at:new Date(now+85000).toISOString(),signed_expires_at:new Date(now+600000).toISOString(),
  config:{collection:{enabled:true,store_content:false,store_file_names:false},
   dlp_control:{enabled:false,journal:true,fingerprint:'a'.repeat(64)},model_access:[],
   services:[{id:'chatgpt',enabled:true,mode:'observe',domains:['chatgpt.com']},
    {id:'claude',enabled:true,mode:'block',domains:['claude.ai']}]}};
}
test('v5 projection preserves the signed organization rules and revision on events',async()=>{
 const {eventForPolicy,validPolicy}=await import('./policy.js');
 const p=hybridPolicy();
 assert.equal(validPolicy(p),true);
 const rules=networkRules(p);
 assert.ok(rules.some(r=>r.action.type==='redirect'&&r.action.redirect.extensionPath==='/blocked.html?service=claude.ai'));
 assert.ok(rules.some(r=>r.action.type==='block'&&r.condition.requestDomains.includes('claude.ai')));
 assert.ok(!rules.some(r=>r.condition.requestDomains.includes('chatgpt.com')));
 const e=eventForPolicy({kind:'navigation',action:'observed',characters:0},'https://chatgpt.com/','firefox',p);
 assert.equal(e.policy_revision,14);
});
test('v5 projection rejects malformed controls, bad leases, unsafe revisions and unknown versions',async()=>{
 const {validPolicy}=await import('./policy.js');
 for(const change of [p=>p.version=6,p=>p.version='5',p=>p.revision=Number.MAX_SAFE_INTEGER+1,p=>p.revision=0,
  p=>delete p.signed_expires_at,p=>p.signed_expires_at='yesterday',p=>p.signed_expires_at=new Date(0).toISOString(),
  p=>p.expires_at=new Date(Date.now()+120000).toISOString(),p=>p.issued_at=p.signed_expires_at,
  p=>delete p.config.dlp_control,p=>p.config.dlp_control.enabled='false',p=>p.config.dlp_control.fingerprint='xx',
  p=>p.config.services=[],p=>p.config.services[1].mode='bogus',p=>p.config.services[0].domains=[{}],
  p=>p.config.collection.enabled=1,p=>p.config.model_access=[null]]){
  const p=hybridPolicy();change(p);
  assert.equal(validPolicy(p),false);assert.throws(()=>networkRules(p));
 }
});

test('active v5 model rules preserve the edition boundary',async()=>{
 const {validPolicy}=await import('./policy.js');
 const p=hybridPolicy();
 p.config.model_access=[{platform_id:'chatgpt',channel:'browser',mode:'denylist',models:['model-test']}];
 assert.equal(validPolicy(p),false);
});

test('v5 authorization ends at the earlier of the signed and local deadlines',async()=>{
 const {validPolicy,browserLease}=await import('./policy.js');
 const start=Date.UTC(2030,0,1);
 const iso=ms=>new Date(start+ms).toISOString();
 for(const [local,signed] of [[90000,45000],[45000,90000],[90000,90000]]){
  const policy={...hybridPolicy(),issued_at:iso(signed-900000),expires_at:iso(local),signed_expires_at:iso(signed)};
  const end=start+Math.min(local,signed);
  const projected=browserLease(policy);
  assert.equal(projected.expires_at,new Date(end).toISOString());
  assert.equal(policy.expires_at,iso(local));
  for(const candidate of [policy,projected]){
   assert.equal(validPolicy(candidate,end-1),true);
   assert.ok(networkRules(candidate,end-1).length>0);
   for(const at of [end,end+1]){
    assert.equal(validPolicy(candidate,at),false);
    assert.throws(()=>networkRules(candidate,at),/Policy unavailable/);
   }
  }
 }
});
