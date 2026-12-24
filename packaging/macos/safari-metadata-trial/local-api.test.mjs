import test from 'node:test';
import assert from 'node:assert/strict';
import {enroll, metadataEvent, submit, trustedPage, verifyPolicy} from './local-api.mjs';

const device = '01234567-1234-4234-8234-0123456789ab';
const id = '12345678-1234-4234-8234-0123456789ab';
const now = Date.now(), iso = ms => new Date(ms).toISOString();
const key = await crypto.subtle.generateKey('Ed25519', true, ['sign','verify']);
const identity = {device_id:device, public_key:Buffer.from(await crypto.subtle.exportKey('raw',key.publicKey)).toString('base64')};
const policy = {version:4,revision:7,issued_at:iso(now-1000),expires_at:iso(now+200000),config:{
  services:[{enabled:true,domains:['claude.ai']},{enabled:false,domains:['chatgpt.com']}],
  dlp_context:{device_id:device},collection:{enabled:true,store_content:true,store_file_names:true}}};
async function envelope(p) {
  const b = Buffer.from(JSON.stringify(p));
  return {payload:b.toString('base64'),signature:Buffer.from(await crypto.subtle.sign('Ed25519',key.privateKey,b)).toString('base64')};
}
test('signed settings for this device yield only observed metadata and a bounded lease',async()=>{
  const result=await verifyPolicy(await envelope(policy),identity,7,now);
  assert.deepEqual(result.config,{services:[{enabled:true,domains:['claude.ai']}],collection:{enabled:true,store_content:false,store_file_names:false}});
  assert.equal(Date.parse(result.expires_at),now+60000);
});
test('wrong recipient, modified signature, rollback and expired leases fail',async()=>{
  const signed=await envelope(policy);
  await assert.rejects(verifyPolicy(signed,{...identity,device_id:id},1,now));
  await assert.rejects(verifyPolicy({...signed,payload:Buffer.from('{}').toString('base64')},identity,1,now));
  await assert.rejects(verifyPolicy(signed,identity,8,now));
  await assert.rejects(verifyPolicy(signed,identity,1,now+200001));
  for (const patch of [{issued_at:iso(now+61000)},{expires_at:iso(now+910000)},{version:3},{revision:-1}]){
    await assert.rejects(verifyPolicy(await envelope({...policy,...patch}),identity,1,now));
  }
});
test('wire projection admits a fixed set of fields and derives identity from the browser',async()=>{
  const local=await verifyPolicy(await envelope(policy),identity,1,now);
  const page='https://claude.ai/chat/'+device+'?q=private#private';
  const event={kind:'prompt',url:page,characters:400,characters_known:true,correlation_id:id};
  const message={capture_id:id,event};
  const result=metadataEvent(message,page,local,iso(now));
  assert.deepEqual(result,{id,occurred_at:iso(now),kind:'prompt',source:'browser',tool:'safari',provider:'claude.ai',
    url:'https://claude.ai',action:'observed',characters:0,characters_known:false,labels:[],policy_revision:7,correlation_id:id,conversation_id:device});
  for (const field of [{prompt:'text'},{response:'text'},{files:['name']},{kind:'upload'},{correlation_id:{image:'x'}}]){
    assert.throws(()=>metadataEvent({...message,event:{...event,...field}},page,local,iso(now)));
  }
  for(const raw of ['https://claude.ai.evil.invalid','https://alice@claude.ai','http://chatgpt.com','https://claude.ai:3000']){
    assert.throws(()=>trustedPage(raw));
  }
  assert.throws(()=>metadataEvent(message,'https://chatgpt.com',local,iso(now)));
  assert.throws(()=>metadataEvent(message,'https://claude.ai/chat/'+id,local,iso(now)));
  assert.throws(()=>metadataEvent({...message,event:{...event,url:'https://unrelated.invalid/'}},page,local,iso(now)));
  const unknown='https://claude.ai/chat/private-title';
  assert.equal(metadataEvent({...message,event:{...event,url:unknown}},unknown,local,iso(now)).conversation_id,undefined);
});
test('all HTTP requests are confined to the fixed local origin, including redirect handling',async t=>{
  const requests=[];
  t.mock.method(globalThis,'fetch',async(url,params)=>{
    requests.push([url,params]);
    const reply=url.endsWith('/v2/enroll')?{device_id:device,credential:'c'.repeat(43)}:{accepted_ids:[id]};
    return Response.json(reply);
  });
  const provision={server_url:'https://localhost:4020',token:'t'.repeat(43),policy_public_key:identity.public_key,expires_at:iso(now+60000)};
  const enrolled=await enroll(provision,'1.0.0');
  await submit(enrolled,{id});
  await assert.rejects(enroll({...provision,server_url:'https://remote.invalid'},'1.0.0'));
  assert.deepEqual(requests.map(([url])=>url),['https://localhost:4020/v2/enroll','https://localhost:4020/v2/events']);
  for(const [,req] of requests){assert.equal(req.redirect,'error');assert.equal(req.credentials,'omit');assert.equal(req.cache,'no-store');}
});
