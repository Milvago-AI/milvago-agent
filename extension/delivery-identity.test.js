import test from 'node:test';
import assert from 'node:assert/strict';
import {newDeliveryIdentity,Fusion} from './detection.js';

const timestamp=id=>Number.parseInt(id.replaceAll('-','').slice(0,12),16);
const clone=value=>JSON.parse(JSON.stringify(value));
const event={provider:'synthetic.invalid',kind:'prompt',action:'observed',characters:3};

test('UUIDv7 uses the RFC9562 timestamp and version/variant layout',t=>{
 t.mock.method(crypto,'getRandomValues',bytes=>{bytes.set([0,0,0,0,0,0,0xcc,0xc3,0x18,0xc4,0xdc,0x0c,0x0c,0x07,0x39,0x8f]);return bytes;});
 const id=newDeliveryIdentity(1645557742000);
 assert.equal(id,'017f22e2-79b0-7cc3-98c4-dc0c0c07398f');
 assert.equal(timestamp(id),1645557742000);
 assert.equal(globalThis.MilvagoAdapters.RECEIPT_ID.test(id),true,'the capture guard must accept the delivery token it receives');
 assert.match(newDeliveryIdentity(0),/^00000000-0000-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-/);
 assert.match(newDeliveryIdentity(0xffffffffffff),/^ffffffff-ffff-7/);
});

test('invalid clocks and unavailable secure randomness never admit a pending intent',async t=>{
 for(const now of [undefined,-1,NaN,Infinity,1.5,0x1000000000000,'image/png',null,{},new Uint8Array(8)]){
  assert.throws(()=>newDeliveryIdentity(now),/timestamp/);
  let writes=0,emits=0;
  const fusion=new Fusion(async()=>{emits++;},()=>now,async()=>{writes++;});
  await assert.rejects(fusion.add(event,'synthetic-document',null,'dom'),/timestamp/);
  assert.equal(writes,0);assert.equal(emits,0);assert.equal(fusion.pending.length,0);
 }
 t.mock.method(crypto,'getRandomValues',()=>{throw Error('synthetic CSPRNG unavailable');});
 let writes=0;
 const fusion=new Fusion(async()=>assert.fail('unexpected emit'),()=>123,async()=>{writes++;});
 await assert.rejects(fusion.prepare(event,'synthetic-document'),/CSPRNG/);
 assert.equal(writes,0);assert.equal(fusion.pending.length,0);
});

test('a persisted UUIDv7 survives a lost acknowledgement and a month offline unchanged',async()=>{
 const first=1645557742000;let now=first,durable=[],delivered;
 const original=new Fusion(async(value,id)=>{delivered={value:clone(value),id};throw Error('lost acknowledgement');},()=>now,async rows=>{durable=clone(rows);});
 await assert.rejects(original.add(event,'synthetic-document',null,'network',true,'synthetic-authority'),/acknowledgement/);
 assert.equal(timestamp(durable[0].id),first);assert.equal(durable[0].attempted,true);
 assert.ok(!Object.hasOwn(durable[0],'digest'));
 now+=31*86400000;
 let retry;
 const reopened=new Fusion(async(value,id)=>{retry={value:clone(value),id};},()=>now,async rows=>{durable=clone(rows);});
 reopened.restore(durable);await reopened.flush();
 assert.deepEqual(retry,delivered);assert.equal(timestamp(retry.id),first);assert.deepEqual(durable,[]);
});

test('legacy v4/v8 and explicit v7 capture identities retain their exact retry namespace',async()=>{
 for(const version of ['4','7','8']){
  const id=`12345678-1234-${version}234-8234-123456789012`;
  const calls=[];let reject=true;
  const fusion=new Fusion(async(value,delivery)=>{calls.push(delivery);if(reject)throw Error('offline');},()=>10,async()=>{});
  await assert.rejects(fusion.add(event,'synthetic-document',null,'dom',true,'synthetic-authority',id),/offline/);
  reject=false;await fusion.resume(event,'synthetic-document',id,'synthetic-authority');
  assert.deepEqual(calls,[id,id]);
 }
});


test('a temporal contract is durable before emit and never inferred again from a new policy',async()=>{
 let format=2,rows=[],sent=[],fail=true,now=1645557742000;
 const first=new Fusion(async(value,id,retry,submission,authority,observed,deliveryFormat)=>{
  sent.push({id,deliveryFormat});assert.equal(rows[0].delivery_format,2);
  if(fail){throw Error('lost temporal ack');}
 },()=>now,async next=>{rows=clone(next);},()=>format);
 await assert.rejects(first.add(event,'synthetic-document',null,'network',true,'synthetic-authority'),/lost temporal/);
 assert.equal(rows[0].delivery_format,2);assert.equal(first.deliveryFormat(rows[0].id),2);
 const token=rows[0].id;now+=31*86400000;format=undefined;fail=false;
 const reopened=new Fusion(async(value,id,retry,submission,authority,observed,deliveryFormat)=>{sent.push({id,deliveryFormat});},()=>now,async next=>{rows=clone(next);},()=>format);
 reopened.restore(rows);await reopened.flush();
 assert.deepEqual(sent,[{id:token,deliveryFormat:2},{id:token,deliveryFormat:2}]);assert.deepEqual(rows,[]);
 const old={id:token,event,authority:'synthetic-authority',identity:'synthetic-document',source:'network',at:0,attempted:true};
 let legacyFormat='unset';const legacy=new Fusion(async(value,id,retry,submission,authority,observed,deliveryFormat)=>{legacyFormat=deliveryFormat;},()=>now,async()=>{},()=>2);
 legacy.restore([old]);await legacy.flush();assert.equal(legacyFormat,undefined,'upgrade renamed an old v7 intent');
});

test('receipt resume preserves its original contract and refuses malformed substitutions before IO',async()=>{
 const token='017f22e2-79b0-7cc3-98c4-dc0c0c07398f';let rows=[],calls=0;
 const fusion=new Fusion(async(value,id,retry,submission,authority,observed,deliveryFormat)=>{calls++;assert.equal(deliveryFormat,2);throw Error('offline');},()=>10,async next=>{rows=clone(next);});
 await assert.rejects(fusion.resume(event,'synthetic-document',token,'synthetic-authority',2),/offline/);
 assert.equal(rows[0].delivery_format,2);
 await assert.rejects(fusion.resume(event,'synthetic-document',token,'synthetic-authority'),/format changed/);
 assert.equal(calls,1);
 for(const bad of [null,0,1,3,'2',{},[],NaN,Infinity]){
  const probe=new Fusion(async()=>assert.fail('unexpected delivery'),()=>10,async()=>assert.fail('unexpected write'));
  await assert.rejects(probe.resume(event,'synthetic-document',token,'synthetic-authority',bad),/format/);
  assert.throws(()=>probe.restore([{id:token,event,identity:'synthetic-document',source:'network',at:0,attempted:true,delivery_format:bad}]),/format/);
 }
 for(const id of [token.toUpperCase(),token.replace('-7cc3-','-4cc3-')]){
  await assert.rejects(new Fusion(async()=>{},()=>10).resume(event,'synthetic-document',id,'synthetic-authority',2),/format/);
 }
});
