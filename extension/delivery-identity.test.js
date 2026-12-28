// A capture's identity is created once, dated, and reused by every retry.
import test from 'node:test';
import assert from 'node:assert/strict';
import './adapters.js';
import {newDeliveryIdentity,Fusion} from './detection.js';

const V7=/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const V4=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const date=id=>Number.parseInt(id.replaceAll('-','').slice(0,12),16);
const event={provider:'synthetic.invalid',kind:'prompt',action:'observed',characters:3};

test('the identity starts with its date and passes the receipt check',()=>{
 for(const now of [0,1,1645557742000,0xffffffffffff]){
  const id=newDeliveryIdentity(now);
  assert.match(id,V7);assert.equal(date(id),now);assert.ok(globalThis.MilvagoAdapters.RECEIPT_ID.test(id));
 }
 assert.equal(new Set(Array.from({length:4096},()=>newDeliveryIdentity(1))).size,4096);
});
test('a clock no identity can carry never loses the capture',async()=>{
 for(const now of [undefined,-1,NaN,Infinity,1.5,0x1000000000000,'image/png',null,{},new Uint8Array(8)]){assert.match(newDeliveryIdentity(now),V4,String(now));}
 const sent=[],fusion=new Fusion(async(value,id)=>{sent.push(id);},()=>-1);
 await fusion.add(event,'synthetic-document',null,'network',true);
 assert.equal(sent.length,1);assert.match(sent[0],V4);
});
test('a lost answer and a month offline leave the identity unchanged',async()=>{
 const first=1645557742000;let now=first,stored=[];const sent=[];
 const persist=async rows=>{stored=structuredClone(rows);};
 const before=new Fusion(async(value,id)=>{sent.push(id);throw new Error('lost answer');},()=>now,persist);
 await assert.rejects(before.add(event,'synthetic-document',null,'network',true,'synthetic-authority'),/lost answer/);
 now+=31*86400000;
 const after=new Fusion(async(value,id)=>{sent.push(id);},()=>now,persist);
 after.restore(stored);await after.flush();
 assert.equal(sent.length,2);assert.equal(sent[0],sent[1]);assert.equal(date(sent[0]),first);assert.deepEqual(stored,[]);
});
test('identities given before the update keep their form',async()=>{
 for(const version of ['4','7','8']){
  const id=`12345678-1234-${version}234-8234-123456789012`,sent=[];let offline=true;
  const fusion=new Fusion(async(value,delivery)=>{sent.push(delivery);if(offline){throw new Error('offline');}},()=>10);
  await assert.rejects(fusion.add(event,'synthetic-document',null,'dom',true,'synthetic-authority',id),/offline/);
  offline=false;await fusion.resume(event,'synthetic-document',id,'synthetic-authority');
  assert.deepEqual(sent,[id,id]);
 }
});
