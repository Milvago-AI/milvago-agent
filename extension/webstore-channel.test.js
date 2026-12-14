import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, createHash} from 'node:crypto';
import {mkdtemp, writeFile, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {channelIdentity, verifyRuntime} from './webstore-channel.js';

test('a channel binds its own edition and public key before a release build', () => {
  const key = generateKeyPairSync('rsa', {modulusLength:2048}).publicKey.export({format:'der',type:'spki'});
  const item_id = [...createHash('sha256').update(key).digest().subarray(0,16)].map(b=>String.fromCharCode(97+(b>>4),97+(b&15))).join('');
  const identity = {format:1,edition:'community',publisher_id:'synthetic-publisher',item_id,public_key:key.toString('base64')};
  assert.equal(channelIdentity(identity,'community'), item_id);
  assert.throws(()=>channelIdentity(identity,'enterprise'), /edition/);
  assert.throws(()=>channelIdentity({...identity,item_id:'a'.repeat(32)},'community'), /does not match/);
  assert.throws(()=>channelIdentity({...identity,extra:true},'community'), /format/);
});

test('Store and local bundles share exact runtime bytes, permissions and release version', async () => {
  const directory = await mkdtemp(join(tmpdir(),'milvago-store-channel-'));
  const manifest = {manifest_version:3,version:'1.2.3',name:'Synthetic',description:'Synthetic',permissions:['nativeMessaging','webRequestBlocking']};
  const local = {...manifest,key:'synthetic-public-key',update_url:'http://127.0.0.1/update.xml'};
  const package_ = {version:'1.2.3',files:new Map([['manifest.json',Buffer.from(JSON.stringify(manifest))],['runtime.js',Buffer.from('synthetic runtime')]])};
  try {
    await writeFile(join(directory,'manifest.json'),JSON.stringify(local));
    await writeFile(join(directory,'runtime.js'),'synthetic runtime');
    await verifyRuntime(package_,directory);
    await writeFile(join(directory,'runtime.js'),'changed runtime');
    await assert.rejects(verifyRuntime(package_,directory), /runtime differs/);
    await writeFile(join(directory,'runtime.js'),'synthetic runtime');
    await writeFile(join(directory,'manifest.json'),JSON.stringify({...local,version:'1.2.4'}));
    await assert.rejects(verifyRuntime(package_,directory), /versions differ/);
    await writeFile(join(directory,'manifest.json'),JSON.stringify({...local,permissions:[]}));
    await assert.rejects(verifyRuntime(package_,directory), /manifest differs/);
    const hostile = {...package_,files:new Map([['manifest.json',package_.files.get('manifest.json')],['../outside',Buffer.from('x')]])};
    await writeFile(join(directory,'manifest.json'),JSON.stringify(local));
    await assert.rejects(verifyRuntime(hostile,directory), /filename/);
  } finally {await rm(directory,{recursive:true,force:true});}
});
