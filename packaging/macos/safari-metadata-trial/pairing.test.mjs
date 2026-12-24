import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

// The build copies safari-documents.js from the regular extension. Run this
// test against the assembled Resources directory to check the actual imports.
const root = process.env.MILVAGO_TRIAL_RESOURCES;
test('the toolbar opens a standalone enrollment tab and only that page may pair', {skip:!root}, async t => {
  const {pathToFileURL} = await import('node:url');
  const base = pathToFileURL(root.endsWith('/') ? root : root + '/');
  const manifest = JSON.parse(await readFile(new URL('manifest.json', base)));
  const popup = await readFile(new URL(manifest.browser_action.default_popup, base),'utf8');
  assert.match(popup,/Ouvrir l’enrôlement/);
  assert.doesNotMatch(popup,/type="file"/);
  assert.doesNotMatch(await readFile(new URL('status.js',base),'utf8'),/window\.close\s*\(/);
  assert.match(await readFile(new URL('pair.html',base),'utf8'),/type="file"/);
  const apiID = 'local-safari-extension', opened = [], vault = [];
  let receive, saved;
  const getURL = path => 'safari-web-extension://fixture/' + path;
  globalThis.browser = {
    runtime:{id:apiID,getURL,getManifest:()=>manifest,onMessage:{addListener:fn=>{receive=fn;}},
      sendNativeMessage:async (_,msg)=>{
        vault.push(msg.op);
        if (msg.op === 'load') return {ok:true,identity:saved};
        assert.equal(msg.op,'create');
        saved = msg.identity;
        return {ok:true};
      }},
    storage:{session:{get:async()=>({})}},
    tabs:{create:async opts=>opened.push(opts),onRemoved:{addListener(){}}},
    webNavigation:{getFrame:async()=>null,onCommitted:{addListener(){}}},
  };
  try {
    await import(new URL(manifest.background.scripts[0],base));
    const action = {id:apiID,url:getURL('status.html')};
    assert.deepEqual(await receive({type:'open-pair'},action),{ok:true});
    assert.deepEqual(opened,[{url:getURL('pair.html')}]);
    const tab = {id:apiID,url:getURL('pair.html'),frameId:0,tab:{id:4}};
    assert.deepEqual(await receive({type:'status'},tab),{ok:true,paired:false});
    for(const sender of [action,{...tab,frameId:1},{...tab,tab:{id:4,incognito:true}},{...tab,id:'foreign'}]) {
      assert.equal((await receive({type:'pair',provision:{}},sender)).ok,false);
    }
    assert.deepEqual(vault,['load']);
    const provision = {server_url:'https://localhost:4020',token:'t'.repeat(43),
      expires_at:new Date(Date.now()+60000).toISOString(),policy_public_key:Buffer.alloc(32,1).toString('base64')};
    const device = {device_id:'01234567-1234-4234-8234-0123456789ab',credential:'c'.repeat(43)};
    let quotaReached = true;
    const fetch = t.mock.method(globalThis,'fetch',async (url,options)=>{
      assert.equal(url,'https://localhost:4020/v2/enroll');
      assert.equal(JSON.parse(options.body).version,manifest.version);
      if (quotaReached) return Response.json({error:'device_limit_reached'},{status:409});
      return Response.json(device);
    });
    for (const url of ['https://unrelated.invalid/','https://claude.ai/','https://chatgpt.com/']) {
      assert.equal((await receive({type:'pair',provision},{...tab,url})).ok,false);
    }
    assert.equal(fetch.mock.callCount(),0);
    assert.equal(saved,undefined);
    assert.deepEqual(await receive({type:'pair',provision},tab),{ok:false,reason:'device_limit_reached'});
    assert.equal(saved,undefined);
    quotaReached = false;
    assert.deepEqual(await receive({type:'pair',provision},tab),{ok:true});
    assert.deepEqual(saved,{...device,public_key:provision.policy_public_key});
    assert.deepEqual(await receive({type:'status'},action),{ok:true,paired:true});
    assert.equal((await receive({type:'pair',provision},tab)).ok,false);
    assert.equal(fetch.mock.callCount(),2);
  } finally { delete globalThis.browser; }
});
