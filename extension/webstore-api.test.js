import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, createHash} from 'node:crypto';
import {mkdtemp, writeFile, readFile, rm, symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {storeClient, oauthClient, exchangeCode, publicIdentity, storeScope} from './webstore-api.js';
import {configuration, preparedPackage, writeNewJson} from './webstore-files.js';
import {webStorePackage} from './webstore-package.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const spec = {community:{key:'extension-key.txt', id:'extension-id.txt', rules:'model-rules.js', name:'Milvago Browser Community'}};
const sourceVersion = JSON.parse(await readFile(join(root,'extension/manifest.json'),'utf8')).version;
const version = sourceVersion.split('.').map((v,i) => i === 2 ? Number(v)+1 : v).join('.');
const prepared = await webStorePackage(root,'community',version,spec);
const key = generateKeyPairSync('rsa',{modulusLength:2048}).publicKey.export({format:'der',type:'spki'});
const publicKey = key.toString('base64');
const itemId = [...createHash('sha256').update(key).digest().subarray(0,16)].map(b => String.fromCharCode(97+(b>>4),97+(b&15))).join('');
const config = {edition:'community',expected_email:'publisher@example.invalid',publisher_id:'synthetic-publisher',item_id:itemId,version};
const name = `publishers/${config.publisher_id}/items/${itemId}`;
const client = {client_id:'123456789-synthetic.apps.googleusercontent.com',client_secret:'synthetic-client-secret'};
const tokens = {refresh_token:'synthetic-refresh-token'};
const json = (value,status=200) => new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});
const status = extra => ({name,itemId,publicKey,...extra});
function fake(handler) {
  const calls=[];
  return {calls, request:async (url,options) => {
    calls.push({url,options});
    assert.equal(options.redirect,'error');
    assert.ok(options.signal instanceof AbortSignal);
    if(url==='https://oauth2.googleapis.com/token'){return json({access_token:'synthetic-access-token',token_type:'Bearer',scope:storeScope});}
    if(url==='https://openidconnect.googleapis.com/v1/userinfo'){return json({email:config.expected_email,email_verified:true});}
    return handler(url,options);
  }};
}
async function fixture() {
  const path=await mkdtemp(join(tmpdir(),'milvago-webstore-api-'));
  await writeFile(join(path,'package.zip'),prepared.bytes);
  await writeNewJson(join(path,'package.zip.json'),prepared.metadata);
  const document={format:1,...config,client_file:'oauth-client.json',token_file:'oauth-tokens.json',archive_file:'package.zip',receipt_file:'package.zip.json',identity_file:'chrome-identity.json'};
  await writeNewJson(join(path,'webstore-config.json'),document);
  return {path,document,config:await configuration(join(path,'webstore-config.json'),['community'])};
}

test('the API validates the Google account, target and public key before posting the exact ZIP',async()=>{
  const transport=fake((url,options)=> options.method==='POST' ? json({name,itemId,crxVersion:version,uploadState:'SUCCEEDED'}) : json(status()));
  const api=await storeClient(config,client,tokens,transport.request);
  const package_={bytes:prepared.bytes,version,sha256:prepared.metadata.sha256};
  const result=await api.upload(package_);
  assert.equal(result.version_verified,true);
  assert.equal(result.sha256,prepared.metadata.sha256);
  assert.equal(transport.calls.length,4);
  assert.equal(transport.calls[2].url,`https://chromewebstore.googleapis.com/v2/${name}:fetchStatus`);
  const upload=transport.calls[3];
  assert.equal(upload.url,`https://chromewebstore.googleapis.com/upload/v2/${name}:upload`);
  assert.deepEqual(upload.options.body,prepared.bytes);
  assert.equal(upload.options.headers.Authorization,'Bearer synthetic-access-token');
});

test('submission requests staged review, keeps warnings blocking and cannot publish immediately',async()=>{
  const transport=fake((_url,options)=> options.method==='POST' ? json({name,itemId,state:'PENDING_REVIEW'}) : json(status()));
  const api=await storeClient(config,client,tokens,transport.request);
  assert.equal((await api.submit()).publication,'staged-after-review');
  assert.deepEqual(JSON.parse(transport.calls.at(-1).options.body),{publishType:'STAGED_PUBLISH',skipReview:false,blockOnWarnings:true});
  assert.equal(transport.calls.at(-1).url,`https://chromewebstore.googleapis.com/v2/${name}:publish`);
});

test('another or unverified Google account never reaches the Web Store API',async()=>{
  for(const account of [{email:'other@example.invalid',email_verified:true},{email:config.expected_email,email_verified:false},{}]){
    const calls=[];
    await assert.rejects(storeClient(config,client,tokens,async(url,options)=>{
      calls.push(url);
      return url.endsWith('/token')?json({access_token:'synthetic-access-token',token_type:'Bearer',scope:storeScope}):json(account);
    }),/does not match/);
    assert.equal(calls.length,2);
    assert.ok(calls.every(url=>!url.includes('chromewebstore.googleapis.com')));
  }
});

test('publisher path injection is rejected before any OAuth request',async()=>{
  for(const publisher_id of ['../other','x/y','x?token=z','x#fragment','',null,{}]){
    let calls=0;
    await assert.rejects(storeClient({...config,publisher_id},client,tokens,async()=>{calls++;}),/Invalid publisher/);
    assert.equal(calls,0);
  }
});

test('raw provider errors and transport exceptions cannot expose refresh tokens or client secrets',async()=>{
  for(const request of [async()=>json({error:{message:tokens.refresh_token+client.client_secret}},400),async()=>{throw new Error(tokens.refresh_token+client.client_secret);}]){
    try{await storeClient(config,client,tokens,request);assert.fail('must refuse');}
    catch(error){assert.ok(!String(error).includes(tokens.refresh_token));assert.ok(!String(error).includes(client.client_secret));}
  }
});

test('redirects, malformed JSON and oversized Google responses are refused',async()=>{
  for(const response of [new Response('',{status:302,headers:{Location:'https://evil.example.invalid'}}),new Response('synthetic-secret'),new Response('x'.repeat(1024*1024+1))]){
    await assert.rejects(storeClient(config,client,tokens,async()=>response),/Google/);
  }
});

test('downloaded OAuth endpoints cannot redirect secrets to another host',()=>{
  assert.deepEqual(oauthClient({installed:{...client,auth_uri:'https://evil.example.invalid',token_uri:'https://evil.example.invalid'}}),client);
  assert.throws(()=>oauthClient({web:client}),/Desktop/);
  assert.throws(()=>oauthClient({installed:{client_id:'x\r\nInjected: yes'}}),/Desktop/);
});

test('authorization exchanges use PKCE, verify the email and return only the refresh token',async()=>{
  const calls=[];
  const result=await exchangeCode(client,{code:'synthetic-code',verifier:'synthetic-verifier',redirect_uri:'http://127.0.0.1:12345/oauth/callback'},config.expected_email,async(url,options)=>{
    calls.push({url,options});
    return url.endsWith('/token')?json({access_token:'synthetic-access-token',refresh_token:tokens.refresh_token,token_type:'Bearer',scope:storeScope}):json({email:config.expected_email,email_verified:true});
  });
  assert.deepEqual(result,tokens);
  assert.equal(calls[0].options.body.get('code_verifier'),'synthetic-verifier');
  assert.equal(calls[0].options.body.get('grant_type'),'authorization_code');
});

test('a wrong store identity or public key prevents a remote mutation',async()=>{
  for(const value of [status({itemId:'a'.repeat(32)}),status({name:'publishers/other/items/'+itemId}),status({publicKey:'not a public key'})]){
    const transport=fake(()=>json(value));
    const api=await storeClient(config,client,tokens,transport.request);
    await assert.rejects(api.submit());
    assert.equal(transport.calls.length,3);
  }
  assert.equal(publicIdentity(publicKey,itemId),publicKey);
  assert.throws(()=>publicIdentity(publicKey,'a'.repeat(32)),/does not match/);
});

test('pending uploads, failed uploads, takedowns and active reviews block a submission',async()=>{
  for(const value of [status({lastAsyncUploadState:'IN_PROGRESS'}),status({lastAsyncUploadState:'FAILED'}),status({takenDown:true}),status({warned:true}),status({submittedItemRevisionStatus:{state:'PENDING_REVIEW'}}),status({submittedItemRevisionStatus:{state:'STAGED'}})]){
    const transport=fake(()=>json(value));
    const api=await storeClient(config,client,tokens,transport.request);
    await assert.rejects(api.submit());
    assert.equal(transport.calls.length,3);
  }
});

test('an async upload stays pending and a mismatched uploaded version is rejected',async()=>{
  for(const uploadState of ['IN_PROGRESS','UPLOAD_IN_PROGRESS','SUCCEEDED']){
    const transport=fake((_url,options)=>options.method==='POST'?json({name,itemId,crxVersion:'1.0.0',uploadState}):json(status()));
    const api=await storeClient(config,client,tokens,transport.request);
    const package_={bytes:prepared.bytes,version,sha256:prepared.metadata.sha256};
    if(uploadState==='SUCCEEDED'){await assert.rejects(api.upload(package_),/version differs/);}
    else{const result=await api.upload(package_);assert.equal(result.upload_state,'IN_PROGRESS');assert.equal(result.version_verified,false);}
  }
});

test('the receipt validates the whole ZIP and rejects corruption, suffix data, edition and version changes',async()=>{
  const f=await fixture();
  try{
    assert.equal((await preparedPackage(f.config)).sha256,prepared.metadata.sha256);
    const corrupt=Buffer.from(prepared.bytes);corrupt[50]^=1;
    await writeFile(f.config.archive_file,corrupt);
    await assert.rejects(preparedPackage(f.config),/mismatch/);
    const suffix=Buffer.concat([prepared.bytes,Buffer.from('extra')]);
    await writeFile(f.config.archive_file,suffix);
    await writeFile(f.config.receipt_file,JSON.stringify({...prepared.metadata,sha256:createHash('sha256').update(suffix).digest('hex')}));
    await assert.rejects(preparedPackage(f.config),/end record/);
    await assert.rejects(preparedPackage({...f.config,edition:'other'}),/mismatch/);
    await assert.rejects(preparedPackage({...f.config,version:'1.0.0'}),/mismatch/);
  }finally{await rm(f.path,{recursive:true,force:true});}
});

test('credential input cannot be a symlink and an existing secret file is never overwritten',async()=>{
  const f=await fixture();
  try{
    await writeNewJson(join(f.path,'secret.json'),{synthetic:'private'});
    await symlink(join(f.path,'secret.json'),f.config.token_file);
    const {jsonFile}=await import('./webstore-files.js');
    await assert.rejects(jsonFile(f.config.token_file),/regular file/);
    await assert.rejects(writeNewJson(join(f.path,'secret.json'),{synthetic:'replacement'}),/EEXIST/);
    assert.equal(JSON.parse(await readFile(join(f.path,'secret.json'),'utf8')).synthetic,'private');
  }finally{await rm(f.path,{recursive:true,force:true});}
});

test('offline checking reports missing Google setup without printing or sending secrets',async()=>{
  const f=await fixture();
  try{
    const execute=promisify(execFile);
    const file=join(f.path,'webstore-config.json');
    try{await execute(process.execPath,[join(root,'extension/webstore.mjs'),'check',file]);assert.fail('setup is incomplete');}
    catch(error){assert.equal(error.code,2);const output=JSON.parse(error.stdout);assert.equal(output.ready,false);assert.deepEqual(output.missing,['client_file','token_file']);assert.equal(output.sha256,prepared.metadata.sha256);}
    await assert.rejects(execute(process.execPath,[join(root,'extension/webstore.mjs'),'publish',file]));
  }finally{await rm(f.path,{recursive:true,force:true});}
});

test('non-ASCII filename aliases and incorrect CRCs cannot pass a prepared ZIP check',async()=>{
  const f=await fixture();
  try{
    const alias=Buffer.from(prepared.bytes);alias[30]|=0x80;
    await writeFile(f.config.archive_file,alias);
    await writeFile(f.config.receipt_file,JSON.stringify({...prepared.metadata,sha256:createHash('sha256').update(alias).digest('hex')}));
    await assert.rejects(preparedPackage(f.config),/non-ASCII/);
    const crc=Buffer.from(prepared.bytes);crc[14]^=1;
    await writeFile(f.config.archive_file,crc);
    await writeFile(f.config.receipt_file,JSON.stringify({...prepared.metadata,sha256:createHash('sha256').update(crc).digest('hex')}));
    await assert.rejects(preparedPackage(f.config),/digest mismatch/);
  }finally{await rm(f.path,{recursive:true,force:true});}
});

test('malformed Google warning flags fail closed and a staged request cannot claim a public release',async()=>{
  for(const extra of [{takenDown:'true'},{warned:1}]){
    const transport=fake(()=>json(status(extra)));
    const api=await storeClient(config,client,tokens,transport.request);
    await assert.rejects(api.submit(),/Invalid Google/);
    assert.equal(transport.calls.length,3);
  }
  const transport=fake((_url,options)=>options.method==='POST'?json({name,itemId,state:'PUBLISHED'}):json(status()));
  const api=await storeClient(config,client,tokens,transport.request);
  await assert.rejects(api.submit(),/Unexpected staged/);
  await assert.rejects(storeClient(config,client,tokens,async()=>json({token_type:42})),/Unexpected OAuth token type/);
});

test('a new upload can replace a previously failed upload without allowing submission of the failure',async()=>{
  const transport=fake((_url,options)=>options.method==='POST'?json({name,itemId,crxVersion:version,uploadState:'SUCCEEDED'}):json(status({lastAsyncUploadState:'FAILED'})));
  const api=await storeClient(config,client,tokens,transport.request);
  assert.equal((await api.upload({bytes:prepared.bytes,version,sha256:prepared.metadata.sha256})).upload_state,'SUCCEEDED');
});

test('offline checking refuses malformed credential JSON instead of treating existing files as ready',async()=>{
  const f=await fixture();
  try{
    await writeNewJson(f.config.client_file,{web:client});
    await writeNewJson(f.config.token_file,{refresh_token:42});
    const execute=promisify(execFile);
    try{await execute(process.execPath,[join(root,'extension/webstore.mjs'),'check',join(f.path,'webstore-config.json')]);assert.fail('invalid setup');}
    catch(error){assert.equal(error.code,2);assert.deepEqual(JSON.parse(error.stdout).missing,['client_file','token_file']);assert.ok(!error.stdout.includes(client.client_secret));}
  }finally{await rm(f.path,{recursive:true,force:true});}
});

test('auth names the missing OAuth client when a download has a doubled JSON extension',async()=>{
  const f=await fixture();
  try{
    await writeNewJson(f.config.client_file+'.json',{installed:client});
    const execute=promisify(execFile);
    try{await execute(process.execPath,[join(root,'extension/webstore.mjs'),'auth',join(f.path,'webstore-config.json')]);assert.fail('the configured client is missing');}
    catch(error){
      assert.equal(error.code,1);
      assert.match(error.stderr,/OAuth client JSON file is missing/);
      assert.match(error.stderr,/client_file/);
      assert.match(error.stderr,/single \.json extension/);
      assert.ok(!error.stderr.includes(client.client_secret));
      assert.equal(error.stdout,'');
    }
  }finally{await rm(f.path,{recursive:true,force:true});}
});

test('the public PEM key returned by Google may have surrounding whitespace',async()=>{
  const pem='\n  '+generateKeyPairSync('rsa',{modulusLength:2048}).publicKey.export({format:'pem',type:'spki'})+'\n ';
  const {createPublicKey}=await import('node:crypto');
  const der=createPublicKey(pem.trim()).export({format:'der',type:'spki'});
  const id=[...createHash('sha256').update(der).digest().subarray(0,16)].map(b=>String.fromCharCode(97+(b>>4),97+(b&15))).join('');
  assert.equal(publicIdentity(pem,id),der.toString('base64'));
  assert.throws(()=>publicIdentity(pem,'a'.repeat(32)),/does not match/);
  const transport=fake(()=>json(status({publicKey:'\n '+key.toString('base64')+'\n'})));
  const api=await storeClient(config,client,tokens,transport.request);
  assert.equal((await api.status()).public_key,publicKey);
});
