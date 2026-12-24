import test from 'node:test';
import assert from 'node:assert/strict';
import {request as httpRequest} from 'node:http';
import {createHash} from 'node:crypto';
import {authorizationRequest} from './webstore-auth.js';
import {storeScope} from './webstore-api.js';

const clientId='123456789-synthetic.apps.googleusercontent.com';
const email='publisher@example.invalid';
function visit(url,{method='GET',host}={}) {
  return new Promise((resolve,reject)=>{
    const parsed=new URL(url);
    const request=httpRequest({hostname:parsed.hostname,port:parsed.port,path:parsed.pathname+parsed.search,method,headers:host?{Host:host}:{}},response=>{
      let body='';
      response.setEncoding('utf8');response.on('data',chunk=>{body+=chunk;});
      response.on('end',()=>resolve({status:response.statusCode,body,headers:response.headers}));
    });
    request.on('error',reject);request.end();
  });
}
function callback(authorization,changes={}) {
  const google=new URL(authorization.url),url=new URL(google.searchParams.get('redirect_uri'));
  url.searchParams.set('state',google.searchParams.get('state'));
  url.searchParams.set('code','synthetic-authorization-code');
  for(const [name,value]of Object.entries(changes)){url.searchParams.set(name,value);}
  return url;
}

test('desktop authorization uses a loopback listener, random state and PKCE S256',async t=>{
  const authorization=await authorizationRequest(clientId,email);
  t.after(()=>authorization.cancel());
  const google=new URL(authorization.url),redirect=new URL(google.searchParams.get('redirect_uri'));
  assert.equal(google.origin,'https://accounts.google.com');
  assert.equal(google.pathname,'/o/oauth2/v2/auth');
  assert.equal(redirect.hostname,'127.0.0.1');
  assert.equal(google.searchParams.get('client_id'),clientId);
  assert.equal(google.searchParams.get('login_hint'),email);
  assert.equal(google.searchParams.get('access_type'),'offline');
  assert.equal(google.searchParams.get('code_challenge_method'),'S256');
  assert.equal(google.searchParams.get('scope'),'openid email '+storeScope);
  const response=await visit(callback(authorization));
  assert.equal(response.status,200);
  assert.ok(!response.body.includes('synthetic-authorization-code'));
  assert.equal(response.headers['cache-control'],'no-store');
  const result=await authorization.completion;
  assert.equal(result.code,'synthetic-authorization-code');
  assert.equal(result.redirect_uri,redirect.href);
  assert.equal(createHash('sha256').update(result.verifier).digest('base64url'),google.searchParams.get('code_challenge'));
  assert.ok(!authorization.url.includes(result.verifier));
});

test('hostile callbacks cannot consume or crash a legitimate authorization',async t=>{
  const authorization=await authorizationRequest(clientId,email);
  t.after(()=>authorization.cancel());
  const valid=callback(authorization);
  for(const state of ['a'.repeat(43),'é'.repeat(43),'', 'x\r\nInjected: yes']){
    assert.equal((await visit(callback(authorization,{state}))).status,400);
  }
  const duplicate=callback(authorization);duplicate.searchParams.append('state','extra');
  assert.equal((await visit(duplicate)).status,400);
  const duplicateCode=callback(authorization);duplicateCode.searchParams.append('code','extra');
  assert.equal((await visit(duplicateCode)).status,400);
  assert.equal((await visit(valid,{method:'POST'})).status,400);
  assert.equal((await visit(valid,{host:'evil.example.invalid'})).status,400);
  const wrongPath=callback(authorization);wrongPath.pathname='/other';
  assert.equal((await visit(wrongPath)).status,400);
  assert.equal((await visit(callback(authorization,{code:'x\nsecret'}))).status,400);
  assert.equal((await visit(valid)).status,200);
  assert.equal((await authorization.completion).code,'synthetic-authorization-code');
});

test('consent denial is a fixed error and provider error text is never reflected',async t=>{
  const authorization=await authorizationRequest(clientId,email);
  t.after(()=>authorization.cancel());
  const url=callback(authorization,{error:'access_denied',error_description:'synthetic-private-error'});
  const response=await visit(url);
  assert.ok(!response.body.includes('synthetic-private-error'));
  await assert.rejects(authorization.completion,/declined/);
});

test('an abandoned or cancelled authorization closes its listener',async()=>{
  const expired=await authorizationRequest(clientId,email,20);
  await assert.rejects(expired.completion,/timed out/);
  await assert.rejects(visit(callback(expired)));
  const cancelled=await authorizationRequest(clientId,email);
  cancelled.cancel();
  await assert.rejects(cancelled.completion,/cancelled/);
  await assert.rejects(visit(callback(cancelled)));
});

test('invalid client inputs cannot start a callback listener',async()=>{
  for(const id of ['',null,'https://evil.example.invalid','x\nsecret']){await assert.rejects(authorizationRequest(id,email));}
  for(const timeout of [0,-1,Infinity,{},300001]){await assert.rejects(authorizationRequest(clientId,email,timeout));}
});
