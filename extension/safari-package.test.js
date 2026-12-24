import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {safariManifest,safariAssets} from './safari-package.js';
const base=JSON.parse(await readFile(new URL('./manifest.json',import.meta.url),'utf8'));
const options=()=>({version:'1.2.3',minimumSafariVersion:'26.0'});
test('Safari package source selects a persistent module page and the passive collector',()=>{
 const result=safariManifest(base,options());assert.equal(result.manifest_version,2);assert.equal(result.version,'1.2.3');
 assert.deepEqual(result.background,{scripts:['safari-entry.js'],type:'module',persistent:true});assert.equal(result.browser_specific_settings.safari.strict_min_version,'26.0');
 assert.deepEqual(result.content_scripts,[{matches:base.content_scripts[0].matches,js:['adapters.js','restored-view.js','capture.js','safari-control.js','safari-capture.js'],run_at:'document_start',all_frames:false}]);
 assert.equal(result.browser_action.default_popup,'safari-popup.html');assert.equal(result.permissions.includes('webRequest'),true);
});
test('Safari package source never inherits privileged scripts identities updates or external callers',()=>{
 const input=structuredClone(base);Object.assign(input,{key:'synthetic-key',update_url:'https://outside.example.test/update',externally_connectable:{matches:['<all_urls>']},storage:{managed_schema:'foreign.json'},optional_permissions:['debugger'],content_security_policy:"script-src * 'unsafe-eval'"});
 input.permissions.push('debugger');input.background={service_worker:'foreign.js'};input.content_scripts[0].js=['foreign.js'];
 const result=safariManifest(input,options());for(const key of ['key','update_url','externally_connectable','storage','optional_permissions','host_permissions','action']){assert.equal(Object.hasOwn(result,key),false,key);}
 assert.deepEqual(result.permissions,['nativeMessaging','storage','alarms','declarativeNetRequestWithHostAccess','webRequest','webNavigation','tabs','scripting','https://*/*']);
 assert.equal(JSON.stringify(result).includes('foreign'),false);assert.equal(result.content_security_policy.includes("connect-src 'none'"),true);assert.equal(result.content_security_policy.includes('unsafe-eval'),false);
});
test('Safari package source returns independent data without mutating the edition manifest',()=>{
 const input=structuredClone(base),before=JSON.stringify(input),first=safariManifest(input,options());first.content_scripts[0].matches.push('https://synthetic.example.test/*');first.permissions.length=0;
 const second=safariManifest(input,options());assert.equal(JSON.stringify(input),before);assert.deepEqual(second.content_scripts[0].matches,base.content_scripts[0].matches);assert.equal(second.permissions.length,9);assert.equal(Object.isFrozen(safariAssets),true);
});
test('Safari package source refuses missing guessed malformed or oversized version inputs',()=>{
 for(const value of [undefined,null,{},[],{image:'synthetic'},'', '1.2.3\n','1.2','01.2.3','1.2.65536','1.2.3.4','1.2.-1','1.2.3;foreign']){assert.throws(()=>safariManifest(base,{...options(),version:value}));}
 for(const value of [undefined,{},'16.3','15.9','26.*','26.0\n','26.0.65536','026.0','26.0.0.0']){assert.throws(()=>safariManifest(base,{...options(),minimumSafariVersion:value}));}
 for(const value of [undefined,{},[],{version:'1.2.3'},{...options(),minimumSafari:'26.0'}]){assert.throws(()=>safariManifest(base,value));}
 for(const value of [undefined,{},'','x'.repeat(513),'bad\nlabel']){assert.throws(()=>safariManifest({...base,description:value},options()));}
});
test('Safari package source cannot widen edition content scripts through malformed host patterns',()=>{
 for(const matches of [[],Array(65).fill('https://synthetic.example.test/*'),['<all_urls>'],['http://synthetic.example.test/*'],['https://*.example.test/*'],['file:///private/*'],['https://synthetic.example.test/*\n'],[{image:'synthetic'}],['https://synthetic.example.test/path/*'],['https://synthetic.example.test/*','https://synthetic.example.test/*']]){
  assert.throws(()=>safariManifest({...base,content_scripts:[{matches}]},options()));
 }
 assert.throws(()=>safariManifest({...base,content_scripts:[]},options()));assert.throws(()=>safariManifest({...base,content_scripts:[base.content_scripts[0],base.content_scripts[0]]},options()));
});
test('Safari package asset inventory is closed and every declared local asset exists',async()=>{
 assert.equal(new Set(safariAssets).size,safariAssets.length);for(const file of safariAssets){assert.match(file,/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/);assert.ok((await readFile(new URL('./'+file,import.meta.url))).length,file);}
 for(const file of ['background.js','managed-schema.json','popup.js','safari-package.js','safari-package.test.js']){assert.equal(safariAssets.includes(file),false,file);}
 const result=safariManifest(base,options());for(const file of [result.background.scripts[0],result.browser_action.default_popup,...result.content_scripts[0].js,...result.web_accessible_resources]){assert.equal(safariAssets.includes(file),true,file);}
});
test('Safari package module and page resource references stay inside the closed asset graph',async()=>{
 for(const file of safariAssets.filter(file=>file.endsWith('.js'))){const text=await readFile(new URL('./'+file,import.meta.url),'utf8');
  for(const found of text.matchAll(/\b(?:import|export)\s+[^;\n]*?from\s*['"]([^'"]+)['"]|\bimport\s*['"]([^'"]+)['"]/g)){
   const specifier=found[1]||found[2];assert.equal(specifier.startsWith('./'),true,file);assert.equal(safariAssets.includes(specifier.slice(2)),true,file+' -> '+specifier);
  }
 }
 for(const file of ['safari-popup.html','blocked.html']){const text=await readFile(new URL('./'+file,import.meta.url),'utf8');for(const found of text.matchAll(/\b(?:src|href)="([^"#]+)"/g)){assert.equal(safariAssets.includes(found[1]),true,file+' -> '+found[1]);}}
});
