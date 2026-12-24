// This source projection is not a signed package or a browser qualification.
// macOS webRequest needs a persistent page; WebKit rejects persistence in MV3.
const permissions=['nativeMessaging','storage','alarms','declarativeNetRequestWithHostAccess','webRequest','webNavigation','tabs','scripting','https://*/*'];
export const safariAssets=Object.freeze([
 'safari-entry.js','safari-background.js','safari-transport.js','safari-policy.js','safari-documents.js','safari-capture.js',
 'restored-values.js','restored-view.js','capture.js','safari-control.js','safari-control-background.js','safari-page-guard.js',
 'detection-runtime.js','detection.js','detection-factory.js','broker.js','policy.js','model-access.js','model-rules.js','adapters.js',
 'safari-popup.html','safari-popup.js','safari-popup-status.js','popup.css','brand.css','appearance.js',
 'blocked.html','blocked.js','milvago-symbol-256.png','milvago-logo-horizontal-inverse.svg','milvago-logo-horizontal-mono-black.svg','Inter-latin.woff2','Inter-OFL.txt',
]);
const invalid=()=>new Error('Invalid Safari package source');
function version(value,minimum=false){
 if(typeof value!=='string'||value.length>23||/[^0-9.]/.test(value)){throw invalid();}
 const parts=value.split('.');
 if(!(minimum?[2,3].includes(parts.length):parts.length===3)||parts.some(part=>!part.length||part.length>5||part.length>1&&part[0]==='0'||Number(part)>65535)){throw invalid();}
 if(minimum&&(Number(parts[0])<16||Number(parts[0])===16&&Number(parts[1])<4)){throw invalid();}
 return value;
}
function label(value,limit){
 if(typeof value!=='string'||!value.trim()||value.length>limit||/[\x00-\x1f\x7f]/.test(value)||value.includes('__MSG_')){throw invalid();}
 return value;
}
function match(value){
 if(typeof value!=='string'||value.length>265||!value.startsWith('https://')||!value.endsWith('/*')){throw invalid();}
 const host=value.slice(8,-2);
 if(host.length>253||!host.includes('.')||host.split('.').some(part=>!part.length||part.length>63||/[^a-z0-9-]/.test(part)||part.startsWith('-')||part.endsWith('-'))){throw invalid();}
 return value;
}
export function safariManifest(base,options){
 if(!base||typeof base!=='object'||Array.isArray(base)||!options||typeof options!=='object'||Array.isArray(options)
  ||Object.keys(options).length!==2||!Object.hasOwn(options,'version')||!Object.hasOwn(options,'minimumSafariVersion')
  ||!Array.isArray(base.content_scripts)||base.content_scripts.length!==1){throw invalid();}
 const source=base.content_scripts[0]?.matches;
 if(!Array.isArray(source)||!source.length||source.length>64){throw invalid();}
 const matches=source.map(match);if(new Set(matches).size!==matches.length){throw invalid();}
 // The caller supplies the qualified minimum. The module floor alone does not
 // establish support for document identity or any other Safari runtime API.
 return {
  manifest_version:2,name:label(base.name,128),description:label(base.description,512),version:version(options.version),
  permissions:[...permissions],background:{scripts:['safari-entry.js'],type:'module',persistent:true},
  browser_specific_settings:{safari:{strict_min_version:version(options.minimumSafariVersion,true)}},
  browser_action:{default_popup:'safari-popup.html',default_title:base.name,default_icon:'milvago-symbol-256.png'},
  icons:{256:'milvago-symbol-256.png'},
  content_scripts:[{matches,js:['adapters.js','restored-view.js','capture.js','safari-control.js','safari-capture.js'],run_at:'document_start',all_frames:false}],
  web_accessible_resources:['blocked.html','milvago-logo-horizontal-inverse.svg','milvago-logo-horizontal-mono-black.svg','Inter-latin.woff2'],
  content_security_policy:"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'",
 };
}
