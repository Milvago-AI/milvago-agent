import {safariLanguage,safariCopy,safariStatus} from './safari-popup-status.js';
export function startSafariPopup(api,document,preferred,clock=globalThis){
 const language=safariLanguage(preferred),t=safariCopy(language),label=document.querySelector('#status'),button=document.querySelector('#refresh');
 let reading=null,refreshing=null,disposed=false,failed=false;
 document.documentElement.lang=language;
 for(const [id,key]of [['title','title'],['refresh','refresh'],['agent-label','agent'],['scope-label','privacy'],['scope','scope'],['usage','usage']]){document.querySelector('#'+id).textContent=t[key];}
 label.textContent=t.checking;
 function show(){
  if(disposed||refreshing){return Promise.resolve();}if(reading){return reading;}
  const task=Promise.resolve().then(()=>api.storage.local.get(['status','seal_failed'])).then(value=>{
   if(!disposed&&!refreshing){label.textContent=safariStatus(failed?null:value?.status,value?.seal_failed,language);}
  },()=>{if(!disposed&&!refreshing){label.textContent=t.unavailable;}});
  reading=task;void task.finally(()=>{if(reading===task){reading=null;}}).catch(()=>{});return task;
 }
 function refresh(){
  if(disposed){return Promise.resolve(false);}if(refreshing){return refreshing;}
  label.textContent=t.checking;button.disabled=true;
  const task=Promise.resolve().then(()=>api.runtime.sendMessage({type:'refresh'})).then(reply=>{failed=reply?.ok!==true;return !failed;},()=>{failed=true;return false;});
  refreshing=task;
  void task.finally(()=>{
   if(refreshing===task){refreshing=null;}
   if(!disposed){button.disabled=false;if(failed){label.textContent=t.unavailable;}void show();}
  }).catch(()=>{});return task;
 }
 function clicked(){void refresh();}
 button.addEventListener('click',clicked);
 const timer=clock.setInterval(()=>{void show();},1000);
 void refresh();
 return Object.freeze({show,refresh,dispose(){disposed=true;clock.clearInterval(timer);button.removeEventListener('click',clicked);}});
}
if(globalThis.document&&globalThis.browser){startSafariPopup(globalThis.browser,document,globalThis.navigator?.language);}
