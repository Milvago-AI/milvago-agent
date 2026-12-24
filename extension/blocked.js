// The notice a blocked service's page is replaced with: the browser's own error page said
// nothing about why. The service name comes from the URL and is only ever shown as text.
const TEXT={fr:['Service bloqué','Ce service est bloqué par votre organisation.'],en:['Service blocked','This service is blocked by your organization.'],es:['Servicio bloqueado','Su organización bloquea este servicio.'],pt:['Serviço bloqueado','Este serviço é bloqueado pela sua organização.']};
const language=(navigator.language||'fr').slice(0,2).toLowerCase(),[title,detail]=TEXT[language]||TEXT.fr;
document.documentElement.lang=language in TEXT?language:'fr';document.title=title;
document.getElementById('title').textContent=title;document.getElementById('detail').textContent=detail;
document.getElementById('decision-label').textContent=({fr:'Bloqué',en:'Blocked',es:'Bloqueado',pt:'Bloqueado'})[language]||'Bloqué';
document.getElementById('service').textContent=(new URLSearchParams(location.search).get('service')||'').slice(0,253);

// Resolve only a route issued to this Safari notice by the current policy.
// A new navigation discards the original request body, query and fragment.
if(['safari-web-extension:','webkit-extension:'].includes(location.protocol)&&window.top===window&&location.search.startsWith('?route=')){
 const page=location.href;
 void browser.runtime.sendMessage({type:'safari-redirect'}).then(reply=>{
  if(location.href!==page||reply?.ok!==true||typeof reply.destination!=='string'){return;}
  const target=new URL(reply.destination);
  if(target.protocol!=='https:'||target.username||target.password||target.port||target.search||target.hash){return;}
  const referrer=document.createElement('meta');referrer.name='referrer';referrer.content='no-referrer';document.head.append(referrer);
  location.replace(target.href);
 }).catch(()=>{});
}
