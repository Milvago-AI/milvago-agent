const copy={
 en:{title:'Milvago for Safari',refresh:'Refresh policy',agent:'Local agent',privacy:'Scope and privacy',checking:'Checking the local policy…',connected:'Local policy received.',unavailable:'The local policy is unavailable.',expired:'Local validation expired. Refresh the policy.',content:'Content control is unavailable in Safari.',inspection:'DLP inspection is unavailable in Safari.',model:'Model control is unavailable in Safari.',seal:'The fallback network lock failed.',scope:'Website access depends on Safari permissions. Your organization defines the covered services and collection policy.',usage:'Text is retained only when the collection policy allows it. An observed message does not prove that the provider received it.'},
 fr:{title:'Milvago pour Safari',refresh:'Actualiser la politique',agent:'Agent local',privacy:'Portée et confidentialité',checking:'Vérification de la politique locale…',connected:'Politique locale reçue.',unavailable:'La politique locale est indisponible.',expired:'La validation locale a expiré. Actualisez la politique.',content:'Le contrôle du contenu est indisponible dans Safari.',inspection:'L’analyse DLP est indisponible dans Safari.',model:'Le contrôle par modèle est indisponible dans Safari.',seal:'Le verrouillage réseau de secours a échoué.',scope:'L’accès aux sites dépend des autorisations Safari. Votre organisation définit les services couverts et la politique de collecte.',usage:'Le texte est conservé uniquement si la politique de collecte l’autorise. Un message observé ne prouve pas sa réception par le fournisseur.'},
 es:{title:'Milvago para Safari',refresh:'Actualizar la política',agent:'Agente local',privacy:'Alcance y privacidad',checking:'Comprobando la política local…',connected:'Política local recibida.',unavailable:'La política local no está disponible.',expired:'La validación local ha caducado. Actualiza la política.',content:'El control del contenido no está disponible en Safari.',inspection:'La inspección DLP no está disponible en Safari.',model:'El control por modelo no está disponible en Safari.',seal:'El bloqueo de red de respaldo ha fallado.',scope:'El acceso a los sitios depende de los permisos de Safari. Tu organización define los servicios cubiertos y la política de recopilación.',usage:'El texto solo se conserva si la política de recopilación lo permite. Un mensaje observado no demuestra su recepción por el proveedor.'},
 'pt-BR':{title:'Milvago para Safari',refresh:'Atualizar a política',agent:'Agente local',privacy:'Escopo e privacidade',checking:'Verificando a política local…',connected:'Política local recebida.',unavailable:'A política local está indisponível.',expired:'A validação local expirou. Atualize a política.',content:'O controle de conteúdo está indisponível no Safari.',inspection:'A inspeção DLP está indisponível no Safari.',model:'O controle por modelo está indisponível no Safari.',seal:'O bloqueio de rede de contingência falhou.',scope:'O acesso aos sites depende das permissões do Safari. Sua organização define os serviços cobertos e a política de coleta.',usage:'O texto só é armazenado quando a política de coleta permite. Uma mensagem observada não comprova seu recebimento pelo provedor.'},
};
export function safariLanguage(preferred){
 const value=typeof preferred==='string'&&preferred.length<=64?preferred.toLowerCase():'';
 return value.startsWith('pt')?'pt-BR':value.startsWith('fr')?'fr':value.startsWith('es')?'es':'en';
}
export function safariCopy(language){return {...(typeof language==='string'&&Object.hasOwn(copy,language)?copy[language]:copy.en)};}
function date(value){return typeof value==='string'&&value.length<=64?Date.parse(value):NaN;}
export function safariStatus(status,sealFailed,language,now=Date.now()){
 const t=safariCopy(language),parts=[];
 if(status?.connected!==true){parts.push(t.unavailable);}
 else{
  const elapsed=now-date(status.updated_at),expiry=date(status.expires_at);
  if(!Number.isFinite(now)||!Number.isFinite(elapsed)||!Number.isFinite(expiry)||elapsed<0||elapsed>=90000||now>=expiry||expiry-now>90000){parts.push(t.expired);}
  else{
   parts.push(t.connected);
   if(status.content_control==='unavailable'){parts.push(t.content);}
   if(status.dlp_inspection==='unavailable'){parts.push(t.inspection);}
   if(status.model_control==='unavailable'){parts.push(t.model);}
  }
 }
 if(sealFailed===true){parts.push(t.seal);}
 return parts.join(' ');
}
