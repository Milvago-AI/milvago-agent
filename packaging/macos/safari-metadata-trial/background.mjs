import {safariDocuments} from './safari-documents.js';
import {enroll, isUUID, metadataEvent, readPolicy, submit, trustedPage} from './local-api.mjs';

const api = browser;
const host = 'ai.milvago.community.metadata-trial';
const vault = message => api.runtime.sendNativeMessage(host, message);
const denied = () => { throw new Error('Demande indisponible'); };
const check = snapshot => {
  if (snapshot !== active || performance.now() >= snapshot.deadline ||
      Date.now() >= Date.parse(snapshot.policy.expires_at)) denied();
};
const documents = safariDocuments(api, check);
const deliveries = new Map();
let active, refreshing, pairing, unsavedIdentity, pending = 0;
async function identity() {
  const reply = await vault({op:'load'});
  if (!reply?.ok) denied();
  return reply.identity;
}
async function refresh() {
  if (active && active.deadline - performance.now() > 10000 &&
      Date.parse(active.policy.expires_at) - Date.now() > 10000) return active;
  if (!refreshing) refreshing = (async () => {
    const paired = await identity();
    if (!paired) denied();
    const key = 'revision-' + paired.device_id;
    const minimum = (await api.storage.local.get(key))[key] ?? 1;
    const began = performance.now(), policy = await readPolicy(paired, minimum);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(paired.device_id + ':' + paired.public_key));
    const authority = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2,'0')).join('');
    await api.storage.local.set({[key]:policy.revision});
    return active = {policy, authority, paired, deadline:began + Math.min(60000, Date.parse(policy.expires_at)-Date.now())};
  })().catch(error => { active = null; throw error; }).finally(() => { refreshing = null; });
  return refreshing;
}
async function pair(provision) {
  if (await identity()) throw new Error('Ce navigateur est déjà enrôlé.');
  unsavedIdentity ??= await enroll(provision, api.runtime.getManifest().version);
  const saved = await vault({op:'create', identity:unsavedIdentity});
  if (!saved?.ok) throw new Error('Échec de l’enregistrement dans le trousseau.');
  unsavedIdentity = null;
}
async function route(message, sender) {
  if (sender?.id !== api.runtime.id || !message) denied();
  if (sender.url === api.runtime.getURL('status.html') && !sender.tab) {
    if (message.type === 'status') return {ok:true, paired:!!(await identity())};
    if (message.type !== 'open-pair') denied();
    await api.tabs.create({url:api.runtime.getURL('pair.html')});
    return {ok:true};
  }
  if (sender.url === api.runtime.getURL('pair.html') && Number.isSafeInteger(sender.tab?.id) &&
      sender.tab.id >= 0 && sender.frameId === 0 && !sender.tab.incognito) {
    if (message.type === 'status') return {ok:true, paired:!!(await identity())};
    if (message.type !== 'pair' || pairing) denied();
    pairing = true;
    try { await pair(message.provision); return {ok:true}; } finally { pairing = false; }
  }
  if (sender.tab?.incognito) denied();
  trustedPage(sender.url);
  const snapshot = await refresh();
  if (message.type === 'safari-policy') {
    const binding = await documents.bind(sender,snapshot,message.binding);
    return {ok:true, binding, policy:snapshot.policy, tool:'safari', request_custody:false};
  }
  if (message.type !== 'safari-event' || !isUUID(message.capture_id)) denied();
  await documents.requireBound(sender,message.binding,snapshot);
  const frame = await api.webNavigation.getFrame({tabId:sender.tab.id,frameId:0});
  if (frame?.documentId !== sender.documentId || trustedPage(frame.url).origin !== trustedPage(sender.url).origin) denied();
  const now = Date.now();
  for (const [id, entry] of deliveries) if (now-entry.time > 600000) deliveries.delete(id);
  const old = deliveries.get(message.capture_id);
  if (!old && deliveries.size >= 256) denied();
  const time = old?.time ?? now;
  const event = metadataEvent(message,frame.url,snapshot.policy,new Date(time).toISOString());
  const fingerprint = JSON.stringify([sender.documentId,message.binding,event]);
  if (old && old.fingerprint !== fingerprint) denied();
  deliveries.set(event.id,{time,fingerprint});
  await documents.requireBound(sender,message.binding,snapshot);
  check(snapshot);
  await submit(snapshot.paired,event);
  return {ok:true,delivery_id:event.id};
}
api.runtime.onMessage.addListener((message,sender) => {
  if (pending >= 8) return Promise.resolve({ok:false});
  pending++;
  return route(message,sender).catch(error => ({ok:false,
    reason: error.message === 'device_limit_reached' || /^HTTP [0-9]{3}$/.test(error.message) ? error.message : 'unavailable'
  })).finally(() => { pending--; });
});
api.tabs.onRemoved.addListener(tab => { void documents.removed(tab).catch(() => {}); });
api.webNavigation.onCommitted.addListener(details => { void documents.navigated(details).catch(() => {}); });
