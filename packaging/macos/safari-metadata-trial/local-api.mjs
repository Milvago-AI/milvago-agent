const origin = 'https://localhost:4020';
const sites = ['chatgpt.com', 'claude.ai'];
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const isUUID = value => typeof value === 'string' && value.length === 36 && uuidPattern.test(value);
function requireValue(value) { if (!value) throw new Error('Données de test local invalides'); }
function bytes(value, max) {
  requireValue(typeof value === 'string' && value.length <= Math.ceil(max / 3) * 4);
  const decoded = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  requireValue(decoded.length <= max);
  return decoded;
}
async function request(path, body, credential, max) {
  const headers = {Accept: 'application/json'};
  if (credential) headers.Authorization = 'Bearer ' + credential;
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch(origin + path, {method: body ? 'POST' : 'GET', headers,
    body: body && JSON.stringify(body), cache: 'no-store', credentials: 'omit',
    redirect: 'error', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(6000)});
  if (!response.ok) {
    if (path === '/v2/enroll' && response.status === 409) {
      const details = await responseJSON(response, 4096).catch(() => null);
      if (details?.error === 'device_limit_reached') throw new Error('device_limit_reached');
    }
    throw new Error('HTTP ' + response.status);
  }
  return responseJSON(response, max);
}
async function responseJSON(response, max) {
  const reader = response.body.getReader(), chunks = [];
  let size = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.length;
      if (size > max) { await reader.cancel(); throw new Error('Réponse locale trop grande'); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const data = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { data.set(chunk, offset); offset += chunk.length; }
  return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(data));
}
export function trustedPage(raw) {
  requireValue(typeof raw === 'string' && raw.length <= 8192);
  const url = new URL(raw);
  requireValue(url.protocol === 'https:' && !url.username && !url.password && !url.port && sites.includes(url.hostname));
  return url;
}
export async function enroll(provision, version) {
  requireValue(provision?.server_url === origin && tokenPattern.test(provision.token) &&
    Number.isFinite(Date.parse(provision.expires_at)) && Date.parse(provision.expires_at) > Date.now() &&
    bytes(provision.policy_public_key, 32).length === 32);
  const device = await request('/v2/enroll', {token:provision.token, hostname:'Safari – essai local',
    platform:'macos', kind:'browser', version, capabilities:['browser.conversation','browser.navigation']}, null, 16384);
  requireValue(isUUID(device.device_id) && tokenPattern.test(device.credential));
  return {device_id:device.device_id, credential:device.credential, public_key:provision.policy_public_key};
}
export async function verifyPolicy(envelope, identity, minimum, now = Date.now()) {
  const payload = bytes(envelope.payload, 524288), signature = bytes(envelope.signature, 64);
  const key = await crypto.subtle.importKey('raw', bytes(identity.public_key, 32), {name:'Ed25519'}, false, ['verify']);
  requireValue(signature.length === 64 && await crypto.subtle.verify('Ed25519', key, signature, payload));
  const p = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(payload));
  const issued = Date.parse(p.issued_at), expires = Date.parse(p.expires_at);
  requireValue(p.version === 4 && Number.isSafeInteger(p.revision) && p.revision >= Math.max(1,minimum) &&
    issued <= now + 60000 && expires > now && expires > issued && expires - issued <= 900000 &&
    Array.isArray(p.config?.services) && p.config.services.length <= 128 &&
    typeof p.config.collection?.enabled === 'boolean');
  const ctx = p.config.dlp_context;
  requireValue(ctx?.device_id === identity.device_id);
  const domains = sites.filter(site => p.config.services.some(s => s?.enabled === true &&
    Array.isArray(s.domains) && s.domains.includes(site)));
  return {version:4, revision:p.revision, expires_at:new Date(Math.min(expires, now + 60000)).toISOString(),
    config:{services:domains.map(domain => ({enabled:true,domains:[domain]})), collection:{
      enabled:p.config.collection.enabled, store_content:false, store_file_names:false}}};
}
export async function readPolicy(identity, minimum) {
  return verifyPolicy(await request('/v4/policy', null, identity.credential, 768*1024), identity, minimum);
}
function conversation(url) {
  const prefix = url.hostname === 'claude.ai' ? '/chat/' : '/c/';
  const id = url.pathname.startsWith(prefix) ? url.pathname.slice(prefix.length).replace(/\/$/,'') : '';
  return isUUID(id) ? id.toLowerCase() : null;
}
export function metadataEvent(message, senderURL, policy, occurredAt) {
  const url = trustedPage(senderURL), input = message.event;
  requireValue(isUUID(message.capture_id) && policy.config.collection.enabled &&
    policy.config.services.some(s => s.domains.includes(url.hostname)) &&
    Date.parse(policy.expires_at) > Date.now() && input && typeof input === 'object' &&
    Object.keys(input).every(k => ['url','kind','characters','characters_known','correlation_id'].includes(k)) &&
    ['navigation','prompt','response'].includes(input.kind));
  const event = {id:message.capture_id, occurred_at:occurredAt, kind:input.kind, source:'browser', tool:'safari',
    provider:url.hostname, url:url.origin, action:'observed', characters:0, characters_known:false,
    labels:[], policy_revision:policy.revision};
  if (input.kind !== 'navigation') {
    const observed = trustedPage(input.url), id = conversation(url);
    requireValue(isUUID(input.correlation_id) && observed.origin === url.origin && conversation(observed) === id);
    event.correlation_id = input.correlation_id;
    if (id) event.conversation_id = id;
  }
  return event;
}
export async function submit(identity, event) {
  const reply = await request('/v2/events', {events:[event]}, identity.credential, 16384);
  requireValue(reply.accepted_ids?.length === 1 && reply.accepted_ids[0] === event.id);
}
