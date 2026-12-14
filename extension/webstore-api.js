import {createHash, createPublicKey} from 'node:crypto';
import {requireValue} from './webstore-files.js';

export const storeScope = 'https://www.googleapis.com/auth/chromewebstore';
export const oauthScopes = ['openid', 'email', storeScope];
const tokenURL = 'https://oauth2.googleapis.com/token';
const userURL = 'https://openidconnect.googleapis.com/v1/userinfo';
const apiURL = 'https://chromewebstore.googleapis.com';

async function jsonRequest(request, url, options, timeout = 30000) {
  try {
    const response = await request(url, {...options, redirect:'error', signal:AbortSignal.timeout(timeout)});
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Google request rejected (HTTP ${response.status})`);
    }
    requireValue(response.body, 'Empty Google response');
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    try {
      for (;;) {
        const next = await reader.read();
        if (next.done) {break;}
        size += next.value.length;
        requireValue(size <= 1024 * 1024, 'Google response is too large');
        chunks.push(Buffer.from(next.value));
      }
    } catch (error) {await reader.cancel().catch(() => {}); throw error;}
    let result;
    try {result = JSON.parse(Buffer.concat(chunks).toString('utf8'));} catch {throw new Error('Invalid Google JSON response');}
    requireValue(result && typeof result === 'object' && !Array.isArray(result), 'Invalid Google response');
    return result;
  } catch (error) {
    // Provider error bodies and transport exceptions can echo tokens and request data.
    const safe = ['Empty Google response','Google response is too large','Invalid Google JSON response','Invalid Google response'];
    if (safe.includes(error.message) || /^Google request rejected \(HTTP [1-5]\d{2}\)$/.test(error.message)) {throw error;}
    throw new Error('Google connection failed; no request details were logged');
  }
}

export function oauthClient(document) {
  const client = document?.installed;
  requireValue(client && typeof client.client_id === 'string' && /^[A-Za-z0-9_-]{1,200}\.apps\.googleusercontent\.com$/.test(client.client_id), 'Download an OAuth Desktop app client JSON');
  requireValue(client.client_secret === undefined || (typeof client.client_secret === 'string' && client.client_secret.length > 0 && client.client_secret.length <= 4096 && !/[\r\n\0]/.test(client.client_secret)), 'Invalid OAuth client configuration');
  // Downloaded auth_uri/token_uri values never choose a destination for credentials.
  return {client_id:client.client_id, ...(client.client_secret ? {client_secret:client.client_secret} : {})};
}

export function oauthTokens(document) {
  const token = document?.refresh_token;
  requireValue(typeof token === 'string' && token.length > 0 && token.length <= 16384 && !/[\r\n\0]/.test(token), 'Invalid local OAuth refresh token');
  return {refresh_token:token};
}

async function verifyAccount(request, token, expectedEmail) {
  requireValue(typeof expectedEmail === 'string' && expectedEmail.length > 0, 'Missing expected Google account');
  requireValue(typeof token === 'string' && token.length > 0 && token.length <= 16384 && !/[\r\n\0]/.test(token), 'Invalid OAuth access token');
  const account = await jsonRequest(request, userURL, {headers:{Authorization:`Bearer ${token}`}});
  requireValue(account.email_verified === true && typeof account.email === 'string' && account.email.toLowerCase() === expectedEmail.toLowerCase(), 'OAuth Google account does not match expected_email; authorize the Milvago account with openid and email scopes');
}

async function grant(request, client, parameters, expectedEmail) {
  const result = await jsonRequest(request, tokenURL, {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:new URLSearchParams({...client, ...parameters})});
  requireValue(typeof result.token_type === 'string' && result.token_type.toLowerCase() === 'bearer', 'Unexpected OAuth token type');
  if (result.scope !== undefined) {requireValue(typeof result.scope === 'string' && result.scope.split(' ').includes(storeScope), 'Chrome Web Store scope was not granted');}
  await verifyAccount(request, result.access_token, expectedEmail);
  return result;
}

export async function exchangeCode(client, authorization, expectedEmail, request = fetch) {
  const result = await grant(request, client, {grant_type:'authorization_code', code:authorization.code, redirect_uri:authorization.redirect_uri, code_verifier:authorization.verifier}, expectedEmail);
  requireValue(typeof result.refresh_token === 'string' && result.refresh_token.length > 0 && result.refresh_token.length <= 16384 && !/[\r\n\0]/.test(result.refresh_token), 'No valid refresh token received; grant offline access');
  return {refresh_token:result.refresh_token};
}

export function publicIdentity(publicKey, itemId) {
  requireValue(typeof publicKey === 'string' && publicKey.length > 0 && publicKey.length <= 16384, 'Missing or oversized store public key');
  const base64 = publicKey.trim().replace(/^-----BEGIN PUBLIC KEY-----\s*/, '').replace(/\s*-----END PUBLIC KEY-----$/, '').replace(/\s/g, '');
  requireValue(/^[A-Za-z0-9+/]+={0,2}$/.test(base64), 'Invalid store public key');
  let key;
  try {key = createPublicKey({key:Buffer.from(base64, 'base64'), format:'der', type:'spki'});} catch {throw new Error('Invalid store public key');}
  requireValue(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048 && key.asymmetricKeyDetails.modulusLength <= 8192, 'Invalid store RSA public key');
  const der = key.export({format:'der', type:'spki'});
  const id = [...createHash('sha256').update(der).digest().subarray(0,16)].map(b => String.fromCharCode(97 + (b >> 4), 97 + (b & 15))).join('');
  requireValue(id === itemId, 'Store public key does not match the configured extension ID');
  return der.toString('base64');
}

const itemStates = new Set(['ITEM_STATE_UNSPECIFIED','PENDING_REVIEW','STAGED','PUBLISHED','PUBLISHED_TO_TESTERS','REJECTED','CANCELLED']);
const uploadStates = new Set(['UPLOAD_STATE_UNSPECIFIED','SUCCEEDED','IN_PROGRESS','FAILED','NOT_FOUND']);
function uploadState(state) {
  if (state === 'UPLOAD_IN_PROGRESS') {return 'IN_PROGRESS';}
  requireValue(state === undefined || uploadStates.has(state), 'Unknown Google upload state');
  return state || 'UPLOAD_STATE_UNSPECIFIED';
}
function revision(value) {
  if (value === undefined) {return null;}
  requireValue(value && itemStates.has(value.state) && (value.distributionChannels === undefined || (Array.isArray(value.distributionChannels) && value.distributionChannels.length <= 10)), 'Invalid Google item revision');
  const versions = (value.distributionChannels || []).map(channel => {
    requireValue(typeof channel.crxVersion === 'string' && /^\d{1,5}(\.\d{1,5}){1,3}$/.test(channel.crxVersion), 'Invalid Google revision version');
    return channel.crxVersion;
  });
  return {state:value.state, versions};
}

export async function storeClient(config, client, tokens, request = fetch) {
  requireValue(typeof config.publisher_id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(config.publisher_id) && typeof config.item_id === 'string' && /^[a-p]{32}$/.test(config.item_id), 'Invalid publisher or extension ID');
  const refresh = oauthTokens(tokens);
  const token = (await grant(request, client, {grant_type:'refresh_token', refresh_token:refresh.refresh_token}, config.expected_email)).access_token;
  const name = `publishers/${config.publisher_id}/items/${config.item_id}`;
  const headers = {Authorization:`Bearer ${token}`};
  const target = value => requireValue(value.itemId === config.item_id && value.name === name, 'Google response targets another publisher or extension');
  async function status() {
    const result = await jsonRequest(request, `${apiURL}/v2/${name}:fetchStatus`, {headers});
    target(result);
    requireValue((result.takenDown === undefined || typeof result.takenDown === 'boolean') && (result.warned === undefined || typeof result.warned === 'boolean'), 'Invalid Google warning or takedown status');
    return {publisher_id:config.publisher_id, item_id:config.item_id,
      public_key:publicIdentity(result.publicKey, config.item_id),
      published:revision(result.publishedItemRevisionStatus), submitted:revision(result.submittedItemRevisionStatus),
      upload_state:uploadState(result.lastAsyncUploadState), taken_down:result.takenDown === true, warned:result.warned === true};
  }
  async function preflight(uploading = false) {
    const result = await status();
    requireValue(!result.taken_down && !result.warned, 'Google reports an item warning or takedown; resolve it in the dashboard');
    requireValue(result.upload_state !== 'IN_PROGRESS' && (uploading || result.upload_state !== 'FAILED'), 'The last Google upload is pending or failed; check status before continuing');
    requireValue(!result.submitted || !['PENDING_REVIEW','STAGED'].includes(result.submitted.state), 'An active or approved submission already exists');
    return result;
  }
  return {
    status,
    async upload(package_) {
      await preflight(true);
      const result = await jsonRequest(request, `${apiURL}/upload/v2/${name}:upload`, {method:'POST', headers:{...headers, 'Content-Type':'application/zip', 'X-Goog-Upload-Protocol':'raw'}, body:package_.bytes}, 90000);
      target(result);
      const state = uploadState(result.uploadState);
      requireValue(state === 'SUCCEEDED' || state === 'IN_PROGRESS', 'Google did not accept the package upload');
      if (state === 'SUCCEEDED') {requireValue(result.crxVersion === package_.version, 'Google uploaded version differs from the prepared package');}
      return {item_id:config.item_id, version:package_.version, sha256:package_.sha256, upload_state:state, version_verified:state === 'SUCCEEDED'};
    },
    async submit() {
      await preflight();
      const result = await jsonRequest(request, `${apiURL}/v2/${name}:publish`, {method:'POST', headers:{...headers, 'Content-Type':'application/json'}, body:JSON.stringify({publishType:'STAGED_PUBLISH', skipReview:false, blockOnWarnings:true})});
      target(result);
      requireValue(['PENDING_REVIEW','STAGED'].includes(result.state), 'Unexpected staged submission state');
      return {item_id:config.item_id, state:result.state, publication:'staged-after-review'};
    },
  };
}
