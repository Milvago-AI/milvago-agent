import {createServer} from 'node:http';
import {createHash, randomBytes, timingSafeEqual} from 'node:crypto';
import {oauthScopes} from './webstore-api.js';
import {requireValue} from './webstore-files.js';

export async function authorizationRequest(clientId, expectedEmail, timeoutMs = 180000) {
  requireValue(typeof clientId === 'string' && /^[A-Za-z0-9_-]{1,200}\.apps\.googleusercontent\.com$/.test(clientId), 'Invalid OAuth client ID');
  requireValue(typeof expectedEmail === 'string' && expectedEmail.length > 0 && expectedEmail.length <= 254 && !/[\r\n\0]/.test(expectedEmail), 'Invalid expected Google account');
  requireValue(Number.isInteger(timeoutMs) && timeoutMs >= 10 && timeoutMs <= 300000, 'Invalid authorization timeout');
  const state = randomBytes(32).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  let accept, refuse, timer, claimed = false, redirectURI;
  const completion = new Promise((resolve, reject) => {accept = resolve; refuse = reject;});
  // A browser visit may happen before the CLI starts awaiting the result.
  completion.catch(() => {});
  const server = createServer({maxHeaderSize:8192}, (request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Content-Type', 'text/plain; charset=utf-8');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    const reject = () => {response.writeHead(400); response.end('Invalid OAuth callback.');};
    if (claimed || !redirectURI || request.method !== 'GET' || request.headers.host !== new URL(redirectURI).host || !request.url?.startsWith('/') || request.url.startsWith('//') || request.url.length > 16384) {reject(); return;}
    let callback;
    try {callback = new URL(request.url, redirectURI);} catch {reject(); return;}
    const returnedState = callback.searchParams.get('state');
    if (callback.pathname !== '/oauth/callback' || callback.origin !== new URL(redirectURI).origin || callback.searchParams.getAll('state').length !== 1 || typeof returnedState !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(returnedState) || !timingSafeEqual(Buffer.from(returnedState), Buffer.from(state))) {reject(); return;}
    const code = callback.searchParams.get('code');
    if (callback.searchParams.has('error')) {
      claimed = true;
      response.end('Google authorization was not granted. You may close this tab.');
      refuse(new Error('Google authorization was declined'));
      close(); return;
    }
    if (callback.searchParams.getAll('code').length !== 1 || !code || code.length > 8192 || /[\r\n\0]/.test(code)) {reject(); return;}
    claimed = true;
    response.end('Authorization received. Return to the Milvago command to verify your account. You may close this tab.');
    accept({code, verifier, redirect_uri:redirectURI});
    close();
  });
  server.headersTimeout = 5000;
  server.requestTimeout = 5000;
  server.keepAliveTimeout = 1000;
  server.maxConnections = 8;
  server.on('connection', socket => {socket.setTimeout(5000, () => socket.destroy());});
  function close() {clearTimeout(timer); server.close(); server.closeIdleConnections();}
  function cancel() {if (!claimed) {claimed = true; refuse(new Error('Google authorization cancelled'));} close();}
  server.on('clientError', (_error, socket) => {socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');});
  await new Promise((resolve, reject) => {
    server.once('error', () => reject(new Error('Could not start the loopback OAuth listener')));
    server.listen(0, '127.0.0.1', resolve);
  });
  redirectURI = `http://127.0.0.1:${server.address().port}/oauth/callback`;
  timer = setTimeout(() => {claimed = true; refuse(new Error('Google authorization timed out')); close(); server.closeAllConnections();}, timeoutMs);
  const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  for (const [key, value] of Object.entries({client_id:clientId, redirect_uri:redirectURI, response_type:'code', scope:oauthScopes.join(' '), state, code_challenge:createHash('sha256').update(verifier).digest('base64url'), code_challenge_method:'S256', access_type:'offline', prompt:'consent select_account', login_hint:expectedEmail})) {url.searchParams.set(key, value);}
  return {url:url.href, completion, cancel};
}
