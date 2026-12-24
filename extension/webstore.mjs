import {mkdir, access} from 'node:fs/promises';
import {resolve, join} from 'node:path';
import {authorizationRequest} from './webstore-auth.js';
import {exchangeCode, oauthClient, oauthTokens, storeClient} from './webstore-api.js';
import {configuration, completeConfiguration, jsonFile, writeNewJson, preparedPackage, requireValue} from './webstore-files.js';

const editions = ['community'];
const usage = 'Usage: node extension/webstore.mjs init <edition> <directory> | check|auth|status|identity|upload|submit <config.json>';

async function initialize(edition, directory) {
  requireValue(editions.includes(edition) && directory, usage);
  const destination = resolve(directory);
  await mkdir(destination, {recursive:true});
  await writeNewJson(join(destination, 'webstore-config.json'), {
    format:1, edition, expected_email:'', publisher_id:'', item_id:'', version:'',
    client_file:'oauth-client.json', token_file:'oauth-tokens.json',
    archive_file:'package.zip', receipt_file:'package.zip.json', identity_file:'chrome-identity.json',
  });
  console.log('Created webstore-config.json. Fill its public account and item fields; download an OAuth Desktop client separately.');
}

async function check(config) {
  const missing = ['expected_email','publisher_id','item_id','version'].filter(name => !config[name]);
  for (const [name, validate] of [['client_file', oauthClient], ['token_file', oauthTokens]]) {
    try {validate(await jsonFile(config[name]));}
    catch {missing.push(name);}
  }
  const package_ = await preparedPackage(config);
  console.log(JSON.stringify({ready:missing.length === 0, missing, edition:config.edition, version:package_.version, sha256:package_.sha256}, null, 2));
  if (missing.length) {process.exitCode = 2;}
}

async function clientDocument(config) {
  try {return await jsonFile(config.client_file);}
  catch (error) {
    if (error.message === 'Required local file is missing') {
      throw new Error('OAuth client JSON file is missing. Check client_file in the configuration (default: oauth-client.json, with a single .json extension).');
    }
    throw error;
  }
}

async function authorize(config, client) {
  try {await access(config.token_file); throw new Error('OAuth tokens already exist; keep the existing file or archive it before reauthorizing');}
  catch (error) {if (error.code !== 'ENOENT') {throw error;}}
  const authorization = await authorizationRequest(client.client_id, config.expected_email);
  console.log('Open this Google authorization URL yourself and choose the expected Milvago account:');
  console.log(authorization.url);
  try {
    const tokens = await exchangeCode(client, await authorization.completion, config.expected_email);
    await writeNewJson(config.token_file, tokens);
    console.log('Google account verified. OAuth refresh token saved locally; no token was printed.');
  } finally {authorization.cancel();}
}

async function main() {
  const [operation, path, directory, ...extra] = process.argv.slice(2);
  requireValue(!extra.length, usage);
  if (operation === 'init') {await initialize(path, directory); return;}
  requireValue(['check','auth','status','identity','upload','submit'].includes(operation) && path && !directory, usage);
  const config = await configuration(path, editions);
  if (operation === 'check') {await check(config); return;}
  completeConfiguration(config, operation !== 'auth');
  const client = oauthClient(await clientDocument(config));
  if (operation === 'auth') {await authorize(config, client); return;}
  // Validate local payloads before credentials are sent or any remote draft is changed.
  const package_ = ['upload','submit'].includes(operation) ? await preparedPackage(config) : null;
  const api = await storeClient(config, client, await jsonFile(config.token_file));
  if (operation === 'status') {console.log(JSON.stringify(await api.status(), null, 2)); return;}
  if (operation === 'identity') {
    const status = await api.status();
    await writeNewJson(config.identity_file, {format:1, edition:config.edition, publisher_id:status.publisher_id, item_id:status.item_id, public_key:status.public_key});
    console.log('Verified Google public identity saved locally. The MSI/native relay is not changed by this command.');
    return;
  }
  console.log(JSON.stringify(operation === 'upload' ? await api.upload(package_) : await api.submit(), null, 2));
}

try {await main();} catch (error) {
  // No stack, child output, provider error body or serialized request may expose OAuth secrets.
  if (error.code) {console.error('Local Web Store operation failed; check file availability and permissions.');}
  else {console.error(error.message);}
  process.exitCode = 1;
}
