// Assembles the two extension packages from this single source tree.
//
//   endpoint/extension-community   Chromium, historical identity, no model control
//   endpoint/extension-enterprise  Chromium, its own identity, model control
//   endpoint/extension-firefox-<edition>  the Gecko variant of each
//
// Four things differ per edition: which module answers the per-model questions
// (model-rules.js or its Community stub), the package identity, the Community
// signature in capture.js, and the providers covered -- Community qualifies ChatGPT
// and Claude only, so its package carries neither the selectors, nor the factory
// catalogue entries, nor the content-script matches of any other site. Everything
// else stays byte-identical, so the two builds cannot drift apart silently.
import { mkdir, lstat, readdir, readFile, writeFile } from 'node:fs/promises';
import { createHash, createPublicKey } from 'node:crypto';
import { runtimeFiles } from './runtime-files.js';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { editionProviders, factoryModule, restrictFactory, restrictAdapters, restrictMatches, communitySignature } from './editions.js';

const mode = process.argv[2];
if (process.argv.length > 3 || ![undefined, '--check', '--check-firefox'].includes(mode)) {
  throw new Error('Usage: node build-editions.js [--check | --check-firefox]');
}
const checking = mode !== undefined;
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const firefoxVersion = (await readFile(join(here, 'firefox-version.txt'), 'utf8')).trim();
if (!/^\d+\.\d+\.\d+$/.test(firefoxVersion)) {throw new Error('Invalid Firefox release version');}
const ports = JSON.parse(await readFile(join(root, 'extension-ports.json'), 'utf8'));
const shared = runtimeFiles;

const factory = JSON.parse(await readFile(join(here, 'detection-factory.json'), 'utf8'));
const generatedFactory = factoryModule(factory, null);
if (!checking) {await writeFile(join(here, 'detection-factory.js'), generatedFactory);}

const editions = {
  community: { rules: 'model-rules.js', key: 'extension-key.txt', id: 'extension-id.txt', gecko: 'browser-community@milvago.app' },
};

async function read(name) {
  return (await readFile(join(root, name), 'utf8')).trim();
}

function checkIdentity(key, id) {
  const der = Buffer.from(key, 'base64');
  const publicKey = createPublicKey({key: der, format: 'der', type: 'spki'});
  const expected = createHash('sha256').update(der).digest('hex').slice(0, 32)
    .replace(/./g, digit => String.fromCharCode(97 + parseInt(digit, 16)));
  if (publicKey.asymmetricKeyType !== 'rsa' || publicKey.asymmetricKeyDetails.modulusLength < 2048 ||
      publicKey.export({format: 'der', type: 'spki'}).toString('base64') !== key || expected !== id) {
    throw new Error('Chromium public key and extension identity do not match');
  }
}

async function packageFiles(destination, files, firefox) {
  if (!checking) {
    await mkdir(destination, {recursive: true});
    await Promise.all([...files].map(([name, content]) => writeFile(join(destination, name), content)));
    return;
  }
  await comparePackage(destination, files, firefox);
}

async function comparePackage(destination, files, firefox) {
  // Rebuild the expected bytes in memory. Rewriting the tree here would hide
  // stale files and could invalidate an already reviewed signing input.
  if (!(await lstat(destination)).isDirectory()) {throw new Error('Invalid extension directory');}
  const entries = await readdir(destination);
  for (const name of entries) {
    const path = join(destination, name);
    const stat = await lstat(path);
    if (!stat.isFile() || stat.nlink !== 1) {throw new Error('Extension entries must be regular files without aliases');}
    // web-ext owns this local upload marker and excludes it from the XPI.
    if (firefox && name === '.amo-upload-uuid') {continue;}
    if (!files.has(name)) {throw new Error('Unexpected file in extension directory');}
  }
  const names = new Set(entries);
  for (const [name, content] of files) {
    const path = join(destination, name);
    // Both trees can agree locally after a Windows checkout converted the
    // sources. Require portable text bytes before sending anything to sign.
    if (/\.(?:js|json|html|css|svg|txt)$/.test(name) && content.includes('\r')) {
      throw new Error('Signing requires LF line endings in ' + name);
    }
    if (!names.has(name) || (await lstat(path)).size !== Buffer.byteLength(content) ||
        !(await readFile(path)).equals(Buffer.from(content))) {
      throw new Error('Rebuild extension before signing, missing or stale file ' + name);
    }
  }
}

async function buildEdition(edition, spec) {
  const manifest = JSON.parse(await readFile(join(here, 'manifest.json'), 'utf8'));
  manifest.key = await read(spec.key);
  const channel = edition === 'enterprise' ? 'commercial' : 'community';
  manifest.update_url = `http://127.0.0.1:${ports[channel]}/ext/update.xml`;
  const identity = await read(spec.id);

  if (checking && mode !== '--check-firefox') {checkIdentity(manifest.key, identity);}
  const overrides = {'detection-factory.js': generatedFactory};
  if (edition === 'community') {overrides['capture.js'] = communitySignature(await readFile(join(here, 'capture.js'), 'utf8'));}
  const allowed = editionProviders[edition];
  if (allowed) {
    const restricted = restrictAdapters(await readFile(join(here, 'adapters.js'), 'utf8'), allowed);
    overrides['adapters.js'] = restricted.source;
    overrides['detection-factory.js'] = factoryModule(restrictFactory(factory, allowed), allowed);
    manifest.content_scripts[0].matches = restrictMatches(manifest.content_scripts[0].matches, restricted.hosts);
  }

  const runtime = new Map();
  const contents = await Promise.all(shared.map(name => overrides[name] ?? readFile(join(here, name))));
  shared.forEach((name, index) => runtime.set(name, contents[index]));
  runtime.set('model-rules.js', await readFile(join(here, spec.rules)));
  if (mode !== '--check-firefox') {
    const chromium = new Map(runtime);
    chromium.set('manifest.json', JSON.stringify(manifest, null, 2) + '\n');
    chromium.set('extension-id.txt', identity + '\n');
    chromium.set('extension-firefox-id.txt', spec.gecko + '\n');
    await packageFiles(join(root, `extension-${edition}`), chromium, false);
  }

  const gecko = structuredClone(manifest);
  gecko.version = firefoxVersion;
  delete gecko.key;
  // Firefox uses its native managed-storage manifest and rejects managed_schema.
  delete gecko.storage;
  // The Mozilla-signed package is served by the agent's independent TLS listener.
  delete gecko.update_url;
  gecko.background = { scripts: ['background.js'], type: 'module' };
  // Firefox already serves extension pages under a random per-install id: the key adds nothing there.
  for (const resource of gecko.web_accessible_resources || []) {delete resource.use_dynamic_url;}
  gecko.browser_specific_settings = {
    gecko: {
      id: spec.gecko,
      update_url: `https://127.0.0.1:${ports['firefox_' + channel]}/ext/updates.json`,
      strict_min_version: '140.0',
      data_collection_permissions: { required: ['browsingActivity', 'websiteActivity', 'websiteContent', 'personalCommunications'] },
    },
  };
  const firefox = new Map(runtime);
  firefox.set('manifest.json', JSON.stringify(gecko, null, 2) + '\n');
  await packageFiles(join(root, `extension-firefox-${edition}`), firefox, true);

  if (checking) {
    console.log(`${edition} ${mode === '--check-firefox' ? 'Firefox' : 'Chromium and Firefox'} source comparison passed`);
    return;
  }
  console.log(`${edition}: chromium ${identity}, gecko ${spec.gecko}, rules ${spec.rules}, providers ${allowed ? allowed.join('+') : 'all'}`);
}

// One edition after the other: a failure stops the build before the next one is written.
for (const [edition, spec] of Object.entries(editions)) {
  await buildEdition(edition, spec);
}
