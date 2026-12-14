import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile, mkdtemp, mkdir, writeFile, copyFile, symlink, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {webStorePackage} from './webstore-package.js';
import {runtimeFiles} from './runtime-files.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const specs = {community:{key:'extension-key.txt', id:'extension-id.txt', rules:'model-rules.js', name:'Milvago Browser Community'}};
const sourceVersion = JSON.parse(await readFile(join(root, 'extension/manifest.json'), 'utf8')).version;
const nextVersion = sourceVersion.split('.').map((v,i) => i === 2 ? Number(v) + 1 : v).join('.');
const execute = promisify(execFile);

function entries(zip) {
  const files = new Map();
  let position = 0;
  while (zip.readUInt32LE(position) === 0x04034b50) {
    assert.equal(zip.readUInt16LE(position + 8), 0, 'stored ZIP method');
    const size = zip.readUInt32LE(position + 18), nameSize = zip.readUInt16LE(position + 26);
    const begin = position + 30, name = zip.subarray(begin, begin + nameSize).toString('ascii');
    assert.ok(!files.has(name));
    files.set(name, zip.subarray(begin + nameSize, begin + nameSize + size));
    position = begin + nameSize + size;
  }
  assert.equal(zip.readUInt32LE(position), 0x02014b50);
  return files;
}

async function fixture() {
  const path = await mkdtemp(join(tmpdir(), 'milvago-webstore-'));
  await mkdir(join(path, 'extension'));
  for (const name of [...runtimeFiles.filter(n => n !== 'detection-factory.js'), 'manifest.json', 'detection-factory.json', 'model-rules.js']) {
    await copyFile(join(root, 'extension', name), join(path, 'extension', name));
  }
  for (const name of ['extension-key.txt', 'extension-id.txt']) {await copyFile(join(root, name), join(path, name));}
  return path;
}

test('the Web Store and local builders use the same runtime allowlist', async () => {
  const build = await readFile(join(root, 'extension/build-editions.js'), 'utf8');
  assert.ok(build.includes("from './runtime-files.js'"));
  assert.ok(build.includes('const shared = runtimeFiles;'));
  assert.equal(new Set(runtimeFiles).size, runtimeFiles.length);
});

test('first submission is reproducible and keeps managed MV3 permissions without a signing identity', async () => {
  const one = await webStorePackage(root, 'community', nextVersion, specs);
  const two = await webStorePackage(root, 'community', nextVersion, specs);
  assert.deepEqual(one, two);
  const files = entries(one.bytes), manifest = JSON.parse(files.get('manifest.json'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, nextVersion);
  assert.equal(manifest.key, undefined);
  assert.equal(manifest.update_url, undefined);
  assert.ok(manifest.permissions.includes('webRequestBlocking'));
  assert.ok(manifest.permissions.includes('nativeMessaging'));
  assert.equal(one.metadata.webstore_id, null);
  assert.equal(one.metadata.status, 'awaiting-first-upload');
  assert.deepEqual([...files.keys()].sort(), [...runtimeFiles, 'model-rules.js', 'manifest.json'].sort());
  assert.ok(manifest.content_scripts[0].matches.every(m => /chatgpt|claude|chat\.openai/.test(m)));
  const rules = files.get('model-rules.js').toString('utf8');
  assert.equal(rules, await readFile(join(root, 'extension/model-rules.js'), 'utf8'));
});

test('invalid editions and unusual version inputs cannot select files or reuse a release', async () => {
  for (const edition of ['../community', '__proto__', 'toString', '', null, [], {}]) {
    await assert.rejects(webStorePackage(root, edition, nextVersion, specs), /Invalid edition/);
  }
  for (const version of [sourceVersion, '0.0.0', '0.0.1', '01.2.3', '1.2.65536', '1.2.3.4', '../45', '<img src=x>', '', null, [], {}]) {
    await assert.rejects(webStorePackage(root, 'community', version, specs));
  }
});

test('extra files, generated packages and signing files are excluded from the archive', async () => {
  const path = await fixture();
  try {
    await writeFile(join(path, 'extension/key.pem'), 'SYNTHETIC PRIVATE MATERIAL');
    await writeFile(join(path, 'extension/credentials.json'), 'SYNTHETIC CREDENTIAL');
    await writeFile(join(path, 'extension/stale.js'), 'STALE FILE');
    await mkdir(join(path, 'extension-community'));
    await writeFile(join(path, 'extension-community/background.js'), 'STALE BUILD');
    const result = await webStorePackage(path, 'community', nextVersion, specs);
    assert.ok(!result.bytes.includes(Buffer.from('SYNTHETIC PRIVATE MATERIAL')));
    assert.ok(!result.bytes.includes(Buffer.from('SYNTHETIC CREDENTIAL')));
    assert.ok(!result.bytes.includes(Buffer.from('STALE FILE')));
    assert.ok(!result.bytes.includes(Buffer.from('STALE BUILD')));
  } finally {await rm(path, {recursive:true, force:true});}
});

test('a stale or replaced source identity is refused', async () => {
  const path = await fixture();
  try {
    await writeFile(join(path, 'extension-id.txt'), 'a'.repeat(32));
    await assert.rejects(webStorePackage(path, 'community', nextVersion, specs), /identity mismatch/);
  } finally {await rm(path, {recursive:true, force:true});}
});

test('missing files, directories, symlinked files and oversized assets cannot be submitted', async () => {
  const path = await fixture(), background = join(path, 'extension/background.js');
  try {
    await rm(background);
    await assert.rejects(webStorePackage(path, 'community', nextVersion, specs), /ENOENT/);
    await mkdir(background);
    await assert.rejects(webStorePackage(path, 'community', nextVersion, specs), /regular files/);
    await rm(background, {recursive:true});
    await writeFile(join(path, 'secret.txt'), 'SYNTHETIC SECRET');
    await symlink(join(path, 'secret.txt'), background);
    await assert.rejects(webStorePackage(path, 'community', nextVersion, specs), /regular files/);
    await rm(background);
    await writeFile(background, Buffer.alloc(8 * 1024 * 1024 + 1));
    await assert.rejects(webStorePackage(path, 'community', nextVersion, specs), /regular files/);
  } finally {await rm(path, {recursive:true, force:true});}
});

test('the CLI creates a submission once and refuses to overwrite the reserved version', async () => {
  const output = await mkdtemp(join(tmpdir(), 'milvago-webstore-cli-'));
  try {
    const script = join(root, 'extension/prepare-webstore.mjs');
    const args = [script, 'community', nextVersion, output];
    await execute(process.execPath, args);
    const archive = join(output, `milvago-community-chrome-${nextVersion}.zip`);
    const before = await readFile(archive);
    const receipt = JSON.parse(await readFile(archive + '.json', 'utf8'));
    assert.equal(receipt.version, nextVersion);
    assert.equal(receipt.webstore_id, null);
    assert.ok(entries(before).has('background.js'));
    await assert.rejects(execute(process.execPath, args), /EEXIST/);
    assert.deepEqual(await readFile(archive), before);
    await assert.rejects(execute(process.execPath, [script, 'community', nextVersion, output, 'unexpected']), /Usage:/);
  } finally {await rm(output, {recursive:true, force:true});}
});
