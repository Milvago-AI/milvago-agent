import {constants} from 'node:fs';
import {lstat, open} from 'node:fs/promises';
import {createHash, createPublicKey} from 'node:crypto';
import {join} from 'node:path';
import {runtimeFiles} from './runtime-files.js';
import {editionProviders, factoryModule, restrictFactory, restrictAdapters, restrictMatches, communitySignature} from './editions.js';

const FILE_LIMIT = 8 * 1024 * 1024;
const PACKAGE_LIMIT = 32 * 1024 * 1024;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function read(path) {
  const before = await lstat(path);
  if (!before.isFile() || before.isSymbolicLink() || before.size > FILE_LIMIT) {
    throw new Error('Package inputs must be bounded regular files');
  }
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const actual = await handle.stat();
    if (!actual.isFile() || actual.ino !== before.ino || actual.dev !== before.dev || actual.size !== before.size) {
      throw new Error('Package input changed while opening');
    }
    const bytes = Buffer.alloc(before.size + 1);
    let size = 0;
    while (size < bytes.length) {
      const part = await handle.read(bytes, size, bytes.length - size, size);
      if (!part.bytesRead) {break;}
      size += part.bytesRead;
    }
    const after = await handle.stat();
    if (size !== before.size || after.size !== before.size || after.mtimeMs !== actual.mtimeMs) {
      throw new Error('Package input changed while reading');
    }
    return bytes.subarray(0, size);
  } finally {await handle.close();}
}

function versionParts(value) {
  if (typeof value !== 'string' || !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(value)) {
    throw new Error('Expected a three-part Chrome version');
  }
  const parts = value.split('.').map(Number);
  if (parts.some(n => n > 65535) || parts.every(n => n === 0)) {throw new Error('Invalid Chrome version');}
  return parts;
}

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);}
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function byName([a], [b]) {
  if (a < b) {return -1;}
  return a > b ? 1 : 0;
}

// Stored ZIP entries need no archiver executable or dependency. Fixed timestamps and
// sorted ASCII names make the submission reproducible on Windows and Linux.
function zip(files) {
  const local = [], central = [];
  let offset = 0, centralSize = 0;
  for (const [name, bytes] of [...files].sort(byName)) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name)) {throw new Error('Invalid package filename');}
    const filename = Buffer.from(name, 'ascii'), crc = crc32(bytes);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(33, 12); // 1980-01-01, midnight.
    header.writeUInt32LE(crc, 14);
    header.writeUInt32LE(bytes.length, 18);
    header.writeUInt32LE(bytes.length, 22);
    header.writeUInt16LE(filename.length, 26);
    local.push(header, filename, bytes);
    const directory = Buffer.alloc(46);
    directory.writeUInt32LE(0x02014b50);
    directory.writeUInt16LE(20, 4);
    directory.writeUInt16LE(20, 6);
    directory.writeUInt16LE(33, 14);
    directory.writeUInt32LE(crc, 16);
    directory.writeUInt32LE(bytes.length, 20);
    directory.writeUInt32LE(bytes.length, 24);
    directory.writeUInt16LE(filename.length, 28);
    directory.writeUInt32LE(offset, 42);
    central.push(directory, filename);
    offset += header.length + filename.length + bytes.length;
    centralSize += directory.length + filename.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(files.size, 8);
  end.writeUInt16LE(files.size, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, ...central, end]);
}

export async function webStorePackage(root, edition, version, specs) {
  if (typeof edition !== 'string' || !Object.hasOwn(specs, edition)) {throw new Error('Invalid edition');}
  const spec = specs[edition];
  const inputHashes = {};
  let inputSize = 0;
  async function input(relative) {
    const bytes = await read(join(root, relative));
    inputSize += bytes.length;
    if (inputSize > PACKAGE_LIMIT) {throw new Error('Package inputs are too large');}
    inputHashes[relative] = sha256(bytes);
    return bytes;
  }
  const manifest = JSON.parse((await input('extension/manifest.json')).toString('utf8'));
  const previous = versionParts(manifest.version), next = versionParts(version);
  const firstDifference = next.findIndex((part, i) => part !== previous[i]);
  if (firstDifference < 0 || next[firstDifference] < previous[firstDifference]) {
    throw new Error('Reserve a new version greater than the source version');
  }
  if (manifest.manifest_version !== 3 || !manifest.permissions?.includes('webRequestBlocking') || !manifest.permissions?.includes('nativeMessaging')) {
    throw new Error('Managed MV3 browser permissions are required');
  }
  const key = (await input(spec.key)).toString('utf8').trim();
  const publicKey = createPublicKey({key: Buffer.from(key, 'base64'), format: 'der', type: 'spki'});
  if (publicKey.asymmetricKeyType !== 'rsa' || publicKey.asymmetricKeyDetails.modulusLength < 2048) {
    throw new Error('Invalid source public identity');
  }
  const id = [...createHash('sha256').update(publicKey.export({format:'der', type:'spki'})).digest().subarray(0,16)]
    .map(b => String.fromCodePoint(97 + (b >> 4), 97 + (b & 15))).join('');
  if ((await input(spec.id)).toString('utf8').trim() !== id) {throw new Error('Source extension identity mismatch');}

  const sourceVersion = manifest.version;
  manifest.version = version;
  manifest.name = spec.name;
  manifest.description = 'Applies organization-managed AI browsing policies through the local Milvago agent. Requires administrator deployment.';
  // Google assigns the signing identity on the first upload. Never send our local
  // private signing key, and never imply that the source ID is the future store ID.
  delete manifest.key;
  delete manifest.update_url;
  const factory = JSON.parse((await input('extension/detection-factory.json')).toString('utf8'));
  const files = new Map();
  for (const name of runtimeFiles) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name)) {throw new Error('Invalid runtime asset');}
    if (name !== 'detection-factory.js') {files.set(name, await input('extension/' + name));}
  }
  if (edition === 'community') {files.set('capture.js', Buffer.from(communitySignature(files.get('capture.js').toString('utf8'))));}
  const allowed = editionProviders[edition];
  if (allowed) {
    const restricted = restrictAdapters(files.get('adapters.js').toString('utf8'), allowed);
    files.set('adapters.js', Buffer.from(restricted.source));
    manifest.content_scripts[0].matches = restrictMatches(manifest.content_scripts[0].matches, restricted.hosts);
  }
  files.set('detection-factory.js', Buffer.from(factoryModule(allowed ? restrictFactory(factory, allowed) : factory, allowed || null)));
  files.set('model-rules.js', await input('extension/' + spec.rules));
  files.set('manifest.json', Buffer.from(JSON.stringify(manifest, null, 2) + '\n'));
  if ([...files.values()].reduce((size, bytes) => size + bytes.length, 0) > PACKAGE_LIMIT) {throw new Error('Package is too large');}
  const bytes = zip(files);
  return {bytes, metadata: {
    edition, version, source_version: sourceVersion, source_chromium_id: id,
    webstore_id: null, status: 'awaiting-first-upload', sha256: sha256(bytes),
    inputs: inputHashes,
    files: Object.fromEntries([...files].map(([name, data]) => [name, sha256(data)])),
  }};
}
