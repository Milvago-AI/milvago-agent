import {constants} from 'node:fs';
import {lstat, open} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {dirname, resolve} from 'node:path';
import {runtimeFiles} from './runtime-files.js';
import {crc32} from './webstore-package.js';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const requireValue = (condition, message) => {if (!condition) {throw new Error(message);}};

export async function boundedFile(path, limit) {
  let handle;
  try {
    const before = await lstat(path);
    requireValue(before.isFile() && !before.isSymbolicLink() && before.size <= limit, 'Expected a bounded regular file');
    handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
    const opened = await handle.stat();
    requireValue(opened.isFile() && before.dev === opened.dev && before.ino === opened.ino && before.size === opened.size, 'File changed while opening');
    const bytes = Buffer.alloc(before.size + 1);
    let size = 0;
    while (size < bytes.length) {
      const part = await handle.read(bytes, size, bytes.length - size, size);
      if (!part.bytesRead) {break;}
      size += part.bytesRead;
    }
    const after = await handle.stat();
    requireValue(size === before.size && after.size === before.size && after.mtimeMs === opened.mtimeMs, 'File changed while reading');
    return bytes.subarray(0, size);
  } catch (error) {
    if (error.code === 'ENOENT') {throw new Error('Required local file is missing');}
    if (error.code) {throw new Error('Local file could not be opened');}
    throw error;
  } finally {await handle?.close();}
}

export async function jsonFile(path, limit = 65536) {
  const bytes = await boundedFile(path, limit);
  try {return JSON.parse(bytes.toString('utf8'));} catch {throw new Error('Invalid local JSON file');}
}

export async function writeNewJson(path, value) {
  const handle = await open(path, 'wx', 0o600);
  try {await handle.writeFile(JSON.stringify(value, null, 2) + '\n');} finally {await handle.close();}
}

export async function configuration(path, allowedEditions) {
  const config = await jsonFile(path);
  requireValue(config?.format === 1 && allowedEditions.includes(config.edition), 'Invalid Web Store configuration edition or format');
  const email = config.expected_email;
  requireValue(email === '' || (typeof email === 'string' && email.length <= 254 && /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(email)), 'Invalid expected Google account');
  requireValue(config.publisher_id === '' || (typeof config.publisher_id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(config.publisher_id)), 'Invalid publisher ID');
  requireValue(config.item_id === '' || (typeof config.item_id === 'string' && /^[a-p]{32}$/.test(config.item_id)), 'Invalid extension ID');
  requireValue(config.version === '' || (typeof config.version === 'string' && /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/.test(config.version) && config.version.split('.').every(n => Number(n) <= 65535) && config.version !== '0.0.0'), 'Invalid extension version');
  const paths = {};
  for (const name of ['client_file','token_file','archive_file','receipt_file','identity_file']) {
    requireValue(typeof config[name] === 'string' && config[name].length > 0 && config[name].length <= 4096 && !config[name].includes('\0'), 'Invalid local file configuration');
    paths[name] = resolve(dirname(resolve(path)), config[name]);
  }
  return {...config, ...paths, expected_email:email.toLowerCase()};
}

export function completeConfiguration(config, itemRequired = true) {
  requireValue(!!config.expected_email, 'Set expected_email to the Milvago Google account');
  if (itemRequired) {requireValue(!!config.publisher_id && !!config.item_id, 'Create the initial dashboard draft and set publisher_id and item_id');}
}

export async function preparedPackage(config) {
  const bytes = await boundedFile(config.archive_file, 32 * 1024 * 1024);
  const receipt = await jsonFile(config.receipt_file);
  requireValue(receipt?.edition === config.edition && receipt.version === config.version && /^[a-f0-9]{64}$/.test(receipt.sha256) && digest(bytes) === receipt.sha256, 'Archive receipt, edition or version mismatch');
  const expected = new Set([...runtimeFiles, 'manifest.json', 'model-rules.js']);
  requireValue(receipt.files && Object.keys(receipt.files).length === expected.size && Object.keys(receipt.files).every(n => expected.has(n)), 'Unexpected archive inventory');
  const files = new Map(), headers = [];
  let at = 0;
  while (at + 30 <= bytes.length && bytes.readUInt32LE(at) === 0x04034b50) {
    const size = bytes.readUInt32LE(at + 18), nameSize = bytes.readUInt16LE(at + 26), end = at + 30 + nameSize + size;
    requireValue(bytes.readUInt16LE(at + 6) === 0 && bytes.readUInt16LE(at + 8) === 0 && bytes.readUInt16LE(at + 28) === 0 && bytes.readUInt32LE(at + 22) === size && size <= 8 * 1024 * 1024 && end <= bytes.length, 'Unsupported or truncated prepared ZIP');
    const encodedName = bytes.subarray(at + 30, at + 30 + nameSize);
    requireValue(encodedName.every(byte => byte >= 0x20 && byte <= 0x7e), 'Unexpected non-ASCII ZIP filename');
    const name = encodedName.toString('ascii');
    requireValue(expected.has(name) && !files.has(name), 'Unexpected or duplicated ZIP entry');
    const data = bytes.subarray(at + 30 + nameSize, end);
    requireValue(crc32(data) === bytes.readUInt32LE(at + 14) && digest(data) === receipt.files[name] && !/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/.test(data.toString('utf8')), 'Archive file digest mismatch or private key material');
    files.set(name, data);
    headers.push({name, size, offset:at, crc:bytes.readUInt32LE(at + 14)});
    at = end;
  }
  requireValue(files.size === expected.size, 'Prepared ZIP is incomplete');
  const directory = at;
  for (const header of headers) {
    requireValue(at + 46 <= bytes.length && bytes.readUInt32LE(at) === 0x02014b50, 'Invalid ZIP directory');
    const nameSize = bytes.readUInt16LE(at + 28), end = at + 46 + nameSize;
    requireValue(end <= bytes.length && bytes.readUInt16LE(at + 8) === 0 && bytes.readUInt16LE(at + 10) === 0 && bytes.readUInt32LE(at + 16) === header.crc && bytes.readUInt32LE(at + 20) === header.size && bytes.readUInt32LE(at + 24) === header.size && bytes.readUInt16LE(at + 30) === 0 && bytes.readUInt16LE(at + 32) === 0 && bytes.readUInt16LE(at + 34) === 0 && bytes.readUInt32LE(at + 42) === header.offset && bytes.subarray(at + 46, end).equals(Buffer.from(header.name, 'ascii')), 'ZIP directory differs from payload');
    at = end;
  }
  requireValue(at + 22 === bytes.length && bytes.readUInt32LE(at) === 0x06054b50 && bytes.readUInt32LE(at + 4) === 0 && bytes.readUInt16LE(at + 8) === files.size && bytes.readUInt16LE(at + 10) === files.size && bytes.readUInt32LE(at + 12) === at - directory && bytes.readUInt32LE(at + 16) === directory && bytes.readUInt16LE(at + 20) === 0, 'Invalid ZIP end record');
  let manifest;
  try {manifest = JSON.parse(files.get('manifest.json'));} catch {throw new Error('Invalid prepared manifest');}
  requireValue(manifest.manifest_version === 3 && manifest.version === config.version && manifest.key === undefined && manifest.update_url === undefined && Array.isArray(manifest.permissions) && manifest.permissions.includes('nativeMessaging') && manifest.permissions.includes('webRequestBlocking'), 'Unexpected prepared manifest or permissions');
  return {bytes, sha256:receipt.sha256, version:manifest.version, files};
}
