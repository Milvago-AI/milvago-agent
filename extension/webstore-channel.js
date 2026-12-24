import {join} from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import {publicIdentity} from './webstore-api.js';
import {boundedFile, requireValue} from './webstore-files.js';

export function channelIdentity(value, edition) {
  requireValue(value && typeof value === 'object' && Object.keys(value).length === 5 && value.format === 1 && value.edition === edition, 'Wrong Chrome Web Store identity edition or format');
  requireValue(typeof value.publisher_id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value.publisher_id) && typeof value.item_id === 'string' && /^[a-p]{32}$/.test(value.item_id), 'Invalid Chrome Web Store identity');
  publicIdentity(value.public_key, value.item_id);
  return value.item_id;
}

export async function verifyRuntime(package_, directory) {
  requireValue(package_.files instanceof Map && package_.files.has('manifest.json'), 'Missing prepared runtime inventory');
  for (const [name, bytes] of package_.files) {
    requireValue(/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name), 'Invalid runtime filename');
    const local = await boundedFile(join(directory, name), 8 * 1024 * 1024);
    if (name !== 'manifest.json') {
      requireValue(bytes.equals(local), 'Prepared Store runtime differs from the local browser package');
      continue;
    }
    let manifest, uploaded;
    try {manifest = JSON.parse(local); uploaded = JSON.parse(bytes);} catch {throw new Error('Invalid runtime manifest');}
    requireValue(manifest.version === package_.version && uploaded.version === package_.version, 'Store and native release versions differ');
    delete manifest.key;
    delete manifest.update_url;
    manifest.name = uploaded.name;
    manifest.description = uploaded.description;
    requireValue(isDeepStrictEqual(manifest, uploaded), 'Store manifest differs from the local browser package');
  }
}
