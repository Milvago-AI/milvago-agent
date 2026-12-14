import {fileURLToPath} from 'node:url';
import {resolve, join} from 'node:path';
import {jsonFile, preparedPackage, requireValue} from './webstore-files.js';
import {channelIdentity, verifyRuntime} from './webstore-channel.js';

try {
  const [identityFile, edition, version, archiveFile, ...extra] = process.argv.slice(2);
  requireValue(!extra.length && identityFile && archiveFile && ['community'].includes(edition) && /^\d+\.\d+\.\d+$/.test(version), 'Usage: node extension/check-webstore-channel.mjs <identity.json> <edition> <version> <archive.zip>');
  const item_id = channelIdentity(await jsonFile(resolve(identityFile)), edition);
  const archive = resolve(archiveFile);
  const package_ = await preparedPackage({edition, version, archive_file:archive, receipt_file:archive+'.json'});
  const root = fileURLToPath(new URL('../', import.meta.url));
  await verifyRuntime(package_, join(root, 'extension-'+edition));
  console.log(JSON.stringify({edition, item_id, version, sha256:package_.sha256}));
} catch (error) {
  console.error(error.code ? 'Chrome Web Store channel input unavailable' : error.message);
  process.exitCode = 1;
}
