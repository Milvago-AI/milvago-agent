import {mkdir, writeFile} from 'node:fs/promises';
import {dirname, resolve, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {webStorePackage} from './webstore-package.js';

const specs = {
  community: {key:'extension-key.txt', id:'extension-id.txt', rules:'model-rules.js', name:'Milvago Browser Community'},
};
const [edition, version, output, ...extra] = process.argv.slice(2);
if (!edition || !version || !output || extra.length) {throw new Error('Usage: node extension/prepare-webstore.mjs <edition> <new-version> <output-directory>');}
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const result = await webStorePackage(root, edition, version, specs);
await mkdir(output, {recursive:true});
const destination = join(output, `milvago-${edition}-chrome-${version}.zip`);
// A release number must never be reused for different bytes, even on a retry.
await writeFile(destination, result.bytes, {flag:'wx', mode:0o600});
await writeFile(destination + '.json', JSON.stringify(result.metadata, null, 2) + '\n', {flag:'wx', mode:0o600});
console.log(JSON.stringify({archive:destination, ...result.metadata}, null, 2));
