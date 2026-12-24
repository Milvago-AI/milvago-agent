import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';

test('manifest and package expose one extension version',async()=>{
  const [manifestText,packageText]=await Promise.all([
    readFile(new URL('./manifest.json',import.meta.url),'utf8'),
    readFile(new URL('./package.json',import.meta.url),'utf8'),
  ]);
  const manifest=JSON.parse(manifestText);
  const packageManifest=JSON.parse(packageText);
  assert.match(manifest.version,/^\d+\.\d+\.\d+$/);
  assert.equal(packageManifest.version,manifest.version);
});

test('release checks compare regenerated packages without rewriting the files under review', async t => {
  const {copyFile, mkdir, mkdtemp, readdir, rm, writeFile, link, unlink} = await import('node:fs/promises');
  const {spawnSync} = await import('node:child_process');
  const {tmpdir} = await import('node:os');
  const {join} = await import('node:path');
  const root = await mkdtemp(join(tmpdir(), 'milvago-extensions-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const source = join(root, 'extension');
  await mkdir(source);
  for (const entry of await readdir(import.meta.dirname, {withFileTypes: true})) {
    const asset = /\.(?:js|css|html|woff2|png|svg)$/.test(entry.name) ||
      ['detection-factory.json', 'manifest.json', 'managed-schema.json', 'package.json', 'firefox-version.txt', 'Inter-OFL.txt'].includes(entry.name);
    if (entry.isFile() && asset && !entry.name.startsWith('.') && !entry.name.endsWith('.test.js')) {
      await copyFile(join(import.meta.dirname, entry.name), join(source, entry.name));
    }
  }
  const edition = 'community';
  const suffix = '';
  for (const name of ['extension-ports.json', 'extension-id' + suffix + '.txt', 'extension-key' + suffix + '.txt']) {
    await copyFile(join(import.meta.dirname, '..', name), join(root, name));
  }
  function run(...args) {
    const result = spawnSync(process.execPath, ['build-editions.js', ...args], {
      cwd: source, encoding: 'utf8', env: {...process.env, MILVAGO_EXTENSION_EDITION: edition}, timeout: 10000,
    });
    assert.ifError(result.error);
    return result;
  }
  function success(...args) {
    const result = run(...args);
    assert.equal(result.status, 0, result.stderr);
  }
  function refused(...args) {
    const result = run(...args);
    assert.equal(result.status, 1, result.stderr);
  }
  success();
  const chromium = join(root, 'extension-' + edition);
  const firefox = join(root, 'extension-firefox-' + edition);
  const factory = join(source, 'detection-factory.js');
  const script = join(firefox, 'detection-runtime.js');
  const expected = await readFile(script);
  await writeFile(factory, 'read-only check');
  success('--check');
  assert.equal(await readFile(factory, 'utf8'), 'read-only check');
  // A stale Windows checkout can give the same CRLF text to both sides of
  // the local comparison. That input cannot be compared to the Mac build.
  const sourceScript = join(source, 'detection-runtime.js');
  const windowsBytes = Buffer.concat([expected, Buffer.from('// extra line\r\n')]);
  await writeFile(sourceScript, windowsBytes);
  success();
  assert.deepEqual(await readFile(script), windowsBytes);
  for (const flag of ['--check-firefox', '--check']) {
    const result = run(flag);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /LF line endings.*detection-runtime\.js/);
  }
  assert.deepEqual(await readFile(sourceScript), windowsBytes);
  assert.deepEqual(await readFile(script), windowsBytes);
  await writeFile(sourceScript, expected);
  success();
  success('--check');
  const changed = Buffer.from(expected);
  changed[0] ^= 1;
  await writeFile(script, changed);
  refused('--check-firefox');
  refused('--check');
  assert.deepEqual(await readFile(script), changed);
  await writeFile(script, expected);
  await writeFile(join(firefox, 'leftover.js'), 'unexpected');
  refused('--check-firefox');
  await unlink(join(firefox, 'leftover.js'));
  await writeFile(join(firefox, '.amo-upload-uuid'), 'fixture');
  success('--check-firefox');
  await link(script, join(root, 'alias'));
  refused('--check-firefox');
  await unlink(join(root, 'alias'));
  const publicId = join(root, 'extension-id' + suffix + '.txt');
  const originalId = await readFile(publicId, 'utf8');
  const mismatch = (originalId.startsWith('a') ? 'b' : 'a') + originalId.trim().slice(1);
  await writeFile(publicId, mismatch);
  await writeFile(join(chromium, 'extension-id.txt'), mismatch + '\n');
  refused('--check');
  success('--check-firefox');
  await writeFile(publicId, originalId);
  await writeFile(join(chromium, 'extension-id.txt'), originalId.trim() + '\n');
  success('--check');
  await unlink(join(chromium, 'managed-schema.json'));
  refused('--check');
  success('--check-firefox');
  await writeFile(join(source, 'firefox-version.txt'), '9.99.19');
  refused('--check-firefox');
  refused('--check-typo');
});
