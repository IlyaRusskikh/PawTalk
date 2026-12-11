import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

// Run only against the unpublished QA package manifest. This checks packaged
// Electron loading and current-user DPAPI; it does not qualify the MSVC build.
const manifestPath = process.argv[2];
assert.ok(path.isAbsolute(manifestPath ?? ''), 'Pass the absolute QA manifest path');
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
assert.equal(manifest.qaOnly, true);
assert.equal(manifest.electronVersion, '45.2.1');
for (const field of ['appAsarSha256', 'dpapiPrototypeSha256', 'sqlcipherAddonSha256', 'libsignalNativeSha256']) {
  assert.match(manifest[field], /^[a-f0-9]{64}$/i, `Missing pinned ${field}`);
}
const root = path.dirname(manifestPath);
assert.equal(manifest.packageDir, path.join(root, 'output', 'win-unpacked'));
const resources = path.join(manifest.packageDir, 'resources');
const addon = path.join(resources, 'pawtalk_friends_dpapi.node');
const storageAddon = path.join(resources, 'pawtalk_dm_storage.node');
const signalAddon = path.join(resources, 'app.asar.unpacked', 'node_modules', '@signalapp',
  'libsignal-client-win32', 'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node');
const digest = async file => createHash('sha256').update(await readFile(file)).digest('hex');
for (const [file, field] of [[addon, 'dpapiPrototypeSha256'], [storageAddon, 'sqlcipherAddonSha256'],
  [signalAddon, 'libsignalNativeSha256'], [path.join(resources, 'app.asar'), 'appAsarSha256']]) {
  assert.equal(await digest(file), manifest[field].toLowerCase(), `Packaged ${field} differs from pinned bytes`);
}
const executable = path.join(manifest.packageDir, 'PawTalk Current Friends QA.exe');
const probe = `
  const assert = require('node:assert/strict');
  const { randomUUID } = require('node:crypto');
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const native = require(process.argv[1]);
  const storage = require(process.argv[2]);
  const signal = require(process.argv[3]);
  assert.equal(typeof storage.open, 'function');
  assert.ok(Object.keys(signal).length > 0);
  const input = Buffer.from('synthetic packaged user protection check');
  const scope = Buffer.alloc(32, 7);
  const sealed = native.protect(input, scope);
  assert.ok(Buffer.isBuffer(sealed) && !sealed.equals(input));
  assert.deepEqual(native.unprotect(sealed, scope), input);
  assert.throws(() => native.unprotect(sealed, Buffer.alloc(32, 8)));
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-package-native-'));
  const expected = path.resolve(os.tmpdir());
  try {
    assert.equal(path.dirname(path.resolve(scratch)), expected);
    assert.match(path.basename(scratch), /^pawtalk-package-native-[A-Za-z0-9_-]+$/);
    const database = path.join(scratch, randomUUID() + '.db');
    const key = Buffer.alloc(32, 45);
    try {
      storage.open(database, key, 'initialize').close();
      storage.open(database, key, 'verify');
      storage.open(database, key, 'open').close();
      assert.throws(() => storage.open(database, Buffer.alloc(32, 46), 'verify'));
    } finally { key.fill(0); }
  } finally {
    const canonical = fs.realpathSync(scratch);
    assert.equal(path.dirname(canonical).toLowerCase(), fs.realpathSync(expected).toLowerCase());
    fs.rmSync(scratch, { recursive: true });
    assert.equal(fs.existsSync(scratch), false);
  }
  process.stdout.write(JSON.stringify({ electron: process.versions.electron,
    platform: process.platform, arch: process.arch, dpapiLoaded: true,
    roundTrip: true, wrongScopeDenied: true, sqlcipherInitializeReopen: true,
    sqlcipherWrongKeyDenied: true, libsignalNativeLoaded: true }) + '\\n');
`;
const result = spawnSync(executable, ['-e', probe, addon, storageAddon, signalAddon], {
  cwd: manifest.packageDir, env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
  encoding: 'utf8', windowsHide: true, timeout: 30000, maxBuffer: 1024 * 1024,
});
if (result.error) throw result.error;
assert.equal(result.status, 0, `QA Electron exit ${result.status}: ${result.stderr}`);
const report = JSON.parse(result.stdout.trim());
assert.deepEqual(report, { electron: '45.2.1', platform: 'win32', arch: 'x64',
  dpapiLoaded: true, roundTrip: true, wrongScopeDenied: true, sqlcipherInitializeReopen: true,
  sqlcipherWrongKeyDenied: true, libsignalNativeLoaded: true });
console.log(JSON.stringify({ result: 'PASS', sourceHead: manifest.sourceHead,
  dpapiPrototypeSha256: manifest.dpapiPrototypeSha256, sqlcipherAddonSha256: manifest.sqlcipherAddonSha256,
  libsignalNativeSha256: manifest.libsignalNativeSha256, packagedElectron: report }));
