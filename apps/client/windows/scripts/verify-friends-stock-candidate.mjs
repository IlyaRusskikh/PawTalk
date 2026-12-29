import assert from 'node:assert/strict';
import { extractFile, listPackage } from '@electron/asar';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import { friendsStockProbeEnv } from './friends-stock-probe-env.mjs';

// Read-only check of exact installed bytes. The source-stage variants compare
// both QA and ordinary active profiles with the same prepared native stage.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
const root = path.resolve(import.meta.dirname, '../../../..');
const sourceStage = process.env.PAWTALK_FRIENDS_SOURCE_ACTIVE_QA === 'source-stage-e2e';
const ordinaryStage = process.env.PAWTALK_FRIENDS_ORDINARY_ACTIVE_QA === 'source-stage-e2e';
assert.ok(process.env.PAWTALK_FRIENDS_ORDINARY_ACTIVE_QA === undefined || ordinaryStage,
  'Unqualified ordinary Friends check');
assert.ok(!sourceStage || !ordinaryStage, 'Friends qualification modes must be exclusive');
if (ordinaryStage) assert.equal(process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
const stage = path.join(root, 'release', 'friends-production-stage');
const packageDir = path.resolve(process.argv[2] ??
  path.join(root, ordinaryStage ? 'release/win-unpacked' : sourceStage ?
    'release/friends-source-active-qa/win-unpacked' : 'release/friends-stock-qa/win-unpacked'));
assert.ok(path.isAbsolute(packageDir));
const resources = path.join(packageDir, 'resources');
const archive = path.join(resources, 'app.asar');
const archiveEntries = listPackage(archive);
function packagedFile(relative) {
  // electron-builder can write ASAR entries with either separator on Windows.
  // Require one exact logical path before extracting the archive's actual name.
  const matches = archiveEntries.filter(entry =>
    entry.replace(/^[\\/]/, '').replaceAll('\\', '/') === relative);
  assert.equal(matches.length, 1, `Expected one ${relative} in the installed ASAR`);
  return extractFile(archive, matches[0].replace(/^[\\/]/, ''));
}
const require = createRequire(import.meta.url);
const { parseStockProfile } = require('../electron/friends-stock-messaging.cjs');
const { createFriendsStockBuildProfile, createFriendsStagedBuildProfile } =
  require('./friends-stock-build-profile.cjs');
const qaPolicy = require('./friends-stock-qa-policy.cjs');
const productionPolicy = require('./friends-stock-production-policy.cjs');
const { assertFriendsProductionStage } = require('./friends-production-stage.cjs');
const { friendsRuntimeClosureDigest, runtimePackages } = require('../electron/friends-runtime-closure.cjs');
const metadata = JSON.parse(packagedFile('package.json').toString('utf8'));
assert.notEqual(metadata.pawtalkPawLockNativeQualified, true,
  'Unpublished Friends candidate must not enable Paw Lock');
const profile = parseStockProfile(metadata.pawtalkFriendsNativeMessaging);
const expectedProfile = sourceStage || ordinaryStage
  ? createFriendsStagedBuildProfile({ stage, policy: ordinaryStage ? productionPolicy : qaPolicy })
  : createFriendsStockBuildProfile({ root, policy: qaPolicy });
assert.deepEqual(profile, parseStockProfile(expectedProfile),
  'QA profile differs from its reviewed source');
for (const name of ['main.cjs', 'friends-startup-stage.cjs', 'friends-stock-messaging.cjs',
  'friends-runtime-closure.cjs']) {
  const relative = `apps/client/windows/electron/${name}`;
  assert.deepEqual(packagedFile(relative), await readFile(path.join(root, relative)),
    `${name} in installed QA Client differs from reviewed source`);
}
if (sourceStage || ordinaryStage) {
  assert.equal(process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
  assertFriendsProductionStage(stage);
  assert.deepEqual(await readFile(path.join(resources, 'friends-native-receipt.json')),
    await readFile(path.join(stage, 'friends-native-receipt.json')),
    'installed source-stage receipt differs from the exact hosted stage');
}
for (const name of [
  'THIRD_PARTY_NOTICES.md',
  'licenses/signalapp__libsignal-client.txt',
  'licenses/libsignal-client-acknowledgments.md',
  'licenses/SQLCipher.BSD.txt',
  'licenses/OpenSSL.APACHE2.txt',
]) {
  assert.deepEqual(packagedFile(name), await readFile(path.join(root, name)),
    `${name} differs in the installed QA Client`);
}
const native = {
  dpapi: 'pawtalk_friends_dpapi.node',
  storage: 'pawtalk_dm_storage.node',
  signal: path.join('friends-signal', 'node_modules', '@signalapp',
    'libsignal-client-win32', 'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node'),
  hello: 'pawtalk_hello.node',
};
const source = {
  dpapi: sourceStage || ordinaryStage ? path.join(stage, native.dpapi) :
    path.join(root, 'apps/client/windows/native/friends-protection/build/Release', native.dpapi),
  storage: sourceStage || ordinaryStage ? path.join(stage, native.storage) :
    path.join(root, 'apps/client/windows/native/dm-storage/build/Release', native.storage),
  signal: sourceStage || ordinaryStage ? path.join(stage, native.signal) :
    path.join(root, 'node_modules', '@signalapp', 'libsignal-client-win32',
      'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node'),
  hello: sourceStage || ordinaryStage ? path.join(stage, native.hello) :
    path.join(root, 'apps/client/windows/native/build/Release', native.hello),
};
const digest = async file => createHash('sha256').update(await readFile(file)).digest('hex');
async function treeManifest(directory) {
  const entries = new Map();
  async function visit(relative) {
    const children = (await readdir(path.join(directory, relative))).sort();
    for (const child of children) {
      const name = path.join(relative, child);
      const file = path.join(directory, name);
      const type = await lstat(file);
      assert.equal(type.isSymbolicLink(), false, `${file} must not be a symlink`);
      if (type.isDirectory()) await visit(name);
      else {
        assert.ok(type.isFile(), `${file} must be a regular file`);
        entries.set(name.replaceAll('\\', '/'), await digest(file));
      }
    }
  }
  await visit('');
  assert.ok(entries.size > 0);
  return entries;
}
const hashes = {};
for (const name of Object.keys(native)) {
  const expected = await digest(source[name]);
  assert.equal(await digest(path.join(resources, native[name])), expected,
    `${name} packaged bytes differ from the qualified source`);
  hashes[name] = expected;
}
const signalRoot = path.join(resources, 'friends-signal/node_modules');
const sourceSignalRoot = sourceStage || ordinaryStage ? path.join(stage, 'friends-signal/node_modules') :
  path.join(root, 'node_modules');
assert.equal(profile.runtimeClosureSha256, friendsRuntimeClosureDigest(sourceSignalRoot),
  'Signal runtime commitment differs from build source');
assert.equal(friendsRuntimeClosureDigest(signalRoot), profile.runtimeClosureSha256,
  'installed Signal runtime differs from build commitment');
for (const name of runtimePackages) {
  const original = path.join(sourceSignalRoot, name);
  const packaged = path.join(signalRoot, name);
  const sourceFiles = await treeManifest(original);
  const copiedFiles = await treeManifest(packaged);
  // electron-builder excludes development-only declarations and documentation
  // while copying extraResources. Verify every copied byte, plus the complete
  // executable/runtime subset of the pinned development dependency.
  for (const [file, hash] of copiedFiles) {
    assert.equal(hash, sourceFiles.get(file), `${name}/${file} is not the pinned source byte`);
  }
  for (const [file, hash] of sourceFiles) {
    if (/\.(?:[cm]?js|json|node|wasm|bin)$/i.test(file)) {
      assert.equal(copiedFiles.get(file), hash, `${name}/${file} is missing from QA runtime`);
    }
  }
}
const electron = path.join(packageDir, 'PawTalk.exe');
const probe = `
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { selectFriendsMessaging } = require(process.argv[6]);
// Exercise the same byte gate as packaged Main before any native module runs.
(async () => {
const selected = await selectFriendsMessaging({ packaged: true, platform: process.platform,
  appPath: process.argv[7], resourcesPath: process.argv[8],
  loadDPAPI: () => require(process.argv[1]),
  fallback() { throw new Error('Build-authored stock profile fell back to ordinary Friends'); } });
const dpapi = require(process.argv[1]);
const storage = require(process.argv[2]);
const signal = require(process.argv[3]);
const hello = require(process.argv[4]);
assert.match(await hello.availability(), /^(available|unavailable|device-missing|not-configured|policy-denied|busy|error)$/);
assert.equal(await hello.verify('0'), 'unavailable');
assert.ok(Object.keys(signal).length > 0);
const input = Buffer.from('synthetic Friends stock candidate');
const entropy = Buffer.alloc(32, 13);
const sealed = dpapi.protect(input, entropy);
assert.deepEqual(dpapi.unprotect(sealed, entropy), input);
assert.throws(() => dpapi.unprotect(sealed, Buffer.alloc(32, 14)));
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-friends-stock-'));
try {
  const db = path.join(scratch, randomUUID() + '.db');
  const key = Buffer.alloc(32, 15);
  try {
    const initialized = storage.open(db, key, 'initialize');
    initialized.begin();
    initialized.put('qa-marker', input, true);
    initialized.commit();
    initialized.close();
    assert.equal(storage.open(db, key, 'verify'), undefined);
    const reopened = storage.open(db, key, 'open');
    reopened.begin();
    assert.deepEqual(reopened.get('qa-marker'), input);
    reopened.commit();
    reopened.close();
    assert.throws(() => storage.open(db, Buffer.alloc(32, 16), 'verify'));
  } finally { key.fill(0); }
  for (const name of fs.readdirSync(scratch)) {
    assert.equal(fs.readFileSync(path.join(scratch, name)).includes(input), false);
  }
} finally {
  assert.equal(path.dirname(fs.realpathSync(scratch)).toLowerCase(),
    fs.realpathSync(os.tmpdir()).toLowerCase());
  fs.rmSync(scratch, { recursive: true });
}
const api = await import(pathToFileURL(process.argv[5]).href);
assert.equal(typeof api.PrivateKey?.generate, 'function');
assert.equal(typeof api.signalEncrypt, 'function');
assert.equal(selected.firstContactRequests.nativeSignal.api, api);
assert.equal(selected.firstContactRequests.nativeSignal.requireCompleteTextRoster, true);
process.stdout.write(JSON.stringify({ electron: process.versions.electron,
  arch: process.arch, platform: process.platform, dpapi: true, storage: true,
  signal: true, signalJs: true, hello: true, stockProvider: true }) + '\\n');
})().catch(error => { console.error(error); process.exitCode = 1; });
`;
const signalJs = path.join(signalRoot, '@signalapp/libsignal-client/dist/index.js');
const selector = path.join(archive, 'apps/client/windows/electron/friends-stock-messaging.cjs');
const result = spawnSync(electron, ['-e', probe,
  ...Object.values(native).map(file => path.join(resources, file)), signalJs, selector, archive, resources], {
  cwd: packageDir, env: friendsStockProbeEnv(process.env, { ELECTRON_RUN_AS_NODE: '1' }),
  encoding: 'utf8', windowsHide: true, timeout: 60000, maxBuffer: 1024 * 1024,
});
if (result.error) throw result.error;
assert.equal(result.status, 0, `Stock candidate native probe failed: ${result.stderr}`);
assert.deepEqual(JSON.parse(result.stdout.trim()), {
  electron: '45.2.1', arch: 'x64', platform: 'win32',
  dpapi: true, storage: true, signal: true, signalJs: true, hello: true, stockProvider: true,
});
console.log(JSON.stringify({ result: 'FRIENDS_STOCK_CANDIDATE_NATIVE_PASS',
  packageDir, hashes, sourceStageQualified: sourceStage || ordinaryStage }));
