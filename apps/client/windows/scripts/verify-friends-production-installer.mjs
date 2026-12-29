import assert from 'node:assert/strict';
import { extractFile, listPackage } from '@electron/asar';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, mkdtemp, readFile, readdir, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { friendsStockProbeEnv } from './friends-stock-probe-env.mjs';

// Qualify the normal electron-builder output after its source-qualified native
// stage was selected. The stage and installed bytes are checked separately;
// the build-authored profile selects the Friends provider only for this stage.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
const root = path.resolve(import.meta.dirname, '../../../..');
const require = createRequire(import.meta.url);
const { assertFriendsProductionStage } = require('./friends-production-stage.cjs');
const { createFriendsStagedBuildProfile } = require('./friends-stock-build-profile.cjs');
const productionPolicy = require('./friends-stock-production-policy.cjs');
const stage = path.join(root, 'release', 'friends-production-stage');
const receipt = assertFriendsProductionStage(stage);
const expectedProfile = createFriendsStagedBuildProfile({ stage, policy: productionPolicy });
const version = JSON.parse(await readFile(path.join(root, 'apps/client/windows/package.json'))).version;
const installer = path.join(root, 'release', `PawTalk Setup ${version}.exe`);
assert.ok((await stat(installer)).size > 0);

const native = {
  dpapi: 'pawtalk_friends_dpapi.node', storage: 'pawtalk_dm_storage.node',
  hello: 'pawtalk_hello.node',
  signal: 'friends-signal/node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node',
};
const digest = file => readFile(file).then(bytes => createHash('sha256').update(bytes).digest('hex'));

async function tree(directory) {
  const found = new Map();
  async function visit(relative) {
    for (const child of (await readdir(path.join(directory, relative))).sort()) {
      const name = path.join(relative, child);
      const file = path.join(directory, name);
      const type = await lstat(file);
      assert.equal(type.isSymbolicLink(), false, `${file} must not be a link`);
      if (type.isDirectory()) await visit(name);
      else {
        assert.ok(type.isFile(), `${file} must be a regular file`);
        found.set(name.replaceAll('\\', '/'), await digest(file));
      }
    }
  }
  await visit('');
  return [...found].sort(([a], [b]) => a.localeCompare(b, 'en'));
}

async function verifyPackage(packageDir) {
  const resources = path.join(packageDir, 'resources');
  const archive = path.join(resources, 'app.asar');
  const packageEntries = listPackage(archive);
  function packagedFile(relative) {
    const matches = packageEntries.filter(name =>
      name.replace(/^[\\/]/u, '').replaceAll('\\', '/') === relative);
    assert.equal(matches.length, 1, `Missing ${relative} in ordinary installer`);
    return extractFile(archive, matches[0].replace(/^[\\/]/u, ''));
  }
  const metadata = JSON.parse(packagedFile('package.json'));
  assert.equal(metadata.version, version);
  assert.equal(metadata.pawtalkPawLockNativeQualified, false,
    'Staging Hello must not enable Paw Lock before interactive qualification');
  assert.deepEqual(metadata.pawtalkFriendsNativeMessaging, expectedProfile,
    'Ordinary Friends profile differs from its source-qualified policy and bytes');
  for (const relative of ['apps/client/windows/electron/main.cjs',
    'apps/client/windows/electron/friends-stock-messaging.cjs',
    'apps/client/windows/electron/friends-runtime-closure.cjs']) {
    assert.deepEqual(packagedFile(relative), await readFile(path.join(root, relative)));
  }
  assert.deepEqual(await readFile(path.join(resources, 'friends-native-receipt.json')),
    await readFile(path.join(stage, 'friends-native-receipt.json')));
  for (const [name, relative] of Object.entries(native)) {
    assert.equal(await digest(path.join(resources, relative)),
      await digest(path.join(stage, relative)), `${name} differs from the qualified stage`);
  }
  assert.deepEqual(await tree(path.join(resources, 'friends-signal')),
    await tree(path.join(stage, 'friends-signal')),
    'Installed Signal runtime tree differs from the qualified stage');
  for (const relative of ['THIRD_PARTY_NOTICES.md', 'licenses/signalapp__libsignal-client.txt',
    'licenses/libsignal-client-acknowledgments.md', 'licenses/SQLCipher.BSD.txt',
    'licenses/OpenSSL.APACHE2.txt', 'licenses/npm-runtime.txt']) {
    assert.deepEqual(packagedFile(relative), await readFile(path.join(root, relative)));
  }
  const probe = `
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
(async () => {
  const dpapi = require(process.argv[1]);
  const storage = require(process.argv[2]);
  const hello = require(process.argv[7]);
  assert.match(await hello.availability(), /^(available|unavailable|device-missing|not-configured|policy-denied|busy|error)$/);
  assert.equal(await hello.verify('0'), 'unavailable');
  assert.equal(path.resolve(require(process.argv[5]).resolve(process.argv[6])),
    path.resolve(process.argv[4]), 'Signal loader selected a different native addon');
  const signal = await import(pathToFileURL(process.argv[3]).href);
  const input = Buffer.from('synthetic ordinary installer probe');
  const entropy = Buffer.alloc(32, 19);
  assert.deepEqual(dpapi.unprotect(dpapi.protect(input, entropy), entropy), input);
  assert.equal(typeof signal.PrivateKey?.generate, 'function');
  assert.equal(typeof signal.signalEncrypt, 'function');
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-friends-production-probe-'));
  try {
    const db = path.join(scratch, 'probe.db');
    const key = Buffer.alloc(32, 23);
    try {
      const created = storage.open(db, key, 'initialize');
      created.begin(); created.put('probe', input, true); created.commit(); created.close();
      const reopened = storage.open(db, key, 'open');
      reopened.begin(); assert.deepEqual(reopened.get('probe'), input);
      reopened.commit(); reopened.close();
    } finally { key.fill(0); }
    for (const name of fs.readdirSync(scratch)) {
      assert.equal(fs.readFileSync(path.join(scratch, name)).includes(input), false);
    }
  } finally {
    assert.equal(fs.realpathSync(path.dirname(scratch)).toLowerCase(),
      fs.realpathSync(os.tmpdir()).toLowerCase());
    assert.ok(path.basename(scratch).startsWith('pawtalk-friends-production-probe-'));
    fs.rmSync(scratch, { recursive: true });
  }
  process.stdout.write('FRIENDS_PRODUCTION_NATIVE_LOAD_PASS');
})().catch(error => { console.error(error); process.exitCode = 1; });
`;
  const electron = path.join(packageDir, 'PawTalk.exe');
  const probeResult = spawnSync(electron, ['-e', probe,
    path.join(resources, native.dpapi), path.join(resources, native.storage),
    path.join(resources, 'friends-signal/node_modules/@signalapp/libsignal-client/dist/index.js'),
    path.join(resources, native.signal),
    path.join(resources, 'friends-signal/node_modules/node-gyp-build/index.js'),
    path.join(resources, 'friends-signal/node_modules/@signalapp/libsignal-client-win32'),
    path.join(resources, native.hello)], {
    cwd: packageDir, env: friendsStockProbeEnv(process.env, { ELECTRON_RUN_AS_NODE: '1' }),
    encoding: 'utf8', windowsHide: true, timeout: 60_000, maxBuffer: 1024 * 1024,
  });
  if (probeResult.error) throw probeResult.error;
  assert.equal(probeResult.status, 0, `Ordinary installer native load failed: ${probeResult.stderr}`);
  assert.equal(probeResult.stdout.trim(), 'FRIENDS_PRODUCTION_NATIVE_LOAD_PASS');
}

await verifyPackage(path.join(root, 'release', 'win-unpacked'));
assert.ok(path.isAbsolute(process.env.RUNNER_TEMP ?? ''), 'Hosted install directory required');
const work = await mkdtemp(path.join(process.env.RUNNER_TEMP, 'pawtalk-friends-production-install-'));
const installed = path.join(work, 'installed');
const installation = spawnSync(installer, ['/S', `/D=${installed}`], {
  cwd: work, windowsHide: true, encoding: 'utf8', timeout: 120_000, maxBuffer: 1024 * 1024,
});
if (installation.error) throw installation.error;
assert.equal(installation.status, 0, `Ordinary installer installation failed: ${installation.stderr}`);
await verifyPackage(installed);
const profileDir = path.join(work, 'friends-profile');
let profileId;
for (const phase of ['initialize', 'reopen']) {
  const checked = spawnSync(process.execPath,
    [path.join(root, 'apps/client/windows/scripts/verify-friends-stock-main.mjs'),
      installed, profileDir, phase, ...(profileId ? [profileId] : [])], {
      cwd: root, windowsHide: true, encoding: 'utf8', timeout: 120_000,
      maxBuffer: 1024 * 1024,
      env: friendsStockProbeEnv(process.env, { PAWTALK_FRIENDS_STOCK_QA: 'qualified-native-candidate' }),
    });
  if (checked.error) throw checked.error;
  assert.equal(checked.status, 0, `Ordinary installed Friends ${phase} failed: ${checked.stderr}`);
  const observed = JSON.parse(checked.stdout.trim());
  assert.equal(observed.result, phase === 'initialize' ? 'FRIENDS_STOCK_INSTALLED_MAIN_APPLY_PASS'
    : 'FRIENDS_STOCK_INSTALLED_MAIN_REOPEN_PASS');
  assert.match(observed.profileId, /^[a-f0-9]{64}$/u);
  if (profileId) assert.equal(observed.profileId, profileId, 'Ordinary Friends identity changed on reopen');
  profileId = observed.profileId;
}
console.log(JSON.stringify({ result: 'FRIENDS_ORDINARY_INSTALLER_ACTIVE_MAIN_PASS',
  installedMainInitializeAndReopen: true,
  installerSha256: await digest(installer), nativeStage: receipt,
  stockFriendsActivation: true, updateDowngradeQualified: false }));
