'use strict';

// Current product adapter with retained QA-only DPAPI and SQLCipher binaries.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const electronPath = path.resolve(process.env.PAWTALK_EAR14_ELECTRON ||
  path.join(__dirname, '../../../../node_modules/electron/dist/electron.exe'));
const dpapiPath = path.resolve(process.env.PAWTALK_EAR14_DPAPI_NATIVE ||
  path.join(__dirname, '../../../../plans/friends-dm/a8-native-dpapi-qualification/dpapi-qualification.node'));
const storagePath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE ||
  path.join(__dirname, '../../../../plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node'));
const digest = value => createHash('sha256').update(value).digest('hex');

async function worker(phase, home, expectedProfile, expectedDevice) {
  const { app, safeStorage } = require('electron');
  const { CredentialStore } = require('../electron/credentials.cjs');
  const { FriendsIdentity } = require('../electron/friends-identity.cjs');
  const { FriendsDeviceIdentity, friendsDeviceCredentialSlot } = require('../electron/friends-device-identity.cjs');
  const { createFriendsProtection, friendsContainerKind } = require('../electron/friends-protection.cjs');
  const { DMStorageKeyProvider } = require('../electron/dm-storage-keys.cjs');
  const { openDMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  assert.ok(['create', 'reopen'].includes(phase));
  assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
  assert.match(path.basename(home), /^pawtalk-ear14-current-/);
  app.setPath('userData', home);
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const nativeDPAPI = require(dpapiPath);
  const nativeStorage = require(storagePath);
  const credentials = new CredentialStore(path.join(home, 'credentials'), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async bytes => (await safeStorage.decryptStringAsync(bytes)).result,
  }, { encryptionFor(origin, existing) {
    if (!origin.startsWith('pawtalk:friends:')) return null;
    if (existing !== undefined && friendsContainerKind(existing) === 'legacy') return null;
    const selected = createFriendsProtection({ native: nativeDPAPI, legacy: safeStorage, scope: `credential:${origin}` });
    return { isEncryptionAvailable: () => selected.isAsyncEncryptionAvailable(),
      encryptString: value => selected.encryptStringAsync(value),
      decryptString: async bytes => (await selected.decryptStringAsync(bytes)).result };
  } });
  const identity = new FriendsIdentity(credentials);
  const deviceIdentity = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const root = phase === 'create' ? await identity.create() : await identity.get();
  assert.ok(root?.profileId);
  if (expectedProfile) assert.equal(root.profileId, expectedProfile);
  const device = phase === 'create' ? await deviceIdentity.create(root.profileId) : await deviceIdentity.get(root.profileId);
  assert.ok(device?.deviceId);
  if (expectedDevice) assert.equal(device.deviceId, expectedDevice);
  const protectedKey = createFriendsProtection({ native: nativeDPAPI, legacy: safeStorage,
    scope: `storage:${root.profileId}` });
  const keyProvider = new DMStorageKeyProvider({ root: path.join(home, 'messenger'),
    safeStorage: protectedKey, newProtection: true });
  const database = await openDMTransactionalState({ keyProvider, native: nativeStorage,
    profileId: root.profileId, initialize: phase === 'create' });
  if (phase === 'create') {
    await database.transaction(tx => tx.insertState('ear14-current', 'marker', Buffer.from('synthetic durable value')));
  } else {
    assert.equal((await database.transaction(tx => tx.getState('ear14-current', 'marker'))).toString(), 'synthetic durable value');
  }
  await database.close();
  const rootBytes = await fs.readFile(credentials.file('pawtalk:friends:root:v1'));
  const deviceBytes = await fs.readFile(credentials.file(friendsDeviceCredentialSlot(root.profileId)));
  const storageBytes = await fs.readFile(path.join(home, 'messenger', root.profileId, 'storage.key'));
  assert.equal(friendsContainerKind(rootBytes), 'direct');
  assert.equal(friendsContainerKind(deviceBytes), 'direct');
  assert.equal(friendsContainerKind(storageBytes), 'direct');
  const marker = `${phase === 'create' ? 'ARMED' : 'REOPENED'} ${root.profileId} ${device.deviceId} ` +
    `${digest(rootBytes)} ${digest(deviceBytes)} ${digest(storageBytes)}\n`;
  await new Promise(resolve => process.stdout.write(marker, resolve));
  if (phase === 'create') await new Promise(() => {});
  else app.exit(0);
}

async function launch(phase, home, profileId = '', deviceId = '') {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(electronPath, [__filename, phase, home, profileId, deviceId],
    { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk.toString(); });
  child.stderr.on('data', chunk => { stderr += chunk.toString(); });
  const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
  const pattern = new RegExp(`^${phase === 'create' ? 'ARMED' : 'REOPENED'} ([a-f0-9]{64}) ([a-f0-9]{64}) ` +
    `([a-f0-9]{64}) ([a-f0-9]{64}) ([a-f0-9]{64})$`, 'm');
  let timer;
  try {
    const match = await Promise.race([
      new Promise((resolve, reject) => {
        child.stdout.on('data', () => { const found = stdout.match(pattern); if (found) resolve(found); });
        child.once('close', code => { if (!stdout.match(pattern)) reject(new Error(`${phase} exit ${code}; stderr-first=${stderr.split(/\r?\n/, 1)[0].slice(0, 100)}`)); });
        child.once('error', reject);
      }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${phase} timeout`)), 30000); }),
    ]);
    if (phase === 'create') {
      assert.equal(child.kill('SIGKILL'), true);
      assert.notEqual((await closed).code, 0);
    } else assert.equal((await closed).code, 0);
    return { profileId: match[1], deviceId: match[2], protectedDigests: match.slice(3, 6) };
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null) child.kill('SIGKILL');
    await closed;
  }
}

async function parent() {
  assert.equal(process.platform, 'win32');
  const hashes = { electron: digest(await fs.readFile(electronPath)), dpapiQa: digest(await fs.readFile(dpapiPath)),
    sqlcipherQa: digest(await fs.readFile(storagePath)) };
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-ear14-current-'));
  try {
    const created = await launch('create', home);
    const reopened = await launch('reopen', home, created.profileId, created.deviceId);
    assert.deepEqual(reopened, created);
    console.log(JSON.stringify({ result: 'PASS', sameProfileAndDevice: true, exactProtectedBytesAfterReopen: true,
      sqlcipherReopen: true, directContainers: ['root', 'device', 'storage'], hashes }));
  } finally {
    assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
    assert.match(path.basename(home), /^pawtalk-ear14-current-/);
    await fs.rm(home, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
  }
}

(process.argv[2] ? worker(process.argv[2], path.resolve(process.argv[3]), process.argv[4], process.argv[5]) : parent())
  .catch(error => { console.error(error?.code || error?.name || 'EAR14_CURRENT_FAILURE'); process.exitCode = 1; });
