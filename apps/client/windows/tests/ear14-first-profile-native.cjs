'use strict';

// Isolated EAR-14 qualification. The DPAPI provider and SQLCipher addon are
// externally supplied QA artifacts; this does not select a production policy.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const rootScope = 'ear14-first-friends-root';
const marker = Buffer.from('ear14-synthetic-' + randomBytes(16).toString('hex'));
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const profileRoot = path.join(os.tmpdir(), 'pawtalk-ear14-');
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const directPath = process.env.PAWTALK_EAR14_DIRECT_PROTECTION;
const electronPath = process.env.PAWTALK_EAR14_ELECTRON || path.resolve(__dirname, '../../../../node_modules/electron/dist/electron.exe');

function protection(mode, scope, safeStorage) {
  return mode === 'direct' ? require(path.resolve(directPath))(scope) : safeStorage;
}

async function worker() {
  const { app, safeStorage } = require('electron');
  const { CredentialStore } = require('../electron/credentials.cjs');
  const { FriendsIdentity } = require('../electron/friends-identity.cjs');
  const { DMStorageKeyProvider } = require('../electron/dm-storage-keys.cjs');
  const { openDMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const [phase, home, mode, expectedProfileId, expectedMarker] = process.argv.slice(2);
  assert.ok(['create', 'reopen', 'safe-deny', 'corrupt-deny'].includes(phase));
  assert.ok(['direct', 'safe'].includes(mode));
  assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
  assert.match(path.basename(home), /^pawtalk-ear14-/);
  app.setPath('userData', home);
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const native = require(path.resolve(nativePath));
  const rootProtection = protection(mode, rootScope, safeStorage);
  const credentials = new CredentialStore(path.join(home, 'credentials'), {
    isEncryptionAvailable: () => rootProtection.isAsyncEncryptionAvailable(),
    encryptString: text => rootProtection.encryptStringAsync(text),
    decryptString: async bytes => (await rootProtection.decryptStringAsync(bytes)).result,
  });
  const identity = new FriendsIdentity(credentials);
  const open = (profileId, initialize) => openDMTransactionalState({
    keyProvider: new DMStorageKeyProvider({ root: path.join(home, 'messenger'),
      safeStorage: protection(mode, profileId, safeStorage) }), native, profileId, initialize,
  });
  if (phase === 'create') {
    const created = await identity.create();
    const database = await open(created.profileId, true);
    await database.transaction(tx => tx.putState('ear14', 'marker', Buffer.from(expectedMarker, 'hex')));
    await database.close();
    process.stdout.write('ARMED ' + created.profileId + '\n');
    await new Promise(() => {});
  } else if (phase === 'reopen') {
    const existing = await identity.get();
    assert.equal(existing.profileId, expectedProfileId);
    const database = await open(expectedProfileId, false);
    await database.transaction(async tx => assert.equal((await tx.getState('ear14', 'marker')).toString('hex'), expectedMarker));
    await database.close();
    process.stdout.write('REOPENED\n');
    app.exit(0);
  } else if (phase === 'safe-deny') {
    await assert.rejects(identity.get());
    await assert.rejects(open(expectedProfileId, false), error => error?.code === 'DM_STORAGE_RECOVERY_REQUIRED');
    process.stdout.write('SAFE-DENIED\n');
    app.exit(0);
  } else {
    await assert.rejects(open(expectedProfileId, false), error => error?.code === 'DM_STORAGE_RECOVERY_REQUIRED');
    process.stdout.write('CORRUPT-DENIED\n');
    app.exit(0);
  }
}

async function launch(phase, home, mode, expectedProfileId, expectedMarker) {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(electronPath, [__filename, phase, home, mode, expectedProfileId, expectedMarker],
    { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  let errorCode = '';
  child.stdout.on('data', chunk => { output += chunk.toString(); });
  child.stderr.on('data', chunk => { if (!errorCode) errorCode = chunk.toString().split(/\r?\n/, 1)[0].slice(0, 180); });
  const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
  const target = phase === 'create' ? /^ARMED ([a-f0-9]{64})$/m : phase === 'reopen' ? /^REOPENED$/m
    : phase === 'safe-deny' ? /^SAFE-DENIED$/m : /^CORRUPT-DENIED$/m;
  let timer;
  try {
    const result = await Promise.race([
      new Promise((resolve, reject) => {
        child.stdout.on('data', () => { const match = output.match(target); if (match) resolve(match); });
        child.once('close', code => { if (!output.match(target)) reject(new Error(`EAR14 ${phase} exited ${code}: ${errorCode}`)); });
        child.once('error', reject);
      }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`EAR14 ${phase} timed out`)), 25000); }),
    ]);
    if (phase === 'create') {
      assert.equal(child.kill('SIGKILL'), true);
      const exit = await closed;
      assert.notEqual(exit.code, 0);
    } else {
      const exit = await closed;
      assert.equal(exit.code, 0);
    }
    return result[1];
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null) child.kill('SIGKILL');
    await closed;
  }
}

async function parent() {
  assert.equal(process.platform, 'win32');
  assert.ok(nativePath && path.isAbsolute(nativePath));
  assert.ok(directPath && path.isAbsolute(directPath));
  assert.equal(require('../../../../node_modules/electron/package.json').version, '45.2.1');
  assert.equal(digest(await fs.readFile(electronPath)),
    '32e357fc856feadd1e51531f47811d2621483e5a58815eb4999154d7c9baea3b');
  const addonHash = digest(await fs.readFile(nativePath));
  assert.equal(addonHash, 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6');
  assert.equal(digest(await fs.readFile(directPath)),
    '49b82cac47176b872fbc07a5df50c41c443503e259e328ac71509fbb53d48495');
  const directHash = digest(await fs.readFile(path.join(path.dirname(directPath), 'dpapi-qualification.node')));
  assert.equal(directHash, '916b9879f09f28d2a2f707c923cdb914cac012562958c937b1b899e8a8ffd532');
  const results = {};
  for (const mode of ['direct', 'safe']) {
    const home = await fs.mkdtemp(profileRoot);
    const markerHex = marker.toString('hex');
    try {
      const profileId = await launch('create', home, mode, '', markerHex);
      const keyPath = path.join(home, 'messenger', profileId, 'storage.key');
      const dbPath = path.join(home, 'messenger', profileId, 'messenger.db');
      const credentialFiles = await fs.readdir(path.join(home, 'credentials'));
      assert.equal(credentialFiles.length, 1);
      const credentialPath = path.join(home, 'credentials', credentialFiles[0]);
      const pairDigest = () => Promise.all([credentialPath, keyPath, dbPath]
        .map(async file => digest(await fs.readFile(file))));
      const before = await pairDigest();
      const localState = await fs.readFile(path.join(home, 'Local State')).then(() => true, error => {
        assert.equal(error.code, 'ENOENT'); return false;
      });
      assert.equal(localState, false, 'first-profile kill must precede Chromium Local State publication');
      if (mode === 'direct') {
        await launch('reopen', home, mode, profileId, markerHex);
        assert.deepEqual(await pairDigest(), before);
        const key = await fs.readFile(keyPath);
        await fs.writeFile(keyPath, Buffer.from('corrupt QA container'));
        const corruptDigest = digest(await fs.readFile(keyPath));
        try {
          await launch('corrupt-deny', home, mode, profileId, markerHex);
          assert.equal(digest(await fs.readFile(keyPath)), corruptDigest);
          assert.equal(digest(await fs.readFile(dbPath)), before[2]);
        }
        finally { await fs.writeFile(keyPath, key); key.fill(0); }
        assert.deepEqual(await pairDigest(), before);
      } else {
        await launch('safe-deny', home, mode, profileId, markerHex);
        assert.deepEqual(await pairDigest(), before);
      }
      results[mode] = { firstLocalStateAbsent: true, protectedPairPreserved: true,
        reopen: mode === 'direct' ? 'same-identity-and-sqlcipher-key' : 'fail-closed',
        corruptContainerDenied: mode === 'direct' };
    } finally {
      assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
      assert.match(path.basename(home), /^pawtalk-ear14-/);
      await fs.rm(home, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
    }
  }
  marker.fill(0);
  console.log(JSON.stringify({ result: 'PASS', electron: '45.2.1', addonSha256: addonHash, dpapiQaSha256: directHash, results }));
}

(process.argv[2] ? worker() : parent()).catch(error => {
  console.error(error?.code || error?.name || 'EAR14_FAILURE');
  process.exitCode = 1;
});
