const assert = require('node:assert/strict');
const { readFileSync, readdirSync, writeFileSync } = require('node:fs');
const { readFile, readdir, writeFile } = require('node:fs/promises');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');

const workspace = process.env.PAWTALK_DM_ROSTER_TEST_DIR;
const phase = process.argv.at(-1);
try {
  if (process.platform !== 'win32' || !workspace || !path.isAbsolute(workspace)
    || !/^dm-roster-store-[a-f0-9]{32}$/.test(path.basename(workspace))) {
    throw Error('Use a Windows DM roster fixture directory');
  }
  const ownership = path.join(workspace, '.pawtalk-dm-roster-fixture');
  const marker = 'PawTalk DM roster native fixture v1';
  if (phase === 'initialize') {
    if (readdirSync(workspace).length) throw Error('Use a fresh DM roster fixture directory');
    writeFileSync(ownership, marker, { flag: 'wx' });
  } else if (phase !== 'reopen' || readFileSync(ownership, 'utf8') !== marker) {
    throw Error('Use a directory created by this DM roster fixture');
  }
  app.setPath('userData', workspace);
} catch (err) {
  console.error(err.message);
  process.exit(1);
}

app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');

const pinnedRoot = Buffer.alloc(32, 7).toString('base64url');
const firstDigest = 'synthetic-native-first-checkpoint-digest';

async function run() {
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  const directory = path.join(workspace, 'credentials');
  const credentials = new CredentialStore(directory, {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
  });
  const identity = new FriendsIdentity(credentials);
  const store = new DMRosterCheckpointStore(credentials);
  const checkpoint = (revision, digest, predecessor = null) => ({ root: pinnedRoot, revision, digest, predecessor });
  const profile = phase === 'initialize' ? await identity.create() : await identity.get();
  const scope = { localProfileId: profile.profileId, pinnedRoot };
  const observe = candidate => store.observeVerified({ ...scope, checkpoint: candidate });

  if (phase === 'initialize') {
    assert.equal(await store.load(scope), null);
    const before = await readdir(directory);
    assert.equal(before.length, 1);
    const [accepted, fork] = await Promise.all([
      observe(checkpoint(1, firstDigest)),
      observe(checkpoint(1, 'synthetic-native-conflicting-digest')),
    ]);
    assert.equal(accepted.decision, 'accepted');
    assert.equal(fork.decision, 'conflict');
  }

  const entries = await readdir(directory);
  assert.equal(entries.length, 2);
  const rootFile = path.basename(credentials.file('pawtalk:friends:root:v1'));
  const rosterPath = path.join(directory, entries.find(file => file !== rootFile));
  const ciphertext = await readFile(rosterPath);
  assert.equal(ciphertext.includes(Buffer.from(firstDigest)), false);
  assert.deepEqual(await store.load(scope), {
    head: { root: pinnedRoot, revision: 1, digest: firstDigest },
    quarantined: true,
  });
  if (phase === 'reopen') {
    assert.equal((await observe(checkpoint(2, 'synthetic-native-successor', firstDigest))).decision, 'quarantined');
    assert.deepEqual(await readFile(rosterPath), ciphertext);
    const damaged = Buffer.from('synthetic damaged ciphertext');
    await writeFile(rosterPath, damaged);
    await assert.rejects(store.load(scope));
    await assert.rejects(observe(checkpoint(2, 'synthetic-native-successor', firstDigest)));
    assert.deepEqual(await readFile(rosterPath), damaged);
  }
  console.log('PASS Windows safeStorage DM roster ' + phase + ' (Electron ' + process.versions.electron + ')');
}

app.whenReady().then(run).then(
  () => app.exit(0),
  err => { console.error(err.message); app.exit(1); },
);
