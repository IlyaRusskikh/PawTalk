const assert = require('node:assert/strict');
const { readdirSync, readFileSync, writeFileSync } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');

const workspace = process.env.PAWTALK_FRIENDS_IDENTITY_TEST_DIR;
const phase = process.argv.at(-1);
try {
  if (!workspace || !path.isAbsolute(workspace) || process.platform !== 'win32'
    || !/^friends-identity-[a-f0-9]{32}$/.test(path.basename(workspace))) {
    throw new Error('The native Friends identity test requires a Windows test directory');
  }
  const ownership = path.join(workspace, '.pawtalk-friends-identity-fixture');
  const marker = 'PawTalk Friends identity native test profile v1';
  if (phase === 'initialize') {
    if (readdirSync(workspace).length) throw new Error('Use a fresh Friends identity fixture directory');
    writeFileSync(ownership, marker, { flag: 'wx' });
  } else if (phase !== 'reopen' || readFileSync(ownership, 'utf8') !== marker) {
    throw new Error('Use the directory created by the Friends identity fixture');
  }
  app.setPath('userData', workspace);
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

const rootSlot = 'pawtalk:friends:root:v1';
const communitySlot = 'pawtalk:identity:v2';
const communityMarker = 'synthetic-unchanged-community-credential';

async function test() {
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  const credentials = new CredentialStore(path.join(workspace, 'credentials'), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
  });
  const identity = new FriendsIdentity(credentials);
  if (phase === 'initialize') {
    assert.equal(await identity.get(), null);
    await credentials.save(communitySlot, communityMarker);
    const profile = await identity.create();
    const raw = await fs.readFile(credentials.file(rootSlot));
    const encoded = await credentials.load(rootSlot, { required: true });
    assert.equal(raw.includes(Buffer.from(encoded)), false);
    await fs.writeFile(path.join(workspace, 'expected.json'), JSON.stringify(profile), { flag: 'wx' });
  } else {
    const expected = JSON.parse(await fs.readFile(path.join(workspace, 'expected.json'), 'utf8'));
    assert.deepEqual(await identity.get(), expected);
    assert.deepEqual(await identity.create(), expected);
    assert.equal(await credentials.load(communitySlot, { required: true }), communityMarker);
  }
  console.log('PASS native Friends identity ' + phase);
}

app.whenReady().then(test).then(
  () => app.exit(0),
  error => { console.error(error.message); app.exit(1); },
);
