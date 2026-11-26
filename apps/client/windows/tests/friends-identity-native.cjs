const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');

const workspace = process.env.PAWTALK_FRIENDS_IDENTITY_TEST_DIR;
if (!workspace || !path.isAbsolute(workspace) || process.platform !== 'win32') {
  throw new Error('The native Friends identity test requires a Windows test directory');
}
app.setPath('userData', workspace);

const rootSlot = 'pawtalk:friends:root:v1';
const communitySlot = 'pawtalk:identity:v2';
const communityMarker = 'synthetic-unchanged-community-credential';
const readExpected = phase => fs.readFile(path.join(workspace, phase + '.json'), 'utf8');

async function test() {
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  const credentials = new CredentialStore(path.join(workspace, 'credentials'), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
  });
  const identity = new FriendsIdentity(credentials);
  const phase = process.argv.at(-1);
  if (phase === 'initialize') {
    assert.equal(await identity.get(), null);
    await credentials.save(communitySlot, communityMarker);
    const profile = await identity.create();
    const raw = await fs.readFile(credentials.file(rootSlot));
    const encoded = await credentials.load(rootSlot, { required: true });
    assert.equal(raw.includes(Buffer.from(encoded)), false);
    await fs.writeFile(path.join(workspace, 'expected.json'), JSON.stringify(profile), { flag: 'wx' });
  } else if (phase === 'reopen') {
    const expected = JSON.parse(await readExpected('expected'));
    assert.deepEqual(await identity.get(), expected);
    assert.deepEqual(await identity.create(), expected);
    assert.equal(await credentials.load(communitySlot, { required: true }), communityMarker);
  } else {
    throw new Error('Expected initialize or reopen');
  }
  console.log('PASS native Friends identity ' + phase);
}

app.whenReady().then(test).then(
  () => app.exit(0),
  error => { console.error(error.message); app.exit(1); },
);
