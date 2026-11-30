const assert = require('node:assert/strict');
const { readdirSync, readFileSync, writeFileSync } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { verifyPrivateContactCard } = require('../electron/friends-contact-card.cjs');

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
  } else if (!['reopen', 'recover', 'reopen-recovered'].includes(phase) || readFileSync(ownership, 'utf8') !== marker) {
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
  const encryption = {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
  };
  const credentials = new CredentialStore(path.join(workspace, 'credentials'), encryption);
  const identity = new FriendsIdentity(credentials);
  if (phase === 'recover' || phase === 'reopen-recovered') {
    const targetCredentials = new CredentialStore(path.join(workspace, 'recovered', 'credentials'), encryption);
    const target = new FriendsIdentity(targetCredentials);
    const expected = await identity.get();
    const requireCurrent = () => true;
    if (phase === 'recover') {
      const code = await identity.exportRecoveryCode({ profileId: expected.profileId, requireCurrent });
      assert.equal(typeof code, 'string');
      assert.equal(await target.get(), null);
      await targetCredentials.save(communitySlot, communityMarker);
      assert.deepEqual(await target.previewRecovery({ code, requireCurrent }), expected);
      assert.deepEqual(await target.recoverIdentity({ code, expectedProfileId: expected.profileId, requireCurrent }), expected);
      const encrypted = await fs.readFile(targetCredentials.file(rootSlot));
      assert.equal(encrypted.includes(Buffer.from(code.split('.')[1])), false);
    }
    assert.deepEqual(await target.get(), { ...expected, recoveryRequired: true });
    assert.deepEqual(await target.create(), { ...expected, recoveryRequired: true });
    assert.equal(await target.getMessagingIdentity(), null);
    assert.equal(await target.readLocalDeviceIdentity(), null);
    assert.deepEqual(await target.readLocalRosterSetup(expected.profileId), {
      status: 'recovery-required', profileId: expected.profileId,
    });
    assert.equal(await targetCredentials.load(communitySlot, { required: true }), communityMarker);
    assert.equal((await fs.readdir(targetCredentials.directory)).length, 2);
    console.log('PASS native Friends identity ' + phase);
    return;
  }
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
  const profile = await identity.get();
  const nowMs = 1_700_000_000_000;
  const route = {
    relayId: 'a'.repeat(64), generationId: 'synthetic-generation',
    origin: 'https://relay-test.pawtalk.dev', tlsFingerprint: 'b'.repeat(64),
  };
  const result = await identity.issuePrivateContactCard({
    expectedProfileId: profile.profileId, selectedRoutes: [route],
    purpose: 'friend-request', expiresAtMs: nowMs + 1_000, maxLifetimeMs: 1_000, clock: () => nowMs,
    readRouteDisclosure: (profileId, ids) => {
      assert.deepEqual(ids, [route.relayId]);
      return { profileId, observedAtMs: nowMs, routes: [
        { route, disclose: true, use: true, validUntilMs: nowMs + 1_000 },
      ] };
    },
  });
  assert.equal(result.status, 'issued-card');
  assert.equal(verifyPrivateContactCard({ card: result.card, expectedProfileId: profile.profileId,
    pinnedRoot: profile.profileKey, nowMs, maxLifetimeMs: 1_000 }).status, 'verified-card');
  const cardFile = path.join(workspace, 'expected-card.json');
  if (phase === 'initialize') {
    await fs.writeFile(cardFile, JSON.stringify(result.card), { flag: 'wx' });
  } else {
    assert.deepEqual(result.card, JSON.parse(await fs.readFile(cardFile, 'utf8')));
  }
  console.log('PASS native Friends identity ' + phase);
}

app.whenReady().then(test).then(
  () => app.exit(0),
  error => { console.error(error.message); app.exit(1); },
);
