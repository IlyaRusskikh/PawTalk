const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { createFriendsFirstDeviceSetup } = require('../electron/friends-first-device-setup.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');

const workspace = process.env.PAWTALK_FIRST_DEVICE_SETUP_TEST_DIR;
const phase = process.argv.at(-1);
try {
  if (process.platform !== 'win32' || !workspace || !path.isAbsolute(workspace) ||
      !/^friends-device-setup-[a-f0-9]{32}$/.test(path.basename(workspace))) throw new Error('Use a Windows Friends first-device fixture directory');
  const marker = path.join(workspace, '.pawtalk-first-device-fixture');
  const owner = 'PawTalk Friends first-device native fixture v1';
  if (phase === 'interrupt') {
    if (fs.readdirSync(workspace).length) throw new Error('Use a fresh Friends first-device fixture directory');
    fs.writeFileSync(marker, owner, { flag: 'wx' });
  } else if (!['resume', 'reopen'].includes(phase) || fs.readFileSync(marker, 'utf8') !== owner) {
    throw new Error('Use the directory created by this Friends first-device fixture');
  }
  app.setPath('userData', workspace);
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
const rootSlot = 'pawtalk:friends:root:v1';
const at = 1_800_000_000_000;
const policy = { rosterLifetimeMs: 30_000, writerLifetimeMs: 60_000 };
const requireCurrent = () => true;
const documentCurrent = () => true;

async function run() {
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  const credentialDirectory = path.join(workspace, 'credentials');
  const storedCredentials = new CredentialStore(credentialDirectory, {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
  });
  const credentials = phase === 'interrupt' ? {
    load: (name, options) => storedCredentials.load(name, options),
    async save(name, value) {
      if (name.startsWith('pawtalk:friends:roster-checkpoint:')) throw new Error('fixture checkpoint interruption');
      return storedCredentials.save(name, value);
    },
  } : storedCredentials;
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const scope = profileId => ({ profileId, requireCurrent, documentCurrent });
  const setup = (nowMs, readPolicy) => createFriendsFirstDeviceSetup({ identity, devices, rosters, readPolicy, clock: () => nowMs });
  const expectedFile = path.join(workspace, 'expected.json');
  if (phase === 'interrupt') {
    const { profileId } = await identity.create();
    assert.deepEqual(await setup(at).preview(scope(profileId)), { status: 'policy-required' });
    const first = setup(at, () => policy);
    const choice = await first.preview(scope(profileId));
    assert.equal(choice.status, 'setup-required');
    assert.equal(fs.readdirSync(credentialDirectory).length, 1);
    assert.equal(await devices.get(profileId), null);
    assert.deepEqual(await first.apply({ ...scope(profileId), token: choice.token }), { status: 'unavailable' });
    const state = await identity.readLocalRosterSetup(profileId);
    assert.equal(state.status, 'genesis');
    const device = await devices.get(profileId);
    const rootCiphertext = fs.readFileSync(storedCredentials.file(rootSlot));
    assert.equal(rootCiphertext.includes(Buffer.from(device.deviceId)), false);
    assert.equal(rootCiphertext.includes(Buffer.from(await credentials.load(rootSlot, { required: true }))), false);
    fs.writeFileSync(expectedFile, JSON.stringify({ profileId, deviceId: device.deviceId,
      expiresAtMs: state.genesis.record.expiresAtMs, writerValidUntilMs: state.genesis.approval.validUntilMs,
      signature: state.genesis.record.signature }), { flag: 'wx' });
  } else {
    const expected = JSON.parse(fs.readFileSync(expectedFile, 'utf8'));
    const state = await identity.readLocalRosterSetup(expected.profileId);
    const context = scope(expected.profileId);
    assert.equal((await devices.get(expected.profileId)).deviceId, expected.deviceId);
    assert.equal(state.genesis.record.signature, expected.signature);
    const rootBefore = fs.readFileSync(storedCredentials.file(rootSlot));
    if (phase === 'resume') {
      const retry = setup(at + 1000, () => policy);
      const choice = await retry.preview(context);
      assert.deepEqual(choice, { status: 'setup-required', token: choice.token,
        expiresAtMs: expected.expiresAtMs, writerValidUntilMs: expected.writerValidUntilMs });
      assert.deepEqual(await retry.apply({ ...context, token: choice.token }), { status: 'ready' });
    }
    assert.deepEqual(await setup(at + 1001).preview(context), { status: 'ready' });
    assert.deepEqual(await setup(expected.expiresAtMs).preview(context), { status: 'roster-expired' });
    assert.deepEqual(fs.readFileSync(storedCredentials.file(rootSlot)), rootBefore);
    const stored = await rosters.readStoredProof({ localProfileId: expected.profileId, pinnedRoot: state.profileKey, nowMs: at + 1001 });
    assert.deepEqual(stored, state.genesis);
  }
  console.log('PASS Windows safeStorage Friends first-device setup ' + phase + ' (Electron ' + process.versions.electron + ')');
}

app.whenReady().then(run).then(() => app.exit(0), error => { console.error(error.stack); app.exit(1); });
