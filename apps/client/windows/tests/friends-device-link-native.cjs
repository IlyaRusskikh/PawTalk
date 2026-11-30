'use strict';

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot } = require('../electron/friends-device-identity.cjs');
const { decodeFriendsDeviceLinkCard, encodeFriendsDeviceLinkCard, readFriendsDeviceLinkResult } = require('../electron/friends-device-link-proof.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { verifyFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { ensureFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');

const workspace = process.env.PAWTALK_FRIENDS_LINK_TEST_DIR;
const phase = process.argv.at(-1);
try {
  if (process.platform !== 'win32' || !workspace || !path.isAbsolute(workspace) ||
      !/^friends-link-[a-f0-9]{32}$/.test(path.basename(workspace))) throw new Error('Use a disposable Windows Friends link fixture directory');
  const marker = path.join(workspace, '.pawtalk-friends-link-fixture');
  const owner = 'PawTalk Friends device link fixture v1';
  if (phase === 'interrupt') {
    assert.deepEqual(fs.readdirSync(workspace), []);
    fs.writeFileSync(marker, owner, { flag: 'wx' });
  } else {
    assert(['resume', 'reopen', 'revoke', 'revoke-reopen'].includes(phase));
    assert.equal(fs.readFileSync(marker, 'utf8'), owner);
  }
  app.setPath('userData', path.join(workspace, 'electron'));
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
const rootSlot = 'pawtalk:friends:root:v1';
const pendingSlot = 'pawtalk:friends:link-device:v1';
const communitySlot = 'pawtalk:identity:v2';
const signalStoreKey = 'fixture:local-sqlcipher-key';
const at = 1_800_000_000_000;
const clock = () => at;
const requireCurrent = () => true;
const readExpected = () => JSON.parse(fs.readFileSync(path.join(workspace, 'expected.json'), 'utf8'));

function party(name, { interrupt = false, loseRosterReply = false } = {}) {
  const disk = new CredentialStore(path.join(workspace, name), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
  });
  const credentials = interrupt || loseRosterReply ? {
    load: (...args) => disk.load(...args),
    async save(slot, value, options) {
      if (loseRosterReply && slot.startsWith('pawtalk:friends:roster-checkpoint:v1:')) {
        await disk.save(slot, value, options);
        throw new Error('native protected roster write reply lost');
      }
      if (!interrupt || slot !== rootSlot) return disk.save(slot, value, options);
      let checks = 0;
      return disk.save(slot, value, { requireCurrent: () => ++checks < 3 && options.requireCurrent() });
    },
  } : disk;
  const identity = new FriendsIdentity(credentials);
  return { disk, identity, devices: new FriendsDeviceIdentity({ credentials, friendsIdentity: identity }),
    rosters: new DMRosterReader(new DMRosterCheckpointStore(credentials)) };
}

function exchange(kind, value) {
  const card = encodeFriendsDeviceLinkCard(kind, value);
  assert.equal(typeof card, 'string');
  return decodeFriendsDeviceLinkCard(kind, card);
}

async function interrupt(source, target) {
  await target.disk.save(communitySlot, 'synthetic unchanged Community profile');
  const founder = await source.identity.create();
  const setup = await source.identity.initializeLocalRoster({ expectedProfileId: founder.profileId, devices: source.devices,
    rosters: source.rosters, requireCurrent, clock, expiresAtMs: at + 120_000, writerValidUntilMs: at + 180_000 });
  assert.equal(setup.status, 'ready');
  const invite = exchange('invitation', await source.devices.issueDeviceLinkInvitation({ ...founder,
    rosters: source.rosters, requireCurrent, clock }));
  assert.notEqual(invite, null);
  const chosen = await target.identity.prepareDeviceLink({ requireCurrent });
  assert.equal(chosen.status, 'ready');
  assert.notEqual(chosen.deviceId, setup.deviceId);
  assert.deepEqual(await target.identity.prepareDeviceLink({ requireCurrent }), chosen);
  await assert.rejects(target.identity.create(), { code: 'FRIENDS_LINK_PENDING' });
  assert.equal(await target.identity.get(), null);
  const signed = await target.identity.signDeviceLinkResponse({ invite, requireCurrent, clock });
  assert.equal(signed.status, 'ready');
  const confirmedFingerprint = signed.pairingFingerprint;
  const sourceRequest = { ...founder, invitation: invite, response: exchange('response', signed.response), confirmedFingerprint,
    rosters: source.rosters, clock };
  assert.equal(await source.devices.confirmDeviceLink({ ...sourceRequest, requireCurrent: () => false }), null);
  const result = exchange('result', await source.devices.confirmDeviceLink({ ...sourceRequest,
    requireCurrent: value => value === confirmedFingerprint }));
  assert.notEqual(result, null);
  const adopt = { result, confirmedFingerprint, rosters: target.rosters, requireCurrent, clock };
  assert.deepEqual(await target.identity.adoptDeviceLink({ ...adopt, confirmedFingerprint: '0'.repeat(64) }), { status: 'unavailable' });
  assert.equal(await target.disk.load(friendsDeviceCredentialSlot(founder.profileId)), null);
  assert.deepEqual(await target.identity.adoptDeviceLink(adopt), { status: 'unavailable' });
  assert.equal(await target.identity.get(), null, 'disk device and roster must not reveal the profile before the final write');
  assert.equal(await target.disk.load(rootSlot), null);
  assert.notEqual(await target.disk.load(pendingSlot), null);
  assert.notEqual(await target.disk.load(friendsDeviceCredentialSlot(founder.profileId)), null);
  assert.deepEqual(await target.identity.cancelPreparedDeviceLink({ requireCurrent }), { status: 'unavailable' });
  fs.writeFileSync(path.join(workspace, 'expected.json'), JSON.stringify({ founder, chosen, result, confirmedFingerprint }), { flag: 'wx' });
}

async function exerciseSignal(target, expected, deviceId) {
  const { profileId, profileKey } = expected.founder;
  const api = require(path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE));
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const key = phase === 'resume' ? randomBytes(32) : Buffer.from(await target.disk.load(signalStoreKey, { required: true }), 'base64url');
  const file = path.join(workspace, 'linked-signal.db');
  let store;
  try {
    if (phase === 'resume') await target.disk.save(signalStoreKey, key.toString('base64url'));
    store = new DMTransactionalState(native.open(file, key, phase === 'resume' ? 'initialize' : 'open'), profileId);
    const ready = await ensureFriendsSignalIdentity({ api, storage: store, profileId, deviceId,
      allowCreate: phase === 'resume', requireCurrent });
    assert.equal(ready.status, 'ready');
    const proof = await target.devices.issueSignalIdentityProof({ profileId, deviceId, rosterProof: expected.result.proof,
      rosters: target.rosters, storage: store, api, clock });
    const rosterDevice = await target.rosters.readCurrentDevice({ localProfileId: profileId, pinnedRoot: profileKey, deviceId,
      proof: expected.result.proof, nowMs: at });
    assert(verifyFriendsSignalIdentityProof({ api, proof, peerProfileId: profileId,
      device: { ...rosterDevice, peerProfileId: profileId }, nowMs: clock() }));
    if (phase === 'resume') fs.writeFileSync(path.join(workspace, 'linked-public-signal.json'), JSON.stringify(proof), { flag: 'wx' });
    else assert.deepEqual(proof, JSON.parse(fs.readFileSync(path.join(workspace, 'linked-public-signal.json'), 'utf8')));
  } finally {
    try { await store?.close(); } finally { key.fill(0); }
  }
  assert.notEqual(fs.readFileSync(file).subarray(0, 16).toString('ascii'), 'SQLite format 3\0');
}

async function exerciseRevocation(source, target, expected) {
  const { founder, chosen, result } = expected;
  const { profileId, profileKey } = founder;
  const { deviceId } = chosen;
  const { expectedRosterHead } = readFriendsDeviceLinkResult({ result, nowMs: at });
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const request = { profileId, targetDeviceId: deviceId, expectedRosterHead, rosters: source.rosters, clock,
    requireCurrent: selection => selection.profileId === profileId && selection.targetDeviceId === deviceId &&
      selection.expectedRosterHead === expectedRosterHead };
  const evidence = path.join(workspace, 'revoked.json');
  if (phase === 'revoke') {
    await assert.rejects(source.devices.revokeRosterDevice(request), /native protected roster write reply lost/);
    const proof = await source.rosters.readStoredProof({ ...scope, nowMs: at });
    const { head } = await source.rosters.readCheckpoint(scope);
    assert.equal(proof.record.predecessor, expectedRosterHead);
    assert.equal(proof.record.devices.some(device => device.deviceId === deviceId), false);
    fs.writeFileSync(evidence, JSON.stringify({ proof, head: head.digest }), { flag: 'wx' });
    return;
  }
  const { proof, head } = JSON.parse(fs.readFileSync(evidence, 'utf8'));
  assert.deepEqual(await source.devices.revokeRosterDevice(request), { rosterHead: head });
  assert.deepEqual(await source.rosters.readStoredProof({ ...scope, nowMs: at }), proof);
  assert.notEqual(await target.rosters.readCurrentDevice({ ...scope, proof: result.proof, deviceId, nowMs: at }), null);
  const observed = await target.rosters.observeChain({ ...scope, proof, chain: [result.proof], nowMs: at });
  assert.equal(observed.decision, 'accepted');
  assert.equal(observed.head.digest, head);
  assert.equal(await target.rosters.readCurrentDevice({ ...scope, proof: result.proof, deviceId, nowMs: at }), null);
  assert.equal(await target.rosters.readCurrentDevice({ ...scope, proof, deviceId, nowMs: at }), null);
  await assert.rejects(exerciseSignal(target, expected, deviceId), { code: 'FRIENDS_DEVICE_ROSTER_REQUIRED' });
  assert.deepEqual(await target.identity.get(), founder);
  assert.equal(await target.disk.load(communitySlot), 'synthetic unchanged Community profile');
}

async function run() {
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  const source = party('source', { loseRosterReply: phase === 'revoke' });
  const target = party('target', { interrupt: phase === 'interrupt' });
  if (phase === 'interrupt') return interrupt(source, target);
  const expected = readExpected();
  if (phase === 'revoke' || phase === 'revoke-reopen') return exerciseRevocation(source, target, expected);
  const { founder, chosen, result, confirmedFingerprint } = expected;
  const { profileId } = founder;
  const { deviceId, deviceKey } = chosen;
  assert.deepEqual(await source.identity.get(), founder);
  if (phase === 'resume') assert.equal(await target.identity.get(), null);
  const answer = await target.identity.adoptDeviceLink({ result, confirmedFingerprint, rosters: target.rosters,
    requireCurrent: value => value === confirmedFingerprint, clock });
  const { expectedRosterHead } = readFriendsDeviceLinkResult({ result, nowMs: at });
  assert.deepEqual(answer, { status: 'linked', profileId, deviceId, rosterHead: expectedRosterHead });
  assert.deepEqual(await target.identity.get(), founder);
  assert.deepEqual(await target.identity.create(), founder);
  assert.deepEqual(await target.devices.get(profileId), { profileId, deviceId, deviceKey });
  assert.equal(await target.disk.load(pendingSlot), null);
  const anchor = JSON.parse(await target.disk.load(rootSlot, { required: true }));
  assert.deepEqual(Object.keys(anchor).sort(), ['deviceId', 'deviceKey', 'pairingFingerprint', 'profileKey', 'rosterHead', 'version']);
  assert.equal(anchor.version, 3);
  assert.equal(await target.disk.load(communitySlot), 'synthetic unchanged Community profile');
  assert.deepEqual(await target.identity.issuePrivateContactCard({ expectedProfileId: profileId, selectedRoutes: [] }), { status: 'root-authority-required' });
  assert.deepEqual(await target.identity.issuePrivateFriendRequest({ expectedProfileId: profileId }), { status: 'root-authority-required' });
  assert.deepEqual(await target.identity.issuePrivateFriendResolution({ expectedProfileId: profileId }), { status: 'root-authority-required' });
  assert.equal(await target.devices.issueDeviceLinkInvitation({ profileId, rosters: target.rosters, requireCurrent, clock }), null);
  await exerciseSignal(target, expected, deviceId);
  if (phase === 'reopen') {
    await target.disk.save(friendsDeviceCredentialSlot(profileId), null);
    await assert.rejects(target.devices.create(profileId), { code: 'FRIENDS_DEVICE_REQUIRED' });
    assert.equal(await target.disk.load(friendsDeviceCredentialSlot(profileId)), null);
    assert.deepEqual(await target.identity.get(), founder, 'recovery preserves the public root identity');
  }
}

app.whenReady().then(run).then(() => {
  console.log('PASS Windows protected linked-device lifecycle ' + phase);
  app.exit(0);
}, error => { console.error(error.stack); app.exit(1); });
