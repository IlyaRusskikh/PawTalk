import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import identityModule from '../electron/friends-identity.cjs';
import deviceModule from '../electron/friends-device-identity.cjs';
import readerModule from '../electron/dm-roster-reader.cjs';
import storeModule from '../electron/dm-roster-checkpoint-store.cjs';

const { FriendsIdentity } = identityModule;
const { FriendsDeviceIdentity } = deviceModule;
const { DMRosterReader } = readerModule;
const { DMRosterCheckpointStore } = storeModule;
const rootSlot = 'pawtalk:friends:root:v1';
const now = 1_800_000_000_000;

function open(records = new Map(), beforeSave = () => {}) {
  const credentials = {
    async load(name) { return records.get(name) ?? null; },
    async save(name, value) { beforeSave(name, value); records.set(name, value); },
  };
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  function initialize(profileId, options = {}) {
    return identity.initializeLocalRoster({ expectedProfileId: profileId, devices, rosters, clock: () => now,
      expiresAtMs: now + 30_000, writerValidUntilMs: now + 60_000, requireCurrent: () => true, ...options });
  }
  return { records, identity, devices, rosters, initialize };
}

test('only a fresh root creates one device and signed genesis, and a reopened profile retains it', async () => {
  const initial = open();
  const { profileId, profileKey } = await initial.identity.create();
  assert.equal(await initial.devices.get(profileId), null);
  const [first, second] = await Promise.all([initial.initialize(profileId), initial.initialize(profileId)]);
  assert.equal(first.status, 'ready');
  assert.deepEqual(first, second);
  const reopened = open(initial.records);
  const proof = await reopened.rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: profileKey, nowMs: now });
  assert.equal(proof.record.revision, 1);
  assert.deepEqual(proof.record.devices.map(device => device.deviceId), [first.deviceId]);
  assert.equal(proof.approval.writerDevice, first.deviceId);
  assert.deepEqual(await reopened.initialize(profileId, { expiresAtMs: now + 45_000 }), first);
  assert.equal((await reopened.initialize(profileId, { clock: () => now + 31_000 })).status, 'roster-expired');
  assert.equal((await reopened.devices.get(profileId)).deviceId, first.deviceId);
});

test('legacy and recovered root-only credentials cannot silently create a replacement roster', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const legacy = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
  const initial = open(new Map([[rootSlot, legacy]]));
  const { profileId, profileKey } = await initial.identity.get();
  assert.deepEqual(await initial.initialize(profileId), { status: 'existing-profile' });
  assert.equal(await initial.devices.get(profileId), null);
  assert.equal(await initial.rosters.readCheckpoint({ localProfileId: profileId, pinnedRoot: profileKey }), null);
  assert.deepEqual([...initial.records], [[rootSlot, legacy]]);
});

test('checkpoint save failure after signing resumes the exact persisted genesis across a new process scope', async () => {
  const records = new Map();
  const initial = open(records, name => {
    if (name.startsWith('pawtalk:friends:roster-checkpoint:')) throw new Error('fixture checkpoint failure');
  });
  const { profileId, profileKey } = await initial.identity.create();
  await assert.rejects(initial.initialize(profileId), /fixture checkpoint failure/);
  const genesis = JSON.parse(records.get(rootSlot)).genesis;
  assert.equal(genesis.record.revision, 1);
  const reopened = open(records);
  const result = await reopened.initialize(profileId, { expiresAtMs: now + 45_000 });
  assert.equal(result.status, 'ready');
  assert.deepEqual(await reopened.rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: profileKey, nowMs: now }), genesis);
});

test('lost foreground or invalid lifetime cannot bootstrap an otherwise fresh profile', async () => {
  const initial = open();
  const { profileId } = await initial.identity.create();
  assert.deepEqual(await initial.initialize(profileId, { requireCurrent: () => false }), { status: 'locked' });
  assert.deepEqual(await initial.initialize(profileId, { expiresAtMs: now - 1 }), { status: 'invalid-roster-window' });
  assert.equal(await initial.devices.get(profileId), null);
  assert.equal(JSON.parse(initial.records.get(rootSlot)).genesis, null);
});
