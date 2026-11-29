import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import identityModule from '../electron/friends-identity.cjs';
import deviceModule from '../electron/friends-device-identity.cjs';
import readerModule from '../electron/dm-roster-reader.cjs';
import storeModule from '../electron/dm-roster-checkpoint-store.cjs';
import membershipModule from '../electron/membership-client.cjs';

const { FriendsIdentity } = identityModule;
const { FriendsDeviceIdentity } = deviceModule;
const { DMRosterReader } = readerModule;
const { DMRosterCheckpointStore } = storeModule;
const { MembershipClient } = membershipModule;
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
  return { records, credentials, identity, devices, rosters, initialize };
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

async function enrollmentFixture() {
  const local = open();
  const { profileId } = await local.identity.create();
  const { deviceId, rosterHead } = await local.initialize(profileId);
  const membership = new MembershipClient({ credentials: local.credentials });
  const community = await membership.identity();
  const friends = await local.devices.get(profileId);
  const expected = {
    communityApi: 3, serverId: 'a'.repeat(32), cutoverDigest: 'b'.repeat(64),
    communityProfileId: community.profileId, communityDeviceId: community.deviceId, communitySessionId: 'c'.repeat(32),
    relayAudience: 'd'.repeat(64), relayGeneration: 'e'.repeat(64),
    friendsProfileId: profileId, friendsDeviceId: deviceId, friendsRosterHead: rosterHead,
  };
  const intent = { ...expected, nonce: 'f'.repeat(64), expiresAt: now + 1000, grantExpiresAt: now + 60_000 };
  const base = 'https://community.pawtalk.net';
  const fingerprint = '1'.repeat(64);
  const binding = '2'.repeat(64);
  membership.pinnedMembershipTransport = async () => ({ base, fingerprint });
  membership.fetchJSON = async (origin, path, request) => {
    assert.equal(origin, base);
    assert.equal(request.fingerprint, fingerprint);
    if (path === '/api/v3/session/challenge') return {
      serverId: expected.serverId, cutoverDigest: expected.cutoverDigest, binding, apiProtocolVersion: 3,
      nonce: '3'.repeat(64), expiresAt: now + 5000,
    };
    assert.equal(path, '/api/v3/session/open');
    assert.equal(JSON.parse(request.body).deviceId, community.deviceId);
    return { token: Buffer.alloc(32, 2).toString('base64url'), profileId: community.profileId,
      deviceId: community.deviceId, sessionId: expected.communitySessionId, expiresAt: now + 5000 };
  };
  const connection = await membership.openProtectedRuntimeSession(expected.serverId, expected.cutoverDigest);
  const input = { expected, intent, maxIntentMs: 1000, maxGrantMs: 60_000,
    requireCurrent: () => true, clock: () => now };
  return { ...local, membership, community, friends, expected, intent, connection, input };
}

test('independent Community and Friends signers approve exactly the same existing Go enrollment transcript', async () => {
  const { membership, community, friends, devices, rosters, input, intent, connection } = await enrollmentFixture();
  const frame = signatureFrame('pawtalk-community-relay-enrollment-prototype-v1', '3', intent.serverId, intent.cutoverDigest,
    intent.communityProfileId, intent.communityDeviceId, intent.communitySessionId, intent.relayAudience, intent.relayGeneration,
    intent.friendsProfileId, intent.friendsDeviceId, intent.friendsRosterHead, intent.nonce, String(intent.expiresAt), String(intent.grantExpiresAt));
  const [communitySignature, friendsSignature] = await Promise.all([
    membership.signFriendsRelayEnrollment({ ...input, connection }),
    devices.signCommunityRelayEnrollment({ ...input, rosters }),
  ]);
  const authentic = (signature, deviceKey) => verify(null, frame,
    createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: deviceKey }, format: 'jwk' }), Buffer.from(signature, 'base64url'));
  assert.equal(authentic(communitySignature, community.deviceKey), true);
  assert.equal(authentic(friendsSignature, friends.deviceKey), true);
  assert.equal(authentic(friendsSignature, community.deviceKey), false);
});

test('both enrollment signers reject changed scope, unapproved lifetimes and superseded local authority', async () => {
  const { membership, records, devices, rosters, input, expected, intent, connection } = await enrollmentFixture();
  for (const altered of [
    { communityApi: 2 }, { relayAudience: '9'.repeat(64) }, { relayGeneration: '9'.repeat(64) },
    { friendsRosterHead: '9'.repeat(64) }, { expiresAt: now }, { grantExpiresAt: now + 60_001 }, { extra: true },
  ]) {
    const candidate = { ...input, intent: { ...intent, ...altered } };
    assert.equal(await membership.signFriendsRelayEnrollment({ ...candidate, connection }), null);
    assert.equal(await devices.signCommunityRelayEnrollment({ ...candidate, rosters }), null);
  }
  assert.equal(await membership.signFriendsRelayEnrollment({ ...input,
    connection: { ...connection, sessionId: '8'.repeat(32) } }), null);
  assert.equal(await membership.signFriendsRelayEnrollment({ ...input, connection: { ...connection } }), null);
  assert.equal(await membership.signFriendsRelayEnrollment({ ...input,
    connection: { ...connection, pendingInvite: true } }), null);
  const stale = { ...input, expected: { ...expected, friendsRosterHead: '9'.repeat(64) },
    intent: { ...intent, friendsRosterHead: '9'.repeat(64) } };
  assert.equal(await devices.signCommunityRelayEnrollment({ ...stale, rosters }), null);
  let active = true;
  const requireCurrent = () => {
    const previous = active;
    active = false;
    return previous;
  };
  assert.equal(await membership.signFriendsRelayEnrollment({ ...input, connection, requireCurrent }), null);
  active = true;
  assert.equal(await devices.signCommunityRelayEnrollment({ ...input, rosters, requireCurrent }), null);
  const identitySlot = 'pawtalk:identity:v2';
  records.set(identitySlot, JSON.stringify({ root: '3'.repeat(64), device: '4'.repeat(64) }));
  assert.equal(await membership.signFriendsRelayEnrollment({ ...input, connection }), null);
  records.delete(identitySlot);
  assert.equal(await membership.signFriendsRelayEnrollment({ ...input, connection }), null);
  assert.equal(records.has(identitySlot), false);
});
