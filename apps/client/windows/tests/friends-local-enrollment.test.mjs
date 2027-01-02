import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import identityModule from '../electron/friends-identity.cjs';
import deviceModule from '../electron/friends-device-identity.cjs';
import readerModule from '../electron/dm-roster-reader.cjs';
import storeModule from '../electron/dm-roster-checkpoint-store.cjs';
import membershipModule from '../electron/membership-client.cjs';
import admissionsModule from '../electron/friends-relay-admissions.cjs';
import enrollmentModule from '../electron/friends-native-enrollment.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import writerTransfer from '../electron/friends-roster-writer-transfer.cjs';

const { FriendsIdentity } = identityModule;
const { FriendsDeviceIdentity } = deviceModule;
const { DMRosterReader } = readerModule;
const { DMRosterCheckpointStore } = storeModule;
const { MembershipClient } = membershipModule;
const { FriendsRelayAdmissions } = admissionsModule;
const { enrollCurrentFriendsDevice } = enrollmentModule;
const { DMTransactionalState } = transactional;
const { rosterWriterAuthorityId } = writerTransfer;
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

test('root-owned writer renews the exact protected roster without changing devices', async () => {
  const fixture = open();
  const { profileId, profileKey } = await fixture.identity.create();
  const initial = await fixture.initialize(profileId);
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const before = await fixture.rosters.readStoredProof({ ...scope, nowMs: now });
  const archive = { async archive({ proofs }) { assert.equal(proofs.length, 2); return 'archived'; },
    async confirm() { return true; } };
  const renewed = await fixture.identity.renewLocalRoster({ profileId, expectedRosterHead: initial.rosterHead,
    expiresAtMs: now + 30 * 60_000, writerValidUntilMs: now + 40 * 60_000, devices: fixture.devices,
    rosters: fixture.rosters, lifecycleArchive: archive, requireCurrent: () => true, clock: () => now });
  assert.equal(renewed?.status, 'renewed');
  assert.equal(renewed.proof.record.revision, 2);
  assert.equal(renewed.proof.record.predecessor, initial.rosterHead);
  assert.deepEqual(renewed.proof.record.devices, before.record.devices);
  assert.equal(renewed.proof.approval.writerDevice, before.approval.writerDevice);
  assert.equal(renewed.proof.approval.formerAuthority, rosterWriterAuthorityId(profileKey, before.approval));
  assert.equal(renewed.proof.approval.afterDigest, initial.rosterHead);
  assert.equal((await open(fixture.records).rosters.readStoredProof({ ...scope, nowMs: now + 31_000 })).record.revision, 2);
  assert.equal(await fixture.identity.renewLocalRoster({ profileId, expectedRosterHead: initial.rosterHead,
    expiresAtMs: now + 55_000, writerValidUntilMs: now + 90_000, devices: fixture.devices,
    rosters: fixture.rosters, lifecycleArchive: archive, requireCurrent: () => true, clock: () => now }), null);
});

test('roster renewal fails closed on expiry, changed checkpoint, missing archive and writer revocation', async () => {
  const fixture = open();
  const { profileId, profileKey } = await fixture.identity.create();
  const initial = await fixture.initialize(profileId);
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const before = await fixture.rosters.readStoredProof({ ...scope, nowMs: now });
  const base = { profileId, expectedRosterHead: initial.rosterHead, expiresAtMs: now + 45_000,
    writerValidUntilMs: now + 90_000, devices: fixture.devices, rosters: fixture.rosters,
    requireCurrent: () => true, clock: () => now };
  assert.equal(await fixture.identity.renewLocalRoster(base), null);
  assert.equal(await fixture.identity.renewLocalRoster({ ...base,
    expiresAtMs: now + 30 * 60_000 + 1, writerValidUntilMs: now + 40 * 60_000,
    lifecycleArchive: { archive: async () => 'archived', confirm: async () => true } }), null);
  assert.equal(await fixture.identity.renewLocalRoster({ ...base,
    writerValidUntilMs: now + 40 * 60_000 + 1,
    lifecycleArchive: { archive: async () => 'archived', confirm: async () => true } }), null);
  assert.equal(await fixture.identity.renewLocalRoster({ ...base, clock: () => now + 31_000 }), null);
  assert.equal(await fixture.identity.renewLocalRoster({ ...base, expectedRosterHead: 'f'.repeat(64),
    lifecycleArchive: { archive: async () => 'archived', confirm: async () => true } }), null);
  assert.equal((await fixture.rosters.readCheckpoint(scope)).head.revision, 1);
  assert.equal(await fixture.identity.renewLocalRoster({ ...base,
    lifecycleArchive: { archive: async () => 'unavailable', confirm: async () => true } }), null);
  assert.equal((await fixture.rosters.readCheckpoint(scope)).head.revision, 1);
  const fence = `pawtalk:friends:roster-writer-fence:v1:${profileId}:${rosterWriterAuthorityId(profileKey, before.approval)}`;
  fixture.records.set(fence, 'revoked');
  assert.equal(await fixture.identity.renewLocalRoster({ ...base,
    lifecycleArchive: { archive: async () => 'archived', confirm: async () => true } }), null);
  assert.equal((await fixture.rosters.readCheckpoint(scope)).head.revision, 1);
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

async function enrollmentFixture(onEnrollment) {
  const local = open();
  const { profileId } = await local.identity.create();
  const { deviceId, rosterHead } = await local.initialize(profileId);
  const base = 'https://community.pawtalk.net';
  const fingerprint = '1'.repeat(64);
  const binding = '2'.repeat(64);
  const token = Buffer.alloc(32, 2).toString('base64url');
  const visited = [];
  const membership = new MembershipClient({
    credentials: local.credentials,
    async relayEnrollmentFetcher(url, request, { requireCurrent, withSend }) {
      let response;
      await withSend(() => { if (requireCurrent() === true) response = membership.fetcher(url, request); });
      if (!response) throw Object.assign(new Error('Fixture handoff unavailable'), { code: 'FRIENDS_RELAY_ENROLLMENT_UNAVAILABLE' });
      return response;
    },
    async fetcher(url, request) {
    assert.ok(url.startsWith(base + '/api/v3/'));
    assert.equal(request.pawtalkTLSFingerprint, fingerprint);
    assert.equal(request.redirect, 'error');
    const path = new URL(url).pathname;
    if (path === '/api/v3/session/challenge') return Response.json({
      serverId: expected.serverId, cutoverDigest: expected.cutoverDigest, binding, apiProtocolVersion: 3,
      nonce: '3'.repeat(64), expiresAt: now + 5000,
    });
    if (path === '/api/v3/session/open') {
      assert.equal(JSON.parse(request.body).deviceId, community.deviceId);
      return Response.json({ token, profileId: community.profileId,
        deviceId: community.deviceId, sessionId: expected.communitySessionId, expiresAt: now + 5000 });
    }
    if (path === '/api/v3/state') return Response.json({ Channels: [], Events: [] });
    if (path === '/api/v3/relay/enrollment/policy') {
      assert.equal(request.method, 'GET');
      assert.equal(request.body, undefined);
      assert.deepEqual(request.headers, { Authorization: 'Bearer ' + token });
      const response = await onEnrollment?.({ path, input: undefined, intent, request });
      return response instanceof Response ? response : Response.json(response ?? {
        relayId: expected.relayAudience, generationId: expected.relayGeneration, maxIntentMs: 1000, maxGrantMs: 60_000,
      });
    }
    assert.ok(['/api/v3/relay/enrollment/prepare', '/api/v3/relay/enrollment/commit'].includes(path));
    assert.equal(request.method, 'POST');
    assert.equal(request.headers.Authorization, 'Bearer ' + token);
    assert.equal(request.signal.aborted, false);
    const input = JSON.parse(request.body);
    visited.push({ path, input });
    const response = await onEnrollment?.({ path, input, intent, request });
    if (response instanceof Response) return response;
    return Response.json(response ?? (path.endsWith('/prepare') ? { intent } : {
      grantId: 'fixture-admission', expiresAtMs: intent.grantExpiresAt, reused: false,
    }));
  } });
  const community = await membership.identity();
  const friends = await local.devices.get(profileId);
  const expected = {
    communityApi: 3, serverId: 'a'.repeat(32), cutoverDigest: 'b'.repeat(64),
    communityProfileId: community.profileId, communityDeviceId: community.deviceId, communitySessionId: 'c'.repeat(32),
    relayAudience: 'd'.repeat(64), relayGeneration: 'e'.repeat(64),
    friendsProfileId: profileId, friendsDeviceId: deviceId, friendsRosterHead: rosterHead,
  };
  const intent = { ...expected, nonce: 'f'.repeat(64), expiresAt: now + 1000, grantExpiresAt: now + 60_000 };
  membership.pinnedMembershipTransport = async () => ({ base, fingerprint });
  const connection = await membership.openProtectedRuntimeSession(expected.serverId, expected.cutoverDigest);
  const input = { expected, intent, maxIntentMs: 1000, maxGrantMs: 60_000,
    requireCurrent: () => true, clock: () => now };
  const route = { origin: base, relayId: expected.relayAudience, generationId: expected.relayGeneration, tlsFingerprint: fingerprint };
  return { ...local, membership, community, friends, expected, intent, connection, input, visited, route };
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

test('shared Community consent signers require current exact Community session and Friends roster', async () => {
  const { membership, community, friends, devices, rosters, expected, connection } = await enrollmentFixture();
  const action = { version: 1, serverId: expected.serverId,
    cutoverDigest: expected.cutoverDigest, relayId: expected.relayAudience,
    generationId: expected.relayGeneration, ownerFriendsProfileId: expected.friendsProfileId,
    peerFriendsProfileId: '4'.repeat(64), friendsDeviceId: expected.friendsDeviceId,
    friendsRosterHead: expected.friendsRosterHead, communityProfileId: community.profileId,
    communityDeviceId: community.deviceId, grantId: 'grant-1',
    purpose: 'shared-community-card-v1', state: 'active', revision: 1,
    issuedAtMs: now, expiresAtMs: now + 1000, friendsSignature: '', communitySignature: '' };
  const frame = signatureFrame('pawtalk-shared-community-consent-v1',
    '1', action.serverId, action.cutoverDigest, action.relayId, action.generationId,
    action.ownerFriendsProfileId, action.peerFriendsProfileId, action.friendsDeviceId,
    action.friendsRosterHead, action.communityProfileId, action.communityDeviceId,
    action.grantId, action.purpose, action.state, '1', String(now), String(now + 1000));
  const args = { action, requireCurrent: () => true, clock: () => now };
  const [communitySignature, friendsSignature] = await Promise.all([
    membership.signSharedCommunityConsent({ ...args, connection }),
    devices.signSharedCommunityConsent({ ...args, rosters }),
  ]);
  const key = value => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: value }, format: 'jwk' });
  assert.ok(verify(null, frame, key(community.deviceKey), Buffer.from(communitySignature, 'base64url')));
  assert.ok(verify(null, frame, key(friends.deviceKey), Buffer.from(friendsSignature, 'base64url')));
  assert.equal(await membership.signSharedCommunityConsent({ ...args, connection: { ...connection } }), null);
  assert.equal(await membership.signSharedCommunityConsent({ ...args, connection,
    requireCurrent: () => false }), null);
  assert.equal(await devices.signSharedCommunityConsent({ ...args, rosters,
    action: { ...action, friendsRosterHead: 'f'.repeat(64) } }), null);
});

test('stored Community must match the exact selected origin and certificate before policy or enrollment', async () => {
  let policyOverride;
  const { membership, records, route, expected, input } = await enrollmentFixture(
    ({ path }) => path.endsWith('/policy') ? policyOverride : undefined);
  const trust = { serverId: expected.serverId, cutoverDigest: expected.cutoverDigest, anchorDigest: '4'.repeat(64),
    ownerProfileId: '5'.repeat(64), ownerDeviceId: '6'.repeat(64) };
  const address = `pawtalk://community.pawtalk.net:443/${route.tlsFingerprint}/v3`;
  const registry = 'pawtalk:memberships:v2';
  const record = { serverId: trust.serverId, address, name: 'Fixture Community' };
  records.set(registry, JSON.stringify([record]));
  records.set('pawtalk:protected-runtime:v1:' + trust.serverId, JSON.stringify(trust));
  assert.equal((await membership.findFriendsRelayCommunity(route)).serverId, trust.serverId);
  assert.equal(await membership.findFriendsRelayCommunity({ ...route, tlsFingerprint: '0'.repeat(64) }), null);
  membership.discoverMembership = async (savedAddress, serverId, fingerprint, options) => {
    assert.equal(savedAddress, address);
    assert.equal(serverId, trust.serverId);
    assert.equal(fingerprint, route.tlsFingerprint);
    assert.equal(options.trustAddress, false);
    return { base: 'https://community.pawtalk.net:443', fingerprint,
      config: { apiProtocolVersion: 3, cutoverDigest: trust.cutoverDigest, anchorDigest: trust.anchorDigest, binding: '2'.repeat(64) } };
  };
  const connection = await membership.openFriendsRelayCommunity({ route, serverId: trust.serverId, requireCurrent: () => true });
  assert.equal(connection.base, route.origin);
  const probe = { connection, route, clock: input.clock, requireCurrent: input.requireCurrent, withSend: work => work() };
  assert.deepEqual(await membership.readFriendsRelayEnrollmentPolicy(probe), { maxIntentMs: 1000, maxGrantMs: 60_000 });
  assert.equal(await membership.readFriendsRelayEnrollmentPolicy({ ...probe, withSend() {} }), null);
  policyOverride = { relayId: route.relayId, generationId: '9'.repeat(64), maxIntentMs: 1000, maxGrantMs: 60_000 };
  await assert.rejects(membership.readFriendsRelayEnrollmentPolicy(probe), { code: 'INVALID_API_RESPONSE' });
  let sessionHandoffs = 0;
  const sessionPaths = [];
  const request = membership.fetcher;
  membership.fetcher = (...args) => {
    sessionPaths.push(new URL(args[0]).pathname);
    return request(...args);
  };
  await assert.rejects(membership.openFriendsRelayCommunity({
    route, serverId: trust.serverId, requireCurrent: () => true, withSend(work) {
      if (++sessionHandoffs === 1) work();
    },
  }), { code: 'FRIENDS_RELAY_ENROLLMENT_UNAVAILABLE' });
  assert.deepEqual(sessionPaths, ['/api/v3/session/challenge']);
  records.set(registry, JSON.stringify([record, { ...record, serverId: '9'.repeat(32) }]));
  assert.equal(await membership.findFriendsRelayCommunity(route), null);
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

function admissionFixture(t, profileId, clock = () => now) {
  let committed = new Map();
  let rows;
  const storage = new DMTransactionalState({
    begin() { rows = new Map(committed); },
    commit() { committed = rows; },
    rollback() { rows = undefined; },
    get(key) { return rows.has(key) ? Buffer.from(rows.get(key)) : null; },
    put(key, value) { rows.set(key, Buffer.from(value)); },
    remove(key) { rows.delete(key); },
    close() {},
  }, profileId);
  t.after(() => storage.close());
  return new FriendsRelayAdmissions({ storage, profileId, clock });
}

function enrollmentScope(f) {
  const { relayAudience, relayGeneration, friendsProfileId, friendsDeviceId, friendsRosterHead } = f.expected;
  return { relayAudience, relayGeneration, friendsProfileId, friendsDeviceId, friendsRosterHead };
}

function enroll(f, admissions, overrides = {}) {
  return enrollCurrentFriendsDevice({ membership: f.membership, connection: f.connection, identity: f.identity,
    devices: f.devices, rosters: f.rosters, route: f.route, profileId: f.expected.friendsProfileId, admissions,
    ...f.input, ...overrides });
}

test('two-phase enrollment sends the branded same-origin session and persists only the exact signed roster admission', async t => {
  const f = await enrollmentFixture();
  const { profileId, deviceId } = f.friends;
  const admissions = admissionFixture(t, profileId);
  const receipt = await enroll(f, admissions);
  assert.deepEqual(receipt, { grantId: 'fixture-admission', expiresAtMs: f.intent.grantExpiresAt, reused: false });
  assert.deepEqual(f.visited.map(request => request.path), ['/api/v3/relay/enrollment/prepare', '/api/v3/relay/enrollment/commit']);
  assert.deepEqual(f.visited[0].input, enrollmentScope(f));
  const payload = f.visited[1].input;
  assert.deepEqual(Object.keys(payload), ['intent', 'communitySignature', 'friendsSignature', 'roster']);
  assert.deepEqual(payload.intent, f.intent);
  assert.equal(payload.roster.record.predecessor, '');
  assert.equal(payload.roster.approval.writerDevice, deviceId);
  assert.deepEqual(payload.roster.record.devices, [{ deviceId, deviceKey: f.friends.deviceKey }]);
  const frame = signatureFrame('pawtalk-community-relay-enrollment-prototype-v1', ...Object.values(f.intent).map(String));
  const confirm = (signature, key) => verify(null, frame,
    createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key }, format: 'jwk' }), Buffer.from(signature, 'base64url'));
  assert.equal(confirm(payload.communitySignature, f.community.deviceKey), true);
  assert.equal(confirm(payload.friendsSignature, f.friends.deviceKey), true);
  assert.deepEqual(await admissions.read({ relayId: f.route.relayId, deviceId }), { revision: 1, retired: false, result: {
    origin: f.route.origin, relayId: f.route.relayId, generationId: f.route.generationId, fingerprint: f.route.tlsFingerprint,
    grantId: receipt.grantId, expiresAtMs: receipt.expiresAtMs, profileId, deviceId,
  } });
});

test('enrollment transport never sends to a substituted session, pin or host and rejects a cloned intent', async t => {
  const f = await enrollmentFixture();
  const admissions = admissionFixture(t, f.friends.profileId);
  for (const changed of [{ connection: { ...f.connection } }, { route: { ...f.route, tlsFingerprint: '7'.repeat(64) } },
    { route: { ...f.route, origin: 'https://another.pawtalk.net' } }, { requireCurrent: () => false }]) {
    assert.equal(await enroll(f, admissions, changed), null);
  }
  const shared = { ...f.input, connection: f.connection, route: f.route, withSend: callback => callback() };
  assert.equal(await f.membership.prepareFriendsRelayEnrollment({ ...shared, request: { ...enrollmentScope(f), extra: true } }), null);
  assert.deepEqual(f.visited, []);
  const intent = await f.membership.prepareFriendsRelayEnrollment({ ...shared, request: enrollmentScope(f) });
  const signature = Buffer.alloc(64, 6).toString('base64url');
  assert.ok(intent);
  assert.equal(await f.membership.commitFriendsRelayEnrollment({ ...shared, intent: { ...intent },
    communitySignature: signature, friendsSignature: signature, roster: {} }), null);
  assert.equal(f.visited.length, 1);
});

test('bounded enrollment replies reject faulty prepare, grant scope and expiry while allowing shorter reused grants', async t => {
  for (const scenario of ['oversized', 'null', 'different-session', 'overlong-grant', 'new-shorter-grant',
    'accepted-without-commit', 'expired-reuse', 'extra', 'reused']) {
    await t.test(scenario, async subtest => {
      const f = await enrollmentFixture(({ path, intent }) => {
        if (path.endsWith('/prepare')) {
          if (scenario === 'oversized') return new Response(' '.repeat(4097));
          if (scenario === 'null') return Response.json(null);
          if (scenario === 'different-session') return { intent: { ...intent, communitySessionId: '9'.repeat(32) } };
          return { intent };
        }
        if (scenario === 'accepted-without-commit') return Response.json({ grantId: 'fixture-admission',
          expiresAtMs: intent.grantExpiresAt, reused: false }, { status: 202 });
        return { grantId: 'fixture-admission', reused: scenario === 'reused' || scenario === 'expired-reuse',
          expiresAtMs: scenario === 'overlong-grant' ? intent.grantExpiresAt + 1 : scenario === 'expired-reuse' ? now : intent.grantExpiresAt - 1000,
          ...(scenario === 'extra' && { rosterHead: intent.friendsRosterHead }) };
      });
      const admissions = admissionFixture(subtest, f.friends.profileId);
      if (scenario === 'reused') {
        assert.deepEqual(await enroll(f, admissions), { grantId: 'fixture-admission', reused: true, expiresAtMs: f.intent.grantExpiresAt - 1000 });
      } else {
        await assert.rejects(enroll(f, admissions), { code: scenario === 'oversized' ? 'RESPONSE_TOO_LARGE' : 'INVALID_API_RESPONSE' });
        assert.equal((await admissions.read({ relayId: f.route.relayId, deviceId: f.friends.deviceId })).revision, 0);
      }
    });
  }
});

test('enrollment withholds stale replies and cannot supersede a local revision that changed during the request', async t => {
  for (const emergency of ['expiry', 'foreground', 'revision']) {
    await t.test(emergency, async subtest => {
      let clock = now;
      let current = true;
      let admissions;
      const f = await enrollmentFixture(async ({ path, intent }) => {
        if (path.endsWith('/prepare')) return { intent };
        if (emergency === 'expiry') clock = intent.expiresAt;
        if (emergency === 'foreground') current = false;
        if (emergency === 'revision') {
          const result = { origin: f.route.origin, relayId: f.route.relayId, generationId: f.route.generationId,
            fingerprint: f.route.tlsFingerprint, grantId: 'concurrent-admission', profileId: f.friends.profileId,
            deviceId: f.friends.deviceId, expiresAtMs: intent.grantExpiresAt };
          assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent: () => true })).status, 'saved');
        }
        return { grantId: 'fixture-admission', reused: false, expiresAtMs: intent.grantExpiresAt };
      });
      admissions = admissionFixture(subtest, f.friends.profileId, () => clock);
      assert.equal(await enroll(f, admissions, { clock: () => clock, requireCurrent: () => current }), null);
      const stored = await admissions.read({ relayId: f.route.relayId, deviceId: f.friends.deviceId });
      assert.equal(stored.result?.grantId ?? null, emergency === 'revision' ? 'concurrent-admission' : null);
      assert.equal(f.visited.length, 2);
    });
  }
});
