import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { CredentialStore } from '../electron/credentials.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { signFriendsSignalIdentityProof } from '../electron/friends-signal-identity.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { createAdmittedOwnDeviceSyncPermissionReader, readAdmittedOwnDeviceSyncPermission } from '../electron/friends-native-own-device-permission.cjs';
import { createFriendsOwnDeviceSyncAuthority } from '../electron/friends-own-device-sync-authority.cjs';
import { fixtureAdmissionStorage, fixtureProtector } from './dm-relay-roster-publication-client.cjs';

function keyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}

async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-own-device-permission-'));
  const key = randomBytes(32);
  t.after(() => {
    key.fill(0);
    rmSync(directory, { recursive: true, force: true });
  });
  let now = 1_800_000_000_000;
  const clock = () => now;
  const root = keyPair(), local = keyPair(), peer = keyPair();
  const profileKey = root.deviceKey;
  const profileId = friendsProfileIdForRoot(profileKey);
  const approval = { writerDevice: local.deviceId, writerKey: local.deviceKey,
    afterRevision: 0, afterDigest: null, formerAuthority: null, validUntilMs: now + 40_000 };
  const frame = friendsRosterWriterFrame(profileKey, approval);
  const signed = sign(null, frame, root.privateKey);
  approval.signature = signed.toString('base64url');
  const authority = createHash('sha256').update(frame).update(signed).digest('hex');
  const devicesInRoster = [local, peer].map(({ deviceKey, deviceId }) => ({ deviceKey, deviceId }))
    .sort((a, b) => a.deviceId.localeCompare(b.deviceId));
  const record = { revision: 1, predecessor: null, expiresAtMs: now + 30_000, devices: devicesInRoster };
  record.signature = sign(null, friendsRosterRecordFrame(profileKey, authority, record), local.privateKey).toString('base64url');
  const credentials = new CredentialStore(directory, fixtureProtector(key));
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const saved = await rosters.observe({ localProfileId: profileId, pinnedRoot: profileKey,
    proof: { version: 2, root: profileKey, approval, record }, nowMs: now });
  const rosterHead = saved.head.digest;
  const proof = (device, value) => signFriendsSignalIdentityProof({
    profileId, deviceId: device.deviceId, rosterHead, devicePrivateKey: device.privateKey,
    signalPublicKey: Buffer.concat([Buffer.from([5]), Buffer.alloc(32, value)]).toString('base64url'),
  });
  const localProof = proof(local, 5), peerSignalProof = proof(peer, 6);
  const identity = { get: () => ({ profileId, profileKey }) };
  const devices = { get: () => ({ profileId, deviceId: local.deviceId, deviceKey: local.deviceKey }),
    issueSignalIdentityProof: () => localProof };
  const storage = fixtureAdmissionStorage(credentials);
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const route = { origin: 'https://relay.pawtalk.net', relayId: '1'.repeat(64),
    generationId: '2'.repeat(64), tlsFingerprint: '3'.repeat(64) };
  const admission = { origin: route.origin, relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, grantId: 'approved-own-device-grant', profileId, deviceId: local.deviceId,
    expiresAtMs: now + 20_000 };
  const requireCurrent = () => true;
  assert.equal((await admissions.save({ result: admission, expectedRevision: 0, requireCurrent })).status, 'saved');
  const api = { PublicKey: { deserialize: bytes => ({ serialize: () => bytes }) } };
  const input = { identity, devices, rosters, admissions, storage, api, profileId, role: 'sender', deviceId: local.deviceId,
    senderDeviceId: local.deviceId, recipientDeviceId: peer.deviceId, route, clock, requireCurrent, signal: new AbortController().signal };
  const response = { rosterHead, routeRevision: 4, expiresAtMs: now + 15_000, peerSignalProof };
  return { input, admission, response, localProof, advance(ms) { now += ms; } };
}

test('the validated lookup grants only the exact current admitted direction and stops after grant retirement', async t => {
  const { input, admission, response, localProof } = await fixture(t);
  const query = async ({ authority, localSignalProof, rosterHead }) => {
    assert.deepEqual(localSignalProof, localProof);
    assert.equal(rosterHead, response.rosterHead);
    return authority.withCurrent(() => response);
  };
  const approval = await readAdmittedOwnDeviceSyncPermission({ ...input, query });
  assert.equal(approval.context.routeRevision, response.routeRevision);
  const resolver = createFriendsOwnDeviceSyncAuthority({ ...input, readPermission: () => approval });
  const request = { profileId: input.profileId, role: input.role, requireCurrent: input.requireCurrent, signal: input.signal };
  assert.equal((await resolver.acquire(request))?.deviceId, input.deviceId);
  assert.equal(await resolver.acquire({ ...request, role: 'recipient' }), null);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1, requireCurrent: input.requireCurrent })).status, 'retired');
  assert.equal(await approval.withCurrent(() => assert.fail('retired grant authorized an operation')), null);
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => assert.fail('dialed a retired route') }), null);
});

test('the lookup rejects another device proof, extended expiry, wrong route and late foreground result', async t => {
  const { input, response, localProof, advance } = await fixture(t);
  for (const mismatch of [{ peerSignalProof: localProof }, { expiresAtMs: response.expiresAtMs + 8_000 },
    { routeRevision: 0 }, { rosterHead: '7'.repeat(64) }]) {
    assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => ({ ...response, ...mismatch }) }), null);
  }
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, route: { ...input.route, generationId: '4'.repeat(64) },
    query: () => assert.fail('dialed the wrong generation') }), null);
  let live = true;
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, requireCurrent: () => live,
    query: () => { live = false; return response; } }), null);
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => { advance(15_000); return response; } }), null);
});

test('a protected live lease reuses one network lookup without widening access after revocation', async t => {
  const { input, admission, response } = await fixture(t);
  let queries = 0;
  let windowActive = true;
  const reader = createAdmittedOwnDeviceSyncPermissionReader({
    ...input, requireCurrent: () => windowActive,
    query: ({ authority }) => authority.withCurrent(() => {
      queries++;
      return response;
    }),
  });
  const [first, second] = await Promise.all([reader(input), reader(input)]);
  assert.equal(first.context.routeRevision, second.context.routeRevision);
  assert.equal(queries, 1);
  assert.equal(await reader({ ...input, requireCurrent: () => false }), null);
  assert.equal(await reader({ ...input, role: 'recipient' }), null);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1, requireCurrent: input.requireCurrent })).status, 'retired');
  assert.equal(await reader(input), null);
  windowActive = false;
  assert.equal(await first.withCurrent(() => assert.fail('window allowed a stale grant')), null);
  assert.equal(queries, 1);
});
