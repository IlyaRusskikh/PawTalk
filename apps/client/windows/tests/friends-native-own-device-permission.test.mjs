import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { signatureFrame } from '../../../../shared/framing.mjs';
import { CredentialStore } from '../electron/credentials.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { signFriendsSignalIdentityProof } from '../electron/friends-signal-identity.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { createAdmittedOwnDeviceSyncPermissionReader, readAdmittedOwnDeviceSyncPermission } from '../electron/friends-native-own-device-permission.cjs';
import { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority, sameOwnDeviceSyncContext,
  isPersistentOwnDeviceContentContext } from '../electron/friends-own-device-sync-authority.cjs';
import { ownDeviceSignalState, permitsEstablishedOwnDeviceSync } from '../electron/dm-own-device-bootstrap.cjs';
import { createDMOwnDeviceSync, encodeOwnDeviceContentPacket, decodeOwnDeviceContentPacket } from
  '../electron/dm-own-device-sync.cjs';
import { openOwnDeviceRelayMailbox } from '../electron/dm-own-device-relay-mailbox.cjs';
import contentConsent from '../electron/friends-persistent-own-device-content-consent.cjs';
import contentVotes from '../electron/friends-persistent-own-device-content-votes.cjs';
import contentTransport from '../electron/friends-persistent-own-device-content-transport.cjs';
import { registerPersistentOwnDeviceContentVoteIPC } from '../electron/friends-persistent-own-device-content-ipc.cjs';
import { dispatchPersistentOwnDeviceContentControl } from
  '../electron/friends-persistent-own-device-content-control.cjs';
import { fixtureAdmissionStorage, fixtureProtector } from './dm-relay-roster-publication-client.cjs';
import { registerFriendsOwnDeviceRelayIPC } from '../electron/friends-own-device-relay-ipc.cjs';
import { registerPersistentOwnDeviceTransportVoteIPC, parsePersistentOwnDeviceTransportReview } from
  '../electron/friends-persistent-own-device-transport-ipc.cjs';
import { registerTemporaryFriendsOwnDeviceSyncIPC } from '../electron/friends-temporary-own-device-ipc.cjs';
import { beginTemporaryOwnDeviceChoice, readTemporaryOwnDeviceSelection } from '../electron/friends-temporary-own-device-choice.cjs';
import { changeOwnDeviceRelayChoice, readOwnDeviceRelayChoice, readOwnDeviceRelayRoster } from '../electron/friends-own-device-relay-choice.cjs';
import { createFriendsOwnDeviceRelayRuntime } from '../electron/friends-own-device-relay-runtime.cjs';
import { changeFriendsRelayDenylist } from '../electron/friends-relay-policy.cjs';
import { applyReviewedOwnSharedUnpinApproval, readOwnSharedUnpinSourceApproval } from '../electron/friends-own-shared-unpin-approval.cjs';
import { readCurrentOwnSharedUnpinGrantFromTransaction } from '../electron/friends-own-shared-unpin-approval.cjs';
import { permanentOwnDevicePairDigest, preparePermanentOwnDeviceConfirmation, preparePermanentOwnDevicePairOperatorAction,
  readPermanentOwnDevicePairOperatorReceipt } from '../electron/friends-permanent-own-device-pair.cjs';
import { createOwnSharedUnpinTransfer, listOwnSharedUnpinReceiptsFromTransaction } from '../electron/dm-own-shared-unpin.cjs';
import { enqueueOwnSharedUnpinJobFromTransaction, listOwnSharedUnpinJobsFromTransaction } from '../electron/friends-own-shared-unpin-jobs.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { acceptedFriendsEpisode } from '../electron/friends-accepted-episode.cjs';
import { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } from '../electron/friends-request-proof.cjs';
import { saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction } from '../electron/friends-relationship-proof.cjs';
import { newSharedPinChange } from '../electron/dm-shared-pin.cjs';
import { readSharedPinWinner, settleSharedPin, stageOwnSharedPin } from '../electron/dm-shared-pin-state.cjs';

function keyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}

async function fixture(t, createStorage = fixtureAdmissionStorage) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-own-device-permission-'));
  const key = randomBytes(32);
  t.after(() => {
    key.fill(0);
    rmSync(directory, { recursive: true, force: true });
  });
  let now = 1_800_000_000_000;
  const clock = () => now;
  const root = keyPair(), local = keyPair(), peer = keyPair(), secondPeer = keyPair();
  const profileKey = root.deviceKey;
  const profileId = friendsProfileIdForRoot(profileKey);
  const approval = { writerDevice: local.deviceId, writerKey: local.deviceKey,
    afterRevision: 0, afterDigest: null, formerAuthority: null, validUntilMs: now + 40_000 };
  const frame = friendsRosterWriterFrame(profileKey, approval);
  const signed = sign(null, frame, root.privateKey);
  approval.signature = signed.toString('base64url');
  const authority = createHash('sha256').update(frame).update(signed).digest('hex');
  const devicesInRoster = [local, peer, secondPeer].map(({ deviceKey, deviceId }) => ({ deviceKey, deviceId }))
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
  const storage = createStorage(credentials);
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const route = { origin: 'https://relay.pawtalk.net', relayId: '1'.repeat(64),
    generationId: '2'.repeat(64), tlsFingerprint: '3'.repeat(64) };
  const admission = { origin: route.origin, relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, grantId: 'a'.repeat(64), profileId, deviceId: local.deviceId,
    expiresAtMs: now + 20_000 };
  const requireCurrent = () => true;
  assert.equal((await admissions.save({ result: admission, expectedRevision: 0, requireCurrent })).status, 'saved');
  const api = { PublicKey: { deserialize: bytes => ({ serialize: () => bytes }) } };
  const input = { identity, devices, rosters, admissions, storage, api, profileId, role: 'sender', deviceId: local.deviceId,
    senderDeviceId: local.deviceId, recipientDeviceId: peer.deviceId, route, clock, requireCurrent, signal: new AbortController().signal };
  const response = { rosterHead, routeRevision: 4, expiresAtMs: now + 15_000, peerSignalProof };
  return { input, admission, response, localProof, root, local, peer, secondPeerId: secondPeer.deviceId, secondPeerProof: proof(secondPeer, 7),
    advance(ms) { now += ms; } };
}

async function prepareUnpinPair({ input, admission, response, local, peer }) {
  const { profileId, deviceId: localDeviceId, route, clock, signal, requireCurrent, storage, identity, devices, rosters } = input;
  const scope = { profileId, localDeviceId, storage, signal, requireCurrent };
  const peerDeviceId = peer.deviceId;
  const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ scope, peerDeviceId, expected: { revision: 0, route: null }, route,
    expectedAdmissionRevision: 1, rosters, roster, clock }), { status: 'selected' });

  const id = digit => digit.repeat(64);
  const deviceIds = [localDeviceId, peerDeviceId].sort();
  const { rosterHead, expiresAtMs } = response;
  const { relayId, generationId } = route;
  const terms = { relayId, generationId, profileId, deviceIds, category: 'shared-unpin', rosterHead, grantId: admission.grantId,
    nonce: id('a'), permissionRevisions: [4, 9], expiresAtMs, confirmUntilMs: clock() + 5000 };
  const reviewedDigest = permanentOwnDevicePairDigest(terms);
  const confirmations = deviceIds.map(deviceId => {
    const key = deviceId === localDeviceId ? local.privateKey : peer.privateKey;
    const confirmation = preparePermanentOwnDeviceConfirmation(terms, { expected: { ...terms, deviceId,
      peerDeviceId: deviceIds.find(candidate => candidate !== deviceId) }, reviewedDigest, nowMs: clock() });
    return { deviceId, digest: reviewedDigest, signature: sign(null, confirmation.frame, key).toString('base64url') };
  });
  const access = { serverId: '4'.repeat(32), cutoverDigest: id('5'), relayId, generationId, originalProfileId: id('6'),
    effectiveProfileId: id('6'), deviceId: id('7'), scopes: 7, head: { revision: 7, operation: id('8'), digest: id('9') }, observedAtMs: clock() };
  const review = { kind: 'issue', openedAtMs: clock(), validUntilMs: clock() + 1000, terms, reviewedDigest, confirmations };
  const prepared = preparePermanentOwnDevicePairOperatorAction(access, review, id('b'), clock());
  assert.ok(prepared);
  const issued = { head: { revision: 8, operation: id('b'), digest: id('c') }, approvalDigest: reviewedDigest,
    revisions: [5, 10], expiresAtMs, revoked: false };
  const pinned = { base: route.origin, fingerprint: route.tlsFingerprint };
  const authorized = readPermanentOwnDevicePairOperatorReceipt(issued, prepared, pinned);
  assert.ok(authorized);
  const write = receipt => applyReviewedOwnSharedUnpinApproval({ scope, peerDeviceId, reviewedDigest, receipt, identity, devices, rosters, clock });
  const read = () => storage.transaction(tx => readOwnSharedUnpinSourceApproval(tx,
    { profileId, senderDeviceId: localDeviceId, rosterHead, nowMs: clock() }));
  return { authorized, issued, prepared, pinned, reviewedDigest, write, read, scope, access, deviceIds, sendOrReceive: deviceIds[0] === localDeviceId };
}

test('only an exact reviewed pinned permanent pair can activate the protected shared-unpin source', async t => {
  const f = await fixture(t);
  const { input: { profileId, deviceId: localDeviceId, route: { relayId, generationId }, clock }, response: { rosterHead, expiresAtMs }, peer } = f;
  const { authorized, issued, prepared, pinned, reviewedDigest, write, read, access, deviceIds, sendOrReceive } = await prepareUnpinPair(f);
  const id = digit => digit.repeat(64);
  assert.equal(await read(), null);
  assert.equal(await write(issued), false, 'a successful-looking response without protected pin provenance is insufficient');
  assert.equal(await write(readPermanentOwnDevicePairOperatorReceipt(issued, prepared, { ...pinned, fingerprint: id('d') })), false);
  assert.equal(await write(authorized), true);
  assert.equal(await write(authorized), true, 'the same protected receipt is idempotent');
  const [sendRevision, receiveRevision] = sendOrReceive ? issued.revisions : [...issued.revisions].reverse();
  assert.deepEqual(await read(), { category: 'shared-unpin', profileId, senderDeviceId: localDeviceId, recipientDeviceId: peer.deviceId,
    relayId, generationId, rosterHead, approvalRevision: 8, sendRevision, receiveRevision, expiresAtMs });

  const revoke = preparePermanentOwnDevicePairOperatorAction({ ...access, head: issued.head },
    { kind: 'revoke', openedAtMs: clock(), validUntilMs: clock() + 1000, profileId, deviceIds,
      permissionRevisions: issued.revisions, approvalDigest: reviewedDigest, expiresAtMs }, id('e'), clock());
  const retired = readPermanentOwnDevicePairOperatorReceipt({ ...issued, head: { revision: 9, operation: id('e'), digest: id('f') },
    revisions: [6, 11], revoked: true }, revoke, pinned);
  assert.ok(retired);
  assert.equal(await write(retired), true);
  assert.equal(await write(retired), true);
  assert.equal(await write(authorized), false, 'a previously valid issue cannot resurrect an explicitly retired scope');
  assert.equal(await read(), null);
});

test('pinned operator content receipt creates separate protected exact transport and tombstone', async t => {
  const { input, response, local, peer, admission, secondPeerId, secondPeerProof } = await fixture(t);
  const { profileId, route, clock, storage } = input;
  const scope = { storage, profileId, localDeviceId: local.deviceId, signal: input.signal,
    requireCurrent: input.requireCurrent };
  const roster = await readOwnDeviceRelayRoster({ identity: input.identity, devices: input.devices,
    rosters: input.rosters, scope, clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: peer.deviceId, route, expected: { revision: 0, route: null },
    expectedAdmissionRevision: 1 }), { status: 'selected' });
  const deviceIds = [local.deviceId, peer.deviceId].sort();
  const grantIds = deviceIds.map(deviceId => deviceId === local.deviceId ? admission.grantId : 'b'.repeat(64));
  const terms = { relayId: route.relayId, generationId: route.generationId,
    profileId, deviceIds, category: 'content-transfer-v2', rosterHead: response.rosterHead,
    grantIds, nonce: 'a'.repeat(64),
    permissionRevisions: [2 ** 50, 2 ** 50], expiresAtMs: response.expiresAtMs,
    confirmUntilMs: clock() + 5000 };
  const reviewedDigest = permanentOwnDevicePairDigest(terms);
  const confirmations = deviceIds.map(deviceId => {
    const confirmation = preparePermanentOwnDeviceConfirmation(terms, { expected: { ...terms,
      grantId: grantIds[deviceIds.indexOf(deviceId)],
      deviceId, peerDeviceId: deviceIds.find(candidate => candidate !== deviceId) },
    reviewedDigest, nowMs: clock() });
    return { deviceId, digest: reviewedDigest, signature: sign(null, confirmation.frame,
      deviceId === local.deviceId ? local.privateKey : peer.privateKey).toString('base64url') };
  });
  const access = { serverId: '4'.repeat(32), cutoverDigest: '5'.repeat(64),
    relayId: route.relayId, generationId: route.generationId,
    originalProfileId: '6'.repeat(64), effectiveProfileId: '6'.repeat(64),
    deviceId: '7'.repeat(64), scopes: 7,
    head: { revision: 7, operation: '8'.repeat(64), digest: '9'.repeat(64) }, observedAtMs: clock() };
  const review = { kind: 'issue', openedAtMs: clock(), validUntilMs: clock() + 1000,
    terms, reviewedDigest, confirmations };
  const prepared = preparePermanentOwnDevicePairOperatorAction(access, review, 'b'.repeat(64), clock());
  assert.equal(prepared.path, 'own-device-content-pairs/issue');
  const issued = { head: { revision: 8, operation: 'b'.repeat(64), digest: 'c'.repeat(64) },
    approvalDigest: reviewedDigest, revisions: [2 ** 50 + 1, 2 ** 50 + 1],
    expiresAtMs: terms.expiresAtMs, revoked: false };
  const receipt = readPermanentOwnDevicePairOperatorReceipt(issued, prepared,
    { base: route.origin, fingerprint: route.tlsFingerprint });
  const apply = candidate => contentTransport.applyReviewedPersistentOwnDeviceContentTransport({ scope,
    peerDeviceId: peer.deviceId, reviewedDigest, receipt: candidate, identity: input.identity,
    devices: input.devices, rosters: input.rosters, clock });
  assert.equal(await apply(issued), false, 'unverified wire response has no pinned provenance');
  assert.equal(await apply(receipt), true);
  assert.equal(await apply(receipt), true);
  const read = () => storage.transaction(tx =>
    contentTransport.readCurrentPersistentOwnDeviceContentTransportFromTransaction(tx,
      { profileId, deviceId: local.deviceId, peerDeviceId: peer.deviceId, route,
        rosterHead: response.rosterHead, nowMs: clock() }));
  assert.deepEqual((await read()).permissionRevisions, issued.revisions);
  assert.equal((await read()).approvalDigest, reviewedDigest);
  const revoke = preparePermanentOwnDevicePairOperatorAction({ ...access, head: issued.head },
    { kind: 'revoke', openedAtMs: clock(), validUntilMs: clock() + 1000,
      profileId, deviceIds, permissionRevisions: issued.revisions,
      approvalDigest: reviewedDigest, expiresAtMs: terms.expiresAtMs, purpose: 'content-transfer-v2' },
  'd'.repeat(64), clock());
  const retired = readPermanentOwnDevicePairOperatorReceipt({ ...issued,
    head: { revision: 9, operation: 'd'.repeat(64), digest: 'e'.repeat(64) },
    revisions: [2 ** 50 + 2, 2 ** 50 + 2], revoked: true }, revoke,
  { base: route.origin, fingerprint: route.tlsFingerprint });
  assert.equal(await apply(retired), true);
  assert.equal(await read(), null);
  assert.equal(await apply(receipt), false, 'old issue cannot revive revoked content transport');
  // A protected V1 row from an older client must remain revocable after V2
  // issuance becomes the only supported way to open new content transport.
  const legacyTerms = { relayId: route.relayId, generationId: route.generationId,
    profileId, deviceIds, category: 'content-transfer', rosterHead: response.rosterHead,
    grantId: admission.grantId, nonce: '2'.repeat(64),
    permissionRevisions: [2 ** 50, 2 ** 50], expiresAtMs: response.expiresAtMs,
    confirmUntilMs: clock() + 5000 };
  const legacyDigest = permanentOwnDevicePairDigest(legacyTerms);
  const legacyKey = createHash('sha256').update(JSON.stringify(['pawtalk-own-content-transport-scope-v1',
    profileId, local.deviceId, peer.deviceId, route.relayId, route.generationId, route.origin,
    route.tlsFingerprint])).digest('hex');
  const legacyRoute = { relayId: route.relayId, generationId: route.generationId,
    origin: route.origin, tlsFingerprint: route.tlsFingerprint };
  await storage.transaction(tx => tx.putState('odm3-transport-approval-v1', legacyKey,
    Buffer.from(JSON.stringify({ version: 1, profileId, deviceId: local.deviceId, peerDeviceId: peer.deviceId,
      route: legacyRoute, rosterHead: response.rosterHead, approvalDigest: legacyDigest,
      approvalRevision: 2 ** 50 + 1, approvalOperation: '3'.repeat(64),
      permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1], expiresAtMs: response.expiresAtMs,
      grantId: admission.grantId, admissionRevision: 1, choiceRevision: 1, revoked: false }))));
  const legacyRevoke = preparePermanentOwnDevicePairOperatorAction({ ...access, head: issued.head },
    { kind: 'revoke', purpose: 'content-transfer', openedAtMs: clock(), validUntilMs: clock() + 1000,
      profileId, deviceIds, permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1],
      approvalDigest: legacyDigest, expiresAtMs: legacyTerms.expiresAtMs }, '4'.repeat(64), clock());
  const legacyRetired = readPermanentOwnDevicePairOperatorReceipt({ head: {
    revision: 9, operation: '4'.repeat(64), digest: '5'.repeat(64) },
    approvalDigest: legacyDigest, revisions: [2 ** 50 + 2, 2 ** 50 + 2],
    expiresAtMs: legacyTerms.expiresAtMs, revoked: true }, legacyRevoke,
  { base: route.origin, fingerprint: route.tlsFingerprint });
  assert.equal(await contentTransport.applyReviewedPersistentOwnDeviceContentTransport({ scope,
    peerDeviceId: peer.deviceId, reviewedDigest: legacyDigest, receipt: legacyRetired,
    identity: input.identity, devices: input.devices, rosters: input.rosters, clock }), true);
  assert.equal(await read(), null, 'the V1 row remains closed after its signed revoke');
  const routeB = { ...route, relayId: 'a'.repeat(64), generationId: 'b'.repeat(64) };
  const grantB = { ...admission, relayId: routeB.relayId, generationId: routeB.generationId };
  assert.equal((await input.admissions.save({ result: grantB, expectedRevision: 0,
    requireCurrent: input.requireCurrent })).status, 'saved');
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: secondPeerId, route: routeB, expected: { revision: 0, route: null },
    expectedAdmissionRevision: 1 }), { status: 'selected' });
  const freshB = { ...response, peerSignalProof: secondPeerProof, routeRevision: 2 ** 50 + 1,
    approvalDigest: 'f'.repeat(64), approvalRevision: 2 ** 50 + 1,
    approvalOperation: '1'.repeat(64), permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1] };
  assert.ok(await readAdmittedOwnDeviceSyncPermission({ ...input, route: routeB, recipientDeviceId: secondPeerId,
    content: true, query: () => freshB }), 'a fresh explicit pair B is not blocked by pair A tombstone');
  const b = await storage.transaction(tx =>
    contentTransport.readCurrentPersistentOwnDeviceContentTransportFromTransaction(tx,
      { profileId, deviceId: local.deviceId, peerDeviceId: secondPeerId, route: routeB,
        rosterHead: response.rosterHead, nowMs: clock() }));
  assert.equal(b.approvalDigest, freshB.approvalDigest);
  assert.equal(await read(), null, 'retired pair A remains denied after pair B opens');
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, content: true,
    query: () => ({ ...response, routeRevision: 2 ** 50 + 1,
      approvalDigest: reviewedDigest, approvalRevision: 2 ** 50 + 1,
      approvalOperation: 'b'.repeat(64), permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1] }) }), null,
  'an old response cannot erase pair A tombstone');
});

test('category vote IPC derives episode and transport from protected state before signing', async t => {
  const { input, response, local, peer, root } = await fixture(t);
  const { profileId, storage, route, clock } = input;
  const transaction = storage.transaction.bind(storage);
  storage.transaction = (work, fence) => transaction(tx => work({ ...tx,
    async insertState(space, key, value) {
      if (await tx.getState(space, key) !== null) return false;
      await tx.putState(space, key, value);
      return true;
    },
    async readInboxActivityHead() { return null; },
  }), fence);
  const scope = { storage, profileId, localDeviceId: local.deviceId, signal: input.signal,
    requireCurrent: input.requireCurrent };
  const roster = await readOwnDeviceRelayRoster({ identity: input.identity, devices: input.devices,
    rosters: input.rosters, scope, clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: peer.deviceId, route, expected: { revision: 0, route: null },
    expectedAdmissionRevision: 1 }), { status: 'selected' });
  const lookup = { ...response, routeRevision: 2 ** 50 + 1,
    approvalDigest: 'a'.repeat(64), approvalRevision: 2 ** 50 + 1,
    approvalOperation: 'b'.repeat(64), permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1] };
  assert.ok(await readAdmittedOwnDeviceSyncPermission({ ...input, content: true, query: () => lookup }));
  const person = keyPair();
  const peerId = friendsProfileIdForRoot(person.deviceKey);
  const prepared = preparePrivateFriendRequest({ requestId: 'c'.repeat(64), senderProfileId: peerId,
    senderRoot: person.deviceKey, recipientProfileId: profileId, issuedAtMs: clock() - 3000,
    expiresAtMs: response.expiresAtMs });
  const verified = await verifyPrivateFriendRequest({ proof: { ...prepared.proof,
    signature: sign(null, prepared.frame, person.privateKey).toString('base64url') },
  expectedSenderProfileId: peerId, expectedRecipientProfileId: profileId,
  pinnedSenderRoot: person.deviceKey, nowMs: clock() });
  assert.equal(verified.status, 'verified');
  const friendSinceMs = clock() - 2000;
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: friendSinceMs, friendSinceMs,
    requests: [{ ...verified.request, expiresAtMs: response.expiresAtMs, status: 'accepted' }] };
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  assert.equal(await storage.transaction(tx => pairs.compareAndSetPairFromTransaction(tx,
    profileId, peerId, null, { peerRoot: person.deviceKey, peerTrust: 'tofu', pair })), true);
  const handlers = new Map();
  const signDevice = { ...input.devices, signPersistentOwnDeviceContentVote: async ({ terms, localDeviceId,
    reviewedDigest, withCurrent }) => withCurrent(current => current() ? {
    deviceId: localDeviceId, signature: sign(null,
      contentConsent.persistentOwnDeviceContentVoteFrame(reviewedDigest, localDeviceId),
      local.privateKey).toString('base64url') } : null) };
  let confirmations = 0;
  registerPersistentOwnDeviceContentVoteIPC({ ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized() {}, captureDocument: () => () => true, captureForeground: () => () => true,
    withSelectionAccess: work => work(scope), identity: input.identity, devices: signDevice,
    rosters: input.rosters, enabled: true, clock,
    confirmVote() { confirmations++; return true; } });
  const vote = handlers.get('friends-persistent-own-device-content-vote');
  const created = await vote({}, profileId, peer.deviceId, response.rosterHead, peerId, 'thumbnail');
  assert.equal(created.status, 'signed');
  assert.equal(JSON.parse(created.code).episodeId, acceptedFriendsEpisode(pair, profileId, peerId));
  assert.equal(JSON.parse(created.code).transportDigest, lookup.approvalDigest);
  assert.equal(confirmations, 1);
  assert.deepEqual(await vote({}, profileId, peer.deviceId, response.rosterHead,
    'f'.repeat(64), 'thumbnail', created.code), { status: 'unavailable' });
  assert.equal(confirmations, 1);
  assert.deepEqual(await storage.transaction(tx => contentVotes.listPersistentOwnDeviceContentVotesFromTransaction(tx,
    { profileId, localDeviceId: local.deviceId,
      deviceKeys: [local, peer].map(device => ({ deviceId: device.deviceId, deviceKey: device.deviceKey }))
        .sort((a, b) => a.deviceId.localeCompare(b.deviceId)), nowMs: clock(), requireCurrent: () => true })),
  [JSON.parse(created.code)]);
});

test('the application receipt binds an applied unpin to the protected signed friendship and the original ciphertext', async t => {
  const state = new Map();
  let hasMessageReference = true;
  const createStorage = () => ({ async transaction(work, beforeCommit) {
    const staged = new Map(state);
    const result = await work({ getState: (namespace, key) => staged.has(`${namespace}/${key}`) ? Buffer.from(staged.get(`${namespace}/${key}`)) : null,
      putState: (namespace, key, value) => staged.set(`${namespace}/${key}`, Buffer.from(value)),
      insertState(namespace, key, value) {
        const index = `${namespace}/${key}`;
        if (staged.has(index)) return false;
        staged.set(index, Buffer.from(value));
        return true;
      },
      removeState: (namespace, key) => staged.delete(`${namespace}/${key}`), readInboxActivityHead: () => 0,
      readSharedPinTextReference: () => hasMessageReference ? 'ready' : 'missing' });
    beforeCommit?.();
    state.clear();
    for (const [key, value] of staged) state.set(key, value);
    return result;
  } });
  const f = await fixture(t, createStorage);
  const { input: { profileId, deviceId, storage, clock, route }, response: { rosterHead, expiresAtMs }, root, peer } = f;
  const { authorized, write, read } = await prepareUnpinPair(f);
  assert.equal(await write(authorized), true);
  const approval = await read();
  const grant = await storage.transaction(tx => readCurrentOwnSharedUnpinGrantFromTransaction(tx, { profileId, deviceId, rosterHead, nowMs: clock() }));
  const person = keyPair();
  const peerId = friendsProfileIdForRoot(person.deviceKey);
  const id = digit => digit.repeat(64);
  const signed = (prepared, key) => ({ ...prepared.proof, signature: sign(null, prepared.frame, key).toString('base64url') });
  const request = signed(preparePrivateFriendRequest({ requestId: id('a'), senderProfileId: peerId, senderRoot: person.deviceKey,
    recipientProfileId: profileId, issuedAtMs: clock() - 3000, expiresAtMs }), person.privateKey);
  const verified = await verifyPrivateFriendRequest({ proof: request, expectedSenderProfileId: peerId, expectedRecipientProfileId: profileId,
    pinnedSenderRoot: person.deviceKey, nowMs: clock() });
  assert.equal(verified.status, 'verified');
  const row = { ...verified.request, expiresAtMs, status: 'accepted' };
  const friendSinceMs = clock() - 2000;
  const accept = signed(preparePrivateFriendResolution({ request: row, kind: 'accept', actorProfileId: profileId,
    actorRoot: root.deviceKey, issuedAtMs: friendSinceMs }), root.privateKey);
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs: friendSinceMs, friendSinceMs, requests: [row] };
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const room = { profileId, deviceId, peerId, friendSinceMs };
  const reference = { authorProfileId: peerId, messageId: id('b') };
  const pin = newSharedPinChange({ ...reference, actorProfileId: peerId, actorDeviceId: person.deviceId, pinned: true }, [profileId, peerId]);
  const evidence = { localProfileId: profileId, peerProfileId: peerId, pair, nowMs: clock() };
  await storage.transaction(async tx => {
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerId, null, { peerRoot: person.deviceKey, peerTrust: 'tofu', pair }), true);
    assert.deepEqual(await settleSharedPin(tx, room, reference, { incoming: pin, referenceAvailable: true, authorization: id('c'),
      actorDeviceId: person.deviceId, nowMs: clock(), expiresAtMs }), { changed: true });
  });
  const job = await storage.transaction(async tx => {
    const event = await stageOwnSharedPin(tx, room, reference, false);
    return enqueueOwnSharedUnpinJobFromTransaction(tx, { approval, profileId, senderDeviceId: deviceId, rosterHead,
      peerId, pair, event, nowMs: clock(), deadline: expiresAtMs });
  });
  const context = (role, peerDeviceId = peer.deviceId) => ({ profileId, senderDeviceId: role === 'sender' ? deviceId : peerDeviceId,
    recipientDeviceId: role === 'sender' ? peerDeviceId : deviceId, rosterHead, route,
    routeRevision: role === 'sender' ? grant.sendRevision : grant.receiveRevision, expiresAtMs });
  let reconciledEpisode;
  const engine = (role, candidate = {}) => createOwnSharedUnpinTransfer({ storage, context: context(role), role, deviceId, clock,
    options: { grant, requireCurrent: () => true, authorizeEpisode: (_tx, proof) => () => proof.episodeId === reconciledEpisode, ...candidate } });
  const outbound = engine('sender', { job });
  assert.equal(await storage.transaction(tx => outbound.capture(tx)), null, 'the accepted row by itself is insufficient without original signed proofs');
  await storage.transaction(async tx => {
    assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { ...evidence, proof: request }), true);
    assert.equal(await saveFriendsRelationshipAcceptanceFromTransaction(tx, { ...evidence, proof: accept }), true);
  });
  assert.equal(await storage.transaction(tx => outbound.capture(tx)), null, 'locally signed friendship does not prove that the offline device caught up with closure');
  reconciledEpisode = job.episodeId;
  await storage.transaction(async tx => {
    assert.ok(await outbound.capture(tx));
    reconciledEpisode = undefined;
    assert.equal(outbound.check(tx), false, 'a retired reconciliation witness cannot reach commit or send');
  });
  reconciledEpisode = job.episodeId;
  const changeEnvelope = id('d'), ciphertextDigest = id('e'), binding = id('f');
  const exact = { operationId: job.operationId, envelopeId: changeEnvelope, ciphertextDigest, eventId: job.eventId, expiresAtMs };
  assert.equal((await storage.transaction(tx => outbound.capture(tx))).event.eventId, job.eventId);
  await storage.transaction(tx => outbound.staged(tx, exact));
  const jobs = () => storage.transaction(tx => listOwnSharedUnpinJobsFromTransaction(tx, { approval, nowMs: clock() }));
  assert.equal((await jobs()).length, 1, 'staging the ciphertext does not imply remote application');
  const receiver = engine('recipient');
  const incoming = frame => storage.transaction(tx => receiver.apply(tx, Buffer.from(JSON.stringify(frame)), binding, id('1'), expiresAtMs, id('2')));
  const receipt = { version: 1, kind: 'own-shared-unpin-applied', binding, envelopeId: id('1'), expiresAtMs, payload: exact };
  await assert.rejects(() => incoming({ ...receipt, payload: { ...exact, ciphertextDigest: id('3') } }), { code: 'DM_OWN_UNPIN_TRANSFER_INVALID' });
  assert.equal((await jobs()).length, 1);
  assert.equal(await incoming(receipt), 'applied');
  assert.deepEqual(await jobs(), []);

  const otherReference = { ...reference, messageId: id('4') };
  const previous = newSharedPinChange({ ...otherReference, actorProfileId: peerId, actorDeviceId: person.deviceId, pinned: true }, [profileId, peerId]);
  await storage.transaction(tx => settleSharedPin(tx, room, otherReference, { incoming: previous, referenceAvailable: true,
    authorization: id('5'), actorDeviceId: person.deviceId, nowMs: clock(), expiresAtMs }));
  const event = newSharedPinChange({ ...otherReference, actorProfileId: profileId, actorDeviceId: peer.deviceId, pinned: false }, [profileId, peerId], previous);
  const change = { ...receipt, kind: 'own-shared-unpin', payload: { operationId: '6'.repeat(32), peerId, episodeId: job.episodeId, event } };
  await assert.rejects(() => incoming({ ...change, payload: { ...change.payload, episodeId: id('7') } }), { code: 'DM_OWN_UNPIN_TRANSFER_INVALID' });
  reconciledEpisode = undefined;
  await assert.rejects(() => incoming(change), { code: 'DM_OWN_UNPIN_TRANSFER_INVALID' });
  reconciledEpisode = job.episodeId;
  hasMessageReference = false;
  await assert.rejects(() => incoming(change), { code: 'DM_OWN_UNPIN_TRANSFER_INVALID' });
  hasMessageReference = true;
  assert.equal((await storage.transaction(tx => readSharedPinWinner(tx, room, otherReference))).pinned, true);
  assert.deepEqual(await storage.transaction(tx => listOwnSharedUnpinReceiptsFromTransaction(tx, grant, clock())), []);
  assert.equal(await incoming(change), 'applied');
  assert.equal(await incoming(change), 'duplicate');
  assert.deepEqual(await storage.transaction(tx => readSharedPinWinner(tx, room, otherReference)), event);
  const [response] = await storage.transaction(tx => listOwnSharedUnpinReceiptsFromTransaction(tx, grant, clock()));
  assert.deepEqual(response.receipt, { operationId: change.payload.operationId, envelopeId: id('1'), ciphertextDigest: id('2'), eventId: event.eventId, expiresAtMs });
  assert.deepEqual(await storage.transaction(tx => engine('sender', { receipt: response }).capture(tx)), response.receipt);
});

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

test('content transport has a separate protected ratchet and cannot authorize data before category consent', async t => {
  const { input, response } = await fixture(t);
  const selection = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId,
    signal: input.signal, requireCurrent: input.requireCurrent };
  const roster = await readOwnDeviceRelayRoster({ identity: input.identity, devices: input.devices,
    rosters: input.rosters, scope: selection, clock: input.clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope: selection, roster,
    peerDeviceId: input.recipientDeviceId, route: input.route,
    expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  const request = { profileId: input.profileId, role: input.role,
    requireCurrent: input.requireCurrent, signal: input.signal };
  const contentResponse = { ...response, routeRevision: 2 ** 50 + 1,
    approvalDigest: 'a'.repeat(64), approvalRevision: 2 ** 50 + 1,
    approvalOperation: 'b'.repeat(64), permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1] };
  const contentPermission = await readAdmittedOwnDeviceSyncPermission({ ...input, content: true,
    query: () => contentResponse });
  assert.ok(contentPermission);
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, content: true,
    query: () => ({ ...contentResponse, approvalOperation: 'wrong' }) }), null);
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, content: true,
    query: () => ({ ...contentResponse, permissionRevisions: [2 ** 50 + 2, 2 ** 50 + 1] }) }), null);
  assert.deepEqual((await input.storage.transaction(tx =>
    contentTransport.readCurrentPersistentOwnDeviceContentTransportFromTransaction(tx,
      { profileId: input.profileId, deviceId: input.deviceId,
        peerDeviceId: input.recipientDeviceId, route: input.route,
        rosterHead: response.rosterHead, nowMs: input.clock() }))).permissionRevisions,
  contentResponse.permissionRevisions);
  const content = await createFriendsOwnDeviceSyncAuthority({ ...input, content: true,
    readPermission: () => contentPermission }).acquire(request);
  assert.ok(content);
  assert.equal(isPersistentOwnDeviceContentContext(content.context), true);
  assert.equal(readOwnDeviceSyncAuthority(content).contentTransport, true);
  const legacyPermission = await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => response });
  assert.equal(await createFriendsOwnDeviceSyncAuthority({ ...input, content: true,
    readPermission: () => legacyPermission }).acquire(request), null);
  const legacy = await createFriendsOwnDeviceSyncAuthority({ ...input,
    readPermission: () => legacyPermission }).acquire(request);
  assert.ok(legacy);
  assert.equal(isPersistentOwnDeviceContentContext(legacy.context), false);
  assert.equal(sameOwnDeviceSyncContext(content.context, legacy.context), false);
  const writes = [];
  const tx = { putState: (...args) => { writes.push(args); } };
  ownDeviceSignalState(tx, legacy.context).putState('session', 'exact-pair', Buffer.from('old'));
  ownDeviceSignalState(tx, content.context).putState('session', 'exact-pair', Buffer.from('new'));
  assert.equal(writes[0][0], 'session');
  assert.equal(writes[1][0], 'own-device-content-signal-session');
  assert.notEqual(writes[0][1], writes[1][1]);
  assert.equal(await permitsEstablishedOwnDeviceSync({ getState: () => null }, legacy.context,
    readOwnDeviceSyncAuthority(legacy).publicKey), true);
  assert.equal(await permitsEstablishedOwnDeviceSync({ getState: () => null }, content.context,
    readOwnDeviceSyncAuthority(content).publicKey), false);
  assert.throws(() => createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } },
    storage: { transaction() {}, delivery() {} }, capability: content,
    history: { peerId: '4'.repeat(64), transferId: '5'.repeat(32), requireCurrent: () => true } }),
  /Invalid protected own-device sync record/);
  const packet = encodeOwnDeviceContentPacket('6'.repeat(64), '7'.repeat(64),
    input.clock() + 1000, 'consent-vote', { approvalDigest: '8'.repeat(64),
      deviceId: input.deviceId, signature: Buffer.alloc(64, 4).toString('base64url') });
  assert.deepEqual(decodeOwnDeviceContentPacket(Buffer.from(JSON.stringify(packet)), packet.binding,
    packet.envelopeId, packet.expiresAtMs), packet);
  assert.throws(() => decodeOwnDeviceContentPacket(Buffer.from(JSON.stringify({ ...packet,
    kind: 'transfer-page' })), packet.binding, packet.envelopeId, packet.expiresAtMs));
  const contentOutbox = createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } },
    storage: { transaction() {}, delivery() {} }, capability: content,
    contentOutbox: { kind: 'consent-vote', keyId: '8'.repeat(64), requireCurrent: () => true,
      capture: () => packet.payload, authorizeData: () => false, check: () => true } });
  assert.deepEqual(Object.keys(contentOutbox), ['stageContentPacket', 'sendPending',
    'readContentProgress', 'retireAcceptedContentInTransaction',
    'discardExpiredContentInTransaction']);
  assert.throws(() => createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } },
    storage: { transaction() {}, delivery() {} }, capability: legacy,
    contentInbox: { requireCurrent: () => true, apply: () => 'applied' } }));
  await assert.rejects(() => openOwnDeviceRelayMailbox({ capability: content, content: false,
    signal: input.signal }), { code: 'DM_RELAY_MAILBOX_DENIED' });
});

test('one protected content decrypt routes two consent digests and interleaved data without outer hints', async t => {
  const { input, response, local, peer } = await fixture(t);
  const selection = { storage: input.storage, profileId: input.profileId, localDeviceId: local.deviceId,
    signal: input.signal, requireCurrent: input.requireCurrent };
  const roster = await readOwnDeviceRelayRoster({ identity: input.identity, devices: input.devices,
    rosters: input.rosters, scope: selection, clock: input.clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope: selection, roster,
    peerDeviceId: peer.deviceId, route: input.route,
    expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  const currentResponse = { ...response, routeRevision: 2 ** 50 + 1,
    approvalDigest: 'a'.repeat(64), approvalRevision: 2 ** 50 + 1,
    approvalOperation: 'b'.repeat(64), permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 1] };
  const recipientInput = { ...input, role: 'recipient', senderDeviceId: peer.deviceId,
    recipientDeviceId: local.deviceId };
  const permission = await readAdmittedOwnDeviceSyncPermission({ ...recipientInput, content: true,
    query: () => currentResponse });
  const capability = await createFriendsOwnDeviceSyncAuthority({ ...recipientInput, content: true,
    readPermission: () => permission }).acquire({ profileId: input.profileId, role: 'recipient',
    requireCurrent: () => true, signal: input.signal });
  assert.ok(capability);
  const context = capability.context;
  const hash = value => createHash('sha256').update(value).digest('hex');
  const boot = value => hash(JSON.stringify(['pawtalk-own-device-content-bootstrap-v1', value.profileId,
    value.senderDeviceId, value.recipientDeviceId, value.rosterHead, value.route.relayId,
    value.route.generationId, value.route.origin, value.route.tlsFingerprint,
    value.routeRevision, value.expiresAtMs]));
  const senderPermission = await readAdmittedOwnDeviceSyncPermission({ ...input, content: true,
    query: () => currentResponse });
  const senderCapability = await createFriendsOwnDeviceSyncAuthority({ ...input, content: true,
    readPermission: () => senderPermission }).acquire({ profileId: input.profileId, role: 'sender',
    requireCurrent: () => true, signal: input.signal });
  assert.ok(senderCapability);
  const peerSignalKey = hash(Buffer.concat([Buffer.of(5), Buffer.alloc(32, 6)]));
  const packet = Buffer.of(2, 1);
  const bootstrap = { version: 1, forward: boot(context), reverse: boot(senderCapability.context), peerSignalKey,
    initiator: false, expiresAtMs: context.expiresAtMs, permissionExpiresAtMs: context.expiresAtMs,
    attemptId: null, first: { envelopeId: '1'.repeat(64), digest: hash(packet) },
    reply: { envelopeId: '2'.repeat(64), digest: hash(packet), ciphertext: packet.toString('base64'), accepted: true },
    ready: true };
  const states = new Map();
  let contentDecryptions = 0;
  const storage = { async transaction(work, fence) {
    const staged = new Map(states);
    const tx = { getState: async (space, key) => space === 'own-device-signal-bootstrap'
      ? Buffer.from(JSON.stringify(bootstrap)) : staged.has(`${space}/${key}`) ? Buffer.from(staged.get(`${space}/${key}`)) : null,
    putState: async (space, key, value) => staged.set(`${space}/${key}`, Buffer.from(value)),
    insertState: async (space, key, value) => {
      if (staged.has(`${space}/${key}`)) return false;
      staged.set(`${space}/${key}`, Buffer.from(value));
      return true;
    },
    readInboxActivityHead: async () => null,
    encryptMessage: async (_address, bytes) => Buffer.concat([Buffer.of(2), bytes]),
    decryptMessage: async (_address, bytes) => { contentDecryptions++; return Buffer.from(bytes.subarray(1)); } };
    const value = await work(tx);
    fence?.();
    states.clear();
    for (const [key, bytes] of staged) states.set(key, bytes);
    return value;
  }, delivery() { return this; } };
  const contextDigest = hash(signatureFrame('pawtalk-friends-own-device-nickname-v1',
    context.profileId, context.senderDeviceId, context.recipientDeviceId, context.rosterHead,
    context.route.origin, context.route.relayId, context.route.generationId,
    context.route.tlsFingerprint, String(context.routeRevision), String(context.expiresAtMs)));
  const binding = hash(signatureFrame('pawtalk-own-content-inbox-v1', contextDigest));
  const expiresAtMs = input.clock() + 5000;
  const transportOnlySender = createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } },
    storage, capability: senderCapability, clock: input.clock, contentOutbox: {
      kind: 'transfer-page', keyId: 'c'.repeat(64), requireCurrent: () => true,
      capture: () => ({ page: 1 }), authorizeData: () => false, check: () => true } });
  assert.deepEqual(await transportOnlySender.stageContentPacket({ operationId: 'd'.repeat(32),
    expectedRevision: 0, expiresAtMs }), { status: 'unavailable' });
  const payloads = [
    ['consent-vote', { approvalDigest: 'a'.repeat(64), deviceId: peer.deviceId,
      signature: Buffer.alloc(64, 1).toString('base64url') }],
    ['unsupported', { approvalDigest: 'a'.repeat(64) }],
    ['transfer-page', { approvalDigest: 'a'.repeat(64), page: 1 }],
    ['consent-vote', { approvalDigest: 'b'.repeat(64), deviceId: peer.deviceId,
      signature: Buffer.alloc(64, 2).toString('base64url') }],
  ];
  const applied = [];
  const engine = createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } },
    storage, capability, clock: input.clock, contentInbox: { requireCurrent: () => true,
      authorizeData: () => true,
      async apply(tx, body) {
        if (body.kind === 'unsupported') return null;
        applied.push([body.kind, body.payload.approvalDigest]);
        await tx.putState('qualified-content-operations', body.envelopeId, Buffer.from(body.digest));
        return 'applied';
      } } });
  for (const [index, [kind, payload]] of payloads.entries()) {
    const envelopeId = String(index + 3).repeat(64);
    const body = encodeOwnDeviceContentPacket(binding, envelopeId, expiresAtMs,
      kind === 'unsupported' ? 'transfer-page' : kind, payload);
    if (kind === 'unsupported') body.kind = kind;
    const ciphertext = Buffer.concat([Buffer.of(2), Buffer.from(JSON.stringify(body))]);
    const reference = { address: { senderProfileId: context.profileId, senderDeviceId: peer.deviceId,
      recipientProfileId: context.profileId, recipientDeviceId: local.deviceId, envelopeId },
    expiresAtMs, routeRevision: context.routeRevision };
    const transport = { context, role: 'recipient', deviceId: local.deviceId, requireCurrent: () => true,
      async fetch(_ref, { withSend }) { await withSend(() => {}); return { expiresAtMs, ciphertext }; },
      async acknowledge(_ref, { withSend }) { await withSend(() => {}); return { status: 'acknowledged' }; } };
    if (kind === 'transfer-page') {
      const denied = createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } },
        storage, capability, clock: input.clock, contentInbox: { requireCurrent: () => true,
          authorizeData: () => false, apply: () => assert.fail('transport-only pair applied data') } });
      assert.deepEqual(await denied.receive({ reference, transport, signal: input.signal }), { status: 'retry' });
    }
    const outcome = await engine.receive({ reference, transport, signal: input.signal });
    assert.deepEqual(outcome, kind === 'unsupported' ? { status: 'retry' } :
      { status: 'applied', acknowledged: true });
  }
  assert.deepEqual(applied, [['consent-vote', 'a'.repeat(64)], ['transfer-page', 'a'.repeat(64)],
    ['consent-vote', 'b'.repeat(64)]]);

  let firstBulk;
  for (let index = 0; index < 40; index++) {
    const envelopeId = hash(Buffer.from(`persistent-content-page-${index}`));
    const body = encodeOwnDeviceContentPacket(binding, envelopeId, expiresAtMs,
      'transfer-page', { approvalDigest: 'a'.repeat(64), page: index });
    const ciphertext = Buffer.concat([Buffer.of(2), Buffer.from(JSON.stringify(body))]);
    const reference = { address: { senderProfileId: context.profileId, senderDeviceId: peer.deviceId,
      recipientProfileId: context.profileId, recipientDeviceId: local.deviceId, envelopeId },
    expiresAtMs, routeRevision: context.routeRevision };
    const transport = { context, role: 'recipient', deviceId: local.deviceId, requireCurrent: () => true,
      async fetch(_ref, { withSend }) { await withSend(() => {}); return { expiresAtMs, ciphertext }; },
      async acknowledge(_ref, { withSend }) { await withSend(() => {}); return { status: 'acknowledged' }; } };
    if (index === 0) firstBulk = { reference, transport };
    assert.deepEqual(await engine.receive({ reference, transport, signal: input.signal }),
      { status: 'applied', acknowledged: true });
  }
  const beforeDuplicate = contentDecryptions;
  assert.deepEqual(await engine.receive({ ...firstBulk, signal: input.signal }),
    { status: 'duplicate', acknowledged: true });
  assert.equal(contentDecryptions, beforeDuplicate, 'old page retries must not advance the Signal ratchet');
  const changedTransport = { ...firstBulk.transport,
    async fetch(_ref, { withSend }) { await withSend(() => {}); return {
      expiresAtMs, ciphertext: Buffer.of(2, 1, 2, 3) }; } };
  assert.deepEqual(await engine.receive({ reference: firstBulk.reference,
    transport: changedTransport, signal: input.signal }), { status: 'retry' });
  assert.equal(contentDecryptions, beforeDuplicate, 'conflicting ciphertext must not advance the Signal ratchet');

  const terms = { profileId: context.profileId, deviceIds: [local.deviceId, peer.deviceId].sort(),
    relayId: context.route.relayId, generationId: context.route.generationId, origin: context.route.origin,
    tlsFingerprint: context.route.tlsFingerprint, rosterHead: context.rosterHead,
    transportDigest: 'a'.repeat(64), permissionRevisions: [context.routeRevision, context.routeRevision],
    category: 'thumbnail', peerId: 'b'.repeat(64), episodeId: 'c'.repeat(64),
    nonce: 'd'.repeat(64), expiresAtMs: context.expiresAtMs };
  const approvalDigest = contentConsent.persistentOwnDeviceContentConsentDigest(terms);
  const deviceKeys = [local, peer].sort((a, b) => a.deviceId.localeCompare(b.deviceId))
    .map(device => ({ deviceId: device.deviceId, deviceKey: device.deviceKey }));
  const localVote = { deviceId: local.deviceId, signature: sign(null,
    contentConsent.persistentOwnDeviceContentVoteFrame(approvalDigest, local.deviceId),
    local.privateKey).toString('base64url') };
  const remoteVote = { deviceId: peer.deviceId, signature: sign(null,
    contentConsent.persistentOwnDeviceContentVoteFrame(approvalDigest, peer.deviceId),
    peer.privateKey).toString('base64url') };
  const scope = { terms, localDeviceId: local.deviceId, deviceKeys, nowMs: input.clock(), requireCurrent: () => true };
  assert.ok(await storage.transaction(tx => contentVotes.stagePersistentOwnDeviceContentVoteInTransaction(tx,
    scope, localVote)));
  const remoteEnvelopeId = '9'.repeat(64);
  const remoteBody = encodeOwnDeviceContentPacket(binding, remoteEnvelopeId, expiresAtMs,
    'consent-vote', { approvalDigest, ...remoteVote });
  const remoteCiphertext = Buffer.concat([Buffer.of(2), Buffer.from(JSON.stringify(remoteBody))]);
  const remoteReference = { address: { senderProfileId: context.profileId, senderDeviceId: peer.deviceId,
    recipientProfileId: context.profileId, recipientDeviceId: local.deviceId, envelopeId: remoteEnvelopeId },
  expiresAtMs, routeRevision: context.routeRevision };
  const sentPackets = [];
  const outgoingTransport = { context: senderCapability.context, role: 'sender', deviceId: local.deviceId,
    requireCurrent: () => true,
    async submit(value, { withSend }) { await withSend(() => {}); sentPackets.push(value); return { status: 'accepted' }; } };
  const incomingTransport = { context, role: 'recipient', deviceId: local.deviceId, requireCurrent: () => true,
    async pending() { return { items: [remoteReference], nextCursor: null }; },
    async fetch(_value, { withSend }) { await withSend(() => {}); return { expiresAtMs, ciphertext: remoteCiphertext }; },
    async acknowledge(_value, { withSend }) { await withSend(() => {}); return { status: 'acknowledged' }; } };
  await dispatchPersistentOwnDeviceContentControl({ api: { CiphertextMessageType: { Whisper: 2 } },
    storage, sender: senderCapability, recipient: capability, profileId: input.profileId,
    localDeviceId: local.deviceId, deviceKeys, requireCurrent: () => true,
    openTransport: candidate => candidate.role === 'sender' ? outgoingTransport : incomingTransport,
    signal: input.signal, progress: {}, packetTTL: 5000, clock: input.clock });
  assert.equal(sentPackets.length, 1, 'the reviewed local vote was not submitted');
  assert.equal(await storage.transaction(tx => contentConsent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
    scope)), true);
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

test('room controls require a native confirmation, save before handoff and cancel locally before revoke', async t => {
  const { input, response } = await fixture(t);
  const handlers = new Map();
  const event = {};
  const serverId = 'a'.repeat(32);
  const peerId = input.recipientDeviceId;
  const room = { serverId, authorityId: '4'.repeat(64), relayId: input.route.relayId, generationId: input.route.generationId };
  const approval = { digest: '5'.repeat(64), rosterHead: response.rosterHead, permissionRevisions: [0, 0],
    permissionExpiresAtMs: response.expiresAtMs };
  const selection = () => readTemporaryOwnDeviceSelection({ ...input, peerDeviceId: peerId });
  let documentEpoch = 0, foregroundEpoch = 0, allowPrompt = true, replaceDocument = false;
  let prompts = 0, submissions = 0, revocations = 0;
  const checkEpoch = (current, name) => {
    const saved = current();
    return () => { if (saved !== current()) throw new Error(name); };
  };
  registerTemporaryFriendsOwnDeviceSyncIPC({
    ipcMain: { handle: (name, work) => handlers.set(name, work) },
    authorized: provided => assert.equal(provided, event),
    captureDocument: () => checkEpoch(() => documentEpoch, 'document changed'),
    captureForeground: () => checkEpoch(() => foregroundEpoch, 'foreground changed'),
    withSelectionAccess: work => work({ ...input, localDeviceId: input.deviceId }),
    identity: input.identity, devices: input.devices, rosters: input.rosters, clock: input.clock,
    membership: { findJoinedFriendsLocalRelayCommunity: id => id === serverId ? { serverId } : null },
    acquireRoom: async scope => {
      assert.equal(scope.serverId, serverId);
      return { route: input.route, authorityId: room.authorityId, release() {} };
    },
    async confirmChoice() {
      prompts++;
      foregroundEpoch++;
      if (replaceDocument) documentEpoch++;
      return allowPrompt;
    },
    createControl: () => ({
      prepareOffer(scope) {
        assert.deepEqual(scope.expected, room);
        assert.equal(scope.peerDeviceId, peerId);
        return approval;
      },
      async confirmPrepared(_scope, offer, remember, category) {
        assert.deepEqual(offer, approval);
        assert.equal(category, 'nickname');
        const selected = { ...approval, category };
        assert.equal(await remember(selected), true);
        assert.deepEqual((await selection()).choice.approval, selected);
        submissions++;
        return { status: 'waiting', digest: approval.digest, approval: selected };
      },
      async revoke(scope) {
        const { choice } = await selection();
        assert.equal(choice.status, 'closed');
        assert.equal(scope.digest, choice.digest);
        return ++revocations === 1 ? null : { status: 'revoked', digest: choice.digest };
      },
    }),
  });
  const list = () => handlers.get('friends-temporary-own-device-sync-list')(event, serverId);
  const change = (action, peer = peerId, server = serverId) =>
    handlers.get('friends-temporary-own-device-sync-change')(event, server, peer, action);
  assert.equal((await change('approve', '0'.repeat(64))).status, 'unavailable');
  assert.equal((await change('approve', peerId, '0'.repeat(32))).status, 'unavailable');
  assert.equal(prompts, 0);
  allowPrompt = false;
  assert.deepEqual(await change('approve'), { status: 'cancelled' });
  assert.equal(await selection(), null);
  allowPrompt = true;
  replaceDocument = true;
  assert.deepEqual(await change('approve'), { status: 'locked' });
  assert.equal(submissions, 0);
  replaceDocument = false;
  assert.deepEqual(await change('approve'), { status: 'waiting' });
  assert.equal((await list()).devices.find(device => device.deviceId === peerId).status, 'waiting');
  assert.deepEqual(await change('revoke'), { status: 'closing' });
  assert.equal((await list()).devices.find(device => device.deviceId === peerId).status, 'closing');
  assert.deepEqual(await change('revoke'), { status: 'closed' });
  assert.equal((await list()).devices.find(device => device.deviceId === peerId).status, 'off');
});

test('supervisor reconciles a waiting room before starting bootstrap and preserves a configured permanent route', { timeout: 5000 }, async t => {
  const { input, response } = await fixture(t);
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
    requireCurrent: input.requireCurrent };
  const room = { serverId: '4'.repeat(32), authorityId: '5'.repeat(64), relayId: '6'.repeat(64), generationId: '7'.repeat(64) };
  const choiceScope = { ...scope, deviceId: input.deviceId, peerDeviceId: input.recipientDeviceId, temporaryRoom: room };
  const approval = { digest: '8'.repeat(64), rosterHead: response.rosterHead, permissionRevisions: [0, 0],
    permissionExpiresAtMs: response.expiresAtMs };
  assert.equal((await beginTemporaryOwnDeviceChoice(choiceScope, { expectedRevision: 0, digest: approval.digest, approval })).status, 'waiting');
  const queried = [];
  let temporaryOpens = 0;
  const tempBootstrap = Promise.withResolvers();
  const permanentBootstrap = Promise.withResolvers();
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
    policy: { packetTTL: 1000, preKeyTTL: 2000 }, temporaryOwnDevice: {
      async acquireRelay(selection) {
        temporaryOpens++;
        assert.deepEqual(selection.expected, { authorityId: room.authorityId, relayId: room.relayId, generationId: room.generationId });
        assert.equal(selection.peerDeviceId, choiceScope.peerDeviceId);
        const lifetime = new AbortController();
        return { signal: lifetime.signal, release: () => lifetime.abort(),
          acquireCapability(role, options) {
            return options.approval.withCurrent(() => {
              queried.push(role);
              assert.equal(options.approval.digest, approval.digest);
              assert.equal(Boolean(options.localSignalProof), role === 'sender');
              return {};
            });
          } };
      },
    },
    async openWorker({ selection }) {
      if (selection.temporary) {
        const saved = await readTemporaryOwnDeviceSelection(choiceScope);
        assert.equal(saved.choice.status, 'active');
        assert.equal(selection.temporary.generationId, room.generationId);
        assert.equal(selection.route, undefined);
        tempBootstrap.resolve();
      } else {
        assert.deepEqual(selection.route, input.route);
        permanentBootstrap.resolve();
      }
      return { poll: async () => ({ status: 'ready' }), async close() {} };
    },
  });
  t.after(() => runtime.stop());
  runtime.wake();
  await tempBootstrap.promise;
  assert.deepEqual(queried, ['sender', 'recipient']);
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: input.recipientDeviceId, expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  runtime.wake(input.recipientDeviceId);
  await permanentBootstrap.promise;
  assert.equal(temporaryOpens, 2, 'permanent selection did not fall back to room transport');
});

test('own-device choice IPC binds the verified roster, admitted route, modal generation and one-shot local revision', async t => {
  const { input, admission, response, advance } = await fixture(t);
  const handlers = new Map();
  const event = {};
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
    requireCurrent: () => true };
  let action = () => true;
  let systemEpoch = 0;
  let focusEpoch = 0;
  let documents = 0;
  const capture = read => () => {
    const epoch = read();
    return () => { if (epoch !== read()) throw new Error('retired'); };
  };
  let changes = [];
  registerFriendsOwnDeviceRelayIPC({ ...input, ipcMain: { handle: (name, work) => handlers.set(name, work) },
    authorized: candidate => { if (candidate !== event) throw new Error('unauthorized'); },
    captureForeground: capture(() => focusEpoch), captureDocument: capture(() => documents),
    captureAccess: capture(() => systemEpoch), withSelectionAccess: work => work(scope), confirmChoice: preview => {
      assert.deepEqual(preview, { route: input.route, peerDeviceId: input.recipientDeviceId });
      return action();
    }, onChanged: peerId => changes.push(peerId), readStatus: () => 'awaiting-permission' });
  const list = (peerDeviceId = input.recipientDeviceId, head = response.rosterHead) =>
    handlers.get('friends-own-device-relay-list')(event, input.profileId, peerDeviceId, head, null);
  const apply = token => handlers.get('friends-own-device-relay-apply')(event, token);
  assert.deepEqual(await list(input.deviceId), { status: 'unavailable' });
  assert.deepEqual(await list('a'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await list(input.recipientDeviceId, 'b'.repeat(64)), { status: 'unavailable' });
  await assert.rejects(handlers.get('friends-own-device-relay-list')({}, input.profileId), /unauthorized/);
  const initial = await list();
  assert.deepEqual(initial.choices.map(({ route, selected }) => ({ route, selected })), [{ route: input.route, selected: false }]);
  assert.equal(initial.phase, 'off');
  action = () => { systemEpoch++; return true; };
  assert.deepEqual(await apply(initial.choices[0].token), { status: 'locked' });
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, input.recipientDeviceId), { route: null, revision: 0 });
  action = () => { documents++; return true; };
  assert.deepEqual(await apply((await list()).choices[0].token), { status: 'unavailable' });
  action = () => { focusEpoch++; return true; };
  const choose = (await list()).choices[0].token;
  assert.deepEqual(await apply(choose), { status: 'selected' });
  assert.deepEqual(await apply(choose), { status: 'unavailable' });
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, input.recipientDeviceId), { route: input.route, revision: 1 });
  const selected = await list();
  assert.equal(selected.phase, 'awaiting-permission');
  assert.deepEqual(selected.selected, input.route);
  assert.equal(selected.choices[0].selected, true);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1, requireCurrent: input.requireCurrent })).status, 'retired');
  assert.deepEqual(await apply(selected.choices[0].token), { status: 'unavailable' });
  const inactive = await list();
  assert.equal(inactive.selected, null);
  assert.equal(inactive.phase, 'unavailable');
  assert.deepEqual(inactive.choices, []);
  assert.deepEqual(await apply(inactive.clearToken), { status: 'cleared' });
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, input.recipientDeviceId), { route: null, revision: 2 });
  assert.deepEqual(changes, [input.recipientDeviceId, input.recipientDeviceId]);
  advance(31_000);
  assert.deepEqual(await list(), { status: 'unavailable' });
});

test('persistent content transport vote is signed only for the selected admitted pair after native review', async t => {
  const { input, response, local, peer, admission } = await fixture(t);
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId,
    signal: input.signal, requireCurrent: () => true };
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: peer.deviceId, expected: { revision: 0, route: null }, route: input.route,
    expectedAdmissionRevision: 1 }), { status: 'selected' });
  const terms = { relayId: input.route.relayId, generationId: input.route.generationId,
    profileId: input.profileId, deviceIds: [local.deviceId, peer.deviceId].sort(), category: 'content-transfer-v2',
    rosterHead: response.rosterHead, grantIds: [local.deviceId, peer.deviceId].sort().map(deviceId =>
      deviceId === local.deviceId ? admission.grantId : 'b'.repeat(64)), nonce: 'a'.repeat(64),
    permissionRevisions: [2 ** 50, 2 ** 50], expiresAtMs: input.clock() + 15_000,
    confirmUntilMs: input.clock() + 5_000 };
  const review = JSON.stringify(terms);
  assert.ok(parsePersistentOwnDeviceTransportReview(review));
  const handlers = new Map();
  const event = {};
  let reviewed = 0;
  const devices = { ...input.devices, signPermanentOwnDeviceConfirmation: async options => {
    const prepared = preparePermanentOwnDeviceConfirmation(options.terms, {
      expected: options.expected, reviewedDigest: options.reviewedDigest, nowMs: input.clock(),
    });
    assert.ok(prepared);
    assert.equal(options.expected.grantId, admission.grantId);
    assert.deepEqual(options.expected.permissionRevisions, [2 ** 50, 2 ** 50]);
    const signature = sign(null, prepared.frame, local.privateKey).toString('base64url');
    return options.withCurrent(current => current() ? { deviceId: local.deviceId, digest: options.reviewedDigest, signature } : null);
  } };
  registerPersistentOwnDeviceTransportVoteIPC({ ...input, devices, enabled: true,
    ipcMain: { handle: (name, work) => handlers.set(name, work) },
    authorized: candidate => { if (candidate !== event) throw new Error('unauthorized'); },
    captureDocument: () => () => {}, captureForeground: () => () => {},
    withSelectionAccess: work => work(scope), confirmVote: facts => {
      reviewed++;
      assert.equal(facts.digest, permanentOwnDevicePairDigest(terms));
      assert.equal(facts.peerDeviceId, peer.deviceId);
      assert.deepEqual(facts.route, input.route);
      return true;
    } });
  const vote = handlers.get('friends-persistent-own-device-transport-vote');
  assert.deepEqual(await vote(event, input.profileId, peer.deviceId, response.rosterHead,
    review.replace('content-transfer', 'shared-unpin')), { status: 'unavailable' });
  assert.equal(reviewed, 0);
  const result = await vote(event, input.profileId, peer.deviceId, response.rosterHead, review);
  assert.equal(reviewed, 1, 'trusted review was not reached');
  assert.equal(result.status, 'signed');
  const exported = JSON.parse(result.code);
  assert.equal(exported.terms.category, 'content-transfer-v2');
  assert.equal(exported.vote.digest, permanentOwnDevicePairDigest(terms));
  const checked = preparePermanentOwnDeviceConfirmation(terms, { expected: { ...terms, grantId: admission.grantId,
    deviceId: local.deviceId, peerDeviceId: peer.deviceId }, reviewedDigest: exported.vote.digest,
  nowMs: input.clock() });
  assert.equal(verify(null, checked.frame, local.privateKey, Buffer.from(exported.vote.signature, 'base64url')), true);
  assert.equal(reviewed, 1);
  assert.deepEqual(await vote(event, input.profileId, peer.deviceId, 'f'.repeat(64), review), { status: 'unavailable' });
  assert.equal(reviewed, 1);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1,
    requireCurrent: input.requireCurrent })).status, 'retired');
  assert.deepEqual(await vote(event, input.profileId, peer.deviceId, response.rosterHead, review), { status: 'unavailable' });
  assert.equal(reviewed, 1);
});

test('the foreground runtime joins the cleared pair before opening another retained choice', async t => {
  const { input, response, secondPeerId } = await fixture(t);
  const controller = new AbortController();
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: controller.signal,
    requireCurrent: () => !controller.signal.aborted };
  const { changeOwnDeviceRelayChoice, readOwnDeviceRelayRoster } = await import('../electron/friends-own-device-relay-choice.cjs');
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  assert.equal(roster.rosterHead, response.rosterHead);
  const choice = { route: input.route, expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 };
  const [first, second] = [input.recipientDeviceId, secondPeerId].sort();
  for (const peerDeviceId of [first, second]) {
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, ...choice }),
      { status: 'selected' });
  }
  const started = Promise.withResolvers();
  const ended = Promise.withResolvers();
  const next = Promise.withResolvers();
  let calls = 0;
  let open = 0;
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
    policy: { packetTTL: 1000, preKeyTTL: 2000 }, openWorker: async ({ selection, signal }) => {
      calls++;
      open++;
      assert.equal(open, 1, 'worker sockets cannot overlap between own-device pairs');
      assert.equal(selection.peerDeviceId, calls === 1 ? first : second);
      assert.deepEqual(selection.route, input.route);
      assert.equal(await selection.withCurrent(() => true), true);
      return { poll: async () => {
        (calls === 1 ? started : next).resolve(selection);
        if (!signal.aborted) await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }));
        return { status: 'unavailable' };
      }, async close() { open--; ended.resolve(); } };
    } });
  t.after(() => runtime.stop());
  runtime.wake();
  const active = await started.promise;
  assert.equal(calls, 1);
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId: first,
    expected: { revision: 1, route: input.route }, route: null }), { status: 'cleared' });
  assert.equal(await active.withCurrent(() => assert.fail('superseded choice reached guarded operation')), null);
  runtime.wake(first);
  await ended.promise;
  // The runtime's pacing timer is intentionally unreferenced in production.
  const watchdog = setTimeout(() => next.reject(new Error('the other selected pair never received a turn')), 2000);
  try { assert.equal((await next.promise).peerDeviceId, second); } finally { clearTimeout(watchdog); }
  controller.abort();
  await runtime.stop();
  assert.equal(open, 0);
  assert.equal(runtime.status({ ...scope, peerDeviceId: first, revision: 1 }), 'unavailable');
});

test('gated category vote probes its own transport without blocking ordinary own-device readiness', async t => {
  const { input, response, local, peer } = await fixture(t);
  // The admission fixture predates insert-only state. Add that single SQLCipher
  // writer operation for this focused runtime test.
  const transaction = input.storage.transaction.bind(input.storage);
  input.storage.transaction = (work, fence) => transaction(tx => work({ ...tx,
    async insertState(space, key, value) {
      if (await tx.getState(space, key) !== null) return false;
      await tx.putState(space, key, value);
      return true;
    },
    async readInboxActivityHead() { return null; },
  }), fence);
  const controller = new AbortController();
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: local.deviceId,
    signal: controller.signal, requireCurrent: () => !controller.signal.aborted };
  const roster = await readOwnDeviceRelayRoster({ identity: input.identity, devices: input.devices,
    rosters: input.rosters, scope, clock: input.clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: peer.deviceId, route: input.route,
    expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  const deviceKeys = [local, peer].map(device => ({ deviceId: device.deviceId, deviceKey: device.deviceKey }))
    .sort((a, b) => a.deviceId.localeCompare(b.deviceId));
  const terms = { profileId: input.profileId, deviceIds: deviceKeys.map(device => device.deviceId),
    relayId: input.route.relayId, generationId: input.route.generationId,
    origin: input.route.origin, tlsFingerprint: input.route.tlsFingerprint,
    rosterHead: response.rosterHead, transportDigest: 'a'.repeat(64),
    permissionRevisions: [2 ** 50, 2 ** 50], category: 'thumbnail', peerId: 'b'.repeat(64),
    episodeId: 'c'.repeat(64), nonce: 'd'.repeat(64), expiresAtMs: response.expiresAtMs };
  const approvalDigest = contentConsent.persistentOwnDeviceContentConsentDigest(terms);
  const vote = { deviceId: local.deviceId, signature: sign(null,
    contentConsent.persistentOwnDeviceContentVoteFrame(approvalDigest, local.deviceId),
    local.privateKey).toString('base64url') };
  assert.ok(await input.storage.transaction(tx =>
    contentVotes.stagePersistentOwnDeviceContentVoteInTransaction(tx,
      { localDeviceId: local.deviceId, terms, deviceKeys, nowMs: input.clock(), requireCurrent: scope.requireCurrent }, vote)));
  const probed = Promise.withResolvers();
  const ordinaryReady = Promise.withResolvers();
  let ordinaryCloses = 0;
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope),
    mayRun: scope.requireCurrent, policy: { packetTTL: 1000, preKeyTTL: 2000, persistentContentTransport: true },
    openWorker: async ({ contentTransport, contentControl }) => {
      if (contentTransport) {
        assert.deepEqual(contentControl.deviceKeys, deviceKeys);
        assert.equal(contentControl.requireCurrent(terms), true);
        probed.resolve();
        return null; // Distinct transport permission is not issued yet.
      }
      return { async poll() { ordinaryReady.resolve(); return { status: 'ready' }; },
        async close() { ordinaryCloses++; } };
    } });
  t.after(() => runtime.stop());
  runtime.wake();
  const watchdog = setTimeout(() => probed.reject(new Error('content transport was not probed')), 2000);
  try { await Promise.all([probed.promise, ordinaryReady.promise]); } finally { clearTimeout(watchdog); }
  assert.equal(runtime.status({ ...scope, peerDeviceId: peer.deviceId, revision: 1 }), 'ready');
  assert.equal(runtime.contentStatus({ ...scope, peerDeviceId: peer.deviceId, revision: 1 }), 'transport-pending');
  assert.equal(ordinaryCloses, 0);
  await runtime.stop();
  const failed = Promise.withResolvers();
  const next = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope),
    mayRun: scope.requireCurrent, policy: { packetTTL: 1000, preKeyTTL: 2000, persistentContentTransport: true },
    openWorker: async ({ contentTransport }) => contentTransport
      ? { async poll() { throw new Error('injected content-only failure'); }, async close() {} }
      : { async poll() { setImmediate(() => failed.resolve()); return { status: 'ready' }; }, async close() {} } });
  t.after(() => next.stop());
  next.wake();
  await failed.promise;
  // The composite poll catches the content failure after the ordinary poll.
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(next.status({ ...scope, peerDeviceId: peer.deviceId, revision: 1 }), 'ready');
  assert.equal(next.contentStatus({ ...scope, peerDeviceId: peer.deviceId, revision: 1 }), 'worker-failed');
  controller.abort();
  await next.stop();
  assert.equal(ordinaryCloses, 1);
});

test('gated content transport can be discovered before either category vote exists', async t => {
  const { input, peer } = await fixture(t);
  const controller = new AbortController();
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId,
    signal: controller.signal, requireCurrent: () => !controller.signal.aborted };
  const roster = await readOwnDeviceRelayRoster({ identity: input.identity, devices: input.devices,
    rosters: input.rosters, scope, clock: input.clock });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: peer.deviceId, route: input.route,
    expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  const discovered = Promise.withResolvers();
  const ready = Promise.withResolvers();
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope),
    mayRun: scope.requireCurrent, policy: { packetTTL: 1000, preKeyTTL: 2000, persistentContentTransport: true },
    openWorker: async ({ contentTransport, contentControl }) => {
      if (contentTransport) {
        assert.equal(contentControl, undefined, 'no content vote or data consent exists yet');
        discovered.resolve();
        return null;
      }
      return { async poll() { setImmediate(() => ready.resolve()); return { status: 'ready' }; }, async close() {} };
    } });
  t.after(() => runtime.stop());
  runtime.wake();
  const watchdog = setTimeout(() => discovered.reject(new Error('pre-vote content lookup never started')), 2000);
  try { await Promise.all([discovered.promise, ready.promise]); } finally { clearTimeout(watchdog); }
  assert.equal(runtime.status({ ...scope, peerDeviceId: peer.deviceId, revision: 1 }), 'ready');
  assert.equal(runtime.contentStatus({ ...scope, peerDeviceId: peer.deviceId, revision: 1 }), 'transport-pending');
  controller.abort();
  await runtime.stop();
});

test('a deny then allow retires cached readiness and rechecks the same own-device choice', { timeout: 15000 }, async t => {
  const { input } = await fixture(t);
  const controller = new AbortController();
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: controller.signal,
    requireCurrent: () => !controller.signal.aborted };
  const { changeOwnDeviceRelayChoice, readOwnDeviceRelayRoster } = await import('../electron/friends-own-device-relay-choice.cjs');
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  const peerDeviceId = input.recipientDeviceId;
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, route: input.route,
    expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  const checked = [Promise.withResolvers(), Promise.withResolvers()];
  let opened = 0;
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
    policy: { packetTTL: 1000, preKeyTTL: 2000 }, openWorker: async ({ selection, signal }) => {
      assert.deepEqual(selection.route, input.route);
      const current = checked[opened++];
      return { poll: async () => ({ status: 'ready' }), async close() { current.resolve(signal); } };
    } });
  t.after(() => runtime.stop());
  const key = { ...scope, peerDeviceId, revision: 1 };
  runtime.wake();
  await checked[0].promise;
  assert.equal(runtime.status(key), 'ready');
  const policy = { ...scope, relayId: input.route.relayId };
  assert.equal(await changeFriendsRelayDenylist({ ...policy, denied: true }), 'updated');
  assert.equal(await changeFriendsRelayDenylist({ ...policy, denied: false }), 'updated');
  assert.equal(runtime.status(key), 'unavailable');
  runtime.wake();
  // Measure the recheck from the wake itself. The whole-test timeout also
  // includes native fixture setup, which can consume most of five seconds on CI.
  const recheckWatchdog = setTimeout(() => checked[1].reject(new Error('allowed choice was not rechecked after wake')), 5000);
  try { await checked[1].promise; } finally { clearTimeout(recheckWatchdog); }
  assert.equal(runtime.status(key), 'ready');
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, peerDeviceId), { route: input.route, revision: 1 });
});

test('bootstrap polling stays inside a short packet window without reopening the worker',
  { timeout: 8000 }, async t => {
    const { input, advance } = await fixture(t);
    const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
      requireCurrent: input.requireCurrent };
    const roster = await readOwnDeviceRelayRoster({ ...input, scope });
    const peerDeviceId = input.recipientDeviceId;
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, route: input.route,
      expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
    const ready = Promise.withResolvers();
    let opened = 0, closed = 0, polls = 0;
    const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
      policy: { packetTTL: 4000, preKeyTTL: 8000 }, openWorker: async () => {
        opened++;
        return { async poll() {
          polls++;
          if (polls === 3) return { status: 'ready' };
          setImmediate(() => advance(1000));
          return { status: polls === 1 ? 'awaiting-permission' : 'establishing' };
        }, close() { closed++; ready.resolve(); } };
      },
    });
    t.after(() => runtime.stop());
    runtime.wake();
    // The logical packet window is advanced by the fixture clock. Allow the
    // full parallel suite enough wall time to schedule its three polls.
    const watchdog = setTimeout(() => ready.reject(new Error('bootstrap did not finish in its packet window')), 5000);
    try { await ready.promise; } finally { clearTimeout(watchdog); }
    assert.equal(polls, 3);
    assert.equal(opened, 1);
    assert.equal(closed, 1);
    assert.equal(runtime.status({ ...scope, peerDeviceId, revision: 1 }), 'ready');
  });

test('ready presence revisits the shortest trusted window on the same live worker',
  { timeout: 15000 }, async t => {
    const { input, advance } = await fixture(t);
    const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
      requireCurrent: input.requireCurrent };
    const roster = await readOwnDeviceRelayRoster({ ...input, scope });
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId: input.recipientDeviceId, route: input.route,
      expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
    const secondPoll = Promise.withResolvers();
    let opened = 0, closed = 0, polls = 0;
    const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
      policy: { packetTTL: 60_000, preKeyTTL: 60_000 },
      presence: { requestTTL: 8000, activityReports: { maxAgeMs: 6000, maxActivityAgeMs: 4000 } },
      openWorker: async ({ retainReadyChannels }) => {
        assert.equal(retainReadyChannels, true);
        opened++;
        return { async poll() {
          if (++polls === 1) setImmediate(() => advance(1000));
          if (polls === 2) secondPoll.resolve();
          return { status: 'ready' };
        }, close() { closed++; } };
      },
    });
    t.after(() => runtime.stop());
    runtime.wake();
    await secondPoll.promise;
    assert.equal(opened, 1, 'ready publisher work retains its live worker between polls');
    assert.equal(closed, 0);
    await runtime.stop();
    assert.equal(closed, 1);
  });

test('publisher preflight holds two receiver authorities without workers and verifies choices under one protected reader',
  { timeout: 15000 }, async t => {
    const { input, response, secondPeerId, secondPeerProof } = await fixture(t);
    const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
      requireCurrent: input.requireCurrent };
    const roster = await readOwnDeviceRelayRoster({ ...input, scope });
    for (const peerDeviceId of [input.recipientDeviceId, secondPeerId]) {
      assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, route: input.route,
        expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
    }
    let queries = 0;
    const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
      policy: { packetTTL: 1000, preKeyTTL: 2000 }, presence: { activityReports: { maxAgeMs: 2000 } },
      openWorker: () => assert.fail('projection opened a bootstrap worker'),
      queryPresencePermission({ authority, senderDeviceId, recipientDeviceId, role, localSignalProof, publishIdentity }) {
        assert.equal(role, 'recipient');
        assert.equal(recipientDeviceId, input.deviceId);
        assert.equal(publishIdentity, false);
        assert.equal(localSignalProof, false);
        queries++;
        return authority.withCurrent(() => ({ ...response,
          peerSignalProof: senderDeviceId === secondPeerId ? secondPeerProof : response.peerSignalProof }));
      },
    });
    t.after(() => runtime.stop());
    const projection = await runtime.preparePresenceProjection(scope);
    assert.equal(queries, 2);
    assert.equal(projection.capabilities.length, 2);
    assert.equal(projection.profileKey, roster.rosterScope.pinnedRoot);
    assert.deepEqual(projection.roster, roster.proof);
    const read = head => input.rosters.useCurrentDevice({ ...roster.rosterScope, proof: roster.proof,
      deviceId: input.deviceId, nowMs: input.clock() }, () => scope.storage.transaction(tx => projection.readCapabilities(tx, head)));
    assert.deepEqual(await read(roster.rosterHead), projection.capabilities);
    assert.equal(await read('a'.repeat(64)), null);
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId: secondPeerId,
      expected: { revision: 1, route: input.route }, route: null }), { status: 'cleared' });
    assert.deepEqual((await read(roster.rosterHead)).map(cap => cap.context.senderDeviceId), [input.recipientDeviceId]);
    assert.equal(await changeFriendsRelayDenylist({ ...scope, relayId: input.route.relayId, denied: true }), 'updated');
    assert.equal(await changeFriendsRelayDenylist({ ...scope, relayId: input.route.relayId, denied: false }), 'updated');
    assert.deepEqual(await read(roster.rosterHead), [], 'an old permission stays withdrawn even when the relay is allowed again');
    await runtime.stop();
    assert.equal(projection.current(), false);
    assert.equal(await read(roster.rosterHead), null);
  });
