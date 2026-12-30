import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import requestProof from '../electron/friends-request-proof.cjs';
import relationship from '../electron/friends-relationship-proof.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import admissions from '../electron/friends-relay-admissions.cjs';
import pins from '../electron/friends-common-community-host-pin.cjs';
import consentStore from '../electron/friends-common-community-consent.cjs';
import localActions from '../electron/friends-common-community-local-action.cjs';
import friendshipReader from '../electron/friends-common-community-friendship.cjs';
import ipc from '../electron/friends-common-community-stock-ipc.cjs';

const id = digit => digit.repeat(64);
const nowMs = 1_700_000_000_000;
const key = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const profileId = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  return { privateKey, root, profileId };
};

test('QA IPC records exact own consent, resumes without re-signing and revokes locally and remotely', async () => {
  const local = key(), peer = key(), host = key();
  const localDeviceId = id('5'), peerDeviceId = id('6');
  const route = { relayId: id('3'), generationId: id('4'),
    origin: 'https://relay.pawtalk.net', tlsFingerprint: id('7') };
  const hostScope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32),
    cutoverDigest: id('2'), relayId: route.relayId, generationId: route.generationId };
  const hostKey = host.root;
  const bundle = JSON.stringify({ version: 1, scope: hostScope, publicKey: hostKey,
    issuerKeyId: createHash('sha256').update(Buffer.from(hostKey, 'base64url')).digest('hex') });
  const records = new Map();
  const tx = {
    getState(space, key) { const value = records.get(`${space}.${key}`); return value ? Buffer.from(value) : null; },
    putState(space, key, value) { records.set(`${space}.${key}`, Buffer.from(value)); },
    insertState(space, key, value) { assert.ok(!records.has(`${space}.${key}`)); this.putState(space, key, value); },
    removeState(space, key) { records.delete(`${space}.${key}`); },
  };
  const storage = { transaction: work => work(tx) };
  const request = { requestId: id('a'), senderProfileId: local.profileId,
    senderRoot: local.root, recipientProfileId: peer.profileId,
    issuedAtMs: nowMs - 2000, expiresAtMs: nowMs + 60_000 };
  const frame = signatureFrame('pawtalk-friends-private-request-proof-prototype-v1',
    request.requestId, request.senderProfileId, request.senderRoot,
    request.recipientProfileId, String(request.issuedAtMs), String(request.expiresAtMs));
  const signed = { ...request, signature: sign(null, frame, local.privateKey).toString('base64url') };
  const checked = await requestProof.verifyPrivateFriendRequest({ proof: signed,
    expectedSenderProfileId: local.profileId, expectedRecipientProfileId: peer.profileId,
    pinnedSenderRoot: local.root, nowMs: nowMs - 1000 });
  assert.equal(checked.status, 'verified');
  const prepared = requestProof.preparePrivateFriendResolution({ request: checked.request,
    kind: 'accept', actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const acceptance = { ...prepared.proof,
    signature: sign(null, prepared.frame, peer.privateKey).toString('base64url') };
  const pair = { localProfileId: local.profileId, peerProfileId: peer.profileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: nowMs - 1000,
    friendSinceMs: nowMs - 1000, requests: [{ requestId: request.requestId,
      requestDigest: checked.request.requestDigest, senderProfileId: local.profileId,
      recipientProfileId: peer.profileId, issuedAtMs: request.issuedAtMs,
      expiresAtMs: request.expiresAtMs, status: 'accepted' }] };
  const pairs = new pairStore.FriendsPairStore({ storage, localProfileId: local.profileId });
  await storage.transaction(async tx => {
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, local.profileId, peer.profileId,
      null, { peerRoot: peer.root, peerTrust: 'tofu', pair }), true);
    const evidence = { localProfileId: local.profileId, peerProfileId: peer.profileId, pair, nowMs };
    assert.equal(await relationship.saveFriendsRelationshipRequestFromTransaction(tx,
      { ...evidence, proof: signed }), true);
    assert.equal(await relationship.saveFriendsRelationshipAcceptanceFromTransaction(tx,
      { ...evidence, proof: acceptance }), true);
    await pins.installManuallyConfirmedCommonCommunityHostPin(tx, {
      localProfileId: local.profileId, scope: hostScope, publicKey: hostKey,
      confirmedIssuerKeyId: createHash('sha256').update(Buffer.from(hostKey, 'base64url')).digest('hex') });
  });
  const selected = new selections.FriendsRelaySelections({ storage, localProfileId: local.profileId,
    clock: () => nowMs });
  assert.equal((await selected.select({ localDeviceId, peerProfileId: peer.profileId,
    expectedRevision: 0, route, requireCurrent: () => true })).status, 'selected');
  const admitted = new admissions.FriendsRelayAdmissions({ storage, profileId: local.profileId,
    clock: () => nowMs });
  assert.equal((await admitted.save({ result: { origin: route.origin,
    relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, grantId: 'test-grant',
    profileId: local.profileId, deviceId: localDeviceId, expiresAtMs: nowMs + 90_000 },
    expectedRevision: 0, requireCurrent: () => true })).status, 'saved');
  assert.deepEqual((await storage.transaction(tx => selections.readFriendsRelaySelectionFromTransaction(tx,
    { localProfileId: local.profileId, localDeviceId, peerProfileId: peer.profileId })))?.route, route);
  assert.ok((await storage.transaction(tx => admissions.readCurrentFriendsRelayAdmissionFromTransaction(tx,
    { profileId: local.profileId, deviceId: localDeviceId, route, nowMs })))?.grantId);
  assert.deepEqual(pins.parseCommonCommunityHostBundle(bundle).scope, hostScope);
  assert.equal((await storage.transaction(tx => pins.readCommonCommunityHostPin(tx,
    local.profileId, hostScope)))?.publicKey, hostKey);
  const episodeId = (await storage.transaction(tx => relationship.readFriendsRelationshipEvidenceFromTransaction(tx,
    { localProfileId: local.profileId, peerProfileId: peer.profileId, pair, nowMs }))).episodeId;
  assert.equal((await storage.transaction(tx => friendshipReader.readCurrentSharedCommunityFriendship(tx,
    { storage, localProfileId: local.profileId, peerProfileId: peer.profileId,
      localRoot: local.root, nowMs })))?.episodeId, episodeId);
  const consent = { localProfileId: local.profileId, localRoot: local.root,
    peerProfileId: peer.profileId, peerRoot: peer.root,
    serverId: hostScope.serverId, cutoverDigest: hostScope.cutoverDigest,
    communityProfileId: id('8') };
  const roster = { localDeviceId, localRosterHead: id('9'), rosterHead: id('b'), route,
    targets: [{ peerDeviceId, routeBinding: { digest: id('c'), sendRevision: 1, receiveRevision: 1 } }],
    requireCurrent: () => true, verifyTargets: async () => true };
  const connection = { serverId: hostScope.serverId, cutoverDigest: hostScope.cutoverDigest,
    profileId: consent.communityProfileId, deviceId: id('d') };
  const lease = { context: { localProfileId: local.profileId, localDeviceId,
    peerProfileId: peer.profileId, peerDeviceId, pairRevision: 1,
    friendSinceMs: pair.friendSinceMs, route }, localRosterHead: roster.localRosterHead,
    routeBinding: roster.targets[0].routeBinding,
    requireCurrent: () => true, withCurrent: work => work() };
  let recorded = 0, staged = 0, sent = 0, signCalls = 0;
  lease.mailbox = { async recordSharedCommunityConsent(action, guard) {
    await guard.withSend(() => { recorded++; });
    return { revision: action.revision };
  } };
  const handlers = new Map();
  const selection = { storage, profileId: local.profileId, localDeviceId,
    signal: new AbortController().signal, requireCurrent: () => true };
  let revokeBetweenRosterAndAcquire = false;
  let routeLive = true;
  ipc.registerFriendsCommonCommunityStockIPC({
    ipcMain: { handle(name, work) { handlers.set(name, work); } },
    authorized() {}, captureForeground: () => () => true, captureDocument: () => () => true,
    withSelectionAccess: work => work(selection),
    identity: { get: async () => ({ profileId: local.profileId, profileKey: local.root }) },
    devices: { async signSharedCommunityConsent() { signCalls++; return 'A'.repeat(86); } },
    rosters: {},
    membership: {
      findFriendsRelayCommunity: async () => ({ serverId: hostScope.serverId,
        trust: { cutoverDigest: hostScope.cutoverDigest, anchorDigest: id('e') } }),
      withCurrentFriendsRelayCommunity: (_scope, work) => work(),
      openFriendsRelayCommunity: async () => connection,
      signSharedCommunityConsent: async () => 'B'.repeat(86),
    },
    direct: { sharedCommunityRoutes: { async withRecipients(_input, work) {
      const observed = await work(roster);
      if (revokeBetweenRosterAndAcquire) {
        routeLive = false;
        revokeBetweenRosterAndAcquire = false;
      }
      return observed;
    }, acquire: async () => routeLive ? lease : null },
      stageSharedCommunity: async () => { staged++; return { status: 'staged' }; },
      submitSharedCommunity: async () => { sent++; return { status: 'submitted' }; } },
    confirm: async () => true, clock: () => nowMs,
  });
  const activate = handlers.get('friends-common-community-activate');
  revokeBetweenRosterAndAcquire = true;
  assert.deepEqual(await activate({}, peer.profileId, bundle), { status: 'unavailable' });
  assert.deepEqual({ recorded, staged, sent, signCalls }, { recorded: 0, staged: 0, sent: 0, signCalls: 0 },
    'a route revoked after roster observation must not commit or send V38 consent');
  routeLive = true;
  const first = await activate({}, peer.profileId, bundle);
  assert.deepEqual({ first, recorded, staged, sent, signCalls },
    { first: { status: 'waiting-peer' }, recorded: 1, staged: 1, sent: 1, signCalls: 1 });
  assert.equal(recorded, 1);
  assert.equal(staged, 1);
  assert.equal(sent, 1);
  assert.equal(signCalls, 1);
  const active = await storage.transaction(tx => localActions.readAcceptedLocalSharedCommunityAction(tx,
    { consent, relayId: route.relayId, generationId: route.generationId,
      friendsDeviceId: localDeviceId, currentEpisode: async () => episodeId }));
  assert.equal(active?.action.revision, 1);
  assert.deepEqual(await activate({}, peer.profileId, bundle), { status: 'waiting-peer' });
  assert.equal(recorded, 1, 'repeat must use accepted action and not sign a second consent');
  assert.equal(signCalls, 1);
  const revoke = handlers.get('friends-common-community-revoke');
  assert.deepEqual(await revoke({}, peer.profileId, bundle), { status: 'revoked' });
  assert.equal(recorded, 2);
  assert.equal((await consentStore.readSharedCommunityConsent(tx, consent)).state, 'revoked');
  assert.equal(await storage.transaction(tx => localActions.readAcceptedLocalSharedCommunityAction(tx,
    { consent, relayId: route.relayId, generationId: route.generationId,
      friendsDeviceId: localDeviceId, currentEpisode: async () => episodeId })), null);
  assert.deepEqual(await activate({}, peer.profileId, bundle), { status: 'unavailable' });
});
