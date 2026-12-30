import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-common-community-consent.cjs';
import local from '../electron/friends-common-community-local-action.cjs';
import peer from '../electron/friends-common-community-peer-event.cjs';
import proofInput from '../electron/friends-common-community-proof-input.cjs';
import prove from '../electron/friends-common-community-prove.cjs';
import roots from '../electron/friends-root-public.cjs';

const id = digit => digit.repeat(64);
const root = () => generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const localRoot = root();
const peerRoot = root();
const consentScope = { localRoot, localProfileId: roots.friendsProfileIdForRoot(localRoot),
  peerRoot, peerProfileId: roots.friendsProfileIdForRoot(peerRoot), serverId: '1'.repeat(32),
  cutoverDigest: id('2'), communityProfileId: id('3') };
const scope = { project: 'pawtalk-123456abcdef', serverId: consentScope.serverId,
  cutoverDigest: consentScope.cutoverDigest, relayId: id('4'), generationId: id('5') };
const episodeId = id('6');
const localDeviceId = id('7');
const peerDeviceId = id('8');
const action = { version: 1, serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
  relayId: scope.relayId, generationId: scope.generationId,
  ownerFriendsProfileId: consentScope.localProfileId,
  peerFriendsProfileId: consentScope.peerProfileId,
  friendsDeviceId: localDeviceId, friendsRosterHead: id('9'),
  communityProfileId: consentScope.communityProfileId, communityDeviceId: id('a'), grantId: 'own-grant',
  purpose: 'shared-community-card-v1', state: 'active', revision: 1,
  issuedAtMs: 100, expiresAtMs: 100_000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };
const peerAction = { ...action, ownerFriendsProfileId: consentScope.peerProfileId,
  peerFriendsProfileId: consentScope.localProfileId, friendsDeviceId: peerDeviceId,
  friendsRosterHead: id('b'), communityProfileId: id('c'), communityDeviceId: id('d'),
  grantId: 'peer-grant', revision: 3 };
const options = { consent: consentScope, scope, localDeviceId, peerDeviceId,
  policyRevision: 7, policyDigest: id('e'), nonce: id('f'),
  nowMs: 1000, expiresAtMs: 5000,
  currentEpisode: async () => episodeId };

function store() {
  const records = new Map();
  return { records, tx: {
    async getState(space, key) { const raw = records.get(`${space}.${key}`); return raw ? Buffer.from(raw) : null; },
    async putState(space, key, raw) { records.set(`${space}.${key}`, Buffer.from(raw)); },
  } };
}

test('proof input joins exact local ACK and E2EE peer candidate only in current episode', async () => {
  const { tx } = store();
  await consent.stageSharedCommunityConsent(tx, consentScope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: options.currentEpisode });
  await local.recordAcceptedLocalSharedCommunityAction(tx,
    { consent: consentScope, action, episodeId, relayRevision: 1,
      currentEpisode: options.currentEpisode });
  const candidateScope = { localProfileId: consentScope.localProfileId,
    peerProfileId: consentScope.peerProfileId, peerDeviceId,
    relayId: scope.relayId, generationId: scope.generationId };
  await peer.storeSharedCommunityPeerCandidate(tx, candidateScope,
    { version: 1, episodeId, action: peerAction, packetDigest: id('0'), receivedAtMs: 900 });
  const first = await proofInput.readSharedCommunityProofInput(tx, options);
  assert.equal(first.storedRequest.firstRevision + first.storedRequest.secondRevision, 4);
  assert.equal(first.peerPacketDigest, id('0'));
  assert.equal(proofInput.sameSharedCommunityProofInput(first,
    await proofInput.readSharedCommunityProofInput(tx, options)), true);
  await assert.rejects(proofInput.readSharedCommunityProofInput(tx,
    { ...options, currentEpisode: async () => id('1') }));
  await assert.rejects(proofInput.readSharedCommunityProofInput(tx,
    { ...options, peerDeviceId: id('1') }));
  await consent.stageSharedCommunityConsent(tx, consentScope,
    { state: 'revoked', episodeId, expectedRevision: 1, nowMs: 101,
      currentEpisode: async () => null });
  await assert.rejects(proofInput.readSharedCommunityProofInput(tx, options));
});

test('proof attempt rechecks candidate at HTTPS handoff and never displays an unverified reply', async () => {
  const { tx } = store();
  const storage = { transaction: work => work(tx) };
  await consent.stageSharedCommunityConsent(tx, consentScope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: options.currentEpisode });
  await local.recordAcceptedLocalSharedCommunityAction(tx,
    { consent: consentScope, action, episodeId, relayRevision: 1,
      currentEpisode: options.currentEpisode });
  await peer.storeSharedCommunityPeerCandidate(tx,
    { localProfileId: consentScope.localProfileId,
      peerProfileId: consentScope.peerProfileId, peerDeviceId,
      relayId: scope.relayId, generationId: scope.generationId },
    { version: 1, episodeId, action: peerAction, packetDigest: id('0'), receivedAtMs: 900 });
  let observed = episodeId;
  let handoffs = 0;
  const request = { storage, consent: consentScope, scope, localDeviceId, peerDeviceId,
    localProfileId: consentScope.localProfileId, peerProfileId: consentScope.peerProfileId,
    localRoot, currentEpisode: async () => observed,
    readPolicyHead: async () => ({ revision: 7, digest: id('e') }),
    withCurrent: callback => callback(), requireCurrent: () => true,
    clock: () => 1000 };
  const mailbox = { async proveCommonCommunityV3(_request, guard) {
    await guard.withSend(() => { handoffs++; });
    return { proof: {}, hostAttestation: {} };
  } };
  assert.deepEqual(await prove.proveCurrentSharedCommunity({ ...request, mailbox }),
    { status: 'unavailable' });
  assert.equal(handoffs, 1);
  observed = id('1');
  assert.deepEqual(await prove.proveCurrentSharedCommunity({ ...request, mailbox }),
    { status: 'unavailable' });
  assert.equal(handoffs, 1);
});
