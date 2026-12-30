import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import requestProof from '../electron/friends-request-proof.cjs';
import relationship from '../electron/friends-relationship-proof.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import pins from '../electron/friends-common-community-host-pin.cjs';
import consent from '../electron/friends-common-community-consent.cjs';
import card from '../electron/friends-common-community-current-card.cjs';
import storedProof from '../electron/friends-common-community-stored-proof.cjs';

const nowMs = 1_700_000_000_000;
const key = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const profileId = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  return { privateKey, root, profileId };
};
const local = key();
const peer = key();
const host = generateKeyPairSync('ed25519');
const hostKey = host.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
const scope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32), cutoverDigest: '2'.repeat(64),
  relayId: '3'.repeat(64), generationId: '4'.repeat(64) };

function storage() {
  const records = new Map();
  const tx = {
    async getState(space, id) { const saved = records.get(`${space}.${id}`); return saved ? Buffer.from(saved) : null; },
    async putState(space, id, bytes) { records.set(`${space}.${id}`, Buffer.from(bytes)); },
    async insertState(space, id, bytes) {
      assert.equal(records.has(`${space}.${id}`), false);
      records.set(`${space}.${id}`, Buffer.from(bytes));
    },
    async removeState(space, id) { records.delete(`${space}.${id}`); },
  };
  return { records, transaction: work => work(tx) };
}

async function fixture() {
  const db = storage();
  const proposal = { requestId: 'a'.repeat(64), senderProfileId: local.profileId,
    senderRoot: local.root, recipientProfileId: peer.profileId,
    issuedAtMs: nowMs - 2000, expiresAtMs: nowMs + 60_000 };
  const frame = signatureFrame('pawtalk-friends-private-request-proof-prototype-v1',
    proposal.requestId, proposal.senderProfileId, proposal.senderRoot, proposal.recipientProfileId,
    String(proposal.issuedAtMs), String(proposal.expiresAtMs));
  const signed = { ...proposal, signature: sign(null, frame, local.privateKey).toString('base64url') };
  const checked = await requestProof.verifyPrivateFriendRequest({ proof: signed,
    expectedSenderProfileId: local.profileId, expectedRecipientProfileId: peer.profileId,
    pinnedSenderRoot: local.root, nowMs: nowMs - 1000 });
  assert.equal(checked.status, 'verified');
  const acceptance = requestProof.preparePrivateFriendResolution({ request: checked.request, kind: 'accept',
    actorProfileId: peer.profileId, actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const accepted = { ...acceptance.proof,
    signature: sign(null, acceptance.frame, peer.privateKey).toString('base64url') };
  const pair = { localProfileId: local.profileId, peerProfileId: peer.profileId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: nowMs - 1000, friendSinceMs: nowMs - 1000,
    requests: [{ requestId: proposal.requestId, requestDigest: checked.request.requestDigest,
      senderProfileId: local.profileId, recipientProfileId: peer.profileId,
      issuedAtMs: proposal.issuedAtMs, expiresAtMs: proposal.expiresAtMs, status: 'accepted' }] };
  const pairs = new pairStore.FriendsPairStore({ storage: db, localProfileId: local.profileId });
  await db.transaction(async tx => {
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, local.profileId, peer.profileId, null,
      { peerRoot: peer.root, peerTrust: 'tofu', pair }), true);
    const evidence = { localProfileId: local.profileId, peerProfileId: peer.profileId, pair, nowMs };
    assert.equal(await relationship.saveFriendsRelationshipRequestFromTransaction(tx,
      { ...evidence, proof: signed }), true);
    assert.equal(await relationship.saveFriendsRelationshipAcceptanceFromTransaction(tx,
      { ...evidence, proof: accepted }), true);
  });
  const episodeId = (await db.transaction(tx => relationship.readFriendsRelationshipEvidenceFromTransaction(tx,
    { localProfileId: local.profileId, peerProfileId: peer.profileId, pair, nowMs }))).episodeId;
  const own = { friendsProfileId: local.profileId, friendsDeviceId: '5'.repeat(64),
    friendsRosterHead: '6'.repeat(64), grantId: 'own-grant',
    communityProfileId: '7'.repeat(64) };
  await db.transaction(async tx => {
    await pins.installManuallyConfirmedCommonCommunityHostPin(tx, { localProfileId: local.profileId,
      scope, publicKey: hostKey.toString('base64url'),
      confirmedIssuerKeyId: createHash('sha256').update(hostKey).digest('hex') });
    await consent.stageSharedCommunityConsent(tx, { localProfileId: local.profileId,
      localRoot: local.root, peerProfileId: peer.profileId, peerRoot: peer.root,
      serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
      communityProfileId: own.communityProfileId }, { state: 'active', episodeId,
      expectedRevision: 0, nowMs, currentEpisode: async () => episodeId });
  });
  return { db, own, episodeId };
}

test('shared Community card stays hidden without both signed current consents and Host proof', async () => {
  const { db, own, episodeId } = await fixture();
  const base = { storage: db, localProfileId: local.profileId, peerProfileId: peer.profileId,
    localRoot: local.root, scope, request: { serverId: scope.serverId, first: own,
      second: { friendsProfileId: peer.profileId, friendsDeviceId: '8'.repeat(64) } },
    proof: { serverId: scope.serverId }, hostAttestation: { expiresAtMs: nowMs + 1000 },
    resolveCurrentCommunityDevice: async () => null, requireCurrent: () => true,
    clock: () => nowMs };
  const authority = await db.transaction(tx => card.readCurrentCommonCommunityCardAuthority(tx,
    { ...base, nowMs }));
  assert.equal(authority.episodeId, episodeId);
  assert.equal(authority.pin.issuerKeyId, createHash('sha256').update(hostKey).digest('hex'));
  const closureKey = `friends-relationship-closure.${local.profileId}.${peer.profileId}`;
  db.records.set(closureKey, Buffer.from(JSON.stringify({ version: 1,
    data: { episodeId, revision: 2 } })));
  assert.equal(await db.transaction(tx => card.readCurrentCommonCommunityCardAuthority(tx,
    { ...base, nowMs })), null);
  db.records.delete(closureKey);
  assert.deepEqual(await card.verifyCurrentCommonCommunityCard(base), { status: 'unavailable' });
  assert.deepEqual(await card.verifyCurrentCommonCommunityCard({ ...base,
    request: { ...base.request, second: { ...base.request.second, friendsProfileId: '9'.repeat(64) } } }),
  { status: 'unavailable' });
  await db.transaction(tx => consent.stageSharedCommunityConsent(tx, { localProfileId: local.profileId,
    localRoot: local.root, peerProfileId: peer.profileId, peerRoot: peer.root,
    serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    communityProfileId: own.communityProfileId }, { state: 'revoked', episodeId,
    expectedRevision: 1, nowMs: nowMs + 1, currentEpisode: async () => null }));
  assert.equal(await db.transaction(tx => card.readCurrentCommonCommunityCardAuthority(tx,
    { ...base, nowMs: nowMs + 1 })), null);
  assert.deepEqual(await card.verifyCurrentCommonCommunityCard(base), { status: 'unavailable' });
});

test('stored card requires matching protected local consent revision before and after Host proof', async () => {
  const { db, own, episodeId } = await fixture();
  const localParty = { ...own, communityDeviceId: '9'.repeat(64), signature: '' };
  const peerParty = { friendsProfileId: peer.profileId, friendsDeviceId: 'a'.repeat(64),
    friendsRosterHead: 'b'.repeat(64), grantId: 'peer-grant',
    communityProfileId: 'c'.repeat(64), communityDeviceId: 'd'.repeat(64), signature: '' };
  const sorted = [localParty, peerParty].sort((a, b) => a.friendsProfileId.localeCompare(b.friendsProfileId));
  const request = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    relayId: scope.relayId, generationId: scope.generationId, policyRevision: 3,
    policyDigest: 'e'.repeat(64), nonce: 'f'.repeat(64), expiresAtMs: nowMs + 30_000,
    first: sorted[0], second: sorted[1] };
  const ownFirst = request.first.friendsProfileId === local.profileId;
  const storedRequest = { version: 3, request,
    firstRevision: ownFirst ? 1 : 2, secondRevision: ownFirst ? 2 : 1 };
  const digest = storedProof.storedRequestDigest(storedRequest);
  const head = { sequence: 4, operationId: '1'.repeat(64), authorityDigest: '2'.repeat(64) };
  const proof = { version: 3, requestDigest: digest, nonce: request.nonce,
    first: request.first, second: request.second,
    firstRevision: storedRequest.firstRevision, secondRevision: storedRequest.secondRevision,
    expiresAtMs: nowMs + 20_000, authorityHead: head };
  const issuerKeyId = createHash('sha256').update(hostKey).digest('hex');
  const hostAttestation = { schema: 1, scope, head, requestDigest: digest,
    proofNonce: request.nonce, expiresAtMs: nowMs + 4000, issuerKeyId };
  const frame = signatureFrame('pawtalk-community-disclosure-client-attestation-v1',
    ...Object.values(scope), String(head.sequence), head.operationId, head.authorityDigest,
    digest, request.nonce, String(hostAttestation.expiresAtMs), issuerKeyId);
  hostAttestation.signature = sign(null, frame, host.privateKey).toString('base64url');
  const input = { storage: db, localProfileId: local.profileId, peerProfileId: peer.profileId,
    localRoot: local.root, scope, storedRequest, proof, hostAttestation,
    requireCurrent: () => true, clock: () => nowMs };
  assert.deepEqual(await card.verifyCurrentStoredCommonCommunityCard(input),
    { status: 'ready', serverId: scope.serverId, expiresAtMs: nowMs + 4000 });
  assert.deepEqual(await card.verifyCurrentStoredCommonCommunityCard({ ...input,
    storedRequest: { ...storedRequest, firstRevision: storedRequest.firstRevision + 1 } }),
  { status: 'unavailable' });
  await db.transaction(tx => consent.stageSharedCommunityConsent(tx, { localProfileId: local.profileId,
    localRoot: local.root, peerProfileId: peer.profileId, peerRoot: peer.root,
    serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    communityProfileId: own.communityProfileId }, { state: 'revoked', episodeId,
    expectedRevision: 1, nowMs: nowMs + 1, currentEpisode: async () => null }));
  assert.deepEqual(await card.verifyCurrentStoredCommonCommunityCard(input), { status: 'unavailable' });
});
