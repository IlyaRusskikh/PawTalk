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
