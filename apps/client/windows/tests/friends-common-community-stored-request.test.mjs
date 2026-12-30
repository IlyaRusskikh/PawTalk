import assert from 'node:assert/strict';
import test from 'node:test';
import builder from '../electron/friends-common-community-stored-request.cjs';
import proof from '../electron/friends-common-community-stored-proof.cjs';

const id = digit => digit.repeat(64);
const scope = { project: 'pawtalk-123456abcdef', serverId: '1'.repeat(32),
  cutoverDigest: id('2'), relayId: id('3'), generationId: id('4') };
const local = { version: 1, serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
  relayId: scope.relayId, generationId: scope.generationId,
  ownerFriendsProfileId: id('a'), peerFriendsProfileId: id('b'),
  friendsDeviceId: id('c'), friendsRosterHead: id('d'),
  communityProfileId: id('e'), communityDeviceId: id('f'), grantId: 'local-grant',
  purpose: 'shared-community-card-v1', state: 'active', revision: 3,
  issuedAtMs: 100, expiresAtMs: 100_000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };
const peer = { ...local, ownerFriendsProfileId: local.peerFriendsProfileId,
  peerFriendsProfileId: local.ownerFriendsProfileId, friendsDeviceId: id('5'),
  friendsRosterHead: id('6'), communityProfileId: id('7'), communityDeviceId: id('8'),
  grantId: 'peer-grant', revision: 5 };
const input = { scope, localAction: local, peerAction: peer,
  localProfileId: local.ownerFriendsProfileId, peerProfileId: peer.ownerFriendsProfileId,
  localDeviceId: local.friendsDeviceId, peerDeviceId: peer.friendsDeviceId,
  policyRevision: 7, policyDigest: id('9'), nonce: id('0'), nowMs: 1000, expiresAtMs: 5000 };

test('v3 request uses two exact signed actions but sends no signatures or friendship episode to Relay', () => {
  const stored = builder.prepareSharedCommunityStoredRequest(input);
  assert.equal(stored.firstRevision, 3);
  assert.equal(stored.secondRevision, 5);
  assert.equal(stored.request.first.signature, '');
  assert.equal(stored.request.second.signature, '');
  assert.equal(stored.request.first.grantId, 'local-grant');
  assert.equal(stored.request.second.grantId, 'peer-grant');
  assert.equal(JSON.stringify(stored).includes('episode'), false);
  assert.match(proof.storedRequestDigest(stored), /^[a-f0-9]{64}$/);
  const reversed = builder.prepareSharedCommunityStoredRequest({ ...input,
    localAction: peer, peerAction: local,
    localProfileId: peer.ownerFriendsProfileId, peerProfileId: local.ownerFriendsProfileId,
    localDeviceId: peer.friendsDeviceId, peerDeviceId: local.friendsDeviceId });
  assert.deepEqual(reversed, stored);
  // The action deadline bounds ledger admission, not a consent that the Host
  // already accepted. A fresh proof can still name its current revision.
  assert.deepEqual(builder.prepareSharedCommunityStoredRequest({ ...input,
    nowMs: 200_000, expiresAtMs: 205_000 }),
  { ...stored, request: { ...stored.request, expiresAtMs: 205_000 } });
});

test('v3 request rejects stale actions, mismatched devices, route and reused Community identity', () => {
  for (const change of [
    { peerDeviceId: id('1') },
    { peerAction: { ...peer, ownerFriendsProfileId: id('1') } },
    { peerAction: { ...peer, communityProfileId: local.communityProfileId } },
    { peerAction: { ...peer, state: 'revoked', grantId: '', communityDeviceId: '', communitySignature: '' } },
    { scope: { ...scope, generationId: id('1') } },
    { expiresAtMs: 61_001 },
  ]) assert.throws(() => builder.prepareSharedCommunityStoredRequest({ ...input, ...change }));
});
