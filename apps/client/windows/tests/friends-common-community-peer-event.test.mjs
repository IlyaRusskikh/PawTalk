import assert from 'node:assert/strict';
import test from 'node:test';
import peer from '../electron/friends-common-community-peer-event.cjs';
import receive from '../electron/friends-common-community-peer-receive.cjs';

const id = digit => digit.repeat(64);
const route = { relayId: id('1'), generationId: id('2') };
const address = { envelopeId: id('3'), senderProfileId: id('4'), senderDeviceId: id('5'),
  recipientProfileId: id('6'), recipientDeviceId: id('7') };
const episodeId = id('8');
const action = { version: 1, serverId: '9'.repeat(32), cutoverDigest: id('a'), ...route,
  ownerFriendsProfileId: address.senderProfileId, peerFriendsProfileId: address.recipientProfileId,
  friendsDeviceId: address.senderDeviceId, friendsRosterHead: id('b'),
  communityProfileId: id('c'), communityDeviceId: id('d'), grantId: 'grant-1',
  purpose: 'shared-community-card-v1', state: 'active', revision: 1,
  issuedAtMs: 1_700_000_000_000, expiresAtMs: 1_700_000_030_000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };
const packetDigest = id('e');
const scope = { localProfileId: address.recipientProfileId,
  peerProfileId: address.senderProfileId, peerDeviceId: address.senderDeviceId, ...route };

function storage() {
  const records = new Map();
  return { records,
    async getState(space, key) { const raw = records.get(`${space}.${key}`); return raw ? Buffer.from(raw) : null; },
    async putState(space, key, bytes) { records.set(`${space}.${key}`, Buffer.from(bytes)); },
    async insertState(space, key, bytes) {
      assert.equal(records.has(`${space}.${key}`), false);
      records.set(`${space}.${key}`, Buffer.from(bytes));
    },
    async encryptReceipt() { return Buffer.from('receipt'); },
  };
}

test('E2EE peer descriptor is canonical, exact-addressed and contains no Relay-visible fields', () => {
  const plaintext = peer.encodeSharedCommunityPeerEvent(address, { action, episodeId });
  assert.deepEqual(peer.decodeSharedCommunityPeerEvent(address, plaintext), { action, episodeId });
  assert.throws(() => peer.decodeSharedCommunityPeerEvent({ ...address, recipientDeviceId: id('f') }, plaintext));
  assert.throws(() => peer.decodeSharedCommunityPeerEvent(address,
    Buffer.from(JSON.stringify({ ...JSON.parse(plaintext), extra: 1 }))));
  assert.throws(() => peer.encodeSharedCommunityPeerEvent(address,
    { action: { ...action, peerFriendsProfileId: id('f') }, episodeId }));
  assert.throws(() => peer.encodeSharedCommunityPeerEvent(address,
    { action: { ...action, friendsSignature: '' }, episodeId }));
});

test('peer descriptor is only a protected candidate; revoke wins and old active cannot return', async () => {
  const tx = storage();
  let currentEpisode = episodeId;
  const receiver = receive.createSharedCommunityPeerReceiver({ ...route,
    verifyPair: async () => true, acceptedEpisode: async () => currentEpisode,
    requireCurrent: () => true, clock: () => 1_700_000_001_000 });
  const plaintext = peer.encodeSharedCommunityPeerEvent(address, { action, episodeId });
  assert.deepEqual(await receiver.stage(tx, address, plaintext, packetDigest),
    { kind: peer.kind, duplicate: false, receipt: Buffer.from('receipt') });
  const first = await peer.readSharedCommunityPeerCandidate(tx, scope);
  assert.equal(first.action.revision, 1);
  assert.equal(first.action.state, 'active');
  const record = await receiver.readReceipt(tx, address);
  assert.deepEqual(await receiver.retry(tx, address, record, packetDigest),
    { kind: peer.kind, duplicate: true, receipt: Buffer.from('receipt') });
  const revoke = { ...action, revision: 2, state: 'revoked', grantId: '',
    communityDeviceId: '', communitySignature: '' };
  await receiver.stage(tx, { ...address, envelopeId: id('f') },
    peer.encodeSharedCommunityPeerEvent({ ...address, envelopeId: id('f') },
      { action: revoke, episodeId }), id('f'));
  assert.equal((await peer.readSharedCommunityPeerCandidate(tx, scope)).action.state, 'revoked');
  await receiver.stage(tx, { ...address, envelopeId: id('a') },
    peer.encodeSharedCommunityPeerEvent({ ...address, envelopeId: id('a') },
      { action, episodeId }), id('a'));
  assert.equal((await peer.readSharedCommunityPeerCandidate(tx, scope)).action.state, 'revoked');
  currentEpisode = id('b');
  await assert.rejects(receiver.retry(tx, address, record, packetDigest));
  await assert.rejects(receiver.stage(tx, { ...address, envelopeId: id('c') },
    peer.encodeSharedCommunityPeerEvent({ ...address, envelopeId: id('c') },
      { action, episodeId }), id('c')));
  const newAction = { ...action, communityProfileId: id('f') };
  await receiver.stage(tx, { ...address, envelopeId: id('d') },
    peer.encodeSharedCommunityPeerEvent({ ...address, envelopeId: id('d') },
      { action: newAction, episodeId: currentEpisode }), id('d'));
  const renewed = await peer.readSharedCommunityPeerCandidate(tx, scope);
  assert.equal(renewed.episodeId, currentEpisode);
  assert.equal(renewed.action.communityProfileId, id('f'));
});
