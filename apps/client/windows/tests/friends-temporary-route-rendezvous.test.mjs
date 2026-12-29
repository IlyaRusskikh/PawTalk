import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { acceptedFriendsEpisode } from '../electron/friends-accepted-episode.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { prepareTemporaryRouteRendezvous, readSignedTemporaryRouteRendezvous,
  encodeTemporaryRouteRendezvous, decodeTemporaryRouteRendezvous,
  stageTemporaryRouteRendezvousFromTransaction, readCurrentTemporaryRouteRendezvousFromTransaction }
  from '../electron/friends-temporary-route-rendezvous.cjs';
import { prepareRelayRouteProposal } from '../electron/dm-relay-route-proposal.cjs';
import { createTemporaryRouteRendezvousReceiver, readTemporaryRouteRendezvousReceipt }
  from '../electron/friends-temporary-route-rendezvous-receive.cjs';

const id = value => value.toString(16).padStart(64, '0');
const now = 1_700_000_000_000;
const room = { serverId: 'a'.repeat(32), authorityId: id(1), relayId: id(2), generationId: id(3) };

function root() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  return { key, privateKey, profileId: friendsProfileIdForRoot(key) };
}

function storageFor(profileId, records) {
  let writing;
  return new DMTransactionalState({
    begin() { writing = new Map(records); },
    commit() { records.clear(); for (const [key, value] of writing) records.set(key, value); },
    rollback() { writing = undefined; },
    get(key) { return writing.has(key) ? Buffer.from(writing.get(key)) : null; },
    put(key, value) { writing.set(key, Buffer.from(value)); },
    remove(key) { writing.delete(key); }, close() {},
  }, profileId);
}

test('private-room rendezvous binds a signed accepted episode and exact room without relaxing public proposal origins', async t => {
  const sender = root(), recipient = root();
  const records = new Map();
  let storage = storageFor(recipient.profileId, records);
  t.after(() => storage.close());
  const address = { senderProfileId: sender.profileId, senderDeviceId: id(4),
    recipientProfileId: recipient.profileId, recipientDeviceId: id(5), envelopeId: id(6) };
  const request = { requestId: id(7), requestDigest: id(8), senderProfileId: sender.profileId,
    recipientProfileId: recipient.profileId, issuedAtMs: now - 100, expiresAtMs: now + 30_000, status: 'accepted' };
  const pair = { localProfileId: recipient.profileId, peerProfileId: sender.profileId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: now - 50, friendSinceMs: now - 50, requests: [request] };
  const episodeId = acceptedFriendsEpisode(pair, recipient.profileId, sender.profileId);
  assert.equal(await storage.transaction(tx => new FriendsPairStore({ storage,
    localProfileId: recipient.profileId }).compareAndSetPairFromTransaction(tx,
    recipient.profileId, sender.profileId, null, { peerRoot: sender.key, peerTrust: 'tofu', pair })), true);
  const carrier = id(9);
  const claim = { address, episodeId, carrier, room, rendezvous: { id: id(10), expiresAtMs: now + 5000 },
    revision: 1, issuedAtMs: now, expiresAtMs: now + 6000, root: sender.key };
  const prepared = prepareTemporaryRouteRendezvous(claim);
  assert.ok(prepared);
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const bytes = encodeTemporaryRouteRendezvous(proof);
  assert.deepEqual(decodeTemporaryRouteRendezvous(bytes), proof);
  const stage = (body, selectedRoom = room, at = now + 1) => storage.transaction(tx =>
    stageTemporaryRouteRendezvousFromTransaction(tx, { storage, address, plaintext: body,
      carrier, room: selectedRoom, nowMs: at }));
  assert.equal(await stage(bytes, { ...room, authorityId: id(11) }), null);
  assert.deepEqual(await stage(bytes), proof);
  assert.deepEqual(await stage(bytes), proof, 'the same protected packet may be retried exactly');
  const receiver = createTemporaryRouteRendezvousReceiver({ storage, address, carrier, clock: () => now + 2,
    whisperType: 2, requireCurrent: () => true, verifyPair: async () => true });
  assert.equal(receiver.isEstablishedPacket(Buffer.from([2])), true);
  assert.deepEqual(await storage.transaction(tx => receiver.stage(tx, address, bytes, id(14), now + 4000)),
    { kind: 'friends-temporary-route-rendezvous', duplicate: false });
  const receipt = await storage.transaction(tx => readTemporaryRouteRendezvousReceipt(tx, address));
  assert.equal(receipt.digest, id(14));
  assert.deepEqual(await storage.transaction(tx => receiver.retry(tx, address, receipt, id(14), now + 4000)),
    { kind: 'friends-temporary-route-rendezvous', duplicate: true });
  await assert.rejects(storage.transaction(tx => receiver.retry(tx, address, receipt, id(15), now + 4000)));
  await storage.close();
  storage = storageFor(recipient.profileId, records);
  assert.deepEqual(await storage.transaction(tx => readCurrentTemporaryRouteRendezvousFromTransaction(tx, {
    storage, address, carrier, room, nowMs: now + 2 })), proof);
  assert.equal(readSignedTemporaryRouteRendezvous({ ...proof, rendezvous: { ...proof.rendezvous, id: id(12) } }), null);
  assert.equal(readSignedTemporaryRouteRendezvous({ ...proof, room: { ...room, serverId: 'b'.repeat(32) } }), null);
  assert.equal(decodeTemporaryRouteRendezvous(Buffer.concat([bytes, Buffer.from(' ')])), null);
  const pairStore = new FriendsPairStore({ storage, localProfileId: recipient.profileId });
  const prior = await pairStore.readPair(recipient.profileId, sender.profileId);
  const { decision, nextState } = applyFriendshipEvent({ localProfileId: recipient.profileId,
    peerProfileId: sender.profileId, previous: prior.pair,
    event: { kind: 'block', actorProfileId: recipient.profileId, expectedRevision: prior.pair.revision },
    nowMs: now + 3, maximumRequests: 8 });
  assert.equal(decision, 'blocked');
  assert.equal(await storage.transaction(tx => pairStore.compareAndSetPairFromTransaction(tx,
    recipient.profileId, sender.profileId, prior, { ...prior, pair: nextState })), true);
  assert.equal(await storage.transaction(tx => readCurrentTemporaryRouteRendezvousFromTransaction(tx, {
    storage, address, carrier, room, nowMs: now + 4 })), null,
  'a saved rendezvous cannot restore a locally closed friendship episode');
  await assert.rejects(storage.transaction(tx => receiver.retry(tx, address, receipt, id(14), now + 4000)),
    'a receipt must not reopen an episode after a local block');
  assert.equal(await stage(bytes, room, now + 5000), null, 'expired rendezvous cannot be staged again');
  assert.equal(await storage.transaction(tx => readCurrentTemporaryRouteRendezvousFromTransaction(tx, {
    storage, address, carrier, room, nowMs: now + 5000 })), null);
  assert.equal(prepareRelayRouteProposal({ address, episodeId, carrier,
    route: { relayId: room.relayId, generationId: room.generationId,
      origin: 'https://127.0.0.1', tlsFingerprint: id(13) },
    rendezvous: claim.rendezvous, revision: 1, issuedAtMs: now, expiresAtMs: now + 6000, root: sender.key }), null,
  'the public proposal format still rejects a private origin');
});
