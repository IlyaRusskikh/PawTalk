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
import { createNativeTemporaryRendezvousSender } from '../electron/friends-native-temporary-rendezvous-sender.cjs';
import { nativeInteractiveScope } from '../electron/friends-native-interactive-scope.cjs';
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
  assert.equal(await readTemporaryRouteRendezvousReceipt({}, address), null,
    'legacy ordinary-text test transactions have no protected state namespace');
  await assert.rejects(readTemporaryRouteRendezvousReceipt({ getState: async () => Buffer.from('{') }, address),
    'a malformed protected receipt still fails closed when the namespace exists');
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

test('a Relay ACK after protected B choice revocation cannot be reported as a committed rendezvous', async t => {
  const sender = root(), recipient = root();
  const records = new Map();
  const storage = storageFor(sender.profileId, records);
  t.after(() => storage.close());
  const route = { origin: 'https://carrier.example', tlsFingerprint: id(20), relayId: id(21), generationId: id(22) };
  const context = { localProfileId: sender.profileId, localDeviceId: id(23),
    peerProfileId: recipient.profileId, peerDeviceId: id(24), route };
  const routeBinding = { digest: id(25), sendRevision: 1, receiveRevision: 1 };
  const carrier = nativeInteractiveScope({ context, routeBinding }, true).recipientAuthorization;
  const selected = { revision: 1, episodeId: id(26), serverId: room.serverId,
    authorityId: room.authorityId, relayId: room.relayId, generationId: room.generationId };
  const address = { senderProfileId: sender.profileId, senderDeviceId: context.localDeviceId,
    recipientProfileId: recipient.profileId, recipientDeviceId: context.peerDeviceId, envelopeId: id(27) };
  const prepared = prepareTemporaryRouteRendezvous({ address, episodeId: selected.episodeId, carrier, room,
    rendezvous: { id: id(28), expiresAtMs: now + 5000 }, revision: 1,
    issuedAtMs: now, expiresAtMs: now + 6000, root: sender.key });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const key = [sender.profileId, context.localDeviceId, recipient.profileId, context.peerDeviceId].join('.');
  const packet = { version: 1, proof, carrierDigest: routeBinding.digest, choiceRevision: 1,
    envelopeExpiresAtMs: now + 4000, accepted: false, ciphertext: Buffer.from([2, 1, 2]).toString('base64') };
  await storage.transaction(tx => tx.putState('friends-temp-route-outbox', key, Buffer.from(JSON.stringify(packet))));
  let submitted = 0;
  const lease = { context, routeBinding, pin: 'qualified', requireCurrent: () => true,
    verifyPair: async () => true, withCurrent: work => work(),
    mailbox: { async submit(_packet, options) {
      await options.withSend(() => { submitted++; });
      return 1;
    } } };
  const senderService = createNativeTemporaryRendezvousSender({ api: {},
    identity: { issueTemporaryRouteRendezvous() {} }, devices: { get: async () => ({
      profileId: sender.profileId, deviceId: context.localDeviceId }) },
    acquireCarrier: async () => lease,
    choice: { readCurrent: async () => selected,
      withCurrentHandoff: async (_scope, start) => { start(); return true; },
      withCurrentTransaction: async () => null }, clock: () => now + 1 });
  const result = await senderService.submit({ storage, profileId: sender.profileId,
    peerId: recipient.profileId, peerDeviceId: context.peerDeviceId,
    signal: new AbortController().signal, requireCurrent: () => true });
  assert.deepEqual(result, { status: 'unavailable' });
  assert.equal(submitted, 1, 'the ACK may arrive before the local revoke');
  const saved = await storage.transaction(tx => tx.getState('friends-temp-route-outbox', key));
  assert.equal(JSON.parse(saved.toString('utf8')).accepted, false,
    'a missing protected post-ACK commit cannot be called submitted');
  saved.fill(0);
});
