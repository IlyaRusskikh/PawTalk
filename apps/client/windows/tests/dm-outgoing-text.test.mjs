import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import outgoing from '../electron/dm-outgoing-text.cjs';
import storage from '../electron/dm-transactional-state.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';
import dmDelivery from '../electron/dm-message-delivery.cjs';
import historyCodec from '../electron/dm-outgoing-history.cjs';
import siblingState from '../electron/friends-sibling-bootstrap-state.cjs';
import siblingAddress from '../electron/friends-sibling-bootstrap-id.cjs';
import mutations from '../electron/dm-text-mutation.cjs';
import mutationReceivers from '../electron/dm-text-mutation-receive.cjs';
import temporaryText from '../electron/dm-temporary-text-packet.cjs';

const { stageOutgoingDMText, readStagedOutgoingDMTextFromTransaction, listStagedOutgoingDMText,
  hasPendingOutgoingDMTextFromTransaction } = outgoing;
const { DMTransactionalState } = storage;
const { FriendsPairStore } = pairStore;
const { friendsProfileIdForRoot } = identity;
const { acceptDMReceipt, acceptDiscoveredDMEnvelope, copyDMAddress, encodeDMReceipt, encodeDMText } = dmDelivery;
const { addOutgoingHistoryTransfer, readOutgoingHistoryRecord, outgoingAcceptanceKey } = historyCodec;
const { createOutgoingFileHistoryRecord, addOutgoingFileHistoryTransfer, outgoingFileHistoryHasRetryCapacity } = historyCodec;
const id = digit => digit.repeat(64);
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const address = { senderProfileId: id('a'), senderDeviceId: id('b'), recipientProfileId: friendsProfileIdForRoot(peerRoot),
  recipientDeviceId: id('c'), envelopeId: id('d') };
const messageId = id('e');
const ciphertext = Buffer.from([2, 9, 10]);
const now = 100;
const expiresAtMs = 200;
const queueKey = `${address.senderProfileId}.${address.senderDeviceId}`;
const historyScope = { profileId: address.senderProfileId, peerId: address.recipientProfileId };

test('shared Community descriptor uses ordinary protected Signal outbox without becoming a text message', async t => {
  const f = await fixture(t, { expectedKind: 'friends-shared-community-consent' });
  const action = { version: 1, serverId: '1'.repeat(32), cutoverDigest: id('2'),
    relayId: id('3'), generationId: id('4'),
    ownerFriendsProfileId: address.senderProfileId, peerFriendsProfileId: address.recipientProfileId,
    friendsDeviceId: address.senderDeviceId, friendsRosterHead: id('5'),
    communityProfileId: id('6'), communityDeviceId: id('7'), grantId: 'grant-1',
    purpose: 'shared-community-card-v1', state: 'active', revision: 1,
    issuedAtMs: now, expiresAtMs: 150,
    friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };
  let valid = true;
  const options = { storage: f.options.storage, address, action, episodeId: id('8'),
    expiresAtMs, requireCurrent: () => true, authorize: async () => valid, now: () => now };
  assert.deepEqual(await outgoing.stageOutgoingDMSharedCommunity(options), { status: 'staged' });
  assert.equal(f.attempts(), 1);
  assert.deepEqual(await outgoing.stageOutgoingDMSharedCommunity(options), { status: 'already-staged' });
  assert.equal(f.attempts(), 1);
  assert.equal(f.packetContent().episodeId, id('8'));
  const page = await listStagedOutgoingDMText({ storage: f.raw, senderProfileId: address.senderProfileId,
    senderDeviceId: address.senderDeviceId, nowMs: now });
  // The generic retry worker cannot recheck revocable Community consent.
  assert.equal(page.items.length, 0);
  assert.equal(await f.raw.transaction(tx => outgoing.readStagedOutgoingDMSharedCommunityFromTransaction(tx,
    { storage: f.raw, address, nowMs: now, authorize: async () => false })), null);
  assert.ok(await f.raw.transaction(tx => outgoing.readStagedOutgoingDMSharedCommunityFromTransaction(tx,
    { storage: f.raw, address, nowMs: now, authorize: async () => true })));
  valid = false;
  assert.deepEqual(await outgoing.stageOutgoingDMSharedCommunity(options), { status: 'unavailable' });
});

test('authenticated edit before the original materializes once, and terminal deletion survives late edits and replay', async t => {
  const f = await fixture(t, { history: true });
  const original = incoming(id('6'));
  const originalPacket = Buffer.of(21);
  const originalCiphertextDigest = createHash('sha256').update(originalPacket).digest('hex');
  const binding = { originAuthorization: id('a'), recipientAuthorization: id('b') };
  const root = { originalEnvelopeId: original.envelopeId, originalCiphertextDigest, messageId, expiresAtMs };
  let wire;
  let decrypts = 0;
  const receive = (addr, packet, plaintext, authorize = () => true) => {
    wire = plaintext;
    const storage = f.raw.delivery(() => ({
      async decryptMessage() { decrypts++; return Buffer.from(wire); },
      encryptReceipt() { return Buffer.of(2, 1); },
    }));
    return acceptDiscoveredDMEnvelope({ storage, address: addr, ciphertext: packet, reportNewText: true,
      textMutation: { isEstablishedPacket: () => true, receiver: mutationReceivers.createDMTextMutationReceiver({
        binding, expiresAtMs, requireCurrent: () => true, authorize, clock: () => now,
      }) } });
  };
  const edit = incoming(id('7'));
  const editPacket = Buffer.of(22);
  const before = mutations.encodeDMTextMutation(edit, { ...root, action: 'edit', revision: 2, text: 'Updated' }, binding);
  assert.equal((await receive(edit, editPacket, before)).historyChanged, false);
  assert.equal((await receive(edit, editPacket, before)).duplicate, true);
  assert.equal(decrypts, 1);
  const rewrapped = incoming(id('1'));
  await assert.rejects(receive(rewrapped, Buffer.of(20), mutations.encodeDMTextMutation(rewrapped,
    { ...root, action: 'edit', revision: 2, text: 'Updated' }, binding)), /mutation state/i);
  assert.deepEqual((await f.raw.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now })))?.items ?? [], []);
  const arrived = await receive(original, originalPacket, encodeDMText(original, messageId, 'Original'));
  assert.equal(arrived.historyChanged, true);
  assert.equal(arrived.newTextMessageId, messageId);
  let changes = await f.raw.transaction(tx => tx.readConversationTextMutationUpdates({ ...historyScope, nowMs: now, after: 0 }));
  assert.equal(changes.items[0].text, 'Updated');
  assert.equal(changes.items[0].edited, true);
  const wrongAuthor = { ...incoming(id('8')), senderDeviceId: id('4') };
  const old = incoming(id('9'));
  const olderBody = mutations.encodeDMTextMutation(old, { ...root, action: 'edit', revision: 1, text: 'Older' }, binding);
  assert.equal((await receive(old, Buffer.of(23), olderBody)).historyChanged, false);
  await assert.rejects(receive(old, Buffer.of(24), olderBody), /mismatch|invalid/i);
  const otherOriginal = { ...original, senderDeviceId: wrongAuthor.senderDeviceId };
  await receive(otherOriginal, originalPacket, encodeDMText(otherOriginal, messageId, 'Original'));
  await assert.rejects(receive(wrongAuthor, Buffer.of(25),
    mutations.encodeDMTextMutation(wrongAuthor, { ...root, action: 'delete', revision: 3 }, binding)), /unverified.*author/i);
  const remove = incoming(id('2'));
  const deletion = mutations.encodeDMTextMutation(remove, { ...root, action: 'delete', revision: 3 }, binding);
  await assert.rejects(receive(remove, Buffer.of(26), deletion, () => false), /invalid/i);
  assert.equal((await receive(remove, Buffer.of(26), deletion)).historyChanged, true);
  const late = incoming(id('3'));
  assert.equal((await receive(late, Buffer.of(27), mutations.encodeDMTextMutation(late,
    { ...root, action: 'edit', revision: 4, text: 'Cannot return' }, binding))).historyChanged, false);
  const originalAgain = incoming(id('4'));
  await receive(originalAgain, Buffer.of(28), encodeDMText(originalAgain, messageId, 'Original'));
  const reopened = await f.reopen();
  changes = await reopened.transaction(tx => tx.readConversationTextMutationUpdates({ ...historyScope, nowMs: now, after: 1 }));
  assert.deepEqual(changes.removed, [{ direction: 'incoming', messageId }]);
  assert.deepEqual(changes.items, []);
  assert.deepEqual((await reopened.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now }))).items, []);
  const secondId = id('d');
  const secondOriginal = incoming(id('a'));
  const secondPacket = Buffer.of(33);
  const earlyDelete = incoming(id('b'));
  const restartedReceiver = restarted => restarted.delivery(() => ({
    decryptMessage: async () => Buffer.from(wire), encryptReceipt: async () => Buffer.of(2, 1),
  }));
  const afterReopen = (target, ciphertext, plaintext) => {
    wire = plaintext;
    return acceptDiscoveredDMEnvelope({ storage: restartedReceiver(reopened), address: target, ciphertext, reportNewText: true,
      textMutation: { isEstablishedPacket: () => true, receiver: mutationReceivers.createDMTextMutationReceiver({
        binding, expiresAtMs, requireCurrent: () => true, authorize: () => true, clock: () => now,
      }) } });
  };
  assert.equal((await afterReopen(earlyDelete, Buffer.of(34), mutations.encodeDMTextMutation(earlyDelete, {
    ...root, messageId: secondId, originalEnvelopeId: secondOriginal.envelopeId,
    originalCiphertextDigest: createHash('sha256').update(secondPacket).digest('hex'), action: 'delete', revision: 1,
  }, binding))).historyChanged, false);
  const hiddenOriginal = await afterReopen(secondOriginal, secondPacket, encodeDMText(secondOriginal, secondId, 'Deleted before arrival'));
  assert.equal(hiddenOriginal.historyChanged, true);
  assert.equal(hiddenOriginal.newTextMessageId, undefined);
  assert.deepEqual((await reopened.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now }))).items, []);
});

test('a pending deletion cannot suppress the original after its deadline during materialization', async t => {
  for (const boundary of ['authorization', 'write']) await t.test(boundary, async t => {
    const f = await fixture(t, { history: true });
    const original = incoming(id('6'));
    const deletion = incoming(id('7'));
    const originalPacket = Buffer.of(21);
    const binding = { originAuthorization: id('a'), recipientAuthorization: id('b') };
    let at = now;
    function receive(target, ciphertext, plaintext, authorize, afterWrite) {
      const delivery = f.raw.delivery(() => ({
        decryptMessage: async () => Buffer.from(plaintext), encryptReceipt: async () => Buffer.of(2, 1),
      }));
      const storage = afterWrite ? { transaction: (callback, beforeCommit) => delivery.transaction(tx => callback({
        ...tx, async applyIncomingTextMutation(...args) {
          const result = await tx.applyIncomingTextMutation(...args);
          afterWrite();
          return result;
        },
      }), beforeCommit) } : delivery;
      return acceptDiscoveredDMEnvelope({ storage, address: target, ciphertext, reportNewText: true,
        textMutation: { isEstablishedPacket: () => true, receiver: mutationReceivers.createDMTextMutationReceiver({
          binding, expiresAtMs, requireCurrent: () => true, authorize, clock: () => at,
        }) } });
    }
    await receive(deletion, Buffer.of(22), mutations.encodeDMTextMutation(deletion, { messageId,
      originalEnvelopeId: original.envelopeId, originalCiphertextDigest: createHash('sha256').update(originalPacket).digest('hex'),
      expiresAtMs, action: 'delete', revision: 1,
    }, binding), () => true);
    const text = encodeDMText(original, messageId, 'Original is still available');
    const expire = () => { at = expiresAtMs; };
    const timeline = () => f.raw.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: at }));
    if (boundary === 'write') {
      await assert.rejects(receive(original, originalPacket, text, () => true, expire), /mutation state/i);
      assert.deepEqual((await timeline())?.items ?? [], []);
    }
    const result = await receive(original, originalPacket, text, () => {
      if (boundary === 'authorization') expire();
      return true;
    });
    assert.equal(result.newTextMessageId, messageId);
    assert.equal((await timeline()).items[0].text, 'Original is still available');
  });
});

test('one authorized author cannot occupy the pending text mutation budget of other contacts', async t => {
  const f = await fixture(t, { history: true });
  const binding = { originAuthorization: id('a'), recipientAuthorization: id('b') };
  const receiver = mutationReceivers.createDMTextMutationReceiver({
    binding, expiresAtMs, requireCurrent: () => true, authorize: () => true, clock: () => now,
  });
  const insert = (index, actor = address.recipientProfileId) => {
    const rootId = index.toString(16).padStart(64, '0');
    const envelope = (index + 200).toString(16).padStart(64, '0');
    const packet = { ...incoming(envelope), senderProfileId: actor };
    const mutation = { originalEnvelopeId: rootId, originalCiphertextDigest: id('9'), messageId: rootId, expiresAtMs,
      action: 'edit', revision: 1, text: 'Pending edit' };
    return f.raw.delivery(() => ({ encryptReceipt: async () => Buffer.of(2, 1) })).transaction(tx =>
      receiver.stage(tx, packet, mutations.encodeDMTextMutation(packet, mutation, binding), id('5')));
  };
  for (let index = 1; index <= 6; index++) assert.equal((await insert(index)).historyChanged, false);
  await assert.rejects(() => insert(7), /mutation state/i);
  assert.equal((await insert(7, id('1'))).historyChanged, false);
});

test('a first durable logical text alone can notify, and receipt replay or committed read cannot qualify', async t => {
  const f = await fixture(t, { history: true });
  const first = incoming(id('6'));
  const retry = incoming(id('7'));
  let wire = first;
  const body = 'protected incoming text';
  const receiver = f.raw.delivery(() => ({
    async decryptMessage() { return encodeDMText(wire, messageId, body); },
    encryptReceipt() { return Buffer.of(2, 1); },
  }));
  const receive = (next, ciphertext) => {
    wire = next;
    return acceptDiscoveredDMEnvelope({ storage: receiver, address: next, ciphertext: Buffer.of(ciphertext), reportNewText: true });
  };
  const scope = { ...historyScope, messageId };
  const unread = store => store.transaction(tx => tx.hasUnreadIncomingText(scope));
  assert.equal(await unread(f.raw), false);
  assert.equal((await receive(first, 9)).newTextMessageId, messageId);
  assert.equal(await unread(f.raw), true);
  assert.equal((await receive(first, 9)).newTextMessageId, undefined);
  assert.equal((await receive(retry, 10)).newTextMessageId, undefined);
  const reopened = await f.reopen();
  assert.equal(await unread(reopened), true);
  await reopened.transaction(tx => tx.markIncomingRead({ ...historyScope, through: 1 }));
  assert.equal(await unread(reopened), false);
});

test('loss of a submit response or historical evidence cannot authorize text retry after reopening', async t => {
  const f = await fixture(t, { history: true });
  const scope = { ...historyScope, messageId, localDeviceId: address.senderDeviceId, friendSinceMs: 1, nowMs: expiresAtMs };
  await f.stage();
  await f.raw.transaction(tx => historyCodec.retainTextRetryOrigin(tx, scope));
  const status = store => store.transaction(tx => tx.readOutgoingHistoryDelivery(scope));
  assert.deepEqual(await status(f.raw), { messageId, deliveryStatus: 'expired', canRetryText: true });
  await f.raw.transaction(tx => tx.removeState('dm-text-dispatch', outgoingAcceptanceKey(address)));
  assert.deepEqual(await status(f.raw), { messageId, deliveryStatus: 'delivery-uncertain' });
  assert.equal(await f.raw.transaction(tx => tx.prepareExpiredOutgoingTextRetry(scope)), null);
  await f.raw.transaction(tx => historyCodec.recordTextPrepared(tx, address));
  await f.raw.transaction(tx => historyCodec.markTextDispatch(tx, address));
  const reopened = await f.reopen();
  assert.deepEqual(await status(reopened), { messageId, deliveryStatus: 'delivery-uncertain' });
  assert.equal(await reopened.transaction(tx => tx.prepareExpiredOutgoingTextRetry(scope)), null);
  await reopened.transaction(tx => tx.putState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address), Buffer.of(1)));
  assert.deepEqual(await status(reopened), { messageId, deliveryStatus: 'relay-accepted' });
  await reopened.transaction(tx => tx.markDelivered(address, id('5')));
  assert.deepEqual(await status(reopened), { messageId, deliveryStatus: 'device-delivered' });
  assert.equal(await reopened.transaction(tx => tx.prepareExpiredOutgoingTextRetry(scope)), null);
});

test('retained unstaged text appears locally without claiming a previously committed packet', async t => {
  const f = await fixture(t, { history: true });
  const scope = { ...historyScope, messageId, text: f.options.text, sentAtMs: now, nowMs: expiresAtMs,
    localDeviceId: address.senderDeviceId, friendSinceMs: 1 };
  await f.raw.transaction(async tx => {
    await tx.saveExpiredOutgoingText(scope);
    await historyCodec.retainTextRetryOrigin(tx, scope);
  });
  const reopened = await f.reopen();
  const digest = createHash('sha256').update(JSON.stringify(scope.text)).digest();
  assert.equal(await reopened.transaction(tx => tx.hasCommittedOutgoingIntent({ ...historyScope, messageId, textDigest: digest })), false);
  assert.equal(await reopened.transaction(tx => tx.hasRetiredUnstagedText(scope)), true);
  assert.deepEqual(await reopened.transaction(tx => tx.readOutgoingHistoryDelivery(scope)), {
    messageId, deliveryStatus: 'expired', canRetryText: true,
  });
  assert.equal(await reopened.transaction(tx => tx.prepareExpiredOutgoingTextRetry({ ...scope, friendSinceMs: 2 })), null);
  assert.equal(await reopened.transaction(tx => tx.prepareExpiredOutgoingTextRetry(scope)), scope.text);
  assert.deepEqual(await reopened.transaction(tx => tx.getOutgoing(address)), null);
});

test('a replaced temporary route retires exact staged packets without reporting them unsent or retryable', async t => {
  const f = await fixture(t, { history: true });
  const route = { localProfileId: address.senderProfileId, localDeviceId: address.senderDeviceId,
    peerProfileId: address.recipientProfileId, peerDeviceId: address.recipientDeviceId, digest: id('8'),
    temporaryRoom: { serverId: '4'.repeat(32), authorityId: id('5'), relayId: id('6'), generationId: id('7') },
    sendRevision: 3, receiveRevision: 9 };
  const { serverId, authorityId, relayId, generationId } = route.temporaryRoom;
  const revisions = Buffer.alloc(16);
  revisions.writeBigUInt64BE(3n);
  revisions.writeBigUInt64BE(9n, 8);
  const binding = Buffer.concat([Buffer.of(temporaryText.temporaryBindingType),
    Buffer.from(address.senderDeviceId + address.recipientDeviceId + route.digest, 'hex'), revisions,
    Buffer.from(serverId + authorityId + relayId + generationId, 'hex')]);
  const scope = { ...historyScope, localDeviceId: address.senderDeviceId, messageId, friendSinceMs: 1, nowMs: expiresAtMs };
  await f.stage();
  await f.raw.transaction(async tx => {
    await tx.putState(temporaryText.outgoingTextBindingNamespace, temporaryText.outgoingTextBindingKey(address), binding);
    await historyCodec.retainTextRetryOrigin(tx, scope);
    await temporaryText.retireOutgoingTemporaryTextScope(tx, { ...route, temporaryRoom: { ...route.temporaryRoom, generationId: id('9') } });
  });
  const delivery = store => store.transaction(tx => tx.readOutgoingHistoryDelivery(scope));
  assert.deepEqual(await delivery(f.raw), { messageId, deliveryStatus: 'expired', canRetryText: true });
  await assert.rejects(f.raw.transaction(async tx => {
    await temporaryText.retireOutgoingTemporaryTextScope(tx, route);
    throw new Error('injected route replacement rollback');
  }), /injected route replacement rollback/);
  assert.deepEqual(await delivery(f.raw), { messageId, deliveryStatus: 'expired', canRetryText: true });
  await f.raw.transaction(tx => temporaryText.retireOutgoingTemporaryTextScope(tx, route));
  const reopened = await f.reopen();
  assert.deepEqual(await delivery(reopened), { messageId, deliveryStatus: 'delivery-uncertain' });
  assert.equal(await reopened.transaction(tx => tx.prepareExpiredOutgoingTextRetry(scope)), null);
  assert.equal(await reopened.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, { storage: reopened, address, nowMs: now })), null);
  assert.deepEqual((await reopened.transaction(tx => tx.getOutgoing(address))).ciphertext, ciphertext);
  await reopened.transaction(tx => tx.putState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address), Buffer.of(1)));
  assert.deepEqual(await delivery(reopened), { messageId, deliveryStatus: 'delivery-uncertain', relayWasAccepted: true });
  await reopened.transaction(tx => tx.markDelivered(address, id('5')));
  assert.deepEqual(await delivery(reopened), { messageId, deliveryStatus: 'device-delivered' });
});

test('expired first Signal packet stays unknown across reopen and clock rollback until its exact receipt', async t => {
  const fixtureState = await fixture(t);
  const digest = id('8');
  const generationId = id('9');
  const first = { ...address, envelopeId: siblingAddress.siblingBootstrapEnvelopeId({ ...address, digest, generationId }) };
  const input = { profileId: first.senderProfileId, deviceId: first.senderDeviceId, peerProfileId: first.recipientProfileId,
    peerDeviceId: first.recipientDeviceId, digest, generationId };
  assert.deepEqual(await fixtureState.stage({ address: first }), { status: 'staged' });
  await fixtureState.raw.transaction(tx => tx.putState('friends-sibling-bootstrap', `${input.profileId}.${digest}`,
    Buffer.from(JSON.stringify({ messageId }))));
  const progress = (storage, nowMs) => storage.transaction(tx =>
    siblingState.readSiblingBootstrapProgress(tx, { ...input, nowMs }));
  assert.equal(await progress(fixtureState.raw, now), 'awaiting-receipt');
  assert.equal(await progress(fixtureState.raw, expiresAtMs), 'signal-recovery-required');
  const reopened = await fixtureState.reopen();
  assert.equal(await progress(reopened, now), 'signal-recovery-required');
  const packet = await reopened.transaction(tx => tx.getOutgoing(first));
  assert.deepEqual(packet.ciphertext, ciphertext);
  const validReceipt = encodeDMReceipt(first, createHash('sha256').update(ciphertext).digest('hex'));
  const binding = reopened.delivery(() => ({ async decryptReceipt() { return validReceipt; } }));
  await acceptDMReceipt({ address: first, ciphertext: Buffer.from([2, 8, 9]), storage: binding });
  assert.equal(await progress(reopened, expiresAtMs + 1), 'confirmed');
  assert.equal(fixtureState.attempts(), 1);
});

test('keeps the v1 text history representation byte-for-byte compatible', () => {
  const text = 'existing outgoing text';
  const header = Buffer.alloc(10);
  header[0] = 1;
  header[1] = 1;
  header.writeBigUInt64BE(BigInt(now), 2);
  const expiry = Buffer.alloc(8);
  expiry.writeBigUInt64BE(BigInt(expiresAtMs));
  const expected = Buffer.concat([header, Buffer.from(address.senderDeviceId + address.recipientDeviceId + address.envelopeId, 'hex'),
    expiry, Buffer.from(JSON.stringify(text))]);
  assert.deepEqual(addOutgoingHistoryTransfer(null, { address, text, sentAtMs: now, expiresAtMs }), expected);
  assert.deepEqual(readOutgoingHistoryRecord(expected, address.senderProfileId, address.recipientProfileId),
    { text, sentAtMs: now, transfers: [{ address, expiresAtMs }] });
});

test('outgoing file appears offline, then links exact packet and projects existing delivery facts', async t => {
  const f = await fixture(t, { history: true });
  const attachment = { name: 'fixture.md', bytes: 17, mediaType: 'text/markdown', kind: 'file' };
  const input = { ...historyScope, messageId, sentAtMs: now, metadata: { ...attachment, privateFixture: 'not a projection field' } };
  await f.raw.transaction(tx => tx.saveOutgoingFileHistory(input));
  await f.raw.transaction(tx => tx.saveOutgoingFileHistory(input));
  const raw = await f.reopen();
  const read = (nowMs = now) => raw.transaction(tx => tx.readOutgoingHistory({ ...historyScope, messageId, nowMs }));
  const row = { messageId, attachment, text: attachment.name, sequence: null, direction: 'outgoing', sentAtMs: now };
  assert.deepEqual(await read(), { ...row, deliveryStatus: 'queued' });
  const timeline = await raw.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now }));
  assert.deepEqual(timeline.items, [{ ...row, deliveryStatus: 'queued' }]);

  await assert.rejects(raw.transaction(tx => tx.linkOutgoingFileHistoryTransfer(address, { messageId, expiresAtMs })),
    /Missing outgoing DM file history or packet/);
  await raw.transaction(async tx => {
    await tx.saveOutgoing(address, ciphertext);
    await tx.linkOutgoingFileHistoryTransfer(address, { messageId, expiresAtMs });
  });
  await raw.transaction(tx => tx.linkOutgoingFileHistoryTransfer(address, { messageId, expiresAtMs }));
  await raw.transaction(tx => tx.saveOutgoingFileHistory(input));
  assert.deepEqual(await read(), { ...row, deliveryStatus: 'queued' });
  assert.equal((await read(expiresAtMs)).deliveryStatus, 'expired');
  await raw.transaction(tx => tx.putState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address), Buffer.of(1)));
  assert.equal((await read()).deliveryStatus, 'relay-accepted');
  assert.deepEqual(await raw.transaction(tx => tx.readOutgoingHistoryDelivery({ ...historyScope, messageId, nowMs: now })),
    { messageId, deliveryStatus: 'relay-accepted' });
  await raw.transaction(tx => tx.markDelivered(address, id('2')));
  assert.equal((await read(expiresAtMs)).deliveryStatus, 'device-delivered');
});

test('Relay storage class survives reopen without inferring delivery or concealing mixed acceptance', async t => {
  const f = await fixture(t, { history: true });
  const attachment = { name: 'fixture.md', bytes: 17, mediaType: 'text/markdown', kind: 'file' };
  const facts = { ...historyScope, messageId, nowMs: now };
  const other = { ...address, recipientDeviceId: id('9'), envelopeId: id('a') };
  const stage = async tx => {
    await tx.saveOutgoingFileHistory({ ...historyScope, messageId, sentAtMs: now, metadata: attachment });
    for (const target of [address, other]) {
      await tx.saveOutgoing(target, ciphertext);
      await tx.linkOutgoingFileHistoryTransfer(target, { messageId, expiresAtMs });
    }
  };
  const accept = historyCodec.recordOutgoingAcceptance;
  const read = store => store.transaction(tx => tx.readOutgoingHistoryDelivery(facts));
  await f.raw.transaction(async tx => {
    await stage(tx);
    await accept(tx, address, 'volatile');
  });
  const reopened = await f.reopen();
  const accepted = { messageId, deliveryStatus: 'relay-accepted' };
  assert.deepEqual(await read(reopened), { ...accepted, relayStorage: 'volatile' });
  const legacyMarker = tx => tx.getState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address));
  assert.deepEqual(await reopened.transaction(legacyMarker), Buffer.of(1));
  await reopened.transaction(tx => accept(tx, other));
  assert.deepEqual(await read(reopened), accepted);
  await reopened.transaction(tx => accept(tx, other, 'persistent'));
  assert.deepEqual(await read(reopened), accepted);
  await reopened.transaction(tx => accept(tx, other, 'volatile'));
  assert.deepEqual(await read(reopened), { ...accepted, relayStorage: 'volatile' });
  await reopened.transaction(tx => tx.markDelivered(address, id('2')));
  assert.deepEqual(await read(reopened), { messageId, deliveryStatus: 'device-delivered', relayStorage: 'volatile' });
  await reopened.transaction(async tx => {
    await historyCodec.removeOutgoingAcceptance(tx, outgoingAcceptanceKey(address));
    await accept(tx, other);
    assert.equal(await tx.getState(historyCodec.outgoingRelayStorageNamespace, outgoingAcceptanceKey(address)), null);
    assert.equal(await tx.getState(historyCodec.outgoingRelayStorageNamespace, outgoingAcceptanceKey(other)), null);
  });
  assert.deepEqual(await read(reopened), { messageId, deliveryStatus: 'device-delivered' });
});

test('private bookmarks distinguish both directions even when message identifiers coincide', async t => {
  const { raw, reopen } = await fixture(t, { history: true, bookmarks: true });
  const secondId = id('8');
  const secondAddress = { ...address, envelopeId: id('9') };
  await raw.transaction(async tx => {
    await tx.saveIncoming(incoming(id('3')), {
      messageId, text: 'incoming body', digest: id('a'), receipt: Buffer.of(1),
    });
    await tx.saveOutgoing(address, ciphertext);
    await tx.saveOutgoingHistory(address, { messageId, text: 'outgoing body', sentAtMs: now, expiresAtMs });
    await tx.saveOutgoing(secondAddress, ciphertext);
    await tx.saveOutgoingHistory(secondAddress, { messageId: secondId, text: 'second outgoing', sentAtMs: now, expiresAtMs });
    for (const [id, outgoing] of [[messageId, false], [messageId, true], [secondId, true]]) {
      assert.equal(await tx.setIncomingBookmark({ ...historyScope, messageId: id, outgoing, bookmarked: true }), true);
    }
    assert.equal(await tx.setIncomingBookmark({ ...historyScope, peerId: id('4'), messageId, outgoing: true, bookmarked: true }), false);
  });
  const older = await reopen(true);
  const oldTimeline = await older.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now }));
  assert.ok(oldTimeline.items.filter(item => item.direction === 'outgoing').every(item => !item.canBookmark && !item.bookmarked));
  assert.equal((await older.transaction(tx => tx.listIncomingBookmarks(historyScope))).items.length, 1);
  await assert.rejects(older.transaction(tx => tx.setIncomingBookmark({
    ...historyScope, messageId, outgoing: true, bookmarked: false,
  })), { code: 'DM_BOOKMARKS_UNAVAILABLE' });
  await older.close();
  const reopened = await reopen();
  const timeline = await reopened.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now }));
  assert.equal(timeline.items.filter(item => item.bookmarked).length, 3);
  const list = (cursor = null) => reopened.transaction(tx => tx.listIncomingBookmarks({ ...historyScope, cursor, limit: 1 }));
  const first = await list();
  const second = await list(first.nextCursor);
  const third = await list(second.nextCursor);
  assert.deepEqual([first.items[0].text, second.items[0].text, third.items[0].text],
    ['incoming body', 'outgoing body', 'second outgoing']);
  assert.equal(second.items[0].direction, 'outgoing');
  assert.equal(third.nextCursor, null);

  await assert.rejects(reopened.transaction(async tx => {
    assert.equal(await tx.removeOutgoingHistory({ ...historyScope, messageId }), true);
    throw new Error('injected rollback');
  }), /injected rollback/);
  assert.equal((await list(first.nextCursor)).items[0].text, 'outgoing body');
  await reopened.transaction(tx => tx.removeOutgoingHistory({ ...historyScope, messageId }));
  assert.equal((await list()).items[0].text, 'incoming body');
  assert.equal((await list(first.nextCursor)).items[0].text, 'second outgoing');
  await reopened.transaction(tx => tx.clearConversationHistory({ ...historyScope, mayContinue: () => true }));
  assert.deepEqual(await list(), { items: [], nextCursor: null });
});

test('outgoing file metadata and delete tombstones cannot be replaced by text or late links', async t => {
  const f = await fixture(t, { history: true });
  const attachment = { name: 'same as text', bytes: 8, mediaType: 'application/octet-stream', kind: 'file' };
  const input = { ...historyScope, messageId, sentAtMs: now, metadata: attachment };
  await f.raw.transaction(tx => tx.saveOutgoingFileHistory(input));
  assert.equal(await f.raw.transaction(tx => tx.isOutgoingFileHistoryDeleted(input)), false);
  await assert.rejects(f.raw.transaction(tx => tx.saveOutgoingFileHistory({
    ...input, metadata: { ...attachment, bytes: 9 },
  })), /Conflicting outgoing DM file history/);
  const text = { messageId, text: attachment.name, sentAtMs: now, expiresAtMs };
  const proof = { ...historyScope, messageId, textDigest: createHash('sha256').update(JSON.stringify(text.text)).digest() };
  await assert.rejects(f.raw.transaction(tx => tx.hasCommittedOutgoingIntent(proof)), /Conflicting committed DM intent/);
  await assert.rejects(f.raw.transaction(async tx => {
    await tx.saveOutgoing(address, ciphertext);
    await tx.saveOutgoingHistory(address, text);
  }), /Invalid outgoing DM history record/);
  assert.equal(await f.raw.transaction(tx => tx.getOutgoing(address)), null, 'cross-kind conflict rolls back the packet');

  assert.equal(await f.raw.transaction(tx => tx.removeOutgoingHistory(input)), true);
  assert.equal(await f.raw.transaction(tx => tx.isOutgoingFileHistoryDeleted(input)), true);
  assert.equal(await f.raw.transaction(tx => tx.isOutgoingFileHistoryDeleted({ ...input, peerId: id('8') })), false);
  assert.equal(await f.raw.transaction(tx => tx.readOutgoingHistory({ ...input, nowMs: now })), null);
  await assert.rejects(f.raw.transaction(tx => tx.saveOutgoingFileHistory(input)), /Outgoing DM file history has been deleted/);
  await assert.rejects(f.raw.transaction(tx => tx.hasCommittedOutgoingIntent(proof)), /Conflicting committed DM intent/);
  await assert.rejects(f.raw.transaction(async tx => {
    await tx.saveOutgoing(address, ciphertext);
    await tx.linkOutgoingFileHistoryTransfer(address, { messageId, expiresAtMs });
  }), /Outgoing DM file history has been deleted/);
  assert.equal(await f.raw.transaction(tx => tx.getOutgoing(address)), null, 'a late addressed write is rolled back');
});

test('manual file retry starts a new round but keeps exact old packets and delayed receipts', async t => {
  const f = await fixture(t, { history: true });
  const attachment = { name: 'retry.bin', bytes: 5, mediaType: 'application/octet-stream', kind: 'file' };
  const input = { ...historyScope, messageId, sentAtMs: now, metadata: attachment };
  const requeue = nowMs => f.raw.transaction(tx => tx.requeueOutgoingFileHistory({ ...input, nowMs }));
  const status = async nowMs => (await f.raw.transaction(tx =>
    tx.readOutgoingHistoryDelivery({ ...input, nowMs }))).deliveryStatus;
  const old = Array.from({ length: 10 }, (_, index) => ({
    ...address, recipientDeviceId: (index + 1).toString(16).padStart(64, '0'),
    envelopeId: (index + 21).toString(16).padStart(64, '0'),
  }));
  const link = (target, expiry) => f.raw.transaction(async tx => {
    await tx.saveOutgoing(target, ciphertext);
    await tx.linkOutgoingFileHistoryTransfer(target, { messageId, expiresAtMs: expiry });
  });
  assert.equal(await requeue(now), false);
  await f.raw.transaction(tx => tx.saveOutgoingFileHistory(input));
  assert.equal(await requeue(now), false, 'a file pending initial delivery stays queued');
  for (const target of old) await link(target, expiresAtMs);
  await f.raw.transaction(tx => tx.putState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(old[0]), Buffer.of(1)));
  assert.equal(await status(now), 'relay-accepted');
  assert.equal(await requeue(expiresAtMs - 1), false);
  assert.equal(await status(expiresAtMs), 'expired');
  assert.equal(await requeue(expiresAtMs), true);
  assert.equal(await requeue(expiresAtMs), false, 'another click cannot repeat a queued retry');
  assert.equal(await status(expiresAtMs), 'queued');
  assert.equal(await status(now), 'queued', 'old Relay acceptance does not revive on clock rewind');
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(old[0])), { ciphertext, receiptDigest: null });

  const fresh = { ...old[0], envelopeId: id('8') };
  await link(fresh, expiresAtMs + 100);
  assert.equal(await status(expiresAtMs), 'queued');
  assert.equal(await requeue(expiresAtMs + 1), false);
  const recipient = { ...input, recipientDeviceId: old[0].recipientDeviceId };
  assert.equal(await f.raw.transaction(tx => tx.findOutgoingFileDeliveredAddress(recipient)), null);
  await f.raw.transaction(tx => tx.markDelivered(old[0], id('9')));
  assert.deepEqual(await f.raw.transaction(tx => tx.findOutgoingFileDeliveredAddress(recipient)), old[0]);
  assert.equal(await f.raw.transaction(tx => tx.findOutgoingFileDeliveredAddress({
    ...recipient, recipientDeviceId: old[1].recipientDeviceId,
  })), null);
  assert.equal(await status(expiresAtMs + 100), 'device-delivered');
  assert.equal(await requeue(expiresAtMs + 100), false);
  await f.raw.transaction(tx => tx.removeOutgoingHistory(input));
  assert.equal(await f.raw.transaction(tx => tx.findOutgoingFileDeliveredAddress(recipient)), null);
  assert.equal(await requeue(expiresAtMs + 100), false);
  assert.equal((await f.raw.transaction(tx => tx.getOutgoing(old[0]))).receiptDigest, id('9'));
});

test('attachment recovery requeues an exact expired transfer and preserves a sibling receipt', async t => {
  const f = await fixture(t, { history: true });
  const input = { ...historyScope, messageId, sentAtMs: now,
    metadata: { name: 'recover.bin', bytes: 5, mediaType: 'application/octet-stream', kind: 'file' } };
  const sibling = { ...address, recipientDeviceId: id('f'), envelopeId: id('8') };
  const otherExpiry = expiresAtMs + 1;
  const recover = (recoveryAddress, nowMs) => f.raw.transaction(tx => tx.requeueOutgoingFileHistory({ ...input, recoveryAddress, nowMs }));
  const link = (target, deadline) => f.raw.transaction(async tx => {
    await tx.saveOutgoing(target, ciphertext);
    await tx.linkOutgoingFileHistoryTransfer(target, { messageId, expiresAtMs: deadline });
  });
  await f.raw.transaction(tx => tx.saveOutgoingFileHistory(input));
  await link(address, expiresAtMs);
  await link(sibling, otherExpiry);
  await f.raw.transaction(tx => tx.markDelivered(sibling, id('9')));
  await assert.rejects(recover({ ...address, senderProfileId: id('8') }, otherExpiry), /Invalid outgoing DM recovery address/);
  assert.equal(await recover({ ...address, senderDeviceId: id('7') }, otherExpiry), false);
  assert.equal(await recover({ ...address, recipientDeviceId: sibling.recipientDeviceId }, otherExpiry), false);
  assert.equal(await recover(address, expiresAtMs), true, 'a sibling with a longer deadline does not block recovery');
  assert.equal(await recover(sibling, otherExpiry), false, 'the requester has already acknowledged the file');
  const next = { ...address, envelopeId: id('5') };
  await link(next, otherExpiry + 20);
  assert.equal(await recover(address, otherExpiry + 1), false, 'active reissue blocks another cycle');
  const result = await f.raw.transaction(tx => tx.readOutgoingHistoryDelivery({ ...input, nowMs: otherExpiry + 1 }));
  assert.equal(result.deliveryStatus, 'device-delivered');
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(sibling)), { ciphertext, receiptDigest: id('9') });
  await f.raw.transaction(tx => tx.markDelivered(address, id('4')));
  assert.equal(await recover(next, otherExpiry + 20), false, 'receipt for any copy to this device prevents recovery');
  await f.raw.transaction(tx => tx.removeOutgoingHistory(input));
  assert.equal(await recover(address, otherExpiry + 20), false);
});

test('an explicit expiry with no physical link can be retried without touching text history', async t => {
  const f = await fixture(t, { history: true });
  const fileId = id('6');
  const file = { ...historyScope, messageId: fileId, sentAtMs: now,
    metadata: { name: 'offline.txt', bytes: 10, mediaType: 'text/plain', kind: 'file' } };
  const status = () => f.raw.transaction(tx => tx.readOutgoingHistoryDelivery({ ...file, nowMs: now }));
  const requeue = logicalId => f.raw.transaction(tx => tx.requeueOutgoingFileHistory({
    ...historyScope, messageId: logicalId, nowMs: now,
  }));
  await f.raw.transaction(async tx => {
    await tx.saveOutgoingFileHistory(file);
    await tx.markOutgoingFileHistoryExpired(file);
  });
  assert.equal((await status()).deliveryStatus, 'expired');
  assert.equal(await requeue(fileId), true);
  assert.equal((await status()).deliveryStatus, 'queued');
  assert.equal(await requeue(fileId), false);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  assert.equal(await requeue(messageId), false);
});

test('the file-only history bound retains complete retry rounds and keeps room for the next device set', () => {
  const metadata = { name: 'many-routes.txt', bytes: 4, mediaType: 'text/plain', kind: 'file' };
  let record = createOutgoingFileHistoryRecord({ metadata, sentAtMs: now });
  const decode = value => readOutgoingHistoryRecord(value, address.senderProfileId, address.recipientProfileId);
  for (let index = 0; index < 250; index++) {
    const floor = expiresAtMs + Math.floor(index / 10);
    const target = { ...address, envelopeId: index.toString(16).padStart(64, '0') };
    record = addOutgoingFileHistoryTransfer(decode(record), target, floor + 1, floor);
  }
  assert.equal(record[1], 250);
  assert.equal(decode(record).transfers.length, 250);
  assert.equal(outgoingFileHistoryHasRetryCapacity(decode(record).transfers), false);
});

function list(storage, changes) {
  return listStagedOutgoingDMText({ storage, senderProfileId: address.senderProfileId,
    senderDeviceId: address.senderDeviceId, nowMs: now, ...changes });
}

async function fixture(t, { mayEncrypt, history = false, bookmarks = false, onRemove, expectedKind } = {}) {
  let pending;
  let saved = new Map();
  const order = (prefix, before, limit) => [...pending].filter(([key]) => key.startsWith(prefix) && (!before || key < prefix + before))
    .sort(([left], [right]) => (right > left) - (right < left)).slice(0, limit)
    .map(([key, value]) => [key.slice(prefix.length), Buffer.from(value)]);
  const open = (oldAddon = false) => new DMTransactionalState({
    begin() { pending = new Map(saved); },
    commit() { saved = pending; pending = undefined; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('Duplicate fixture record');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); onRemove?.(key); },
    close() {},
    ...(history && { listInbox: order,
      listConversationTimeline: (owner, peer, before, limit) => order(`timeline.${owner}.${peer}.`, before, limit),
      ...(bookmarks && {
        listInboxBookmarks: (owner, peer, before, limit) => order(`bookmark.${owner}.${peer}.`, before, limit),
        ...(!oldAddon && { listOutboxBookmarks: (owner, peer, before, limit) => order(`outmarks.${owner}.${peer}.`, before, limit) }),
      }),
      countIncomingUnread(owner, peer, after) {
        const prefix = `history.${owner}.${peer}.`;
        const visible = [...pending].filter(([key, value]) => key.startsWith(prefix) && Number(key.slice(prefix.length)) > after &&
          !pending.has(`history-deleted.${owner}.${peer}.${value.toString('hex')}`));
        return { count: visible.length, firstSequence: visible.length ? Math.min(...visible.map(([key]) => Number(key.slice(prefix.length)))) : null };
      },
    }),
  }, address.senderProfileId);
  const raw = open();
  t.after(() => raw.close());
  const pair = { localProfileId: address.senderProfileId, peerProfileId: address.recipientProfileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id('1'), requestDigest: id('2'), senderProfileId: address.senderProfileId,
      recipientProfileId: address.recipientProfileId, issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  const pairs = new FriendsPairStore({ storage: raw, localProfileId: address.senderProfileId });
  const initial = { peerRoot, peerTrust: 'tofu', pair };
  assert.equal(await pairs.compareAndSetPair(address.senderProfileId, address.recipientProfileId, null, initial), true);
  let accepted = true;
  let attempts = 0;
  let plaintext;
  let packetContent;
  const bound = raw.delivery(tx => ({
    async encryptMessage(selected, payload, options) {
      plaintext = payload;
      assert.notEqual(selected, address);
      assert.deepEqual({ ...selected, envelopeId: address.envelopeId }, address);
      packetContent = JSON.parse(payload.toString());
      if (expectedKind) assert.equal(packetContent.kind, expectedKind);
      else assert.equal(packetContent.text, 'synthetic outgoing text');
      assert.deepEqual(options, { requireWhisper: true });
      attempts++;
      await tx.putState('test-ratchet', 'current', Buffer.of(attempts));
      await mayEncrypt?.();
      return ciphertext;
    },
  }));
  const options = { storage: bound, address, messageId, text: 'synthetic outgoing text', expiresAtMs,
    requireCurrent: () => accepted, now: () => now };
  return {
    raw, options,
    async reopen(oldAddon = false) {
      await raw.close();
      const reopened = open(oldAddon);
      t.after(() => reopened.close());
      return reopened;
    },
    stage: changes => stageOutgoingDMText({ ...options, ...changes }),
    read: changes => raw.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, {
      storage: raw, address, nowMs: now, ...changes,
    })),
    deny() { accepted = false; },
    attempts: () => attempts,
    wiped: () => plaintext?.every(byte => byte === 0),
    packetContent: () => packetContent,
    async block() {
      const { decision, nextState } = applyFriendshipEvent({
        localProfileId: address.senderProfileId, peerProfileId: address.recipientProfileId, previous: pair,
        nowMs: now, maximumRequests: 1,
        event: { kind: 'block', actorProfileId: address.senderProfileId, expectedRevision: pair.revision },
      });
      assert.equal(decision, 'blocked');
      assert.equal(await pairs.compareAndSetPair(address.senderProfileId, address.recipientProfileId,
        initial, { ...initial, pair: nextState }), true);
    },
  };
}

test('ordinary text stages a unique physical packet and retries without another ratchet step', async t => {
  const f = await fixture(t);
  const pending = () => f.raw.transaction(tx => hasPendingOutgoingDMTextFromTransaction(tx, {
    storage: f.raw, senderProfileId: address.senderProfileId, senderDeviceId: address.senderDeviceId, nowMs: now }));
  assert.equal(await pending(), false);
  const results = await Promise.all([f.stage(), f.stage()]);
  assert.deepEqual(results, [{ status: 'staged' }, { status: 'already-staged' }]);
  assert.equal(await pending(), true, 'typing priority sees committed ordinary work');
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest: null, expiresAtMs });
  assert.deepEqual(await f.stage({ messageId: id('f') }), { status: 'unavailable' });
  const priorityEvents = [];
  assert.deepEqual(await f.stage({ ordinaryPriority: { begin() {
    priorityEvents.push('begin');
    return () => priorityEvents.push('done');
  } } }), { status: 'already-staged' });
  assert.deepEqual(priorityEvents, ['begin', 'done']);
  assert.deepEqual(await f.stage({ text: 'other text' }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ expiresAtMs: expiresAtMs + 1 }), { status: 'unavailable' });
  assert.equal(await f.read({ address: { ...address, recipientDeviceId: id('8') } }), null);
  assert.equal(await f.read({ nowMs: expiresAtMs }), null);
  const receiptDigest = id('9');
  await f.raw.transaction(tx => tx.markDelivered(address, receiptDigest));
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest, expiresAtMs });
  assert.equal(f.attempts(), 1);
  assert.equal(f.wiped(), true);
});

test('blocking invalidates the staged revision without deleting its durable packet', async t => {
  const f = await fixture(t, { history: true });
  assert.deepEqual(await f.stage(), { status: 'staged' });
  await f.block();
  assert.equal(await f.read(), null);
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(address)), { ciphertext, receiptDigest: null });
  assert.deepEqual(await f.raw.transaction(tx => tx.scanArchivedOutgoing(historyScope)), { found: true, nextCursor: null });
  const archive = await f.raw.transaction(tx => tx.readConversationTimeline({ ...historyScope, nowMs: now, localOnly: true }));
  assert.deepEqual(archive.items, [{ messageId, text: f.options.text, sequence: null, direction: 'outgoing', sentAtMs: now }]);
  assert.equal(f.attempts(), 1);
});

test('authorization loss after encryption rolls back ratchet, outbox, and marker together', async t => {
  const f = await fixture(t, { mayEncrypt: () => f.deny() });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(await f.read(), null);
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.equal(await f.raw.transaction(tx => tx.getState('dm-outgoing-text-queue', queueKey)), null);
  assert.equal(await f.raw.transaction(tx => tx.getOutgoing(address)), null);
  assert.equal(await f.raw.transaction(tx => tx.getState('test-ratchet', 'current')), null);
  assert.equal(f.attempts(), 1);
  assert.equal(f.wiped(), true);
});

test('pre-existing packets without the ordinary-text marker cannot be sent or replaced', async t => {
  const f = await fixture(t);
  await f.raw.transaction(tx => tx.saveOutgoing(address, ciphertext));
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(await f.read(), null);
  assert.equal(f.attempts(), 0);
});

function incoming(envelopeId) {
  return { senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
    recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId, envelopeId };
}

test('reply send uses explicit v2 opt-in, exact pair-local direction and no preview text on the wire', async t => {
  const f = await fixture(t, { history: true });
  const targetId = id('8');
  const targetAddress = incoming(id('9'));
  const target = { messageId: targetId, author: 'recipient' };
  const legacy = { version: 1, kind: 'text', ...copyDMAddress(address), messageId, text: f.options.text };
  assert.deepEqual(encodeDMText(address, messageId, f.options.text), Buffer.from(JSON.stringify(legacy)));
  assert.deepEqual(await f.stage({ replyTo: target }), { status: 'unavailable' });
  // A matching message ID in a different pair cannot supply a reply preview.
  await f.raw.transaction(tx => tx.saveIncoming({ ...targetAddress, senderProfileId: id('7') }, {
    messageId: targetId, text: 'Foreign preview', digest: id('1'), receipt: Buffer.of(1),
  }));
  assert.deepEqual(await f.stage({ replyTo: target, allowReplyV2: true }), { status: 'unavailable' });
  assert.equal(f.attempts(), 0);
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  const quotePrefix = '😀'.repeat(230);
  const quoteText = quotePrefix + ' ||private ending' + ' hidden'.repeat(30) + '||';
  await f.raw.transaction(tx => tx.saveIncoming(targetAddress, { messageId: targetId, text: quoteText,
    digest: id('1'), receipt: Buffer.of(1) }));
  await assert.rejects(f.stage({ replyTo: { messageId, author: 'sender' }, allowReplyV2: true }), /Invalid DM reply reference/);
  assert.deepEqual(await f.stage({ replyTo: target, allowReplyV2: true }), { status: 'staged' });
  assert.deepEqual(f.packetContent(), { ...legacy, version: 2, replyTo: target });
  assert.equal(JSON.stringify(f.packetContent()).includes('private ending'), false);
  assert.deepEqual(await f.stage({ replyTo: target, allowReplyV2: true }), { status: 'already-staged' });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  const options = { ...historyScope, messageId, nowMs: now };
  const read = () => f.raw.transaction(tx => tx.readOutgoingHistory(options));
  assert.deepEqual((await read()).replyTo, { messageId: targetId, direction: 'incoming', status: 'available', preview: quotePrefix + ' ||…||' });
  assert.equal(await f.raw.transaction(tx => tx.removeIncomingHistory({ ...historyScope, messageId: targetId })), true);
  assert.deepEqual((await read()).replyTo, { messageId: targetId, direction: 'incoming', status: 'unavailable' });
  assert.deepEqual(await f.stage({ replyTo: target, allowReplyV2: true }), { status: 'already-staged' });
  assert.equal(f.attempts(), 1);
});

test('protected send recovery proves the exact logical text and reference even after local deletion', async t => {
  const f = await fixture(t, { history: true });
  const target = { messageId: id('8'), author: 'recipient' };
  const intent = { ...historyScope, messageId, replyTo: target,
    textDigest: createHash('sha256').update(JSON.stringify(f.options.text)).digest() };
  const verify = (changes = {}) => f.raw.transaction(tx => tx.hasCommittedOutgoingIntent({ ...intent, ...changes }));
  assert.equal(await verify(), false);
  await f.raw.transaction(tx => tx.saveIncoming(incoming(id('9')), { messageId: target.messageId,
    text: 'protected quote', digest: id('1'), receipt: Buffer.of(1) }));
  assert.deepEqual(await f.stage({ replyTo: target, allowReplyV2: true }), { status: 'staged' });
  assert.equal(await verify(), true);
  assert.equal(await verify({ peerId: id('3') }), false);
  await assert.rejects(() => verify({ profileId: id('4') }), /Wrong DM unread profile or peer/);
  await assert.rejects(() => verify({ textDigest: Buffer.alloc(32) }), /Conflicting committed DM intent/);
  await assert.rejects(() => verify({ replyTo: { ...target, author: 'sender' } }), /Conflicting committed DM intent/);
  await assert.rejects(() => verify({ replyTo: undefined }), /Conflicting committed DM intent/);
  await f.raw.transaction(tx => tx.removeIncomingHistory({ ...historyScope, messageId: target.messageId }));
  await f.raw.transaction(tx => tx.removeOutgoingHistory({ ...historyScope, messageId }));
  assert.equal(await verify(), true);
  await assert.rejects(() => verify({ replyTo: { ...target, messageId: id('6') } }), /Conflicting committed DM intent/);
});

test('an authenticated v2 reply commits once, binds its author role and rejects modified logical replays', async t => {
  const f = await fixture(t, { history: true });
  await f.stage();
  const replyId = id('5');
  const quotes = { messageId, author: 'recipient' };
  const replyAddress = incoming(id('3'));
  const replyBody = 'Reply back to the locally authored message.';
  let plaintext = encodeDMText(replyAddress, replyId, replyBody, quotes);
  const receipt = Buffer.of(1);
  let forged = true;
  const bound = f.raw.delivery(tx => ({
    async decryptMessage() {
      await tx.putState('test-ratchet', 'receive', Buffer.of(1));
      return plaintext;
    },
    encryptReceipt() { assert.equal(forged, false); return receipt; },
  }));
  const receive = (address, bytes = Buffer.of(8)) => acceptDiscoveredDMEnvelope({ storage: bound, address, ciphertext: bytes });
  const canonical = plaintext;
  for (const mutation of [value => { value.version = 1; }, value => { value.replyTo.preview = 'forged'; },
    value => { value.replyTo.author = 'other'; }, value => { value.recipientProfileId = id('6'); }]) {
    const packet = JSON.parse(canonical.toString());
    mutation(packet);
    plaintext = Buffer.from(JSON.stringify(packet));
    await assert.rejects(receive(replyAddress), /Invalid DM reply reference|DM text address or format mismatch/);
    assert.equal(await f.raw.transaction(tx => tx.getState('test-ratchet', 'receive')), null);
    assert.equal(await f.raw.transaction(tx => tx.getIncoming(replyAddress)), null);
  }
  plaintext = canonical;
  forged = false;
  const accepted = { kind: 'text', duplicate: false, receipt };
  assert.deepEqual(await receive(replyAddress), accepted);
  const second = incoming(id('4'));
  plaintext = encodeDMText(second, replyId, replyBody, { messageId: id('1'), author: 'sender' });
  await assert.rejects(receive(second), /Conflicting DM logical reply/);
  assert.equal(await f.raw.transaction(tx => tx.getIncoming(second)), null);
  plaintext = encodeDMText(second, replyId, replyBody, quotes);
  assert.deepEqual(await receive(second), accepted);
  const options = { ...historyScope, nowMs: now };
  const item = { messageId: replyId, text: replyBody, sequence: 1, replyTo: { messageId, direction: 'outgoing',
    status: 'available', preview: f.options.text } };
  assert.deepEqual((await f.raw.transaction(tx => tx.readConversationTimeline(options))).items[0], item);
  await f.raw.transaction(tx => tx.removeOutgoingHistory({ ...historyScope, messageId }));
  const reopened = await f.reopen();
  assert.deepEqual((await reopened.transaction(tx => tx.readConversationTimeline(options))).items, [
    { ...item, replyTo: { messageId, direction: 'outgoing', status: 'unavailable' } },
  ]);
});

test('directory preview uses latest local chronology and the same durable delivery facts as the timeline', async t => {
  const f = await fixture(t, { history: true });
  const preview = (store = f.raw, mayRead = () => true) => store.transaction(tx =>
    tx.readConversationPreview({ ...historyScope, nowMs: now, mayRead }));
  assert.equal(await preview(), null);
  await f.stage();
  const outgoing = { messageId, text: f.options.text, sequence: null, direction: 'outgoing', sentAtMs: now };
  assert.deepEqual(await preview(), { ...outgoing, deliveryStatus: 'queued' });
  await f.raw.transaction(tx => tx.markDelivered(address, id('8')));
  assert.deepEqual(await preview(), { ...outgoing, deliveryStatus: 'device-delivered' });

  const incomingId = id('6');
  await f.raw.transaction(tx => tx.saveIncoming(incoming(id('3')), {
    messageId: incomingId, text: 'Latest incoming text', digest: id('9'), receipt: Buffer.of(1),
  }));
  const latest = await preview();
  assert.equal(latest.text, 'Latest incoming text');
  assert.ok(Number.isSafeInteger(latest.receivedAtMs) && latest.receivedAtMs > 0);
  assert.equal(Object.hasOwn(latest, 'deliveryStatus'), false);
  await f.raw.transaction(tx => tx.removeIncomingHistory({ ...historyScope, messageId: incomingId }));
  assert.equal(await preview(f.raw, () => false), null);
  const reopened = await f.reopen();
  assert.deepEqual(await preview(reopened), { ...outgoing, deliveryStatus: 'device-delivered' });
  await reopened.transaction(tx => tx.clearConversationHistory({ ...historyScope, mayContinue: () => true }));
  assert.equal(await preview(reopened), null);
});

test('local outgoing removal preserves the matching incoming ID, queued packet and late authenticated receipt', async t => {
  const f = await fixture(t, { history: true });
  await f.stage();
  const digest = createHash('sha256').update(ciphertext).digest('hex');
  const opts = { ...historyScope, messageId, nowMs: now };
  await f.raw.transaction(tx => tx.saveIncoming(incoming(id('3')), { messageId, text: 'Same incoming ID', digest, receipt: Buffer.of(1) }));
  assert.equal(await f.raw.transaction(tx => tx.removeOutgoingHistory(opts)), true);
  assert.equal(await f.raw.transaction(tx => tx.removeOutgoingHistory(opts)), true);
  assert.equal(await f.raw.transaction(tx => tx.readOutgoingHistory(opts)), null);
  assert.equal(await f.raw.transaction(tx => tx.readOutgoingHistoryDelivery(opts)), null);
  assert.deepEqual(await f.raw.transaction(tx => tx.scanArchivedOutgoing(historyScope)), { found: false, nextCursor: null });
  assert.deepEqual((await f.raw.transaction(tx => tx.readConversationTimeline(opts))).items,
    [{ messageId, text: 'Same incoming ID', sequence: 1 }]);
  assert.deepEqual(await list(f.raw), { items: [{ address, messageId, expiresAtMs }], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'already-staged' });
  const second = { ...address, envelopeId: id('4') };
  assert.deepEqual(await f.stage({ address: second }), { status: 'staged' });
  assert.equal(await f.raw.transaction(tx => tx.readOutgoingHistory(opts)), null);
  const withReceipt = f.raw.delivery(() => ({ decryptReceipt: () => encodeDMReceipt(address, digest) }));
  assert.deepEqual(await acceptDMReceipt({ address, ciphertext: Buffer.of(1), storage: withReceipt }), { duplicate: false });
  assert.ok((await f.raw.transaction(tx => tx.getOutgoing(address))).receiptDigest);
  assert.equal(await f.raw.transaction(tx => tx.readOutgoingHistory(opts)), null);
  assert.deepEqual(await list(f.raw), { items: [{ address: second, messageId, expiresAtMs }], nextCursor: null });
  await assert.rejects(f.raw.transaction(async tx => {
    const third = { ...address, envelopeId: id('5') };
    await tx.saveOutgoing(third, ciphertext);
    await tx.saveOutgoingHistory(third, { messageId, text: 'conflicting logical body', sentAtMs: now, expiresAtMs });
  }), /Conflicting outgoing DM history/);
});

test('mixed clear rolls both directions back on revocation and keeps newer records and transport evidence', async t => {
  let revokeOnRemoval = true;
  let allowed = true;
  const f = await fixture(t, { history: true, onRemove(key) {
    if (revokeOnRemoval && key.startsWith('outgoing-history.')) allowed = false;
  } });
  const incomingId = id('8');
  const incomingAddress = incoming(id('3'));
  const opts = { ...historyScope, nowMs: now };
  const packet = { messageId: incomingId, text: 'Old incoming body', digest: id('4'), receipt: Buffer.of(1) };
  await f.stage();
  await f.raw.transaction(tx => tx.saveIncoming(incomingAddress, packet));
  const clear = () => f.raw.transaction(tx => tx.clearConversationHistory({ ...historyScope, mayContinue: () => allowed }));
  await assert.rejects(clear(), { code: 'DM_HISTORY_CLEAR_REVOKED' });
  assert.equal((await f.raw.transaction(tx => tx.readConversationTimeline(opts))).items.length, 2);
  assert.deepEqual(await f.raw.transaction(tx => tx.readIncomingUnread(historyScope)), { head: 1, readThrough: 0 });
  revokeOnRemoval = false;
  allowed = true;
  await clear();
  await clear();
  assert.deepEqual(await f.raw.transaction(tx => tx.readConversationTimeline(opts)), { items: [], coverage: [], nextCursor: null });
  assert.deepEqual(await f.raw.transaction(tx => tx.scanArchivedOutgoing(historyScope)), { found: false, nextCursor: null });
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest: null, expiresAtMs });
  assert.deepEqual(await f.stage(), { status: 'already-staged' });
  await f.raw.transaction(tx => tx.saveIncoming(incoming(id('6')), packet));
  assert.deepEqual(await f.raw.transaction(tx => tx.readConversationTimeline(opts)), { items: [], coverage: [], nextCursor: null });
  await f.raw.transaction(tx => tx.saveIncoming(incoming(id('7')), { ...packet, messageId: id('9'), text: 'New after local clear' }));
  const reopened = await f.reopen();
  assert.deepEqual(await reopened.transaction(tx => tx.readConversationTimeline(opts)), {
    items: [{ messageId: id('9'), text: 'New after local clear', sequence: 2 }], coverage: [2], nextCursor: null,
  });
  assert.deepEqual(await reopened.transaction(tx => tx.readIncomingUnread(historyScope)), { head: 2, readThrough: 1, unread: 1, firstUnread: 2 });
});

test('reopening protected storage discovers exact pending transfers and keeps the prepared packet and deadline', async t => {
  const f = await fixture(t);
  const secondAddress = { ...address, envelopeId: id('f') };
  assert.deepEqual(await f.stage({ address: secondAddress, messageId: id('3'), expiresAtMs: 250 }), { status: 'staged' });
  assert.deepEqual(await f.stage(), { status: 'staged' });

  const reopened = await f.reopen();
  const first = await list(reopened, { limit: 1 });
  assert.deepEqual(first.items, [{ address, messageId, expiresAtMs }]);
  assert.equal(typeof first.nextCursor, 'string');
  assert.deepEqual(await list(reopened, { limit: 1, cursor: first.nextCursor }), {
    items: [{ address: secondAddress, messageId: id('3'), expiresAtMs: 250 }], nextCursor: null,
  });
  assert.deepEqual(await list(reopened, { senderDeviceId: id('1') }), { items: [], nextCursor: null });
  assert.deepEqual(await list(reopened, { senderProfileId: id('1') }), { items: [], nextCursor: null });
  assert.deepEqual(await list(reopened, { nowMs: 200, limit: 1 }), { items: [], nextCursor: first.nextCursor });
  assert.deepEqual(await reopened.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, {
    storage: reopened, address: first.items[0].address, nowMs: now,
  })), { ciphertext, receiptDigest: null, expiresAtMs });
  await reopened.transaction(tx => tx.markDelivered(address, id('9')));
  assert.deepEqual(await list(reopened), { items: [{ address: secondAddress, messageId: id('3'), expiresAtMs: 250 }], nextCursor: null });
  assert.equal(f.attempts(), 2);
});

test('keyed legacy text remains readable and exact stage retry backfills discovery without encryption', async t => {
  const f = await fixture(t);
  await f.stage();
  await f.raw.transaction(tx => tx.removeState('dm-outgoing-text-queue', queueKey));
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest: null, expiresAtMs });
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage({ expiresAtMs: expiresAtMs + 1 }), { status: 'unavailable' });
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'already-staged' });
  assert.deepEqual(await list(f.raw), { items: [{ address, messageId, expiresAtMs }], nextCursor: null });
  assert.equal(f.attempts(), 1);
});

test('a malformed or oversized queue never authorizes discovery or another ratchet step', async t => {
  const f = await fixture(t);
  await assert.rejects(list(f.raw, { limit: 41 }), /Invalid outgoing DM text queue/);
  await assert.rejects(list(f.raw, { cursor: 'invalid' }), /Invalid outgoing DM text queue/);
  const entry = Buffer.from(address.recipientProfileId + address.recipientDeviceId + address.envelopeId, 'hex');
  for (const badRecord of [Buffer.alloc(1), Buffer.concat([Buffer.of(1), entry, entry]), Buffer.alloc(1 + 129 * 96, 1)]) {
    await f.raw.transaction(tx => tx.putState('dm-outgoing-text-queue', queueKey, badRecord));
    await assert.rejects(list(f.raw), /Invalid outgoing DM text queue/);
    await assert.rejects(f.stage(), /Invalid outgoing DM text queue/);
  }
  assert.equal(f.attempts(), 0);
});

test('capacity preserves pending transfers and only retires terminal index entries', async t => {
  const f = await fixture(t);
  const transfer = envelope => ({ ...address, envelopeId: envelope.toString(16).padStart(64, '0') });
  const legacyAddress = transfer(130);
  await f.stage({ address: legacyAddress });
  await f.raw.transaction(tx => tx.removeState('dm-outgoing-text-queue', queueKey));
  for (let envelope = 1; envelope <= 128; envelope++) {
    assert.deepEqual(await f.stage({ address: transfer(envelope) }), { status: 'staged' });
  }
  assert.deepEqual(await f.stage({ address: transfer(129) }), { status: 'unavailable' });
  assert.equal(f.attempts(), 129);
  assert.deepEqual(await f.stage({ address: legacyAddress }), { status: 'already-staged' });
  assert.deepEqual(await f.stage({ address: transfer(1) }), { status: 'already-staged' });
  await f.raw.transaction(tx => tx.markDelivered(transfer(1), id('9')));
  assert.deepEqual(await f.stage({ address: transfer(129) }), { status: 'staged' });
  assert.equal(f.attempts(), 130);
  assert.deepEqual(await list(f.raw, { limit: 1 }), {
    items: [{ address: transfer(2), messageId, expiresAtMs }],
    nextCursor: address.recipientProfileId + address.recipientDeviceId + transfer(2).envelopeId,
  });
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(transfer(1))), { ciphertext, receiptDigest: id('9') });
});


test('timeline delta reads the oldest unseen mixed segment and skips removed and cleared history', async t => {
  const f = await fixture(t, { history: true });
  const readHead = () => f.raw.transaction(tx => tx.readConversationTimelineHead(historyScope));
  const read = (after, limit = 2) => f.raw.transaction(tx => tx.readConversationTimelineUpdates({
    ...historyScope, after, limit, nowMs: now,
  }));
  const incoming = (envelopeId, messageId, text) => f.raw.transaction(tx => tx.saveIncoming({
    senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
    recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId, envelopeId,
  }, { messageId, text, digest: id('8'), receipt: Buffer.of(1) }));
  assert.deepEqual(await readHead(), { head: 0, inboxHead: 0 });
  assert.deepEqual(await read(0), { items: [], coverage: [], through: 0, inboxHead: 0, hasMore: false });
  await incoming(id('2'), id('3'), 'first incoming row');
  assert.deepEqual(await f.stage(), { status: 'staged' });
  await incoming(id('4'), id('5'), 'second incoming row');
  assert.deepEqual(await readHead(), { head: 3, inboxHead: 2 });
  const first = await read(0);
  assert.deepEqual(first.items.map(row => row.messageId), [messageId, id('3')]);
  assert.deepEqual(first.coverage, [1]);
  assert.equal(first.through, 2);
  assert.equal(first.hasMore, true);
  assert.deepEqual(await read(0), first);
  assert.deepEqual(await read(first.through), {
    items: [{ messageId: id('5'), text: 'second incoming row', sequence: 2 }],
    coverage: [2], through: 3, inboxHead: 2, hasMore: false,
  });

  await f.raw.transaction(tx => tx.removeIncomingHistory({ ...historyScope, messageId: id('3') }));
  const removed = await read(0);
  assert.deepEqual(removed.items.map(row => row.messageId), [messageId]);
  assert.deepEqual(removed.coverage, [1]);
  await f.raw.transaction(tx => tx.clearConversationHistory({ ...historyScope, mayContinue: () => true }));
  assert.deepEqual(await read(0), { items: [], coverage: [], through: 3, inboxHead: 2, hasMore: false });
  await incoming(id('6'), id('7'), 'first incoming after clear');
  assert.deepEqual(await read(0), {
    items: [{ messageId: id('7'), text: 'first incoming after clear', sequence: 3 }],
    coverage: [3], through: 4, inboxHead: 3, hasMore: false,
  });
});

test('timeline delta safely pages the maximum sequence and refuses impossible cursors', async t => {
  const max = Number.MAX_SAFE_INTEGER;
  const scope = historyScope.profileId + '.' + historyScope.peerId;
  const limit = value => {
    const bytes = Buffer.alloc(8);
    bytes.writeBigUInt64BE(BigInt(value));
    return bytes;
  };
  const records = new Map([
    ['timeline-head.' + scope, limit(max)],
    ['timeline-base.' + scope, limit(0)],
    ['timeline-inbox-head.' + scope, limit(0)],
    ['timeline-cleared.' + scope, limit(max - 1)],
    ['outgoing-history-deleted.' + scope + '.' + messageId, Buffer.alloc(32, 1)],
  ]);
  const lookup = t.mock.fn((owner, peer, before, count) => {
    assert.deepEqual({ owner, peer, before, count }, { owner: historyScope.profileId, peer: historyScope.peerId, before: '', count: 1 });
    return [[String(max), Buffer.concat([Buffer.of(1), Buffer.from(messageId, 'hex')])]];
  });
  const store = new DMTransactionalState({
    begin() {}, commit() {}, rollback() {}, close() {}, put() {}, remove() {},
    get(key) { return records.get(key) ?? null; },
    listInbox() { return []; }, listConversationTimeline: lookup,
  }, historyScope.profileId);
  t.after(() => store.close());
  const read = after => store.transaction(tx =>
    tx.readConversationTimelineUpdates({ ...historyScope, after, nowMs: now, limit: 25 }));
  assert.deepEqual(await read(max - 1), { items: [], coverage: [], through: max, inboxHead: 0, hasMore: false });
  assert.deepEqual(await read(max), { items: [], coverage: [], through: max, inboxHead: 0, hasMore: false });
  await assert.rejects(read(max + 1), /Invalid DM timeline update options/);
  assert.equal(lookup.mock.callCount(), 1);
});
