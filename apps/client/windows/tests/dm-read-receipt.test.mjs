import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import receipts from '../electron/dm-read-receipt.cjs';
import outgoing from '../electron/dm-outgoing-text.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import roots from '../electron/friends-root-public.cjs';
import storage from '../electron/dm-transactional-state.cjs';
import delivery from '../electron/dm-message-delivery.cjs';

const { dmReadReceiptKind, dmReadReceiptAddress, encodeDMReadReceipt, decodeDMReadReceipt,
  createDMReadReceiptReceiver, readDMReadReceiptRecord, readDMReadReceiptEvidenceFromTransaction } = receipts;
const id = digit => digit.repeat(64);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const now = 1000;
const profileId = id('1');
const peerRoot = Buffer.alloc(32, 2).toString('base64url');
const peerId = roots.friendsProfileIdForRoot(peerRoot);
const original = Object.freeze({ envelopeId: id('3'), senderProfileId: profileId, senderDeviceId: id('4'),
  recipientProfileId: peerId, recipientDeviceId: id('5') });
const messageId = id('6');
const ciphertext = Buffer.from('authenticated text fixture');
const verified = { messageId, ciphertextDigest: hash(ciphertext) };
const packetDigest = hash(Buffer.from('protected read control fixture'));
const invalid = { code: 'DM_READ_RECEIPT_INVALID' };

async function fixture(t) {
  let committed = new Map();
  let pending;
  const db = new storage.DMTransactionalState({
    begin() { pending = new Map(committed); },
    commit() { committed = pending; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate state');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    listInbox() { throw new Error('Unexpected inbox scan'); },
    listConversationTimeline() { throw new Error('Unexpected timeline scan'); },
    close() {},
  }, profileId);
  t.after(() => db.close());
  const pairStore = new pairs.FriendsPairStore({ storage: db, localProfileId: profileId });
  assert(await pairStore.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu',
    pair: { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
      changedAtMs: now - 1, friendSinceMs: now - 1,
      requests: [{ requestId: id('7'), requestDigest: id('8'), senderProfileId: profileId, recipientProfileId: peerId,
        issuedAtMs: now - 2, expiresAtMs: now + 10, status: 'accepted' }] } }));
  const delivery = db.delivery(() => ({ encryptMessage: () => Buffer.from(ciphertext) }));
  assert.deepEqual(await outgoing.stageOutgoingDMText({ storage: delivery, address: original, messageId,
    text: 'this text never enters the read control', expiresAtMs: now + 10, requireCurrent: () => true, now: () => now }), { status: 'staged' });
  return db;
}

test('read control has one canonical encoding bound to the reversed physical envelope, digest and logical text', () => {
  const address = dmReadReceiptAddress(original, verified);
  const bytes = encodeDMReadReceipt(original, verified);
  assert.deepEqual(address, { envelopeId: address.envelopeId, senderProfileId: original.recipientProfileId,
    senderDeviceId: original.recipientDeviceId, recipientProfileId: original.senderProfileId, recipientDeviceId: original.senderDeviceId });
  assert.notEqual(address.envelopeId, original.envelopeId);
  assert.deepEqual(decodeDMReadReceipt(address, bytes), { original, ...verified });
  const decoded = JSON.parse(bytes.toString());
  assert.deepEqual(Object.keys(decoded), ['version', 'kind', ...Object.keys(address), 'originalEnvelopeId', 'messageId', 'ciphertextDigest']);
  for (const field of Object.keys(address)) {
    assert.throws(() => decodeDMReadReceipt({ ...address, [field]: id('a') }, bytes), invalid);
    assert.notEqual(dmReadReceiptAddress({ ...original, [field]: id('a') }, verified).envelopeId, address.envelopeId);
  }
  for (const field of ['messageId', 'ciphertextDigest']) {
    assert.notEqual(dmReadReceiptAddress(original, { ...verified, [field]: id('a') }).envelopeId, address.envelopeId);
  }
  for (const modified of [Buffer.concat([bytes, Buffer.of(32)]), Buffer.alloc(1025), Buffer.from('{'), Buffer.from('null'),
    Buffer.from(JSON.stringify({ ...decoded, readAt: now })), Buffer.from(JSON.stringify({ ...decoded, kind: 'saved' }))]) {
    assert.throws(() => decodeDMReadReceipt(address, modified), invalid);
  }
  assert.throws(() => encodeDMReadReceipt({ ...original, envelopeId: original.envelopeId + '\n' }, verified), invalid);
});

test('direct control dispatch rejects non-session packets and projects a durable read change without a reflected receipt', async t => {
  const db = await fixture(t);
  const address = dmReadReceiptAddress(original, verified);
  const scope = { profileId, peerId, messageId, nowMs: now };
  const packet = Buffer.from([2, 17, 77]);
  let decryptions = 0;
  const transport = db.delivery(() => ({ decryptMessage() {
    decryptions++;
    return encodeDMReadReceipt(original, verified);
  } }));
  const readReceipt = { receiver: createDMReadReceiptReceiver(), isEstablishedPacket: bytes => bytes[0] === 2 };
  const dispatch = ciphertext => delivery.acceptDiscoveredDMEnvelope({ address, ciphertext, storage: transport, readReceipt });
  assert.equal((await db.transaction(tx => tx.readOutgoingHistoryDelivery(scope))).deliveryStatus, 'queued');
  await assert.rejects(dispatch(Buffer.from([3, 17, 77])), /no matching message/);
  assert.equal(await db.transaction(tx => tx.readConversationReadReceiptHead(scope)), 0);
  assert.deepEqual(await dispatch(packet), { kind: dmReadReceiptKind, duplicate: false });
  assert.deepEqual(await dispatch(packet), { kind: dmReadReceiptKind, duplicate: true });
  assert.equal(decryptions, 2);
  await db.transaction(async tx => {
    assert.equal((await tx.readOutgoingHistoryDelivery(scope)).deliveryStatus, 'read');
    assert.deepEqual(await tx.readConversationInteractiveUpdates({ ...scope, after: 0 }), { items: [], through: 0, hasMore: false });
    const updates = await tx.readConversationReadReceiptUpdates({ ...scope, after: 0 });
    assert.equal(updates.through, 1);
    assert.deepEqual(updates.items.map(item => [item.messageId, item.direction, item.deliveryStatus]), [[messageId, 'outgoing', 'read']]);
  });
});

for (const deliveryFirst of [false, true]) {
  test('read receipt commits exact evidence with delivery receipt ' + (deliveryFirst ? 'before' : 'after'), async t => {
    const db = await fixture(t);
    const receiver = createDMReadReceiptReceiver();
    const address = dmReadReceiptAddress(original, verified);
    const plaintext = encodeDMReadReceipt(original, verified);
    const deliver = () => db.transaction(tx => tx.markDelivered(original, id('9')));
    if (deliveryFirst) await deliver();
    assert.deepEqual(await db.transaction(tx => receiver.accept(tx, address, plaintext, packetDigest)),
      { kind: dmReadReceiptKind, duplicate: false });
    await db.transaction(async tx => {
      assert.deepEqual(await readDMReadReceiptEvidenceFromTransaction(tx, original), verified);
      assert.equal((await tx.getOutgoing(original)).receiptDigest, deliveryFirst ? id('9') : null);
      const saved = await readDMReadReceiptRecord(tx, address);
      try {
        assert.deepEqual(await receiver.retry(tx, address, saved, packetDigest), { kind: dmReadReceiptKind, duplicate: true });
        await assert.rejects(receiver.retry(tx, address, saved, id('9')), invalid);
        await assert.rejects(receiver.retry(tx, { ...address, senderDeviceId: id('a') }, saved, packetDigest), invalid);
      } finally {
        saved.fill(0);
      }
    });
    if (!deliveryFirst) await deliver();
    assert.equal(await db.transaction(tx => tx.getOutgoing(original).then(packet => packet.receiptDigest)), id('9'));
  });
}

test('wrong physical copy and fake digest cannot record read evidence, and both writes roll back on loss of scope', async t => {
  const db = await fixture(t);
  const otherDevice = { ...original, recipientDeviceId: id('a') };
  let current = true;
  const receiver = createDMReadReceiptReceiver({ requireCurrent: () => current });
  for (const [physical, evidence] of [[otherDevice, verified], [original, { ...verified, messageId: id('a') }],
    [original, { ...verified, ciphertextDigest: id('a') }]]) {
    const address = dmReadReceiptAddress(physical, evidence);
    await assert.rejects(db.transaction(tx => receiver.accept(tx, address, encodeDMReadReceipt(physical, evidence), packetDigest)), invalid);
    assert.equal(await db.transaction(tx => readDMReadReceiptRecord(tx, address)), null);
    assert.equal(await db.transaction(tx => readDMReadReceiptEvidenceFromTransaction(tx, physical)), null);
  }
  const address = dmReadReceiptAddress(original, verified);
  const plaintext = encodeDMReadReceipt(original, verified);
  await assert.rejects(db.transaction(tx => receiver.accept({
    ...tx,
    async insertState(...args) {
      await tx.insertState(...args);
      current = false;
    },
  }, address, plaintext, packetDigest)), invalid);
  assert.equal(await db.transaction(tx => readDMReadReceiptRecord(tx, address)), null);
  assert.equal(await db.transaction(tx => readDMReadReceiptEvidenceFromTransaction(tx, original)), null);
  current = true;
  assert.deepEqual(await db.transaction(tx => receiver.accept(tx, address, plaintext, packetDigest)),
    { kind: dmReadReceiptKind, duplicate: false });
});
