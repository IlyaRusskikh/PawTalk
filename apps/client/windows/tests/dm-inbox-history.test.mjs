import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import storage from '../electron/dm-transactional-state.cjs';
import delivery from '../electron/dm-message-delivery.cjs';

const { DMTransactionalState } = storage;
const { encodeDMText, receiveDMText } = delivery;
const id = char => char.repeat(64);
const profileId = id('1');
const peerId = id('2');
const otherPeer = id('3');
const otherProfile = id('4');
const packet = Buffer.from('synthetic encrypted DM envelope');
const receipt = Buffer.from('synthetic encrypted DM receipt');
const digest = createHash('sha256').update(packet).digest('hex');
const address = (envelopeId, senderDeviceId = id('e')) => ({
  envelopeId, senderProfileId: peerId, senderDeviceId, recipientProfileId: profileId, recipientDeviceId: id('f'),
});
const legacyKey = (to, from, messageId) => 'message.' + [from, to, messageId].join('.');
const legacyBody = text => Buffer.from(JSON.stringify(text));
const state = (messageId, text) => ({ messageId, text, digest, receipt });
const sortedDescending = (a, b) => (a > b ? -1 : a < b ? 1 : 0);

function memoryHistoryConnection(records = new Map()) {
  let pending;
  return {
    records,
    scans: [],
    async begin() {
      assert.equal(pending, undefined);
      pending = new Map(this.records);
    },
    async get(key) {
      assert.ok(pending, 'KV read requires the transaction');
      const bytes = pending.get(key);
      return bytes ? Buffer.from(bytes) : null;
    },
    async put(key, bytes, insertOnly) {
      assert.ok(pending, 'KV write requires the transaction');
      if (insertOnly && pending.has(key)) throw new Error('synthetic duplicate key');
      pending.set(key, Buffer.from(bytes));
    },
    async remove(key) {
      assert.ok(pending, 'KV removal requires the transaction');
      pending.delete(key);
    },
    async listInbox(prefix, before, limit) {
      assert.equal(typeof prefix, 'string');
      assert.ok(before === null || typeof before === 'string');
      assert.ok(Number.isSafeInteger(limit) && limit > 0 && limit <= 41);
      this.scans.push({ prefix, before, limit });
      return [...(pending ?? this.records)]
        .filter(([key]) => key.startsWith(prefix))
        .map(([key, bytes]) => [key.slice(prefix.length), Buffer.from(bytes)])
        .filter(([suffix]) => !before || suffix < before)
        .sort(([a], [b]) => sortedDescending(a, b))
        .slice(0, limit);
    },
    async countIncomingUnread(owner, peer, afterSequence) {
      assert.ok(pending, 'unread count requires the transaction');
      const pair = owner + '.' + peer + '.';
      const prefix = 'history.' + pair;
      const sequences = [...pending]
        .filter(([key, messageId]) => key.startsWith(prefix) && !pending.has('history-deleted.' + pair + messageId.toString('hex')))
        .map(([key]) => Number(key.slice(prefix.length))).filter(sequence => sequence > afterSequence);
      return { count: sequences.length, firstSequence: sequences.length ? Math.min(...sequences) : null };
    },
    async listInboxBookmarks(owner, peer, before, limit) {
      assert.ok(pending, 'bookmark list requires the transaction');
      const prefix = 'bookmark.' + owner + '.' + peer + '.';
      return [...pending].filter(([key]) => key.startsWith(prefix))
        .map(([key, value]) => [key.slice(prefix.length), Buffer.from(value)])
        .filter(([messageId]) => !before || messageId < before)
        .sort(([left], [right]) => sortedDescending(left, right)).slice(0, limit);
    },
    async commit() {
      assert.ok(pending);
      this.records = pending;
      pending = undefined;
    },
    async rollback() {
      assert.ok(pending);
      pending = undefined;
    },
    async close() { assert.equal(pending, undefined); },
  };
}

async function collect(store, input, cursor = null) {
  const seenCursors = new Set();
  const items = [];
  let pages = 0;
  do {
    const page = await store.readIncomingHistory({ ...input, cursor });
    pages++;
    assert.ok(pages < 16, 'history pager must reach its end');
    assert.ok(page.items.length <= input.limit, 'bounded history page');
    items.push(...page.items);
    cursor = page.nextCursor;
    if (cursor) {
      assert.ok(cursor.phase === 'recent' || cursor.phase === 'legacy');
      assert.equal(typeof cursor.before, 'string');
      if (cursor.phase === 'recent') assert.match(cursor.before, /^[0-9]{16}$/);
      const signature = JSON.stringify(cursor);
      assert.equal(seenCursors.has(signature), false, 'history cursor must advance, even through an empty page');
      seenCursors.add(signature);
    }
  } while (cursor !== null);
  return { items, pages };
}

test('trusted inbox commits give each peer a local profile-wide activity order with rollback and replay safety', async t => {
  const connection = memoryHistoryConnection(new Map([
    [legacyKey(profileId, otherPeer, id('9')), legacyBody('old message without activity')],
  ]));
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const activity = peer => store.transaction(tx => tx.readConversationActivity({ profileId, peerId: peer }));
  const activityHead = () => store.transaction(tx => tx.readInboxActivityHead({ profileId }));
  const append = (tx, peer, envelopeId, payload) =>
    tx.saveIncoming({ ...address(envelopeId), senderProfileId: peer }, payload);

  assert.equal(await activity(otherPeer), 0);
  assert.equal(await activityHead(), 0);
  await store.transaction(tx => append(tx, peerId, id('5'), state(id('a'), 'first')));
  await store.transaction(tx => append(tx, otherPeer, id('6'), state(id('a'), 'other peer')));
  assert.equal(await activity(peerId), 1);
  assert.equal(await activity(otherPeer), 2);
  assert.equal(await activityHead(), 2);

  await store.transaction(tx => append(tx, peerId, id('7'), state(id('a'), 'first')));
  assert.equal(await activity(peerId), 1);
  await assert.rejects(store.transaction(async tx => {
    await append(tx, peerId, id('8'), state(id('b'), 'rolled back'));
    throw new Error('synthetic rollback');
  }), /synthetic rollback/);
  assert.equal(await activity(peerId), 1);

  await store.transaction(tx => append(tx, peerId, id('8'), state(id('b'), 'committed')));
  assert.equal(await activity(peerId), 3);
  assert.equal(await activity(otherPeer), 2);
  assert.equal(await activityHead(), 3);
  await assert.rejects(store.transaction(tx => tx.readInboxActivityHead({ profileId: otherProfile })), /Wrong DM inbox profile/);
  await assert.rejects(store.transaction(tx => tx.readConversationActivity({ profileId: otherProfile, peerId })),
    /Wrong DM unread profile or peer/);
});

test('local receipt dates commit with indexed history, stay fixed on replay, and are opt-in', async t => {
  const clock = t.mock.method(Date, 'now', () => 10_000);
  const legacy = id('9');
  const connection = memoryHistoryConnection(new Map([
    [legacyKey(profileId, peerId, legacy), legacyBody('legacy message')],
  ]));
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const oldIndexed = id('a');
  const dated = id('b');
  const rolledBack = id('c');
  const input = { profileId, peerId };
  const receivedKey = messageId => 'history-received-at.' + profileId + '.' + peerId + '.' + messageId;
  await store.transaction(tx => tx.saveIncoming(address(id('1')), state(oldIndexed, 'older indexed message')));
  connection.records.delete(receivedKey(oldIndexed));

  clock.mock.mockImplementation(() => 20_000);
  await store.transaction(tx => tx.saveIncoming(address(id('2')), state(dated, 'dated message')));
  clock.mock.mockImplementation(() => 30_000);
  await store.transaction(tx => tx.saveIncoming(address(id('3')), state(dated, 'dated message')));
  await assert.rejects(store.transaction(async tx => {
    await tx.saveIncoming(address(id('4')), state(rolledBack, 'rolled back'));
    throw new Error('synthetic rollback');
  }), /synthetic rollback/);
  assert.equal(connection.records.has(receivedKey(rolledBack)), false);

  assert.deepEqual((await store.readIncomingHistory(input)).items.map(item => item.receivedAtMs),
    [undefined, undefined, undefined]);
  assert.deepEqual((await store.readIncomingHistory({ ...input, includeReceivedAt: true })).items, [
    { messageId: dated, text: 'dated message', sequence: 2, receivedAtMs: 20_000 },
    { messageId: oldIndexed, text: 'older indexed message', sequence: 1 },
    { messageId: legacy, text: 'legacy message', sequence: null },
  ]);
});

test('incoming pages use received sequence before deterministic legacy IDs and stay inside the exact profile pair', async () => {
  const connection = memoryHistoryConnection(new Map([
    [legacyKey(profileId, peerId, id('8')), legacyBody('legacy middle')],
    [legacyKey(profileId, peerId, id('9')), legacyBody('legacy newest ID')],
    [legacyKey(profileId, peerId, id('7')), legacyBody('legacy oldest ID')],
    [legacyKey(otherProfile, peerId, id('9')), legacyBody('different profile')],
    [legacyKey(profileId, otherPeer, id('9')), legacyBody('different peer')],
    [legacyKey(peerId, profileId, id('9')), legacyBody('reverse direction')],
  ]));
  const store = new DMTransactionalState(connection, profileId);
  await store.transaction(async tx => {
    await tx.saveIncoming(address(id('1')), state(id('f'), 'first committed'));
    await tx.saveIncoming(address(id('2')), state(id('a'), 'second committed'));
    await tx.saveIncoming(address(id('3')), state(id('d'), 'third committed'));
  });

  const request = { profileId, peerId, limit: 2 };
  const { items, pages } = await collect(store, request);
  assert.ok(pages >= 3);
  assert.deepEqual(items, [
    { messageId: id('d'), text: 'third committed', sequence: 3 },
    { messageId: id('a'), text: 'second committed', sequence: 2 },
    { messageId: id('f'), text: 'first committed', sequence: 1 },
    { messageId: id('9'), text: 'legacy newest ID', sequence: null },
    { messageId: id('8'), text: 'legacy middle', sequence: null },
    { messageId: id('7'), text: 'legacy oldest ID', sequence: null },
  ]);
  const scans = connection.scans.length;
  await assert.rejects(store.readIncomingHistory({ ...request, profileId: otherProfile }));
  assert.equal(connection.scans.length, scans, 'away profile must not reach the native prefix scan');
  assert.deepEqual((await collect(store, { ...request, peerId: otherPeer })).items, [
    { messageId: id('9'), text: 'different peer', sequence: null },
  ]);
  await store.close();
});

test('exact mailbox replay and independently addressed duplicate preserve one incoming sequence', async () => {
  const connection = memoryHistoryConnection();
  const store = new DMTransactionalState(connection, profileId);
  const original = address(id('1'));
  const sameMessage = state(id('a'), 'verified incoming text');
  let decryptions = 0;
  const inbound = store.delivery(() => ({
    async decryptMessage() {
      decryptions++;
      return encodeDMText(original, sameMessage.messageId, sameMessage.text);
    },
    async encryptReceipt() { return receipt; },
  }));
  const relay = {
    async publishReceipt(_, bytes) { assert.deepEqual(bytes, receipt); },
    async acknowledge(_, value) { assert.equal(value, digest); },
  };
  const input = { address: original, ciphertext: packet, storage: inbound, relay };
  assert.deepEqual(await receiveDMText(input), { duplicate: false });
  assert.deepEqual(await receiveDMText(input), { duplicate: true });
  assert.equal(decryptions, 1);

  const secondAddress = address(id('2'), id('d'));
  const secondReceipt = Buffer.from('another independently addressed receipt');
  await store.transaction(tx => tx.saveIncoming(secondAddress, { ...sameMessage, receipt: secondReceipt }));
  await store.transaction(async tx => {
    assert.deepEqual((await tx.getIncoming(original)).receipt, receipt);
    assert.deepEqual((await tx.getIncoming(secondAddress)).receipt, secondReceipt);
  });
  await store.transaction(tx => tx.saveIncoming(address(id('3')), state(id('b'), 'next logical message')));
  assert.deepEqual((await collect(store, { profileId, peerId, limit: 1 })).items, [
    { messageId: id('b'), text: 'next logical message', sequence: 2 },
    { messageId: sameMessage.messageId, text: sameMessage.text, sequence: 1 },
  ]);
  await store.close();
});

test('incoming read progress is monotone, profile and peer scoped, and excludes legacy and duplicate rows', async () => {
  const connection = memoryHistoryConnection(new Map([
    [legacyKey(profileId, peerId, id('9')), legacyBody('pre-index message')],
  ]));
  const store = new DMTransactionalState(connection, profileId);
  const scope = { profileId, peerId };
  const progress = (target = scope) => store.transaction(tx => tx.readIncomingUnread(target));
  const mark = through => store.transaction(tx => tx.markIncomingRead({ ...scope, through }));
  assert.deepEqual(await progress(), { head: 0, readThrough: 0 });

  await store.transaction(async tx => {
    await tx.saveIncoming(address(id('1')), state(id('a'), 'first'));
    await tx.saveIncoming(address(id('2'), id('d')), state(id('a'), 'first'));
    await tx.saveIncoming(address(id('3')), state(id('b'), 'second'));
  });
  assert.deepEqual(await progress(), { head: 2, readThrough: 0 });
  await assert.rejects(mark(3), /exceeds history/);
  await assert.rejects(progress({ profileId: otherProfile, peerId }), /Wrong DM unread profile/);
  await assert.rejects(store.transaction(async tx => {
    await tx.markIncomingRead({ ...scope, through: 2 });
    throw new Error('synthetic cancellation before commit');
  }), /synthetic cancellation/);
  assert.deepEqual(await progress(), { head: 2, readThrough: 0 });
  await mark(2);
  await mark(2);
  await mark(1);
  await store.transaction(tx => tx.saveIncoming(address(id('4')), state(id('c'), 'third')));
  assert.deepEqual(await progress(), { head: 3, readThrough: 2 });
  assert.deepEqual(await progress({ profileId, peerId: otherPeer }), { head: 0, readThrough: 0 });
  await store.close();

  const reopenedConnection = memoryHistoryConnection(connection.records);
  const reopened = new DMTransactionalState(reopenedConnection, profileId);
  assert.deepEqual(await reopened.transaction(tx => tx.readIncomingUnread(scope)), { head: 3, readThrough: 2 });
  const key = 'history-read.' + profileId + '.' + peerId;
  const corrupt = Buffer.alloc(8);
  corrupt.writeBigUInt64BE(4n);
  reopenedConnection.records.set(key, corrupt);
  await assert.rejects(reopened.transaction(tx => tx.readIncomingUnread(scope)), /Invalid DM read progress/);
  await reopened.close();
});

test('indexed deletion preserves physical receipts, chronology and coverage without reinstalling the body on replay', async t => {
  const connection = memoryHistoryConnection();
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const scope = { profileId, peerId };
  const first = state(id('a'), 'retained receipt for first');
  const middle = state(id('b'), 'this message remains');
  const latest = state(id('c'), 'retained receipt for last');
  const firstAddress = address(id('1'));
  const latestAddress = address(id('3'));
  await store.transaction(async tx => {
    await tx.saveIncoming(firstAddress, first);
    await tx.saveIncoming(address(id('2')), middle);
    await tx.saveIncoming(latestAddress, latest);
  });
  const remove = messageId => store.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId }));
  const progress = () => store.transaction(tx => tx.readIncomingUnread(scope));
  assert.equal(await remove(latest.messageId), true);
  assert.equal(await remove(first.messageId), true);
  assert.equal(await remove(first.messageId), true);
  assert.equal(await remove(id('7')), false);
  assert.deepEqual(await progress(), { head: 3, readThrough: 0, unread: 1, firstUnread: 2 });
  const pair = profileId + '.' + peerId + '.';
  const tomb = connection.records.get('history-deleted.' + pair + latest.messageId);
  assert.ok(tomb?.equals(createHash('sha256').update(legacyBody(latest.text)).digest()), 'fixed SHA-256 body tombstone');
  assert.equal(connection.records.has(legacyKey(profileId, peerId, latest.messageId)), false);
  assert.equal(connection.records.has('history-received-at.' + pair + latest.messageId), false);
  assert.equal(connection.records.has('history-order.' + pair + latest.messageId), true);
  assert.equal(await store.transaction(tx => tx.readInboxActivityHead({ profileId })), 3);

  const readPage = cursor => store.transaction(tx => tx.readIncomingHistory({
    ...scope, cursor, limit: 1, includeCoverage: true,
  }));
  const page = await readPage(null);
  assert.deepEqual(page, { items: [], nextCursor: { phase: 'recent', before: '0000000000000003' }, coverage: [3] });
  const pageTwo = await readPage(page.nextCursor);
  assert.deepEqual(pageTwo.items.map(row => row.messageId), [middle.messageId]);
  assert.deepEqual(pageTwo.coverage, [2]);
  const pageThree = await readPage(pageTwo.nextCursor);
  assert.deepEqual(pageThree, { items: [], nextCursor: null, coverage: [1] });
  assert.deepEqual((await collect(store, { ...scope, limit: 1 })).items.map(row => row.messageId), [middle.messageId]);

  const duplicateAddress = address(id('4'), id('d'));
  const physicalReceipt = Buffer.from('second physical receipt fixture');
  await store.transaction(tx => tx.saveIncoming(duplicateAddress, { ...latest, receipt: physicalReceipt }));
  assert.deepEqual((await store.transaction(tx => tx.getIncoming(duplicateAddress))).receipt, physicalReceipt);
  assert.deepEqual((await store.transaction(tx => tx.getIncoming(latestAddress))).receipt, receipt);
  await assert.rejects(store.transaction(tx => tx.saveIncoming(address(id('5')), { ...latest, text: 'different body' })),
    /Conflicting DM logical message/);
  assert.deepEqual(await progress(), { head: 3, readThrough: 0, unread: 1, firstUnread: 2 });
  assert.equal(await store.transaction(tx => tx.readInboxActivityHead({ profileId })), 3);
  assert.equal(connection.records.has(legacyKey(profileId, peerId, latest.messageId)), false);
});

test('legacy deletion needs no native unread counter, whereas indexed deletion fails cleanly without one', async t => {
  const prior = state(id('a'), 'legacy history body');
  const indexed = state(id('b'), 'indexed history body');
  const connection = memoryHistoryConnection(new Map([[legacyKey(profileId, peerId, prior.messageId), legacyBody(prior.text)]]));
  delete connection.countIncomingUnread;
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const scope = { profileId, peerId };
  const oldAddress = address(id('1'));
  await store.transaction(async tx => {
    await tx.saveIncoming(oldAddress, prior);
    await tx.saveIncoming(address(id('2')), indexed);
  });
  const remove = messageId => store.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId }));
  await assert.rejects(remove(indexed.messageId), { code: 'DM_HISTORY_REMOVE_UNAVAILABLE' });
  assert.equal(connection.records.has(legacyKey(profileId, peerId, indexed.messageId)), true);
  assert.equal(connection.records.has('history-deleted.' + profileId + '.' + peerId + '.' + indexed.messageId), false);
  assert.equal(await remove(prior.messageId), true);
  assert.deepEqual((await collect(store, { ...scope, limit: 1 })).items.map(row => row.messageId), [indexed.messageId]);
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)), { head: 1, readThrough: 0 });
  assert.deepEqual((await store.transaction(tx => tx.getIncoming(oldAddress))).receipt, receipt);
});

test('rolling back an indexed deletion leaves the body, receipt and unread progress intact', async t => {
  const connection = memoryHistoryConnection();
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const scope = { profileId, peerId };
  const incoming = state(id('a'), 'rollback fixture');
  const sender = address(id('1'));
  await store.transaction(tx => tx.saveIncoming(sender, incoming));
  await assert.rejects(store.transaction(async tx => {
    assert.equal(await tx.removeIncomingHistory({ ...scope, messageId: incoming.messageId }), true);
    throw new Error('synthetic interrupted delete');
  }), /synthetic interrupted delete/);
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)), { head: 1, readThrough: 0 });
  assert.deepEqual((await store.readIncomingHistory(scope)).items.map(row => row.messageId), [incoming.messageId]);
  assert.deepEqual((await store.transaction(tx => tx.getIncoming(sender))).receipt, receipt);
});

test('clearing all local incoming history is atomic across bounded batches and leaves a later queued receive', async t => {
  const messageId = number => number.toString(16).padStart(64, '0');
  const oldBody = 'legacy clear fixture';
  const legacy = Array.from({ length: 29 }, (_, index) => [
    legacyKey(profileId, peerId, messageId(100 + index)), legacyBody(oldBody),
  ]);
  const otherOwner = legacyKey(otherProfile, peerId, id('f'));
  const draftKey = 'state.friends-conversation-draft.' + profileId + '.' + peerId;
  const connection = memoryHistoryConnection(new Map([...legacy, [otherOwner, legacyBody('other owner')], [draftKey, Buffer.from('draft')]]));
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const scope = { profileId, peerId };
  const indexedAddress = index => address(messageId(index + 400));
  const indexedBody = index => state(messageId(index + 200), 'indexed clear fixture ' + index);
  const otherAddress = { ...address(id('a')), senderProfileId: otherPeer };
  await store.transaction(async tx => {
    for (let index = 0; index < 31; index++) await tx.saveIncoming(indexedAddress(index), indexedBody(index));
    await tx.saveIncoming(otherAddress, state(id('b'), 'other peer'));
  });
  const clear = target => store.transaction(tx => tx.clearIncomingHistory({ ...target, mayContinue: () => true }));
  await assert.rejects(clear({ ...scope, profileId: otherProfile }), /Wrong DM unread profile/i);
  const batchStarted = Promise.withResolvers();
  const prefix = legacyKey(profileId, peerId, '');
  const list = connection.listInbox;
  connection.listInbox = function (currentPrefix, before, limit) {
    if (currentPrefix === prefix && before === '' && limit === 25) batchStarted.resolve();
    return list.call(this, currentPrefix, before, limit);
  };
  const clearing = clear(scope);
  await batchStarted.promise;
  const fresh = state(id('c'), 'received after clear');
  const receiving = store.transaction(tx => tx.saveIncoming(address(id('d')), fresh));
  await clearing;
  await receiving;

  const batches = connection.scans.filter(scan => scan.prefix === prefix && scan.limit === 25);
  assert.equal(batches.length, 4, 'three data batches and a terminating empty batch');
  assert.ok(batches.slice(1).every(batch => /^[a-f0-9]{64}$/.test(batch.before)));
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)),
    { head: 32, readThrough: 31, unread: 1, firstUnread: 32 });
  assert.deepEqual((await collect(store, { ...scope, limit: 4 })).items.map(row => row.messageId), [fresh.messageId]);
  assert.deepEqual((await collect(store, { ...scope, peerId: otherPeer, limit: 4 })).items.map(row => row.messageId), [id('b')]);
  assert.equal(connection.records.has(otherOwner), true);
  assert.equal(connection.records.has(draftKey), true);
  assert.deepEqual((await store.transaction(tx => tx.getIncoming(indexedAddress(0)))).receipt, receipt);
  await store.transaction(async tx => {
    await tx.saveIncoming(address(id('e'), id('f')), indexedBody(0));
    await tx.saveIncoming(address(id('f'), id('f')), state(messageId(100), oldBody));
  });
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)),
    { head: 32, readThrough: 31, unread: 1, firstUnread: 32 });
  assert.equal(await store.transaction(tx => tx.readInboxActivityHead({ profileId })), 33);
  assert.equal(connection.records.has(legacyKey(profileId, peerId, messageId(100))), false);

  await clear(scope);
  await clear(scope);
  assert.deepEqual((await collect(store, { ...scope, limit: 4 })).items, []);
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)),
    { head: 32, readThrough: 32, unread: 0, firstUnread: null });
});

test('permission loss between clear batches rolls back already staged deletions', async t => {
  const prefix = legacyKey(profileId, peerId, '');
  const records = new Map(Array.from({ length: 29 }, (_, index) => [
    prefix + index.toString(16).padStart(64, '0'), legacyBody('cancelled clear fixture'),
  ]));
  const connection = memoryHistoryConnection(records);
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  let permit = true;
  let staged = 0;
  const remove = connection.remove;
  connection.remove = function (key) {
    if (key.startsWith(prefix) && ++staged === 25) setImmediate(() => { permit = false; });
    return remove.call(this, key);
  };
  const scope = { profileId, peerId };
  await assert.rejects(store.transaction(tx => tx.clearIncomingHistory({ ...scope, mayContinue: () => permit })),
    { code: 'DM_HISTORY_CLEAR_REVOKED' });
  assert.equal(staged, 25);
  assert.equal(connection.scans.filter(scan => scan.prefix === prefix).length, 1);
  assert.equal(connection.records.size, records.size);
  assert.ok([...records.keys()].every(key => connection.records.has(key)));
});

test('clear on an older addon rolls back staged legacy rows when it encounters an indexed body', async t => {
  const prefix = legacyKey(profileId, peerId, '');
  const legacy = Array.from({ length: 26 }, (_, index) => [
    prefix + (index + 1).toString(16).padStart(64, '0'), legacyBody('legacy clear fixture'),
  ]);
  const connection = memoryHistoryConnection(new Map(legacy));
  delete connection.countIncomingUnread;
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const indexed = state(id('0'), 'indexed clear fixture');
  await store.transaction(tx => tx.saveIncoming(address(id('a')), indexed));
  let staged = 0;
  const remove = connection.remove;
  connection.remove = function (key) {
    if (key.startsWith(prefix)) staged++;
    return remove.call(this, key);
  };
  const scope = { profileId, peerId };
  await assert.rejects(store.transaction(tx => tx.clearIncomingHistory({ ...scope, mayContinue: () => true })),
    { code: 'DM_HISTORY_REMOVE_UNAVAILABLE' });
  assert.equal(staged, legacy.length);
  assert.ok(legacy.every(([key]) => connection.records.has(key)));
  assert.equal(connection.records.has(prefix + indexed.messageId), true);
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)), { head: 1, readThrough: 0 });
});

test('bookmarks use exact local incoming bodies, retain bounded raw order and are removed atomically with history', async t => {
  const legacy = state(id('a'), 'legacy bookmark fixture');
  const indexed = state(id('d'), 'indexed bookmark fixture');
  const connection = memoryHistoryConnection(new Map([[legacyKey(profileId, peerId, legacy.messageId), legacyBody(legacy.text)]]));
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const scope = { profileId, peerId };
  await store.transaction(tx => tx.saveIncoming(address(id('1')), indexed));
  const mark = (messageId, bookmarked, target = scope) =>
    store.transaction(tx => tx.setIncomingBookmark({ ...target, messageId, bookmarked }));
  const list = (cursor = null, limit = 1) =>
    store.transaction(tx => tx.listIncomingBookmarks({ ...scope, cursor, limit }));
  assert.equal(await mark(indexed.messageId, true), true);
  assert.equal(await mark(legacy.messageId, true), true);
  assert.equal(await mark(indexed.messageId, true, { profileId, peerId: otherPeer }), false);
  assert.equal(await mark(id('9'), true), false);
  await assert.rejects(mark(indexed.messageId, true, { ...scope, profileId: otherProfile }), /Wrong DM unread profile/);
  const first = await list();
  assert.deepEqual(first, {
    items: [{ messageId: indexed.messageId, text: indexed.text, sequence: 1, bookmarked: true }],
    nextCursor: indexed.messageId,
  });
  assert.deepEqual(await list(first.nextCursor), {
    items: [{ messageId: legacy.messageId, text: legacy.text, sequence: null, bookmarked: true }],
    nextCursor: null,
  });
  const values = (await collect(store, { ...scope, limit: 3 })).items;
  assert.equal(values.every(item => item.bookmarked === true), true);
  assert.deepEqual(await store.transaction(tx => tx.readIncomingUnread(scope)), { head: 1, readThrough: 0 });

  const prefix = 'bookmark.' + profileId + '.' + peerId + '.';
  const dangling = id('f');
  connection.records.set(prefix + dangling, Buffer.from([1]));
  assert.deepEqual(await list(), { items: [], nextCursor: dangling });
  assert.deepEqual(await list(dangling), first);
  await assert.rejects(store.transaction(async tx => {
    await tx.removeIncomingHistory({ ...scope, messageId: indexed.messageId });
    throw new Error('synthetic interrupted bookmark removal');
  }), /synthetic interrupted bookmark removal/);
  assert.equal(connection.records.has(prefix + indexed.messageId), true);
  assert.equal(await store.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId: indexed.messageId })), true);
  assert.equal(connection.records.has(prefix + indexed.messageId), false);
  assert.equal(await mark(indexed.messageId, true), false);
  assert.equal(await mark(legacy.messageId, false), true);
  assert.equal((await store.readIncomingHistory(scope)).items[0].bookmarked, undefined);
  await mark(legacy.messageId, true);
  await store.transaction(tx => tx.clearIncomingHistory({ ...scope, mayContinue: () => true }));
  assert.equal(connection.records.has(prefix + legacy.messageId), false);
  assert.deepEqual(await list(null, 5), { items: [], nextCursor: null });
});

test('an older addon can read and delete existing bookmarks but cannot create marks it cannot list', async t => {
  const note = state(id('a'), 'older addon bookmark fixture');
  const key = 'bookmark.' + profileId + '.' + peerId + '.' + note.messageId;
  const connection = memoryHistoryConnection(new Map([
    [legacyKey(profileId, peerId, note.messageId), legacyBody(note.text)],
    [key, Buffer.from([1])],
  ]));
  delete connection.listInboxBookmarks;
  const store = new DMTransactionalState(connection, profileId);
  t.after(() => store.close());
  const scope = { profileId, peerId };
  assert.equal((await store.readIncomingHistory(scope)).items[0].bookmarked, true);
  await assert.rejects(store.transaction(tx => tx.setIncomingBookmark({
    ...scope, messageId: note.messageId, bookmarked: false,
  })), { code: 'DM_BOOKMARKS_UNAVAILABLE' });
  await assert.rejects(store.transaction(tx => tx.listIncomingBookmarks(scope)), { code: 'DM_BOOKMARKS_UNAVAILABLE' });
  assert.equal(connection.records.has(key), true);
  assert.equal(await store.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId: note.messageId })), true);
  assert.equal(connection.records.has(key), false);
});
test('rollback discards the history index and exact legacy text replay keeps its old row', async () => {
  const prior = state(id('a'), 'сохранённое сообщение');
  const key = legacyKey(profileId, peerId, prior.messageId);
  const connection = memoryHistoryConnection(new Map([[key, legacyBody(prior.text)]]));
  const store = new DMTransactionalState(connection, profileId);
  const oldEnvelope = address(id('1'));
  await store.transaction(tx => tx.saveIncoming(oldEnvelope, prior));
  assert.deepEqual(await store.transaction(tx => tx.getIncoming(oldEnvelope)),
    { messageId: prior.messageId, digest, receipt });
  assert.deepEqual(connection.records.get(key), legacyBody(prior.text));

  const rolledBack = address(id('2'));
  await assert.rejects(store.transaction(async tx => {
    await tx.putState('ratchet', 'fixture-staged', Buffer.from('private temporary state'));
    await tx.saveIncoming(rolledBack, state(id('b'), 'aborted history'));
    throw new Error('synthetic rollback after indexing');
  }), /synthetic rollback/);
  await store.transaction(async tx => {
    assert.equal(await tx.getState('ratchet', 'fixture-staged'), null);
    assert.equal(await tx.getIncoming(rolledBack), null);
    await tx.saveIncoming(address(id('3')), state(id('c'), 'replacement history'));
  });
  assert.deepEqual((await collect(store, { profileId, peerId, limit: 1 })).items, [
    { messageId: id('c'), text: 'replacement history', sequence: 1 },
    { messageId: prior.messageId, text: prior.text, sequence: null },
  ]);
  await store.close();
});

test('history is unavailable without a bound profile or a native reader, and after closing', async () => {
  const query = { profileId, peerId };
  const unscopedConnection = memoryHistoryConnection();
  const unscoped = new DMTransactionalState(unscopedConnection);
  await assert.rejects(unscoped.readIncomingHistory(query), /history unavailable/i);
  assert.equal(unscopedConnection.scans.length, 0);
  await unscoped.close();

  const legacyConnection = memoryHistoryConnection(new Map([[legacyKey(profileId, peerId, id('a')), legacyBody('stored')]]));
  delete legacyConnection.listInbox;
  const legacy = new DMTransactionalState(legacyConnection, profileId);
  await assert.rejects(legacy.readIncomingHistory(query), /history unavailable/i);
  assert.equal(legacyConnection.records.size, 1);
  await legacy.close();

  const connection = memoryHistoryConnection();
  const store = new DMTransactionalState(connection, profileId);
  await store.close();
  await assert.rejects(store.readIncomingHistory(query), /store is closed/i);
  assert.equal(connection.scans.length, 0);
});

test('a legacy page containing only indexed rows advances to the older legacy message', async () => {
  const legacy = { messageId: id('a'), text: 'legacy text beyond the first page', sequence: null };
  const connection = memoryHistoryConnection(new Map([
    [legacyKey(profileId, peerId, legacy.messageId), legacyBody(legacy.text)],
  ]));
  const store = new DMTransactionalState(connection, profileId);
  await store.transaction(async tx => {
    await tx.saveIncoming(address(id('1')), state(id('f'), 'indexed text with higher ID'));
    await tx.saveIncoming(address(id('2')), state(id('d'), 'another indexed text with higher ID'));
  });

  const query = { profileId, peerId, limit: 2 };
  const sparse = await store.readIncomingHistory({ ...query, cursor: { phase: 'legacy', before: '' } });
  assert.deepEqual(sparse, { items: [], nextCursor: { phase: 'legacy', before: id('d') } });
  assert.deepEqual(await store.readIncomingHistory({ ...query, cursor: sparse.nextCursor }),
    { items: [legacy], nextCursor: null });
  await store.close();
});

test('a corrupt recent history order rejects the entire page after a valid row', async () => {
  const connection = memoryHistoryConnection();
  const store = new DMTransactionalState(connection, profileId);
  const older = state(id('a'), 'older indexed message');
  const newer = state(id('b'), 'newer intact message');
  await store.transaction(async tx => {
    await tx.saveIncoming(address(id('1')), older);
    await tx.saveIncoming(address(id('2')), newer);
  });
  const orderKey = ['history-order', profileId, peerId, older.messageId].join('.');
  const correctOrder = connection.records.get(orderKey);
  assert.equal(correctOrder.readBigUInt64BE(), 1n);
  const corruptOrder = Buffer.alloc(8);
  corruptOrder.writeBigUInt64BE(2n);
  connection.records.set(orderKey, corruptOrder);

  const query = { profileId, peerId, limit: 2 };
  const scansBefore = connection.scans.length;
  await assert.rejects(store.readIncomingHistory(query), /Invalid DM history reference/);
  assert.equal(connection.scans.length, scansBefore + 1, 'invalid recent index does not fall back to the legacy query');
  connection.records.set(orderKey, correctOrder);
  assert.deepEqual((await store.readIncomingHistory(query)).items, [
    { messageId: newer.messageId, text: newer.text, sequence: 2 },
    { messageId: older.messageId, text: older.text, sequence: 1 },
  ]);
  await store.close();
});

test('a missing history head cannot allocate an already started local sequence', async () => {
  const connection = memoryHistoryConnection();
  const store = new DMTransactionalState(connection, profileId);
  const headKey = ['history-head', profileId, peerId].join('.');
  await store.transaction(async tx => {
    await tx.saveIncoming(address(id('1')), state(id('a'), 'first'));
    await tx.saveIncoming(address(id('2')), state(id('b'), 'second'));
  });
  connection.records.delete(['history', profileId, peerId, '0000000000000001'].join('.'));
  const head = connection.records.get(headKey);
  connection.records.delete(headKey);
  await assert.rejects(store.transaction(tx => tx.saveIncoming(address(id('3')), state(id('c'), 'third'))),
    /Invalid DM history head/);
  assert.equal(connection.records.has(legacyKey(profileId, peerId, id('c'))), false);
  assert.equal(connection.records.has(headKey), false);
  connection.records.set(headKey, head);
  await store.transaction(tx => tx.saveIncoming(address(id('3')), state(id('c'), 'third')));
  const page = await store.readIncomingHistory({ profileId, peerId, limit: 1 });
  assert.deepEqual(page.items, [{ messageId: id('c'), text: 'third', sequence: 3 }]);
  await store.close();
});
