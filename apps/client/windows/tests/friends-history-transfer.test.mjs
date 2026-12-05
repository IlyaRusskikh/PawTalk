import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import transfer from '../electron/friends-history-transfer.cjs';
import storageAPI from '../electron/dm-transactional-state.cjs';

const { captureFriendsHistoryTransferText, captureFriendsHistoryTextReview, friendsHistoryTextSnapshotDigest,
  readFriendsHistoryTextReview } = transfer;
const { DMTransactionalState } = storageAPI;
const require = createRequire(import.meta.url);
const id = value => value.repeat(64);
const profileId = id('a');
const peerId = id('b');
const expiresAtMs = 800;
const clock = () => 500;
const requireCurrent = () => true;
const incoming = envelopeId => ({ senderProfileId: peerId, senderDeviceId: id('d'),
  recipientProfileId: profileId, recipientDeviceId: id('e'), envelopeId });
const outgoing = envelopeId => ({ senderProfileId: profileId, senderDeviceId: id('e'),
  recipientProfileId: peerId, recipientDeviceId: id('d'), envelopeId });
const scan = (storage, options) => captureFriendsHistoryTransferText({ storage, profileId, peerId, requireCurrent, clock, ...options });

function memoryConnection() {
  const records = new Map();
  let pending;
  const list = (prefix, before, limit) => [...pending].filter(([name]) => name.startsWith(prefix) && (!before || name < prefix + before))
    .sort(([left], [right]) => (left < right) - (left > right)).slice(0, limit)
    .map(([name, value]) => [name.slice(prefix.length), Buffer.from(value)]);
  return () => ({
    begin() { pending = new Map(records); },
    commit() { records.clear(); for (const [key, value] of pending) records.set(key, value); pending = undefined; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('Duplicate history test record');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    close() {},
    listInbox: list,
    listInboxPeers: () => ({ peers: [], nextBefore: null }),
    listConversationTimeline: (owner, peer, before, limit) => list(`timeline.${owner}.${peer}.`, before, limit),
    countIncomingUnread(owner, peer, after) {
      const prefix = `history.${owner}.${peer}.`;
      const visible = [...pending].filter(([key, value]) => key.startsWith(prefix) && Number(key.slice(prefix.length)) > after &&
        !pending.has(`history-deleted.${owner}.${peer}.${value.toString('hex')}`));
      return { count: visible.length, firstSequence: visible.length ? Math.min(...visible.map(([key]) => Number(key.slice(prefix.length)))) : null };
    },
  });
}

test('a protected snapshot follows mixed and prior history, omits deleted and non-text rows, and copies no protocol state', async t => {
  const addon = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
  const memory = memoryConnection();
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-history-transfer-'));
  const database = path.join(directory, 'messenger.db');
  const key = randomBytes(32);
  t.after(async () => {
    key.fill(0);
    await rm(directory, { recursive: true, force: true });
  });
  const reads = [];
  const open = (legacy, mode) => {
    const connection = addon ? require(path.resolve(addon)).open(database, key, mode) : memory();
    const functions = Object.getOwnPropertyNames(connection).filter(method => !(legacy && method === 'listConversationTimeline'));
    const view = Object.fromEntries(functions.map(method => [method, connection[method].bind(connection)]));
    view.get = record => { reads.push(record); return connection.get(record); };
    return new DMTransactionalState(view, profileId);
  };
  const first = open(true, 'initialize');
  try {
    await first.transaction(tx => tx.saveIncoming(incoming(id('1')), { messageId: id('1'), text: 'previous indexed text',
      digest: id('9'), receipt: Buffer.of(1) }));
  } finally { await first.close(); }

  const storage = open(false, 'open');
  try {
    await storage.transaction(async tx => {
      const received = { digest: id('9'), receipt: Buffer.of(1) };
      await tx.saveIncoming(incoming(id('2')), { ...received, messageId: id('2'), text: 'deleted text' });
      await tx.saveIncoming(incoming(id('3')), { ...received, messageId: id('3'), text: 'visible incoming',
        replyTo: { author: 'sender', messageId: id('2') } });
      await tx.removeIncomingHistory({ profileId, peerId, messageId: id('2') });
      const sent = outgoing(id('4'));
      await tx.saveOutgoing(sent, Buffer.from('ciphertext not needed for history'));
      await tx.saveOutgoingHistory(sent, { messageId: id('4'), text: 'visible delivered', sentAtMs: 100, expiresAtMs });
      await tx.markDelivered(sent, id('9'));
      await tx.saveOutgoing(outgoing(id('5')), Buffer.of(3));
      await tx.saveOutgoingHistory(outgoing(id('5')), { messageId: id('5'), text: 'unsent text', sentAtMs: 110, expiresAtMs });
      await tx.savePendingOutgoingText({ profileId, peerId, messageId: id('8'), text: 'awaits device confirmation',
        sentAtMs: 115, authorizationRequired: true });
      await tx.saveOutgoing(outgoing(id('6')), Buffer.of(4));
      await tx.saveOutgoingInteractiveHistory(outgoing(id('6')), { messageId: id('6'), text: 'private poll title', sentAtMs: 120, expiresAtMs });
      await tx.saveOutgoingFileHistory({ profileId, peerId, messageId: id('7'), sentAtMs: 130,
        metadata: { name: 'unexported.txt', bytes: 1, mediaType: 'text/plain', kind: 'file' } });
      await tx.putState('private-ratchet', 'scope', Buffer.from('independent protected state'));
    });

    reads.length = 0;
    const snapshot = await scan(storage);
    assert.equal(snapshot.status, 'captured');
    assert.deepEqual(snapshot.excluded, { attachments: 1, interactive: 1, unconfirmedOutgoing: 2 });
    assert.deepEqual(snapshot.rows.map(({ timeMs, ...item }) => item), [
      { direction: 'outgoing', messageId: id('4'), text: 'visible delivered' },
      { direction: 'incoming', messageId: id('3'), text: 'visible incoming', replyTo: { direction: 'incoming', messageId: id('2') } },
      { direction: 'incoming', messageId: id('1'), text: 'previous indexed text' },
    ]);
    assert.equal(snapshot.rows[0].timeMs, 100);
    assert(!reads.some(name => name.startsWith('out.') || name.includes('private-ratchet')));
    const approval = await captureFriendsHistoryTextReview({ storage, profileId, peerId, clock, requireCurrent, expiresAtMs });
    const scope = { snapshotDigest: friendsHistoryTextSnapshotDigest(snapshot.rows), rowCount: 3, expiresAtMs };
    const selectedKeys = ['outgoing.' + id('4'), 'incoming.' + id('3'), 'incoming.' + id('1')];
    assert.deepEqual(approval, { status: 'ready', review: scope, selectedKeys, excluded: snapshot.excluded });
    assert(Object.isFrozen(approval.review) && Object.isFrozen(approval.selectedKeys));
    const subset = [selectedKeys[2], selectedKeys[0]];
    const reviewSelection = keys => captureFriendsHistoryTextReview({ storage, profileId, peerId, clock, requireCurrent, expiresAtMs,
      selectedKeys: keys });
    assert.deepEqual(await reviewSelection(subset), {
      status: 'ready', selectedKeys: subset,
      review: { snapshotDigest: friendsHistoryTextSnapshotDigest([snapshot.rows[2], snapshot.rows[0]]), rowCount: 2, expiresAtMs },
      excluded: { attachments: 0, interactive: 0, unconfirmedOutgoing: 0 },
    });
    for (const missing of ['incoming.' + id('2'), 'outgoing.' + id('5'), 'outgoing.' + id('7'), 'incoming.' + id('f'), subset[0]]) {
      assert.deepEqual(await reviewSelection([subset[0], missing]), { status: 'unavailable' });
    }
    assert.deepEqual(await captureFriendsHistoryTextReview({ storage, profileId, peerId, clock, requireCurrent, expiresAtMs: clock() }),
      { status: 'unavailable' });
    assert.equal(await storage.transaction(async tx => (await tx.getState('private-ratchet', 'scope')).toString()), 'independent protected state');
    if (addon) {
      const bytes = await readFile(database);
      assert.notEqual(bytes.subarray(0, 16).toString('ascii'), 'SQLite format 3\0');
      assert.equal(bytes.includes(Buffer.from('visible incoming')), false);
    }
  } finally { await storage.close(); }
});

test('a private text review binds selection cardinality, expiry, and role', () => {
  const review = { snapshotDigest: id('a'), rowCount: 2, expiresAtMs };
  const selectedKeys = ['incoming.' + id('1'), 'outgoing.' + id('2')];
  const sender = { sender: true, deadline: expiresAtMs };
  const receiver = { sender: false, deadline: expiresAtMs };
  assert.deepEqual(readFriendsHistoryTextReview(review, receiver), { review });
  assert.deepEqual(readFriendsHistoryTextReview({ ...review, selectedKeys }, sender), { review, selectedKeys });
  assert.equal(readFriendsHistoryTextReview(review, sender), null);
  assert.equal(readFriendsHistoryTextReview({ ...review, selectedKeys }, receiver), null);
  assert.equal(readFriendsHistoryTextReview({ ...review, expiresAtMs: expiresAtMs + 1 }, receiver), null);
  assert.equal(readFriendsHistoryTextReview({ ...review, rowCount: 801 }, receiver), null);
  assert.equal(readFriendsHistoryTextReview({ ...review, selectedKeys: [selectedKeys[0], selectedKeys[0]] }, sender), null);
  const sparse = selectedKeys.slice();
  delete sparse[1];
  assert.equal(readFriendsHistoryTextReview({ ...review, selectedKeys: sparse }, sender), null);
});

test('one unconfirmed send does not stop capture of otherwise eligible history', async () => {
  const items = [{ direction: 'outgoing', messageId: id('1'), text: 'Unconfirmed', sentAtMs: 200 },
    { direction: 'outgoing', messageId: id('2'), text: 'Delivered', sentAtMs: 100 }];
  const tx = {
    hasConversationInteractiveHistory: () => false,
    readIncomingHistory: () => ({ items, nextCursor: null }),
    readOutgoingHistoryDelivery: ({ messageId }) => ({
      messageId, deliveryStatus: messageId === id('1') ? 'delivery-uncertain' : 'device-delivered',
    }),
  };
  const snapshot = await scan({ transaction: callback => callback(tx) });
  assert.equal(snapshot.status, 'captured');
  assert.deepEqual(snapshot.rows.map(row => row.messageId), [id('2')]);
  assert.equal(snapshot.excluded.unconfirmedOutgoing, 1);
});

test('a review approves only text that fits the existing canonical packet and page limits', async () => {
  const rows = Array.from({ length: 33 }, (_, index) => ({
    messageId: (index + 1).toString(16).padStart(64, '0'), text: '界'.repeat(250),
  }));
  const tx = {
    hasConversationInteractiveHistory: () => false,
    readIncomingHistory: ({ cursor }) => cursor
      ? { items: rows.slice(25), nextCursor: null }
      : { items: rows.slice(0, 25), nextCursor: { phase: 'legacy', before: id('d') } },
  };
  const storage = { transaction: callback => callback(tx) };
  const review = options => captureFriendsHistoryTextReview({ storage, profileId, peerId, clock, requireCurrent, expiresAtMs, ...options });
  assert.deepEqual(await review(), { status: 'too-large' });
  const selectedKeys = rows.slice(0, 32).map(({ messageId }) => 'incoming.' + messageId);
  assert.equal((await review({ selectedKeys })).review.rowCount, 32);

  // The text alone fits. Escaping and metadata push the encoded page over its limit.
  rows[0].text = '\\'.repeat(600);
  assert.deepEqual(await review({ selectedKeys: [selectedKeys[0]] }), { status: 'too-large' });
  assert.equal((await review({ selectedKeys: [selectedKeys[1]] })).review.rowCount, 1);
});

test('an oversized snapshot and a broken continuation never return partial plaintext', async () => {
  const messageId = value => value.toString(16).padStart(64, '0');
  const item = count => ({ messageId: messageId(count), text: 'x'.repeat(64 * 1024) });
  const tx = {
    hasConversationInteractiveHistory: () => false,
    readIncomingHistory: ({ cursor }) => cursor ? { items: Array.from({ length: 10 }, (_, i) => item(i + 26)), nextCursor: null }
      : { items: Array.from({ length: 25 }, (_, i) => item(i + 1)), nextCursor: { phase: 'legacy', before: id('d') } },
  };
  const storage = { transaction: callback => callback(tx) };
  assert.deepEqual(await scan(storage), { status: 'too-large' });
  tx.readIncomingHistory = () => ({ items: [], nextCursor: { phase: 'legacy', before: id('d') } });
  await assert.rejects(scan(storage), /Invalid protected Friends history transfer source/);
});

test('retiring or rolling back authorization withholds plaintext and stops further page reads', async () => {
  let live = true;
  let reads = 0;
  const tx = {
    async readConversationTimeline() {
      live = false;
      return null;
    },
    readIncomingHistory() { reads++; assert.fail('revoked scope reached previous history'); },
  };
  assert.deepEqual(await scan({ transaction: callback => callback(tx) }, { requireCurrent: () => live }), { status: 'unavailable' });
  assert.equal(reads, 0);

  live = true;
  let time = 500;
  tx.readConversationTimeline = () => ({ items: [], nextCursor: null });
  const storage = { async transaction(callback, beforeCommit) {
    const captured = await callback(tx);
    time -= 1;
    beforeCommit();
    return captured;
  } };
  assert.deepEqual(await scan(storage, { clock: () => time }), { status: 'unavailable' });
  assert.deepEqual(await scan({ transaction() { assert.fail('self scope opened history'); } }, { peerId: profileId }), { status: 'unavailable' });
});

test('the historical destination uses normal timeline and directory reads with independent local tombstones', async t => {
  const storage = new DMTransactionalState(memoryConnection()(), profileId);
  t.after(() => storage.close());
  const scope = { profileId, peerId, nowMs: 500 };
  const saved = [
    { direction: 'outgoing', messageId: id('4'), text: 'Old reply', timeMs: 50, replyTo: { direction: 'incoming', messageId: id('3') } },
    { direction: 'incoming', messageId: id('3'), text: 'Old message ||' + 'private'.repeat(50) + '||', timeMs: null },
  ];
  const load = () => storage.transaction(tx => tx.readConversationTimeline(scope));
  const restore = rows => storage.transaction(tx => tx.importFriendsHistoryText({ profileId, peerId, rows }));
  assert.equal(await restore(saved), 2);
  assert.equal(await restore(saved), 0);
  const imported = (await load()).items;
  assert.equal(imported[0].replyTo.preview, 'Old message ||…||');
  assert.equal(imported[1].text, saved[1].text);
  assert.deepEqual(await storage.listIncomingConversations({ profileId }), { peers: [peerId], nextCursor: null });
  assert.deepEqual(await storage.transaction(tx => tx.readIncomingUnread(scope)), { head: 0, readThrough: 0 });
  assert.equal(await storage.transaction(tx => tx.readOutgoingHistory({ ...scope, messageId: id('4') })), null);
  assert.equal(await storage.transaction(tx => tx.getOutgoing(outgoing(id('4')))), null);
  await assert.rejects(restore([{ ...saved[0], text: 'conflict' }, { ...saved[1], messageId: id('5') }]), /Conflicting imported DM history row/);
  assert.equal((await load()).items.length, 2, 'a conflict rolls back prior rows from the same page');

  assert.equal(await storage.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId: id('3') })), true);
  assert.equal((await load()).items[0].replyTo.status, 'unavailable');
  assert.equal(await restore(saved), 0);
  await storage.transaction(tx => tx.clearConversationHistory({ ...scope, mayContinue: requireCurrent }));
  assert.equal(await load(), null);
  assert.deepEqual(await storage.listIncomingConversations({ profileId }), { peers: [], nextCursor: null });
  assert.equal(await restore(saved), 0);
});

test('mixed history paginates by original timestamp while existing ordinary timeline cursors stay valid', async t => {
  const open = memoryConnection();
  const connection = open();
  const storage = new DMTransactionalState(connection, profileId);
  t.after(() => storage.close());
  const scope = { profileId, peerId, nowMs: 10_000 };
  const messageId = value => value.toString(16).padStart(64, '0');
  const stageLive = async (tx, index, sentAtMs) => {
    const address = outgoing(messageId(index));
    await tx.saveOutgoing(address, Buffer.of(2));
    await tx.saveOutgoingHistory(address, { messageId: messageId(index), text: 'live ' + index, sentAtMs, expiresAtMs });
  };
  const timeline = (cursor, limit = 3) => storage.transaction(tx => tx.readConversationTimeline({ ...scope, cursor, limit }));
  const ordinary = Array.from({ length: 85 }, (_, index) => ({ id: ++index, time: 100 + (index * 37) % 300 }));
  await storage.transaction(async tx => {
    for (const row of ordinary) await stageLive(tx, row.id, row.time);
  });
  const original = await timeline(null);
  assert.deepEqual(original.items.map(item => item.messageId), [85, 84, 83].map(messageId));
  assert.equal(original.nextCursor.phase, 'timeline');

  const archived = [
    { direction: 'incoming', messageId: messageId(301), text: 'archived newest', timeMs: 410 },
    { direction: 'outgoing', messageId: messageId(302), text: 'archived middle', timeMs: 352 },
    { direction: 'incoming', messageId: messageId(303), text: 'archived unknown date', timeMs: null },
  ];
  await storage.transaction(tx => tx.importFriendsHistoryText({ ...scope, rows: archived }));
  const unchanged = await timeline(original.nextCursor);
  assert.deepEqual(unchanged.items.map(item => item.messageId), [82, 81, 80].map(messageId));
  connection.begin();
  try {
    assert(connection.listConversationTimeline(profileId, peerId, '', 40).every(([, row]) => row[0] === 1));
    assert.equal(connection.get(`timeline-head.${profileId}.${peerId}`).readBigUInt64BE(), 85n);
  } finally { connection.commit(); }

  let page = await timeline(null, 11);
  const before = page.nextCursor;
  assert.equal(page.items[0].messageId, messageId(301));
  assert.equal(before.phase, 'chronological');
  await storage.transaction(tx => stageLive(tx, 180, 420));
  const all = [...page.items];
  while (page.nextCursor !== null) {
    page = await timeline(page.nextCursor, 11);
    all.push(...page.items);
  }
  const expected = [...ordinary.map(row => ({ id: row.id, time: row.time, direction: 1 })),
    { id: 301, time: 410, direction: 0 }, { id: 302, time: 352, direction: 1 }, { id: 303, time: 0, direction: 0 }]
    .sort((left, right) => right.time - left.time || right.direction - left.direction || right.id - left.id);
  assert.deepEqual(all.map(item => item.messageId), expected.map(item => messageId(item.id)));
  assert.equal(all.find(item => item.messageId === messageId(302)).deliveryStatus, undefined);
  assert.equal((await timeline(null)).items[0].messageId, messageId(180));
  await assert.rejects(storage.transaction(tx => tx.readConversationTimeline({ ...scope, cursor: before, mayRead: () => false })),
    /chronological history scope retired/);
});

test('an archive scan projects only selected live rows and aborts if access retires during projection', async t => {
  const open = memoryConnection();
  const older = open();
  delete older.listConversationTimeline;
  const olderStorage = new DMTransactionalState(older, profileId);
  const scope = { profileId, peerId, nowMs: Date.now() + 60 * 60 * 1_000 };
  const downloadPair = { pairRevision: 4, friendSinceMs: 90 };
  const received = { digest: id('9'), receipt: Buffer.of(1) };
  await olderStorage.transaction(tx => tx.saveIncoming(incoming(id('2')), { ...received, messageId: id('2'), text: 'Older indexed text' }));
  await olderStorage.close();

  const connection = open();
  connection.begin();
  connection.put(`message.${peerId}.${profileId}.${id('1')}`, Buffer.from(JSON.stringify('Unindexed legacy text')), true);
  connection.commit();
  connection.listInboxBookmarks = () => [];
  connection.listOutboxBookmarks = () => [];
  const originalGet = connection.get;
  const packetReads = [];
  let retireOnDelivery = false;
  let live = true;
  connection.get = key => {
    if (key.startsWith('out.')) packetReads.push(key);
    if (retireOnDelivery && key.startsWith('delivered.')) live = false;
    return originalGet(key);
  };
  const storage = new DMTransactionalState(connection, profileId);
  t.after(() => storage.close());
  await storage.transaction(async tx => {
    const file = incoming(id('3'));
    const manifestDigest = id('8');
    const metadata = { name: 'Pending attachment.txt', bytes: 1, mediaType: 'text/plain', kind: 'file' };
    await tx.reserveIncomingFile(file, { messageId: id('3'), manifestDigest, record: Buffer.of(1) });
    await tx.publishIncomingFileHistory(file, { messageId: id('3'), manifestDigest, metadata, pending: true, expiresAtMs: scope.nowMs + 1_000 });
    assert.equal(await tx.requestIncomingFileDownload({ ...scope, ...downloadPair, messageId: id('3') }), 'queued');
    await tx.saveIncoming(incoming(id('4')), { ...received, messageId: id('4'), text: 'Deleted incoming text' });
    await tx.removeIncomingHistory({ ...scope, messageId: id('4') });
    const sent = outgoing(id('5'));
    await tx.saveOutgoing(sent, Buffer.of(2));
    await tx.saveOutgoingHistory(sent, { messageId: id('5'), text: 'Delivered reply', sentAtMs: scope.nowMs,
      expiresAtMs: scope.nowMs + 1_000, replyTo: { author: 'recipient', messageId: id('3') } });
    await tx.markDelivered(sent, id('9'));
    assert.equal(await tx.setIncomingBookmark({ ...scope, messageId: id('5'), outgoing: true, bookmarked: true }), true);
    const oldSent = outgoing(id('6'));
    await tx.saveOutgoing(oldSent, Buffer.of(2));
    await tx.saveOutgoingHistory(oldSent, { messageId: id('6'), text: 'Earlier outgoing text', sentAtMs: 80, expiresAtMs: 800 });
    const deletedSent = outgoing(id('7'));
    await tx.saveOutgoing(deletedSent, Buffer.of(2));
    await tx.saveOutgoingHistory(deletedSent, { messageId: id('7'), text: 'Deleted outgoing text', sentAtMs: scope.nowMs,
      expiresAtMs: scope.nowMs + 1_000 });
    await tx.removeOutgoingHistory({ ...scope, messageId: id('7') });
  });
  const readPage = options => storage.transaction(tx => tx.readConversationTimeline({ ...scope, downloadPair, ...options }));
  const ordinary = await readPage({ includeReceivedAt: true });
  assert.equal(ordinary.nextCursor.phase, 'recent');
  const earlier = await storage.transaction(tx => tx.readIncomingHistory({ ...scope, cursor: ordinary.nextCursor, includeReceivedAt: true, downloadPair }));
  const expectedLive = [...ordinary.items, ...earlier.items];
  assert.deepEqual(new Set(expectedLive.map(item => item.messageId)), new Set(['1', '2', '3', '5', '6'].map(id)));
  const reply = expectedLive.find(item => item.messageId === id('5'));
  assert.equal(reply.deliveryStatus, 'device-delivered');
  assert.equal(reply.bookmarked, true);
  assert.equal(reply.replyTo.preview, 'Pending attachment.txt');
  assert.equal(expectedLive.find(item => item.messageId === id('3')).attachmentDownload, 'queued');

  await storage.transaction(tx => tx.importFriendsHistoryText({ ...scope, rows: [
    { direction: 'incoming', messageId: id('8'), text: 'Imported latest text', timeMs: scope.nowMs + 1 },
  ] }));
  packetReads.length = 0;
  let page = await readPage({ limit: 2, includeReceivedAt: true, mayRead: () => true });
  assert.deepEqual(page.items.map(row => row.messageId), [id('8'), id('5')]);
  assert.deepEqual(packetReads.map(key => key.slice(-64)), [id('5')]);
  const all = [...page.items];
  while (page.nextCursor !== null) {
    page = await readPage({ cursor: page.nextCursor, limit: 2, includeReceivedAt: true });
    all.push(...page.items);
  }
  assert.deepEqual(all.map(item => item.messageId), [id('8'), id('5'),
    ...expectedLive.filter(item => item.sequence !== null)
      .sort((left, right) => right.receivedAtMs - left.receivedAtMs || right.messageId.localeCompare(left.messageId))
      .map(item => item.messageId),
    id('6'), id('1')]);
  const ordinaryById = new Map(expectedLive.map(item => [item.messageId, item]));
  for (const item of all.filter(row => !row.historyImported)) assert.deepEqual(item, ordinaryById.get(item.messageId));
  const otherPair = await readPage({ downloadPair: { ...downloadPair, pairRevision: 5 } });
  assert.equal(otherPair.items.find(item => item.messageId === id('3')).attachmentDownload, 'remote');
  const local = await readPage({ localOnly: true });
  assert.equal(local.items.find(item => item.messageId === id('5')).deliveryStatus, undefined);
  assert.equal(local.items.find(item => item.messageId === id('3')).attachmentDownload, undefined);

  retireOnDelivery = true;
  await assert.rejects(readPage({ limit: 2, mayRead: () => live }), /chronological history scope retired/);
  assert.equal(live, false, 'access changed only when the selected row loaded its delivery facts');
});

test('ordinary messages and existing deletion evidence take precedence over a transferred row', async t => {
  const storage = new DMTransactionalState(memoryConnection()(), profileId);
  t.after(() => storage.close());
  const scope = { profileId, peerId, nowMs: 500 };
  const live = (envelopeId, messageId, text) => storage.transaction(tx =>
    tx.saveIncoming(incoming(envelopeId), { messageId, text, receipt: Buffer.of(2), digest: id('9') }));
  await live(id('1'), id('3'), 'deleted local message');
  await storage.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId: id('3') }));
  const restore = () => storage.transaction(tx => tx.importFriendsHistoryText({ profileId, peerId, rows: [
    { direction: 'incoming', messageId: id('3'), text: 'deleted local message', timeMs: null },
    { direction: 'incoming', messageId: id('4'), text: 'imported observation', timeMs: null },
  ] }));
  assert.equal(await restore(), 1);
  await live(id('2'), id('4'), 'live authenticated message');
  assert.equal(await restore(), 0);
  const visible = await storage.transaction(tx => tx.readConversationTimeline(scope));
  assert.deepEqual(visible.items.map(item => item.text), ['live authenticated message']);
  assert.equal(visible.items[0].historyImported, undefined);
});
