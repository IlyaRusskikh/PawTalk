import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import storage from '../electron/dm-transactional-state.cjs';

const { DMTransactionalState } = storage;
const id = char => char.repeat(64);
const profileId = id('1');
const otherProfile = id('2');
const messageKey = (from, to, message) => ['message', from, to, message].join('.');
const receipt = Buffer.from('synthetic encrypted receipt');
const digest = createHash('sha256').update('synthetic encrypted message').digest('hex');

function memoryConnection(records = new Map()) {
  let transaction;
  return {
    records,
    scans: [],
    begin() {
      assert.equal(transaction, undefined);
      transaction = new Map(this.records);
    },
    commit() {
      assert.ok(transaction);
      this.records = transaction;
      transaction = undefined;
    },
    rollback() {
      assert.ok(transaction);
      transaction = undefined;
    },
    get(key) {
      assert.ok(transaction);
      return transaction.has(key) ? Buffer.from(transaction.get(key)) : null;
    },
    put(key, value, insertOnly) {
      assert.ok(transaction);
      if (insertOnly) assert.equal(transaction.has(key), false);
      transaction.set(key, Buffer.from(value));
    },
    remove(key) { transaction.delete(key); },
    close() { assert.equal(transaction, undefined); },
  };
}

test('legacy incoming rows describe exact senders to the bound profile without reverse-only contacts', async () => {
  const body = Buffer.from(JSON.stringify('synthetic legacy history'));
  const connection = memoryConnection(new Map([
    [messageKey(id('f'), profileId, id('1')), body],
    [messageKey(id('f'), profileId, id('2')), body],
    [messageKey(id('e'), otherProfile, id('1')), body],
    [messageKey(id('d'), otherProfile, id('1')), body],
    [messageKey(id('c'), profileId, id('1')), body],
    [messageKey(profileId, id('b'), id('1')), body],
  ]));
  connection.listInboxPeers = function (owner, before, limit) {
    this.scans.push({ owner, before, limit });
    const addresses = [...this.records.keys()].map(key => key.split('.').slice(1, 3));
    const candidates = [...new Set(addresses.map(([sender]) => sender))]
      .filter(sender => before === '' || sender < before)
      .sort().reverse();
    // Count scanned senders before filtering to this recipient.
    const window = candidates.slice(0, limit);
    const peers = window.filter(sender => addresses.some(([from, to]) => from === sender && to === owner));
    return { peers, nextBefore: window.length === limit ? window.at(-1) : null };
  };
  const store = new DMTransactionalState(connection, profileId);
  const query = { profileId, limit: 2 };
  await assert.rejects(store.listIncomingConversations({ ...query, profileId: otherProfile }));
  assert.deepEqual(connection.scans, []);

  const first = await store.listIncomingConversations(query);
  assert.deepEqual(first, { peers: [id('f')], nextCursor: id('e') });
  const second = await store.listIncomingConversations({ ...query, cursor: first.nextCursor });
  assert.deepEqual(second, { peers: [id('c')], nextCursor: id('c') });
  const end = await store.listIncomingConversations({ ...query, cursor: second.nextCursor });
  assert.deepEqual(end, { peers: [], nextCursor: null });
  assert.deepEqual(connection.scans.map(scan => [scan.owner, scan.before]),
    [[profileId, ''], [profileId, id('e')], [profileId, id('c')]]);
  await store.close();
});

test('an empty native page with a lower cursor can advance to a visible conversation', async () => {
  const connection = memoryConnection();
  connection.listInboxPeers = (owner, before, limit) => {
    assert.equal(owner, profileId);
    assert.equal(limit, 25);
    if (before === '') return { peers: [], nextBefore: id('e') };
    assert.equal(before, id('e'));
    return { peers: [id('b')], nextBefore: null };
  };
  const store = new DMTransactionalState(connection, profileId);
  const page = await store.listIncomingConversations({ profileId });
  assert.deepEqual(page, { peers: [], nextCursor: id('e') });
  assert.deepEqual(await store.listIncomingConversations({ profileId, cursor: page.nextCursor }),
    { peers: [id('b')], nextCursor: null });
  await store.close();
  await assert.rejects(store.listIncomingConversations({ profileId }), /store is closed/i);
});

test('malformed, excessive or nonprogressing native pages reject without poisoning the reader', async () => {
  const connection = memoryConnection();
  let response;
  connection.listInboxPeers = (...args) => {
    connection.scans.push(args);
    return response;
  };
  const store = new DMTransactionalState(connection, profileId);
  const query = { profileId, cursor: id('e'), limit: 2 };
  for (const invalid of [
    null,
    { peers: [id('d'), 'bad'], nextBefore: null },
    { peers: [id('d'), id('c'), id('b')], nextBefore: null },
    { peers: [id('c'), id('d')], nextBefore: null },
    { peers: [id('d'), id('d')], nextBefore: null },
    { peers: [id('e')], nextBefore: null },
    { peers: [], nextBefore: id('e') },
    { peers: [], nextBefore: id('f') },
    { peers: [id('c')], nextBefore: id('d') },
  ]) {
    response = invalid;
    await assert.rejects(store.listIncomingConversations(query));
  }
  const scans = connection.scans.length;
  for (const change of [{ limit: 0 }, { limit: Number.MAX_SAFE_INTEGER }, { cursor: id('E') }]) {
    await assert.rejects(store.listIncomingConversations({ ...query, ...change }));
  }
  assert.equal(connection.scans.length, scans);
  response = { peers: [id('d'), id('c')], nextBefore: id('c') };
  assert.deepEqual(await store.listIncomingConversations(query), { peers: response.peers, nextCursor: id('c') });
  await store.close();
});

test('a legacy adapter without conversation reads retains exact mailbox receipts and closes normally', async () => {
  const peerId = id('f');
  const messageId = id('a');
  const text = 'synthetic preexisting inbox row';
  const key = messageKey(peerId, profileId, messageId);
  const previous = Buffer.from(JSON.stringify(text));
  const connection = memoryConnection(new Map([[key, previous]]));
  const store = new DMTransactionalState(connection, profileId);
  const address = { envelopeId: id('d'), senderProfileId: peerId, senderDeviceId: id('c'),
    recipientProfileId: profileId, recipientDeviceId: id('b') };
  await store.transaction(tx => tx.saveIncoming(address, { messageId, text, digest, receipt }));
  await assert.rejects(store.listIncomingConversations({ profileId }));
  assert.deepEqual(connection.records.get(key), previous);
  assert.deepEqual(await store.transaction(tx => tx.getIncoming(address)), { messageId, digest, receipt });
  await store.close();
});

test('an unbound store cannot list peers even if its native reader is present', async () => {
  const connection = memoryConnection();
  connection.listInboxPeers = (...args) => { connection.scans.push(args); };
  const store = new DMTransactionalState(connection);
  await assert.rejects(store.listIncomingConversations({ profileId }), /conversations unavailable/i);
  assert.deepEqual(connection.scans, []);
  await store.close();
});
