import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import storage from '../electron/dm-transactional-state.cjs';
import history from '../electron/friends-history-service.cjs';

const { DMTransactionalState } = storage;
const order = (left, right) => (right > left) - (right < left);
const id = digit => digit.repeat(64);
const profileId = id('1');
const peerId = id('2');
const messageId = id('3');
const metadata = { name: 'fixture.bin', bytes: 7, mediaType: 'application/octet-stream', kind: 'file' };
const scope = { profileId, peerId, messageId };
const incomingAddress = { senderProfileId: peerId, senderDeviceId: id('5'), recipientProfileId: profileId,
  recipientDeviceId: id('6'), envelopeId: id('7') };
const incoming = { name: `received-${id('8')}.sealed`, ciphertextBytes: metadata.bytes + 16, ciphertextDigest: id('9') };
const outgoing = { name: `${id('a')}.sealed`, ciphertextBytes: metadata.bytes + 16, ciphertextDigest: id('b') };

function connectionMemory(committed) {
  let pending;
  function list(prefix, before, limit) {
    return [...pending].filter(([key]) => key.startsWith(prefix) && (!before || key < prefix + before))
      .sort(([left], [right]) => order(left, right)).slice(0, limit)
      .map(([key, bytes]) => [key.slice(prefix.length), Buffer.from(bytes)]);
  }
  return {
    begin() { pending = new Map(committed); },
    commit() {
      committed.clear();
      for (const entry of pending) committed.set(...entry);
      pending = undefined;
    },
    rollback() { pending = undefined; },
    close() {},
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture record');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    listInbox: list,
    listConversationTimeline(owner, peer, before, limit) {
      return list(`timeline.${owner}.${peer}.`, before, limit);
    },
    countIncomingUnread() { return { count: 0, firstSequence: null }; },
  };
}

async function fixture(t, native) {
  const committed = new Map();
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-media-deletion-'));
  const database = directory && path.join(directory, 'messenger.db');
  function open(mode) {
    return new DMTransactionalState(native ? native.open(database, Buffer.alloc(32, 21), mode) :
      connectionMemory(committed), profileId);
  }
  let store = open('initialize');
  t.after(async () => {
    await store.close();
    if (directory) {
      await fs.unlink(database);
      await fs.rmdir(directory);
    }
  });
  const transaction = callback => store.transaction(callback);
  return {
    transaction, committed,
    head: () => transaction(tx => tx.readFriendsMediaDeletion({ profileId })),
    confirm: entry => transaction(tx => tx.confirmFriendsMediaDeletion({ profileId, ...entry })),
    async reopen() { await store.close(); store = open('open'); },
  };
}

async function acceptIncoming(tx, message = messageId) {
  const approval = { messageId: message, manifestDigest: id('c') };
  await tx.reserveIncomingFile(incomingAddress, { ...approval, record: Buffer.of(1) });
  await tx.publishIncomingFileHistory(incomingAddress, { ...approval, metadata });
}

async function registerBoth(tx) {
  await acceptIncoming(tx);
  await tx.saveOutgoingFileHistory({ ...scope, sentAtMs: 123, metadata });
  assert.equal(await tx.rememberFriendsMedia({ ...scope, ...incoming, direction: 'incoming' }), true);
  assert.equal(await tx.rememberFriendsMedia({ ...scope, ...outgoing, direction: 'outgoing' }), true);
}

async function fifoAcrossReopen(t, native) {
  const f = await fixture(t, native);
  await f.transaction(registerBoth);
  const another = { ...incoming, name: `received-${id('d')}.sealed` };
  await f.transaction(async tx => {
    assert.equal(await tx.rememberFriendsMedia({ ...scope, ...incoming, direction: 'incoming' }), true);
    assert.equal(await tx.rememberFriendsMedia({ ...scope, ...another, direction: 'incoming' }), true);
    assert.equal(await tx.removeIncomingHistory(scope), true);
    assert.equal(await tx.removeIncomingHistory(scope), true);
    assert.equal(await tx.rememberFriendsMedia({ ...scope, ...incoming, direction: 'incoming' }), false);
    assert.equal(await tx.removeOutgoingHistory(scope), true);
  });
  await f.reopen();
  assert.deepEqual(await f.head(), { sequence: 1, ...incoming });
  assert.equal(await f.confirm({ sequence: 2, ...another }), false);
  assert.equal(await f.confirm({ sequence: 1, ...incoming, ciphertextDigest: id('f') }), false);
  assert.deepEqual(await f.head(), { sequence: 1, ...incoming });
  assert.equal(await f.confirm({ sequence: 1, ...incoming }), true);
  assert.equal(await f.confirm({ sequence: 1, ...incoming }), false);
  assert.deepEqual(await f.head(), { sequence: 2, ...another });
  assert.equal(await f.confirm({ sequence: 2, ...another }), true);
  assert.deepEqual(await f.head(), { sequence: 3, ...outgoing });
  assert.equal(await f.confirm({ sequence: 3, ...outgoing }), true);
  assert.equal(await f.head(), null);
  const next = { ...scope, messageId: id('e') };
  await f.transaction(async tx => {
    await tx.saveOutgoingFileHistory({ ...next, sentAtMs: 124, metadata });
    await tx.rememberFriendsMedia({ ...next, ...outgoing, direction: 'outgoing' });
    await tx.removeOutgoingHistory(next);
  });
  assert.deepEqual(await f.head(), { sequence: 4, ...outgoing });
}

test('friends media journal is exact, FIFO and monotonic across reopening', t => fifoAcrossReopen(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher persists file deletion descriptors and FIFO across reopening', { skip: !nativePath },
  t => fifoAcrossReopen(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('native Friends search filters protected attachment metadata across reopening', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  const outgoingImage = { ...scope, messageId: id('d'), sentAtMs: 125,
    metadata: { name: 'fixture.png', bytes: 7, mediaType: 'image/png', kind: 'image' } };
  await f.transaction(async tx => {
    await registerBoth(tx);
    await tx.saveOutgoingFileHistory(outgoingImage);
  });
  await f.reopen();
  const service = history.createFriendsHistoryService({ readIdentity: async () => ({ profileId }),
    openStore: async () => ({ transaction: f.transaction, close() {} }), mayRead: () => true, now: () => 200 });
  t.after(() => service.close());
  const find = (attachmentKind, senderId, peerId = scope.peerId) => service.search({ peerId, query: '', cursor: null,
    filters: { fromMs: null, toMs: null, linksOnly: false, attachmentKind, senderId } });
  const image = await find('image', profileId);
  assert.deepEqual(image.items, [{ peerId, messageId: outgoingImage.messageId, text: 'fixture.png',
    sequence: null, direction: 'outgoing', sentAtMs: 125 }]);
  const incomingFile = await find('file', peerId, null);
  assert.equal(incomingFile.items.length, 1);
  assert.equal(incomingFile.items[0].text, metadata.name);
  assert.equal(Object.hasOwn(incomingFile.items[0], 'attachment'), false);
  assert.deepEqual((await find('image', peerId)).items, []);
  assert.equal(await f.transaction(tx => tx.removeOutgoingHistory(outgoingImage)), true);
  assert.deepEqual((await find('image', profileId)).items, []);
});

test('mixed Clear journals document-owned files atomically and leaves legacy paths unknown', async t => {
  const f = await fixture(t);
  await f.transaction(registerBoth);
  await f.transaction(tx => tx.saveOutgoingFileHistory({ ...scope, messageId: id('d'), sentAtMs: 124, metadata }));
  const clear = tx => tx.clearConversationHistory({ profileId, peerId, mayContinue: () => true });
  await assert.rejects(f.transaction(async tx => {
    await clear(tx);
    throw new Error('fixture rollback after journaling');
  }), /fixture rollback/);
  assert.equal(await f.head(), null);
  assert.equal((await f.transaction(tx => tx.readOutgoingHistory({ ...scope, nowMs: 125 }))).text, metadata.name);
  await f.transaction(clear);
  assert.deepEqual(await f.head(), { sequence: 1, ...incoming });
  assert.equal(await f.confirm({ sequence: 1, ...incoming }), true);
  assert.deepEqual(await f.head(), { sequence: 2, ...outgoing });
  assert.equal(await f.confirm({ sequence: 2, ...outgoing }), true);
  assert.equal(await f.head(), null);
});

test('managed media refuses foreign owners, invalid names and capacity-overflowing registration', async t => {
  const f = await fixture(t);
  await f.transaction(registerBoth);
  const next = { ...scope, messageId: id('e') };
  await f.transaction(tx => tx.saveOutgoingFileHistory({ ...next, sentAtMs: 124, metadata }));
  const remember = descriptor => f.transaction(tx => tx.rememberFriendsMedia({ ...next, ...descriptor, direction: 'outgoing' }));
  await assert.rejects(remember(incoming), /Conflicting Friends media owner/);
  await assert.rejects(remember({ ...outgoing, name: '../foreign.sealed' }), /Invalid Friends media descriptor/);
  await assert.rejects(remember({ ...outgoing, name: outgoing.name + '\n' }), /Invalid Friends media descriptor/);
  await assert.rejects(remember({ ...outgoing, ciphertextBytes: 100 }), /Conflicting Friends media size/);
  await assert.rejects(f.transaction(tx => tx.readFriendsMediaDeletion({ profileId: id('f') })), /Wrong Friends media profile/);
  await f.transaction(tx => tx.removeIncomingHistory(scope));
  await assert.rejects(remember(incoming), /Conflicting Friends media owner/);
  const cap = Buffer.alloc(8);
  cap.writeBigUInt64BE(4096n);
  f.committed.set(`friends-media-count.${profileId}`, cap);
  const fresh = { ...outgoing, name: `${id('f')}.sealed` };
  await assert.rejects(remember(fresh), { code: 'DM_FRIENDS_MEDIA_CAPACITY' });
  assert.equal(await f.confirm({ sequence: 1, ...incoming }), true);
  assert.equal(await remember(fresh), true);
  await assert.rejects(remember(incoming), { code: 'DM_FRIENDS_MEDIA_CAPACITY' });
});
