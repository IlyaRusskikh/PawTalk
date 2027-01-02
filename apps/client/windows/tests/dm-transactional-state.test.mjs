import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, open, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import storage from '../electron/dm-transactional-state.cjs';
import delivery from '../electron/dm-message-delivery.cjs';
import preferences from '../electron/friends-read-receipt-preferences.cjs';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';

const { DMTransactionalState, openDMTransactionalState } = storage;
const require = createRequire(import.meta.url);
const { buildFriendsFileManifest } = require('../electron/friends-file-manifest.cjs');
const { createOwnPreviewTransfer } = require('../electron/friends-own-preview-transfer.cjs');
const { sealFriendsFile } = require('../electron/friends-file-crypto.cjs');
const { friendsFileAAD } = require('../electron/friends-file-manifest.cjs');
const { dmFileManifestDigest, dmFileCaptionDigest } = require('../electron/dm-file-envelope.cjs');
const { receiveDMText, acceptDMReceipt, encodeDMText, encodeDMReceipt } = delivery;
const hex = value => value.repeat(64);
const address = { envelopeId: hex('1'), senderProfileId: hex('2'), senderDeviceId: hex('3'),
  recipientProfileId: hex('4'), recipientDeviceId: hex('5') };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const packet = Buffer.from('ciphertext');
const receipt = Buffer.from('encrypted receipt');

function memoryConnection() {
  let pending;
  return {
    records: new Map(), calls: [], failCommit: false, failRollback: false,
    async begin() {
      assert.equal(pending, undefined);
      this.calls.push('begin');
      pending = new Map(this.records);
    },
    async get(key) {
      const value = pending.get(key);
      return value ? Buffer.from(value) : null;
    },
    async put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate');
      pending.set(key, Buffer.from(value));
    },
    async remove(key) { pending.delete(key); },
    async commit() {
      this.calls.push('commit');
      if (this.failCommit) throw new Error('uncertain commit');
      this.records = pending;
      pending = undefined;
    },
    async rollback() {
      this.calls.push('rollback');
      if (this.failRollback) throw new Error('uncertain rollback');
      pending = undefined;
    },
    async close() { this.calls.push('close'); },
  };
}

test('F7 protected namespaces persist through the real transactional state adapter', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db, hex('4'));
  const namespaces = ['friends-f7-fanout-v1', 'friends-f7-fanout-index-v1',
    'friends-f7-lease-intent-v1'];
  for (const [index, namespace] of namespaces.entries()) {
    assert.ok(namespace.length <= 32);
    await store.transaction(tx => tx.insertState(namespace, hex(String(index + 1)),
      Buffer.from(`f7-${index}`)));
    assert.equal((await store.transaction(tx => tx.getState(namespace, hex(String(index + 1)))))
      .toString(), `f7-${index}`);
  }
  assert.equal(db.records.size, namespaces.length);
});

test('own-device preview import is atomic, idempotent and carries no original download authority', async () => {
  const owner = hex('4');
  const peerId = hex('2');
  const messageId = hex('a');
  const episodeId = hex('b');
  const db = { ...memoryConnection(), listInbox: async () => [], listConversationTimeline: async () => [] };
  const store = new DMTransactionalState(db, owner);
  const manifest = buildFriendsFileManifest({ fileId: hex('c'), messageId, originProfileId: peerId,
    originDeviceId: hex('d'), originAuthorization: hex('e'), peerProfileId: owner,
    plaintextBytes: 1234, kind: 'image', mediaType: 'image/jpeg', originalName: 'photo.jpg' },
  { plaintextBytes: 1234, ciphertextBytes: 1250, key: Buffer.alloc(32, 8), nonce: Buffer.alloc(12, 9),
    blobDigest: Buffer.alloc(32, 10) });
  const transfer = createOwnPreviewTransfer({ profileId: owner, peerId, episodeId, direction: 'incoming', messageId,
    manifest, sourcePacketDigest: hex('f'), timeMs: 2000,
    preview: { mediaType: 'image/jpeg', width: 8, height: 6, byteLength: jpeg.length,
      digest: digest(jpeg), originalEnvelopeDigest: hex('1'), bytes: jpeg.toString('base64') } });
  const scope = { profileId: owner, peerId, direction: 'incoming', messageId, episodeId };
  let allowed = false;
  await assert.rejects(store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, transfer,
    requireCurrent: () => allowed })), /Expired Friends preview authorization/);
  assert.equal(db.records.size, 0);
  allowed = true;
  await assert.rejects(store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, transfer,
    requireCurrent: () => allowed }), () => { throw new Error('friendship revoked before commit'); }),
  /friendship revoked before commit/);
  assert.equal(db.records.size, 0, 'a late revocation rolls back the card and its index');
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, transfer,
    requireCurrent: () => allowed })), true);
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, transfer,
    requireCurrent: () => allowed })), false);
  const imported = await store.transaction(tx => tx.readImportedFriendsHistoryPreview(scope));
  assert.deepEqual(imported, transfer);
  const timeline = await store.transaction(tx => tx.readConversationTimeline({ profileId: owner, peerId,
    cursor: null, limit: 10, nowMs: 2000 }));
  assert.equal(timeline.items.length, 1);
  assert.equal(timeline.items[0].attachmentPreviewOnly, true);
  assert.equal(timeline.items[0].attachmentThumbnailAvailable, true);
  assert.equal(await store.transaction(tx => tx.readImportedFriendsHistoryAttachment(scope)), null);
  assert.equal([...db.records.keys()].some(key => /unread|notification|file-download|receipt/.test(key)), false);
  await store.transaction(tx => tx.removeIncomingHistory({ profileId: owner, peerId, messageId }));
  assert.equal(await store.transaction(tx => tx.readImportedFriendsHistoryPreview(scope)), null);
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, transfer,
    requireCurrent: () => true })), false, 'a deleted card must not return');
});

test('a later verified original upgrades one imported preview card without duplicating history', async t => {
  const owner = hex('4'), peerId = hex('2'), messageId = hex('a'), episodeId = hex('b');
  const directory = await mkdtemp(join(tmpdir(), 'pawtalk-preview-upgrade-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const source = join(directory, 'source'), sealedPath = join(directory, 'sealed');
  await writeFile(source, jpeg);
  const context = { fileId: hex('c'), messageId, originProfileId: peerId,
    originDeviceId: hex('d'), originAuthorization: hex('e'), peerProfileId: owner,
    plaintextBytes: jpeg.length, kind: 'image', mediaType: 'image/jpeg', originalName: 'photo.jpg' };
  const input = await open(source, 'r'), output = await open(sealedPath, 'wx');
  let manifest;
  try {
    const sealed = await sealFriendsFile(input, output, { plaintextBytes: jpeg.length, aad: friendsFileAAD(context) });
    manifest = buildFriendsFileManifest(context, sealed);
    sealed.key.fill(0);
  } finally { await input.close(); await output.close(); }
  const ciphertext = await readFile(sealedPath);
  const secondId = hex('5');
  const secondManifest = buildFriendsFileManifest({ ...context, fileId: hex('7'), messageId: secondId },
    { plaintextBytes: jpeg.length, ciphertextBytes: jpeg.length + 16, key: Buffer.alloc(32, 8),
      nonce: Buffer.alloc(12, 9), blobDigest: Buffer.alloc(32, 10) });
  const group = { groupId: hex('3'), index: 0,
    members: [{ messageId, manifestDigest: dmFileManifestDigest(manifest) },
      { messageId: secondId, manifestDigest: dmFileManifestDigest(secondManifest) }], captionDigest: dmFileCaptionDigest() };
  const transfer = createOwnPreviewTransfer({ profileId: owner, peerId, episodeId, direction: 'incoming', messageId,
    manifest, sourcePacketDigest: hex('f'), timeMs: 2000, group,
    preview: { mediaType: 'image/jpeg', width: 8, height: 6, byteLength: jpeg.length,
      digest: digest(jpeg), originalEnvelopeDigest: hex('1'), bytes: jpeg.toString('base64') } });
  const db = { ...memoryConnection(), listInbox: async () => [], listConversationTimeline: async () => [] };
  const store = new DMTransactionalState(db, owner);
  const scope = { profileId: owner, peerId, direction: 'incoming', messageId };
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, episodeId, transfer,
    requireCurrent: () => true })), true);
  const secondPreview = createOwnPreviewTransfer({ profileId: owner, peerId, episodeId, direction: 'incoming',
    messageId: secondId, manifest: secondManifest, sourcePacketDigest: hex('f'), timeMs: 2001,
    group: { ...group, index: 1 }, preview: transfer.preview });
  const conflictingPreview = createOwnPreviewTransfer({ profileId: owner, peerId, episodeId, direction: 'incoming',
    messageId: secondId, manifest: secondManifest, sourcePacketDigest: hex('f'), timeMs: 2001,
    group: { ...group, groupId: hex('8'), index: 1 }, preview: transfer.preview });
  await assert.rejects(store.transaction(tx => tx.importFriendsHistoryPreview({ ...scope, messageId: secondId,
    episodeId, transfer: conflictingPreview,
    requireCurrent: () => true })), /group binding mismatch/,
  'a second preview cannot redefine a gallery before either original arrives');
  const before = await store.transaction(tx => tx.readConversationTimeline({ profileId: owner, peerId,
    cursor: null, limit: 10, nowMs: 2000 }));
  assert.equal(before.items[0].attachmentPreviewOnly, true);
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryAttachment({ ...scope, requireCurrent: () => true,
    attachment: { row: transfer.row, manifest, sealed: ciphertext.toString('base64url'), group } })), true);
  const after = await store.transaction(tx => tx.readConversationTimeline({ profileId: owner, peerId,
    cursor: null, limit: 10, nowMs: 2000 }));
  assert.equal(after.items.length, 1);
  assert.equal(after.items[0].attachmentPreviewOnly, undefined);
  assert.equal(after.items[0].attachmentThumbnailAvailable, true);
  assert.equal((await store.transaction(tx => tx.readImportedFriendsHistoryAttachment(scope))).manifest.file.messageId, messageId);
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryAttachment({ ...scope, requireCurrent: () => true,
    attachment: { row: transfer.row, manifest, sealed: ciphertext.toString('base64url'), group } })), false);
  const secondTransfer = createOwnPreviewTransfer({ profileId: owner, peerId, episodeId, direction: 'incoming',
    messageId: secondId, manifest: secondManifest, sourcePacketDigest: hex('f'), timeMs: 2001,
    group: { ...group, index: 1 }, preview: transfer.preview });
  const secondScope = { ...scope, messageId: secondId };
  await assert.rejects(store.transaction(tx => tx.importFriendsHistoryPreview({ ...secondScope, episodeId,
    transfer: conflictingPreview,
    requireCurrent: () => true })), /group binding mismatch/);
  assert.equal(await store.transaction(tx => tx.importFriendsHistoryPreview({ ...secondScope, episodeId,
    transfer: secondTransfer, requireCurrent: () => true })), true);
  ciphertext.fill(0);
});

test('receive and confirm keep ratchet writes and durable delivery facts in one transaction', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db);
  const inbound = store.delivery(tx => ({
    async decryptMessage() {
      await tx.putState('session', 'in', Buffer.from('ratchet'));
      return encodeDMText(address, hex('a'), 'original');
    },
    encryptReceipt: async () => receipt,
  }));
  const relay = {
    async publishReceipt(_, bytes) {
      assert.deepEqual(bytes, receipt);
      assert.equal(db.records.size, 3);
    },
    async acknowledge(_, digestOfMessage) {
      assert.equal(digestOfMessage, digest(packet));
      assert.equal(db.records.size, 3);
    },
  };
  assert.deepEqual(await receiveDMText({ address, ciphertext: packet, storage: inbound, relay }), { duplicate: false });
  assert.deepEqual(await receiveDMText({ address, ciphertext: packet, storage: inbound, relay }), { duplicate: true });

  await store.transaction(tx => tx.saveOutgoing(address, packet));
  const sender = store.delivery(tx => ({
    async decryptReceipt() {
      await tx.putState('session', 'out', Buffer.from('sender ratchet'));
      return encodeDMReceipt(address, digest(packet));
    },
  }));
  assert.deepEqual(await acceptDMReceipt({ address, ciphertext: receipt, storage: sender }), { duplicate: false });
  assert.deepEqual(await store.transaction(tx => tx.getOutgoing(address)),
    { ciphertext: packet, receiptDigest: digest(receipt) });
});

test('logical repeat preserves one message and two independently addressed receipts', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db);
  const second = { ...address, senderDeviceId: hex('6'), envelopeId: hex('7') };
  const result = { messageId: hex('a'), text: 'повтор', digest: digest(packet), receipt };
  await store.transaction(async tx => {
    await tx.saveIncoming(address, result);
    await tx.saveIncoming(second, { ...result, receipt: packet });
  });
  assert.equal(db.records.size, 3);
  await store.transaction(async tx => {
    assert.deepEqual((await tx.getIncoming(address)).receipt, receipt);
    assert.deepEqual((await tx.getIncoming(second)).receipt, packet);
  });
  const third = { ...address, envelopeId: hex('8') };
  await assert.rejects(store.transaction(async tx => {
    await tx.putState('session', 'conflict', packet);
    await assert.rejects(tx.saveIncoming(third, { ...result, text: 'другой текст' }), /Conflicting DM/);
  }), /Conflicting DM/);
  assert.equal(db.records.size, 3);
  assert.equal(await store.transaction(tx => tx.getState('session', 'conflict')), null);
});

test('validation errors and unawaited commands cannot leave a partially committed transaction', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db);
  await assert.rejects(store.transaction(async tx => {
    await tx.putState('session', 'valid', packet);
    await assert.rejects(tx.putState('session', 'invalid name', packet), /Invalid DM/);
  }), /Invalid DM/);
  assert.equal(db.records.size, 0);
  await store.transaction(tx => {
    tx.putState('prekeys', 'queued', packet);
  });
  assert.deepEqual(await store.transaction(tx => tx.getState('prekeys', 'queued')), packet);
});

test('concurrent transactions serialize and an expired callback cannot touch a later one', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db);
  assert.throws(() => new DMTransactionalState(db), /already owned/);
  let captured;
  const first = store.transaction(async tx => {
    captured = tx;
    await assert.rejects(store.transaction(() => {}), /Nested/);
    await assert.rejects(store.close(), /Cannot close/);
    await tx.putState('session', 'same', packet);
  });
  const next = store.transaction(async tx => {
    await assert.rejects(captured.removeState('session', 'same'), /closed/);
    assert.deepEqual(await tx.getState('session', 'same'), packet);
    await tx.removeState('session', 'same');
  });
  await Promise.all([first, next]);
  await store.close();
  assert.deepEqual(db.calls, ['begin', 'commit', 'begin', 'commit', 'close']);
  await assert.rejects(store.transaction(() => {}), /closed/);
});

test('an uncertain commit or rollback closes the store to subsequent work', async () => {
  for (const failure of ['commit', 'rollback', 'begin']) {
    const db = memoryConnection();
    const store = new DMTransactionalState(db);
    db.failCommit = failure === 'commit';
    db.failRollback = failure === 'rollback';
    if (failure === 'begin') db.begin = async () => { throw new Error('uncertain begin'); };
    await assert.rejects(store.transaction(async tx => {
      await tx.putState('session', 'candidate', packet);
      if (failure === 'rollback') throw new Error('late failure');
    }), /uncertain|could not be confirmed/);
    await assert.rejects(store.transaction(() => assert.fail('poisoned store')), /closed/);
    await store.close();
  }
});

test('state input is copied before waiting and the borrowed native input is wiped', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db);
  const put = db.put.bind(db);
  let borrowed;
  db.put = async (key, value, mode) => {
    borrowed = value;
    await put(key, value, mode);
  };
  await store.transaction(tx => {
    const source = Buffer.from(packet);
    const pending = tx.putState('session', 'snapshot', source);
    source.fill(0);
    return pending;
  });
  assert.deepEqual(borrowed, Buffer.alloc(packet.length));
  assert.deepEqual(await store.transaction(tx => tx.getState('session', 'snapshot')), packet);
});

test('protected database bridge uses explicit modes and closes a partially opened handle on failure', async () => {
  const db = memoryConnection();
  const modes = [];
  const keyProvider = {
    async open(_, callback, { verifyDatabase }) {
      const input = { databasePath: 'fixture', key: Buffer.alloc(32, 7) };
      await verifyDatabase(input);
      await callback(input);
    },
    async initialize(_, callback) {
      await callback({ databasePath: 'fixture', key: Buffer.alloc(32, 7) });
      throw new Error('key provider found corrupt metadata');
    },
  };
  const native = {
    open(path, key, mode) {
      assert.equal(path, 'fixture');
      assert.equal(key.length, 32);
      modes.push(mode);
      return mode === 'verify' ? undefined : db;
    },
  };
  await assert.rejects(openDMTransactionalState({ keyProvider, native, profileId: hex('4'), initialize: true }),
    /corrupt metadata/);
  assert.deepEqual(db.calls, ['close']);
  const store = await openDMTransactionalState({ keyProvider, native, profileId: hex('4') });
  await store.close();
  assert.deepEqual(modes, ['initialize', 'verify', 'open']);
});

test('a new outgoing envelope cannot reuse a reserved physical receipt slot', async () => {
  const db = memoryConnection();
  const store = new DMTransactionalState(db, address.recipientProfileId);
  const reversed = { envelopeId: address.envelopeId,
    senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
    recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId };
  await store.transaction(tx => tx.saveIncoming(address, {
    messageId: hex('a'), text: 'existing', digest: digest(packet), receipt,
    readReceiptContext: { friendSinceMs: 1000, expiresAtMs: 10_000 },
  }));
  await assert.rejects(store.transaction(tx => tx.saveOutgoing(reversed, packet)), /already used/);
  assert.equal(await store.transaction(tx => tx.getOutgoing(reversed)), null);
  assert.deepEqual((await store.transaction(tx => tx.getIncoming(address)))?.receipt, receipt);
  await store.close();

  const other = new DMTransactionalState(memoryConnection(), address.recipientProfileId);
  await other.transaction(tx => tx.saveOutgoing(reversed, packet));
  await assert.rejects(other.transaction(tx => tx.saveIncoming(address, {
    messageId: hex('a'), text: 'conflict', digest: digest(packet), receipt,
  })), /reserved for a receipt/);
  assert.equal(await other.transaction(tx => tx.getIncoming(address)), null);
  assert.deepEqual(await other.transaction(tx => tx.getOutgoing(reversed)),
    { ciphertext: packet, receiptDigest: null });
  await other.close();
});

async function verifyReadReceiptAuthorization(t, open, cleanup) {
  const scope = { profileId: address.recipientProfileId, peerId: address.senderProfileId };
  const friendSinceMs = 1000;
  const expiresAtMs = 10_000;
  const early = hex('a');
  const second = hex('b');
  const third = hex('c');
  const late = { ...address, senderDeviceId: hex('b'), envelopeId: hex('8') };
  const whileOff = { ...address, envelopeId: hex('9') };
  const afterOn = { ...address, envelopeId: hex('7') };
  let store;
  t.after(async () => {
    await store?.close();
    await cleanup?.();
  });
  store = open('initialize');
  const receive = (address, messageId) => delivery.acceptDiscoveredDMEnvelope({ address, ciphertext: packet,
    storage: store.delivery(() => ({ async decryptMessage() { return encodeDMText(address, messageId, 'test text'); },
      async encryptReceipt() { return receipt; } })), readReceiptContext: { friendSinceMs, expiresAtMs } });
  const mark = through => store.transaction(tx => tx.markIncomingRead({ ...scope, through, readReceiptFriendSinceMs: friendSinceMs }));
  const lookup = (address, messageId, overrides = {}) => store.transaction(tx => tx.readIncomingTextReadEvidence({
    address, messageId, friendSinceMs, nowMs: 2000, ...overrides,
  }));
  const page = (after = 0) => store.transaction(tx => tx.readIncomingTextReadCandidates({ ...scope, friendSinceMs, nowMs: 2000, after, limit: 1 }));
  const set = mode => store.transaction(tx => preferences.writeFriendsReadReceiptPreference(tx, { ...scope, mode }));
  await receive(address, early);
  assert.equal(await lookup(address, early), null);
  await assert.rejects(store.transaction(async tx => {
    await tx.markIncomingRead({ ...scope, through: 1, readReceiptFriendSinceMs: friendSinceMs });
    throw new Error('abort read mark');
  }), /abort read mark/);
  assert.equal(await lookup(address, early), null);
  await mark(1);
  const accepted = await lookup(address, early);
  assert.deepEqual(accepted, { address, messageId: early, ciphertextDigest: digest(packet), expiresAtMs,
    privacyEpoch: accepted.privacyEpoch });
  assert.match(accepted.privacyEpoch, /^[a-f0-9]{64}$/);
  assert.deepEqual(await page(), { candidates: [accepted], nextAfter: null });
  assert.equal(await lookup(address, early, { nowMs: expiresAtMs }), null);
  assert.equal(await lookup(address, early, { friendSinceMs: friendSinceMs + 1 }), null);
  assert.equal(await lookup(address, early, { privacyEpoch: hex('d') }), null);
  await receive(late, early);
  assert.equal(await lookup(late, early), null);
  await set('off');
  assert.deepEqual(await receive(whileOff, second), { kind: 'text', duplicate: false, receipt });
  await mark(2);
  assert.equal(await lookup(address, early), null);
  await set('on');
  assert.equal(await lookup(whileOff, second), null);
  assert.equal(await lookup(address, early), null);
  await receive(afterOn, third);
  await mark(3);
  const newest = await lookup(afterOn, third);
  assert.notEqual(newest.privacyEpoch, accepted.privacyEpoch);
  if (cleanup) {
    await store.close();
    store = open('open');
  }
  assert.deepEqual(await page(), { candidates: [newest], nextAfter: null });
  assert.equal(await lookup(afterOn, third, { privacyEpoch: accepted.privacyEpoch }), null);
  assert.equal(await lookup(whileOff, second), null);
  await store.transaction(tx => preferences.writeFriendsReadReceiptPreference(tx, { ...scope, peerId: null, mode: 'off' }));
  assert.deepEqual(await lookup(afterOn, third), newest, 'a dialog override stays in effect when the global setting changes');
  if (cleanup) {
    await store.transaction(tx => tx.removeIncomingHistory({ ...scope, messageId: third }));
    assert.equal(await lookup(afterOn, third), null);
  }
}

test('read authorization stays tied to the marked physical copy, friendship and privacy generation', async t => {
  await verifyReadReceiptAuthorization(t, () => new DMTransactionalState({ ...memoryConnection(), listInbox: async () => [] },
    address.recipientProfileId));
});

test('marking the exact toast text advances one unread sequence or rolls back', async t => {
  const store = new DMTransactionalState({ ...memoryConnection(), listInbox: async () => [] }, address.recipientProfileId);
  t.after(() => store.close());
  const scope = { profileId: address.recipientProfileId, peerId: address.senderProfileId };
  const first = hex('a');
  const next = hex('b');
  for (const [envelopeId, messageId] of [[address.envelopeId, first], [hex('e'), next]]) {
    await store.transaction(tx => tx.saveIncoming({ ...address, envelopeId }, { messageId, text: 'Synthetic text', digest: digest(packet), receipt }));
  }
  const unread = (messageId, firstOnly = false) => store.transaction(tx => tx.hasUnreadIncomingText({ ...scope, messageId, firstOnly }));
  const mark = (messageId, beforeCommit) => store.transaction(tx => tx.markIncomingNotificationRead({ ...scope, messageId,
    readReceiptFriendSinceMs: 1000 }), beforeCommit);
  assert.equal(await unread(first, true), true);
  assert.equal(await unread(next), true);
  assert.equal(await unread(next, true), false);
  assert.equal(await mark(next), false);
  await assert.rejects(mark(first, () => { throw new Error('Revoked before commit'); }), /Revoked before commit/);
  assert.equal(await unread(first, true), true);
  assert.equal(await mark(first), true);
  assert.equal(await mark(first), false);
  assert.equal(await unread(first), false);
  assert.equal(await unread(next, true), true);
});

const nativeStoragePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher commits and reopens a database with a long Windows path',
  { skip: !nativeStoragePath || process.platform !== 'win32' }, async t => {
    const native = createRequire(import.meta.url)(nativeStoragePath);
    const directory = await mkdtemp(join(tmpdir(), 'pawtalk-long-db-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const profile = join(directory, 'профиль'.repeat(25), 'device'.repeat(20));
    const database = join(profile, 'messenger.db');
    assert.ok(database.length > 260);
    await mkdir(profile, { recursive: true });

    const key = Buffer.alloc(32, 17);
    const record = Buffer.from('protected test record');
    const writer = native.open(database, key, 'initialize');
    try {
      writer.begin();
      writer.put('record', record, true);
      writer.commit();
      assert.ok((await stat(database + '-wal')).size > 32);
    } finally {
      writer.close();
    }

    native.open(database, key, 'verify');
    const reopened = native.open(database, key, 'open');
    try {
      reopened.begin();
      assert.deepEqual(reopened.get('record'), record);
      reopened.commit();
    } finally {
      reopened.close();
    }
  });

test('native SQLCipher point reads follow the current key and transaction across rollback and close',
  { skip: !nativeStoragePath }, async t => {
    const native = createRequire(import.meta.url)(nativeStoragePath);
    const directory = await mkdtemp(join(tmpdir(), 'pawtalk-storage-point-read-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const database = join(directory, 'messenger.db');
    const key = Buffer.alloc(32, 18);
    const first = Buffer.from('committed first value');
    const temporary = Buffer.from('uncommitted value');
    const writer = native.open(database, key, 'initialize');
    try {
      writer.begin();
      writer.put('first', first, true);
      writer.put('empty', Buffer.alloc(0), true);
      assert.deepEqual(writer.get('first'), first);
      assert.deepEqual(writer.get('empty'), Buffer.alloc(0));
      assert.equal(writer.get('missing'), null);
      writer.commit();

      writer.begin();
      writer.put('first', temporary, false);
      assert.deepEqual(writer.get('first'), temporary);
      writer.rollback();

      writer.begin();
      assert.equal(writer.get('missing'), null);
      assert.deepEqual(writer.get('first'), first);
      writer.put('first', temporary, false);
      assert.deepEqual(writer.get('first'), temporary);
    } finally {
      writer.close();
    }

    const reopened = native.open(database, key, 'open');
    try {
      reopened.begin();
      assert.deepEqual(reopened.get('first'), first);
      assert.deepEqual(reopened.get('empty'), Buffer.alloc(0));
      reopened.commit();
    } finally {
      reopened.close();
    }
  });

test('native SQLCipher preserves exact read authorization across reopen without reviving previously disabled copies',
  { skip: !nativeStoragePath }, async t => {
    const native = createRequire(import.meta.url)(nativeStoragePath);
    const directory = await mkdtemp(join(tmpdir(), 'pawtalk-read-authorization-'));
    await verifyReadReceiptAuthorization(t, mode => new DMTransactionalState(
      native.open(join(directory, 'friends.db'), Buffer.alloc(32, 17), mode), address.recipientProfileId),
    () => rm(directory, { recursive: true, force: true }));
  });
