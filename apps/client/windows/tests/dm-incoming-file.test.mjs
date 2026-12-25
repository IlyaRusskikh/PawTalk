import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';
import incomingFile from '../electron/dm-incoming-file.cjs';
import incomingGroup from '../electron/dm-incoming-file-group.cjs';
import delivery from '../electron/dm-message-delivery.cjs';
import outboxEnvelope from '../electron/dm-file-envelope.cjs';
import { encodeDMFilePreviewEnvelope } from '../electron/dm-file-preview-envelope.cjs';
import fileManifest from '../electron/friends-file-manifest.cjs';
import fileCrypto from '../electron/friends-file-crypto.cjs';
import receivedStore from '../electron/friends-received-file-store.cjs';
import state from '../electron/dm-transactional-state.cjs';
import previewTransfer from '../electron/friends-own-preview-transfer.cjs';

const { createDMIncomingFileReceiver, readStoredDMIncomingFile, readStoredDMIncomingFileGroup,
  readStoredDMIncomingFilePresentation, readPendingDMIncomingFileTransfer } = incomingFile;
const { stageDMIncomingFileGroup, verifyDMIncomingFileGroup } = incomingGroup;
const { acceptDiscoveredDMEnvelope, encodeDMReceipt, encodeDMText } = delivery;
const { encodeDMFileEnvelope, dmFileManifestDigest, dmFileCaptionDigest } = outboxEnvelope;
const { buildFriendsFileManifest, friendsFileAAD } = fileManifest;
const { sealFriendsFile } = fileCrypto;
const { persistReceivedFriendsFile, saveReceivedFriendsFile } = receivedStore;
const { DMTransactionalState } = state;
const { captureVerifiedOwnPreviewTransfer } = previewTransfer;
const id = digit => digit.repeat(64);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const address = { senderProfileId: id('a'), senderDeviceId: id('b'), recipientProfileId: id('c'),
  recipientDeviceId: id('d'), envelopeId: id('e') };
const reverse = { senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
  recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
const context = { fileId: id('f'), messageId: id('1'), originProfileId: address.senderProfileId, originDeviceId: address.senderDeviceId,
  originAuthorization: id('2'), peerProfileId: address.recipientProfileId, plaintextBytes: 3,
  kind: 'file', mediaType: 'application/octet-stream', originalName: 'fixture.bin' };
const sealed = { plaintextBytes: 3, ciphertextBytes: 19, key: Buffer.alloc(32, 7), nonce: Buffer.alloc(12, 9), blobDigest: Buffer.alloc(32, 11) };
const manifest = buildFriendsFileManifest(context, sealed);
const reference = { relayId: id('3'), generationId: id('4'), objectId: id('5'), routeRevision: 7, expiresAtMs: 300 };
const binding = { recipientAuthorization: id('6'), reference };
const packet = Buffer.from('opaque attachment fixture');
const receipt = Buffer.from('opaque durable receipt');
const query = { profileId: address.recipientProfileId, peerId: address.senderProfileId, messageId: context.messageId };

async function fixture(t, native, { history = false } = {}) {
  let committed = new Map();
  let pending;
  let beforePersist;
  let shouldDownload;
  let resolvedReference;
  let persistMedia;
  let decryptions = 0;
  let receipts = 0;
  let persists = 0;
  const root = native && await fs.mkdtemp(path.join(tmpdir(), 'pawtalk-incoming-file-'));
  const database = root && path.join(root, 'messenger.db');
  const open = (mode = 'open') => new DMTransactionalState(native ? native.open(database, Buffer.alloc(32, 23), mode) : {
    begin() { pending = new Map(committed); },
    commit() { committed = pending; pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('fixture duplicate');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    ...(history && { listInbox(prefix, before, limit) {
      return [...pending.keys()].filter(key => key.startsWith(prefix) && (!before || key.slice(prefix.length) < before))
        .sort().reverse().slice(0, limit).map(key => [key.slice(prefix.length), Buffer.from(pending.get(key))]);
    } }),
  }, address.recipientProfileId);
  let store = open('initialize');
  t.after(async () => {
    await store.close();
    if (native) { await fs.unlink(database); await fs.rmdir(root); }
  });
  function operations(target = address, file = manifest, bytes = packet, ref = reference, routeRevision, group, { wire, supportsPreview } = {}) {
    const storage = store.delivery(tx => ({
      async decryptMessage() {
        await tx.putState('test-ratchet', 'decrypt', Buffer.of(++decryptions));
        return wire ? Buffer.from(wire) : encodeDMFileEnvelope(target, file, { ...binding, reference: ref, ...(group && { group }) });
      },
      async encryptReceipt(selected, plaintext) {
        assert.deepEqual(plaintext, encodeDMReceipt(selected, digest(bytes)));
        assert.deepEqual(await tx.getState('test-local-file', selected.envelopeId), Buffer.of(1));
        await tx.putState('test-ratchet', 'receipt', Buffer.of(++receipts));
        return receipt;
      },
    }));
    const attachment = createDMIncomingFileReceiver({ storage, address: target, originAuthorization: context.originAuthorization,
      recipientAuthorization: binding.recipientAuthorization, relayId: ref.relayId, generationId: ref.generationId,
      expiresAtMs: ref.expiresAtMs, routeRevision, requireCurrent: () => true, now: () => 100,
      resolveReference: objectId => { assert.equal(objectId, ref.objectId); return resolvedReference ?? ref; },
      ...(supportsPreview && { supportsPreview }),
      ...(shouldDownload && { shouldDownload }),
      async persist(selected) {
        assert.equal(selected.requireCurrent(), true);
        assert.deepEqual(selected.manifest, file);
        await beforePersist?.();
        await store.transaction(tx => tx.putState('test-local-file', target.envelopeId, Buffer.of(1)));
        await persistMedia?.(selected);
        persists++;
      },
    });
    return { accept: (ciphertext = bytes) => acceptDiscoveredDMEnvelope({ address: target, ciphertext, storage, attachment }),
      finish: options => attachment.finish(digest(bytes), options) };
  }
  return { operations, tx: work => store.transaction(work), counts: () => ({ decryptions, receipts, persists }),
    setBeforePersist(fn) { beforePersist = fn; },
    setDownloadPolicy(fn) { shouldDownload = fn; },
    setResolvedReference(ref) { resolvedReference = ref; },
    setMediaPersistence(fn) { persistMedia = fn; },
    async reopen() { await store.close(); store = open(); } };
}

async function pendingAndReopen(t, native) {
  const f = await fixture(t, native);
  const current = f.operations();
  assert.deepEqual(await current.accept(), { kind: 'attachment', duplicate: false });
  const before = await f.tx(tx => tx.getIncomingFile(address));
  assert.equal(JSON.parse(before).receipt, null);
  assert.equal(await f.tx(tx => readStoredDMIncomingFile(tx, query)), null);
  const error = new Error('file persistence denied');
  f.setBeforePersist(() => { throw error; });
  await assert.rejects(current.finish(), value => value === error);
  assert.deepEqual(await f.tx(tx => tx.getIncomingFile(address)), before);
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 0, persists: 0 });
  await f.reopen();
  f.setBeforePersist(undefined);
  const resumed = f.operations();
  assert.deepEqual(await resumed.accept(), { kind: 'attachment', duplicate: true });
  assert.deepEqual(await resumed.finish(), { receipt, duplicate: false });
  await f.reopen();
  const completed = f.operations();
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFile(tx, query)), { address, manifest });
  if (native) {
    const { items } = await f.tx(tx => tx.readIncomingHistory(query));
    assert.deepEqual(items, [{ messageId: query.messageId, text: context.originalName, sequence: 1,
      attachment: { name: context.originalName, bytes: context.plaintextBytes, mediaType: context.mediaType, kind: context.kind } }]);
    assert.deepEqual((await f.tx(tx => tx.readConversationTimeline({ ...query, nowMs: 100 }))).items, items);
    const projected = JSON.stringify(items);
    for (const value of [manifest.key, manifest.nonce, manifest.ciphertextDigest, manifest.file.fileId, address.envelopeId]) {
      assert.equal(projected.includes(value), false);
    }
  }
  f.setBeforePersist(() => { throw error; });
  await assert.rejects(completed.finish(), value => value === error);
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 1, persists: 1 });
  f.setBeforePersist(undefined);
  assert.deepEqual(await completed.finish(), { receipt, duplicate: true });
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 1, persists: 2 });
  await f.tx(tx => tx.removeIncomingHistory(query));
  assert.equal(await f.tx(tx => readStoredDMIncomingFile(tx, query)), null);
  await assert.rejects(completed.finish(), { code: 'DM_INCOMING_FILE_INVALID' });
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 1, persists: 2 });
}

test('a pending attachment survives reopening and yields a receipt only after persistence', t => pendingAndReopen(t));

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher reopens the attachment and exact receipt without re-decrypting', { skip: !nativePath }, t =>
  pendingAndReopen(t, createRequire(import.meta.url)(path.resolve(nativePath))));

async function qualifiedPreviewAndReopen(t, native) {
  const f = await fixture(t, native);
  const photo = buildFriendsFileManifest({ ...context, kind: 'image', mediaType: 'image/jpeg' }, sealed);
  const original = encodeDMFileEnvelope(address, photo, binding);
  const wire = encodeDMFilePreviewEnvelope(address, original, { originAuthorization: context.originAuthorization, ...binding }, jpeg);
  let live = true;
  const supportsPreview = (target, scope) => {
    assert.deepEqual(target, address);
    assert.equal(scope.routeRevision, reference.routeRevision);
    return live;
  };
  const receiver = () => f.operations(address, photo, packet, reference, reference.routeRevision, undefined, { wire, supportsPreview });
  f.setDownloadPolicy(() => false);
  await assert.rejects(f.operations(address, photo, packet, reference, reference.routeRevision, undefined, { wire }).accept(),
    { code: 'DM_FILE_ENVELOPE_INVALID' });
  assert.equal(await f.tx(tx => tx.getIncomingFile(address)), null);
  assert.deepEqual(await receiver().accept(), { kind: 'attachment', duplicate: false });
  const stored = JSON.parse(await f.tx(tx => tx.getIncomingFile(address)));
  assert.deepEqual(stored, { version: 2, envelope: wire.toString('base64url'), packetDigest: digest(packet), receipt: null });
  assert.equal(await f.tx(tx => readPendingDMIncomingFileTransfer(tx, { ...query, deviceId: address.recipientDeviceId })), null);
  await f.reopen();
  const resumed = receiver();
  assert.deepEqual(await resumed.accept(), { kind: 'attachment', duplicate: true });
  f.setResolvedReference({ ...reference, routeRevision: reference.routeRevision + 1 });
  await assert.rejects(resumed.finish(), { code: 'DM_FILE_ENVELOPE_INVALID' });
  assert.equal(await f.tx(tx => readPendingDMIncomingFileTransfer(tx, { ...query, deviceId: address.recipientDeviceId })), null);
  f.setResolvedReference(undefined);
  const pending = await resumed.finish();
  assert.deepEqual(pending, { pending: true, duplicate: false, preview: JSON.parse(wire).preview });
  const addressed = await f.tx(tx => readStoredDMIncomingFilePresentation(tx,
    { ...query, deviceId: address.recipientDeviceId }));
  assert.equal(addressed?.hasThumbnail, true);
  assert.ok(addressed.thumbnail);
  const previewEpisode = id('4');
  const captured = await f.tx(tx => captureVerifiedOwnPreviewTransfer(tx,
    { ...query, episodeId: previewEpisode, deviceId: address.recipientDeviceId, requireCurrent: () => live }));
  assert.equal(captured?.sourcePacketDigest, digest(packet));
  assert.equal(captured?.preview.digest, digest(jpeg));
  assert.equal(captured?.manifestDigest, dmFileManifestDigest(photo));
  assert.equal(await f.tx(tx => captureVerifiedOwnPreviewTransfer(tx,
    { ...query, episodeId: previewEpisode, deviceId: id('9'), requireCurrent: () => live })), null);
  const otherDevice = await f.tx(tx => readStoredDMIncomingFilePresentation(tx,
    { ...query, deviceId: id('9') }));
  assert.equal(otherDevice?.hasThumbnail, false);
  assert.equal(otherDevice?.thumbnail, undefined);
  assert.deepEqual(f.counts(), { decryptions: 2, receipts: 0, persists: 0 });
  live = false;
  assert.equal(await f.tx(tx => captureVerifiedOwnPreviewTransfer(tx,
    { ...query, episodeId: previewEpisode, deviceId: address.recipientDeviceId, requireCurrent: () => live })), null);
  assert.deepEqual(await resumed.finish(), { pending: true, duplicate: true });
  assert.equal((await f.tx(tx => readPendingDMIncomingFileTransfer(tx, { ...query, deviceId: address.recipientDeviceId }))).packetDigest, digest(packet));
  f.setDownloadPolicy(() => true);
  assert.deepEqual(await receiver().finish(), { receipt, duplicate: false });
  assert.deepEqual(await receiver().finish(), { receipt, duplicate: true });
  assert.equal((await f.tx(tx => readStoredDMIncomingFile(tx, query))).manifest.file.messageId, photo.file.messageId);
  assert.equal(f.counts().receipts, 1);
}

test('qualified preview is atomically retained and exposed only after exact reference verification', t => qualifiedPreviewAndReopen(t));
test('native SQLCipher reopens the qualified preview and preserves the exact original receipt', { skip: !nativePath }, t =>
  qualifiedPreviewAndReopen(t, createRequire(import.meta.url)(path.resolve(nativePath))));

async function attachmentNoticeOnFirstAppearance(t, native) {
  const f = await fixture(t, native, { history: true });
  const notice = { messageId: context.messageId, kind: 'attachment' };
  const options = { reportNewMessage: true };
  const wanted = { ...query, kind: 'attachment' };
  f.setDownloadPolicy(() => false);
  const receiver = f.operations();
  await receiver.accept();
  assert.equal(await f.tx(tx => tx.hasUnreadIncomingNotification(wanted)), false, 'reservation is not visible');
  assert.deepEqual(await receiver.finish(options), { pending: true, duplicate: false, notification: notice });
  assert.equal(await f.tx(tx => tx.hasUnreadIncomingNotification(wanted)), true);
  assert.equal(await f.tx(tx => tx.hasUnreadIncomingNotification({ ...wanted, kind: 'interactive' })), false);
  assert.equal(await f.tx(tx => tx.hasUnreadIncomingText(query)), false);
  assert.equal(await f.tx(tx => tx.markIncomingNotificationRead({ ...query, readReceiptFriendSinceMs: 42 })), false);
  assert.deepEqual(await receiver.finish(options), { pending: true, duplicate: true });
  f.setDownloadPolicy(() => true);
  const completed = f.operations();
  await completed.accept();
  assert.deepEqual(await completed.finish(options), { receipt, duplicate: false });
  assert.deepEqual(await completed.finish(options), { receipt, duplicate: true });
  await f.tx(tx => tx.markIncomingRead({ ...query, through: 1 }));
  assert.equal(await f.tx(tx => tx.hasUnreadIncomingNotification(wanted)), false);
}

test('only the first visible file announcement offers a notice and original download stays quiet', t =>
  attachmentNoticeOnFirstAppearance(t));
test('native SQLCipher validates first-visible attachment notice and reopening of the original path', { skip: !nativePath }, t =>
  attachmentNoticeOnFirstAppearance(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('a directly downloaded original offers one notice after its first visible commit', async t => {
  const f = await fixture(t, undefined, { history: true });
  const receiver = f.operations();
  await receiver.accept();
  const options = { reportNewMessage: true };
  assert.deepEqual(await receiver.finish(options), { receipt, duplicate: false,
    notification: { messageId: context.messageId, kind: 'attachment' } });
  assert.deepEqual(await receiver.finish(options), { receipt, duplicate: true });
});

test('a qualified receiver keeps an original arriving after preview withdrawal', async t => {
  const f = await fixture(t);
  const photo = buildFriendsFileManifest({ ...context, kind: 'image', mediaType: 'image/jpeg' }, sealed);
  const original = encodeDMFileEnvelope(address, photo, binding);
  const wire = encodeDMFilePreviewEnvelope(address, original, { originAuthorization: context.originAuthorization, ...binding }, jpeg);
  const scoped = supportsPreview => f.operations(address, photo, packet, reference, reference.routeRevision, undefined, { wire, supportsPreview });
  await assert.rejects(scoped().accept(), { code: 'DM_FILE_ENVELOPE_INVALID' });
  assert.equal(await f.tx(tx => tx.getIncomingFile(address)), null);
  f.setDownloadPolicy(() => false);
  const receiver = scoped(() => false);
  assert.deepEqual(await receiver.accept(), { kind: 'attachment', duplicate: false });
  assert.deepEqual(JSON.parse(await f.tx(tx => tx.getIncomingFile(address))), {
    version: 1, packetDigest: digest(packet), envelope: original.toString('base64url'), receipt: null,
  });
  assert.deepEqual(await receiver.finish(), { pending: true, duplicate: false });
  f.setDownloadPolicy(() => true);
  assert.deepEqual(await scoped(() => false).finish(), { receipt, duplicate: false });
});

test('malformed preview data preserves a canonical original but a malformed original still rolls back', async t => {
  const f = await fixture(t);
  const photo = buildFriendsFileManifest({ ...context, kind: 'image', mediaType: 'image/jpeg' }, sealed);
  const original = encodeDMFileEnvelope(address, photo, binding);
  const value = JSON.parse(encodeDMFilePreviewEnvelope(address, original, { originAuthorization: context.originAuthorization, ...binding }, jpeg));
  value.preview.digest = id('0');
  const create = wire => f.operations(address, photo, packet, reference, reference.routeRevision, undefined,
    { wire: Buffer.from(JSON.stringify(wire)), supportsPreview: () => true });
  const badOriginal = { ...value, reference: { ...reference, routeRevision: reference.routeRevision + 1 } };
  await assert.rejects(create(badOriginal).accept(), { code: 'DM_FILE_ENVELOPE_INVALID' });
  assert.equal(await f.tx(tx => tx.getState('test-ratchet', 'decrypt')), null);
  assert.equal(await f.tx(tx => tx.getIncomingFile(address)), null);
  f.setDownloadPolicy(() => false);
  const receiver = create(value);
  assert.deepEqual(await receiver.accept(), { kind: 'attachment', duplicate: false });
  assert.deepEqual(JSON.parse(await f.tx(tx => tx.getIncomingFile(address))), {
    version: 1, packetDigest: digest(packet), envelope: original.toString('base64url'), receipt: null,
  });
  assert.deepEqual(await receiver.finish(), { pending: true, duplicate: false });
  assert.deepEqual(await receiver.accept(), { kind: 'attachment', duplicate: true });
  f.setDownloadPolicy(() => true);
  assert.deepEqual(await create(value).finish(), { receipt, duplicate: false });
});

function twoMemberGroup() {
  const photo = { ...context, kind: 'image', mediaType: 'image/png' };
  const firstManifest = buildFriendsFileManifest({ ...photo, originalName: 'first.png' }, sealed);
  const companion = buildFriendsFileManifest({ ...photo, fileId: id('7'), messageId: id('8'), originalName: 'companion.png' }, sealed);
  const caption = 'Photos from the trip';
  const members = [firstManifest, companion].map(file => ({ messageId: file.file.messageId, manifestDigest: dmFileManifestDigest(file) }));
  const group = { groupId: id('9'), members, captionDigest: dmFileCaptionDigest(caption) };
  return { firstManifest, companion, members, first: { ...group, index: 0, caption }, second: { ...group, index: 1 } };
}

async function receiveGroupedFiles(t, native) {
  const f = await fixture(t, native);
  const { firstManifest, companion, first, second } = twoMemberGroup();
  const secondAddress = { ...address, envelopeId: id('0') };
  const secondQuery = { ...query, messageId: companion.file.messageId };
  const secondPacket = Buffer.from('second encrypted member');
  f.setDownloadPolicy(() => false);
  let trailer = f.operations(secondAddress, companion, secondPacket, reference, undefined, second);
  assert.deepEqual(await trailer.accept(), { kind: 'attachment', duplicate: false });
  assert.deepEqual(await trailer.finish(), { pending: true, duplicate: false });
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFileGroup(tx, secondQuery)), second);
  assert.equal(await f.tx(tx => readStoredDMIncomingFileGroup(tx, query)), null);
  assert.equal(await f.tx(tx => readStoredDMIncomingFile(tx, secondQuery)), null);

  await f.reopen();
  f.setDownloadPolicy(() => true);
  const leader = f.operations(address, firstManifest, packet, reference, undefined, first);
  assert.deepEqual(await leader.accept(), { kind: 'attachment', duplicate: false });
  assert.deepEqual(await leader.finish(), { receipt, duplicate: false });
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFileGroup(tx, query)), first);
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFile(tx, query)), { address, manifest: firstManifest, group: first });

  trailer = f.operations(secondAddress, companion, secondPacket, reference, undefined, second);
  assert.deepEqual(await trailer.accept(), { kind: 'attachment', duplicate: true });
  assert.deepEqual(await trailer.finish(), { receipt, duplicate: false });
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFile(tx, secondQuery)), {
    address: secondAddress, manifest: companion, group: second,
  });
  assert.deepEqual(await trailer.finish(), { receipt, duplicate: true });
  assert.equal(f.counts().decryptions, 2);
  assert.equal(f.counts().receipts, 2);
}

test('group members can arrive out of order and retain their authenticated group through history and receipt commits', t =>
  receiveGroupedFiles(t));
test('native SQLCipher preserves incoming group membership and rejects re-decryption after reopen', { skip: !nativePath }, t =>
  receiveGroupedFiles(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('group conflicts roll back file and ratchet writes and cannot produce an independent history row', async t => {
  const f = await fixture(t);
  const { firstManifest, companion, members, first, second } = twoMemberGroup();
  const secondAddress = { ...address, envelopeId: id('0') };
  const secondQuery = { ...query, messageId: companion.file.messageId };
  const trailer = f.operations(secondAddress, companion, Buffer.of(2), reference, undefined, second);
  await trailer.accept();

  const makeLeader = group => f.operations(address, firstManifest, packet, reference, undefined, group);
  const groupError = { code: 'DM_INCOMING_FILE_GROUP_INVALID' };
  await assert.rejects(makeLeader({ ...first, groupId: id('f') }).accept(), groupError);
  await assert.rejects(makeLeader({ ...first, members: [members[0], members[0]] }).accept(),
    { code: 'DM_FILE_ENVELOPE_INVALID' });
  const reordered = { ...second, members: [members[1], members[0]], index: 1 };
  await assert.rejects(makeLeader(reordered).accept(), groupError);
  await assert.rejects(makeLeader({ ...first, caption: 'Changed caption', captionDigest: dmFileCaptionDigest('Changed caption') }).accept(), groupError);
  await assert.rejects(makeLeader().accept(), groupError);
  assert.deepEqual(await f.tx(tx => tx.getState('test-ratchet', 'decrypt')), Buffer.of(1));
  assert.equal(await f.tx(tx => tx.getIncomingFile(address)), null);
  assert.equal(await f.tx(tx => readStoredDMIncomingFileGroup(tx, query)), null);
  assert.equal(f.counts().receipts, 0);

  const leader = makeLeader(first);
  assert.deepEqual(await leader.accept(), { kind: 'attachment', duplicate: false });
  await f.tx(tx => tx.removeState('in-file-group-member', `${query.profileId}.${query.peerId}.${secondQuery.messageId}`));
  await assert.rejects(leader.finish(), groupError);
  assert.equal(f.counts().persists, 0, 'unbound gallery metadata must block local publication');
  assert.equal(f.counts().receipts, 0);
  assert.equal(await f.tx(tx => readStoredDMIncomingFileGroup(tx, query)), null);
});

test('the group ledger rolls back all membership claims and binds one originating device', async t => {
  const f = await fixture(t);
  const { companion, members, first, second } = twoMemberGroup();
  const scoped = { address, messageId: context.messageId, manifestDigest: members[0].manifestDigest, group: first };
  const differentDevice = { ...address, senderDeviceId: id('f') };
  const companionScope = { address: differentDevice, messageId: companion.file.messageId,
    manifestDigest: members[1].manifestDigest, group: second };
  await assert.rejects(f.tx(async tx => {
    await stageDMIncomingFileGroup(tx, scoped);
    throw new Error('transaction interrupted');
  }), /transaction interrupted/);
  await f.tx(tx => stageDMIncomingFileGroup(tx, companionScope));
  await assert.rejects(f.tx(tx => stageDMIncomingFileGroup(tx, scoped)), { code: 'DM_INCOMING_FILE_GROUP_INVALID' });
  await f.tx(tx => verifyDMIncomingFileGroup(tx, companionScope));
});

test('a later grouped copy cannot reclassify an existing legacy attachment', async t => {
  const f = await fixture(t);
  const { firstManifest, first } = twoMemberGroup();
  const legacy = f.operations(address, firstManifest);
  await legacy.accept();
  const grouped = f.operations({ ...address, envelopeId: id('0') }, firstManifest, Buffer.of(2), reference, undefined, first);
  await assert.rejects(grouped.accept(), { code: 'DM_INCOMING_FILE_GROUP_INVALID' });
  await legacy.finish();
  await assert.rejects(grouped.accept(), { code: 'DM_INCOMING_FILE_GROUP_INVALID' });
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFile(tx, query)), { address, manifest: firstManifest });
  assert.equal(await f.tx(tx => readStoredDMIncomingFileGroup(tx, query)), null);
});

test('a gallery and other incoming message kinds cannot claim the same logical member', async t => {
  const { firstManifest, companion, first, second } = twoMemberGroup();
  const messageId = companion.file.messageId;
  const other = { ...address, envelopeId: id('0') };
  const text = { messageId, text: 'colliding message', digest: digest(packet), receipt };
  const interactive = Buffer.from(JSON.stringify({ historyRoot: true, scope: { profileId: address.recipientProfileId,
    peerId: address.senderProfileId, authorProfileId: address.senderProfileId, rootMessageId: messageId } }));
  const publishInteractive = tx => tx.publishIncomingInteractiveHistory(other, text);

  const galleryFirst = await fixture(t, undefined, { history: true });
  await galleryFirst.operations(address, firstManifest, packet, reference, undefined, first).accept();
  await assert.rejects(galleryFirst.tx(tx => tx.saveIncoming(other, text)), /reserved for a file/);
  await assert.rejects(galleryFirst.tx(async tx => {
    await tx.reserveIncomingInteractive(other, interactive);
    await publishInteractive(tx);
  }), /Conflicting interactive DM history kind/);
  await galleryFirst.operations(other, companion, Buffer.of(2), reference, undefined, second).accept();

  for (const publish of [tx => tx.saveIncoming(other, text), async tx => {
    await tx.reserveIncomingInteractive(other, interactive);
    await publishInteractive(tx);
  }]) {
    const messageFirst = await fixture(t, undefined, { history: true });
    await messageFirst.tx(publish);
    await assert.rejects(messageFirst.operations(address, firstManifest, packet, reference, undefined, first).accept(),
      { code: 'DM_INCOMING_FILE_GROUP_INVALID' });
  }
});

async function deferFileBytes(t, native) {
  const f = await fixture(t, native);
  let policyCalls = 0;
  f.setDownloadPolicy(async (tx, expected) => {
    policyCalls++;
    assert.deepEqual(expected, { address, messageId: context.messageId,
      manifestDigest: digest(Buffer.from(JSON.stringify(manifest))), expiresAtMs: reference.expiresAtMs });
    assert.ok(await tx.getIncomingFile(address));
    return false;
  });
  const first = f.operations();
  assert.deepEqual(await first.accept(), { kind: 'attachment', duplicate: false });
  const projectedAttachment = { name: context.originalName, bytes: context.plaintextBytes, mediaType: context.mediaType, kind: context.kind };
  const historyItems = [{ messageId: context.messageId, sequence: 1, text: context.originalName, attachment: projectedAttachment }];
  const readMetadata = () => f.tx(async tx => {
    if (native) assert.deepEqual((await tx.readConversationTimeline({ ...query, nowMs: 100 })).items,
      [{ ...historyItems[0], attachmentDownload: 'remote', attachmentExpiresAtMs: reference.expiresAtMs }]);
    const locator = await tx.readIncomingFileLocator(query);
    assert.deepEqual(locator?.metadata, projectedAttachment);
    const record = await tx.getIncomingFile(address);
    assert.equal(JSON.parse(record).receipt, null);
    assert.equal(await readStoredDMIncomingFile(tx, query), null);
  });
  const mismatch = { ...reference, generationId: id('7') };
  f.setResolvedReference(mismatch);
  await assert.rejects(first.finish(), { code: 'DM_FILE_ENVELOPE_INVALID' });
  assert.equal(policyCalls, 0, 'a mismatched Relay reference must fail before the download policy is consulted');
  assert.equal(await f.tx(tx => tx.readIncomingFileLocator(query)), null);
  f.setResolvedReference(undefined);
  assert.deepEqual(await first.finish(), { pending: true, duplicate: false });
  await readMetadata();
  await f.reopen();

  const resumed = f.operations();
  assert.deepEqual(await resumed.accept(), { kind: 'attachment', duplicate: true });
  assert.deepEqual(await resumed.finish(), { pending: true, duplicate: true });
  assert.equal(policyCalls, 2);
  await readMetadata();
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 0, persists: 0 });

  f.setDownloadPolicy(() => true);
  const approved = f.operations();
  const intermittentlyUnavailable = new Error('deferred fixture bytes unavailable');
  f.setBeforePersist(() => { throw intermittentlyUnavailable; });
  await assert.rejects(approved.finish(), intermittentlyUnavailable);
  await readMetadata();
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 0, persists: 0 });
  f.setBeforePersist(undefined);
  assert.deepEqual(await approved.finish(), { receipt, duplicate: false });
  await f.reopen();
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFile(tx, query)), { address, manifest });
  if (native) assert.deepEqual((await f.tx(tx => tx.readConversationTimeline({ ...query, nowMs: 100 }))).items, historyItems);
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 1, persists: 1 });
  f.setDownloadPolicy(() => assert.fail('the completed attachment has an exact durable receipt'));
  assert.deepEqual(await f.operations().finish(), { receipt, duplicate: true });
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 1, persists: 2 });
}

test('metadata can commit without bytes and exact replay preserves one logical attachment', t => deferFileBytes(t));
test('native SQLCipher retains deferred metadata and permits later receipt only after storing bytes', { skip: !nativePath }, t =>
  deferFileBytes(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('deleting an announced attachment before download keeps later replays from restoring it', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  f.setDownloadPolicy(() => false);
  const first = f.operations();
  await first.accept();
  assert.deepEqual(await first.finish(), { pending: true, duplicate: false });
  assert.equal(await f.tx(tx => tx.removeIncomingHistory(query)), true);
  await f.reopen();
  f.setDownloadPolicy(() => true);
  const repeated = f.operations();
  await assert.rejects(repeated.finish(), { code: 'DM_INCOMING_FILE_INVALID' });
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 0, persists: 0 });
  assert.deepEqual((await f.tx(tx => tx.readIncomingHistory(query))).items, []);
});

async function requestDeferredFile(t, native) {
  const f = await fixture(t, native);
  const alternate = { ...address, envelopeId: id('8') };
  const manifestDigest = digest(Buffer.from(JSON.stringify(manifest)));
  const metadata = { name: context.originalName, bytes: context.plaintextBytes, mediaType: context.mediaType, kind: context.kind };
  const approve = nowMs => f.tx(tx => tx.requestIncomingFileDownload({ ...query, nowMs, pairRevision: 4, friendSinceMs: 90 }));
  const requested = (nowMs, overrides) => f.tx(tx => tx.isIncomingFileDownloadRequested({ address, messageId: query.messageId,
    manifestDigest, pairRevision: 4, friendSinceMs: 90, nowMs, ...overrides }));
  const announce = (target, expiresAtMs) => f.tx(tx => tx.publishIncomingFileHistory(target, { pending: true,
    messageId: query.messageId, manifestDigest, metadata, ...(expiresAtMs !== undefined && { expiresAtMs }) }));
  const readFile = (nowMs, downloadPair) => f.tx(tx => tx.readIncomingFileDownloadHistoryItem({ ...query, nowMs, downloadPair }));

  assert.equal(await approve(100), 'none');
  await f.operations().accept();
  assert.equal(await announce(address), true, 'existing pending rows can lack expiry');
  assert.equal((await readFile(100)).attachmentDownload, 'remote');
  assert.equal((await readFile(100)).attachmentExpiresAtMs, undefined);
  assert.equal(await approve(100), 'unavailable');
  assert.equal(await announce(address, reference.expiresAtMs), false);
  assert.equal(await approve(100), 'queued');
  assert.equal(await approve(100), 'queued');
  await f.reopen();
  assert.deepEqual(await f.tx(tx => readPendingDMIncomingFileTransfer(tx, { ...query, deviceId: address.recipientDeviceId })), {
    relayId: reference.relayId, generationId: reference.generationId,
    senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId,
    expiresAtMs: reference.expiresAtMs, packetDigest: digest(packet),
  });
  assert.equal(await f.tx(tx => readPendingDMIncomingFileTransfer(tx, { ...query, deviceId: id('9') })), null);
  assert.equal(await requested(101), true);
  const currentPair = { pairRevision: 4, friendSinceMs: 90 };
  const replacedPair = { ...currentPair, pairRevision: 5 };
  assert.equal((await readFile(101, currentPair)).attachmentDownload, 'queued');
  assert.equal((await readFile(101, replacedPair)).attachmentDownload, 'remote');
  assert.equal(await requested(101, { pairRevision: 5 }), false);
  assert.equal(await requested(101, { friendSinceMs: 91 }), false);
  assert.equal(await requested(101, { manifestDigest: id('0') }), false);
  assert.equal(await requested(101, { address: alternate }), false);
  assert.equal(await approve(reference.expiresAtMs), 'expired');
  if (native) {
    const queued = await f.tx(tx => tx.readIncomingHistory({ ...query, nowMs: 101, downloadPair: currentPair }));
    assert.equal(queued.items[0].attachmentDownload, 'queued');
    assert.equal(queued.items[0].attachmentExpiresAtMs, reference.expiresAtMs);
    assert.equal((await f.tx(tx => tx.readConversationTimeline({ ...query, nowMs: reference.expiresAtMs })))
      .items[0].attachmentDownload, 'expired');
    assert.equal((await f.tx(tx => tx.readConversationTimelineUpdates({ ...query, after: 0, nowMs: 101, downloadPair: replacedPair })))
      .items[0].attachmentDownload, 'remote');
  }

  const extendedExpiry = reference.expiresAtMs + 100;
  await f.operations(alternate, manifest, Buffer.of(8), { ...reference, expiresAtMs: extendedExpiry }).accept();
  assert.equal(await announce(alternate, extendedExpiry), false);
  assert.equal(await announce(address, reference.expiresAtMs), false, 'replaying a shorter reference cannot shrink the maximum');
  assert.equal((await readFile(102, currentPair)).attachmentExpiresAtMs, extendedExpiry);
  assert.equal((await readFile(102, currentPair)).attachmentRequestExpiresAtMs, reference.expiresAtMs);
  assert.equal((await readFile(102, replacedPair)).attachmentExpiresAtMs, extendedExpiry);
  assert.equal(await requested(102, { address: alternate }), true, 'an existing exact selection can use a live alternate');
  assert.equal(await requested(reference.expiresAtMs, { address: alternate }), false, 'extending availability does not revive the old selection');
  assert.equal((await readFile(reference.expiresAtMs)).attachmentDownload, 'remote');
  assert.equal(await approve(reference.expiresAtMs), 'queued');
  assert.equal(await requested(reference.expiresAtMs, { address: alternate }), true);
  assert.equal(await f.tx(tx => tx.removeIncomingHistory(query)), true);
  assert.equal(await readFile(reference.expiresAtMs), null);
  assert.equal(await approve(reference.expiresAtMs), 'none');
  assert.equal(await requested(reference.expiresAtMs, { address: alternate }), false);
  await assert.rejects(announce(alternate, extendedExpiry), /Incoming DM file unavailable/);
}

test('attachment selection is bound to manifest, friendship and known expiry across reopen', t => requestDeferredFile(t));
test('native SQLCipher projects protected attachment selection in both histories and clears it on deletion', { skip: !nativePath }, t =>
  requestDeferredFile(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('a download selection must remain valid when the verified bytes are committed', async t => {
  const f = await fixture(t);
  let requested = false;
  f.setDownloadPolicy(() => requested);
  const receive = f.operations();
  await receive.accept();
  assert.deepEqual(await receive.finish(), { pending: true, duplicate: false });
  requested = true;
  f.setBeforePersist(() => { requested = false; });
  await assert.rejects(receive.finish(), { code: 'DM_INCOMING_FILE_INVALID' });
  assert.equal(f.counts().receipts, 0);
  assert.equal(await f.tx(tx => readStoredDMIncomingFile(tx, query)), null);
});

test('native SQLCipher promotes a pending logical attachment to its first completed physical copy', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  const root = await fs.mkdtemp(path.join(tmpdir(), 'pawtalk-incoming-media-'));
  const directory = path.join(root, 'media');
  t.after(() => fs.rm(root, { recursive: true }));
  await fs.mkdir(directory);
  const bytes = Buffer.from('abc');
  const source = path.join(root, 'source');
  const stage = path.join(root, 'stage');
  await fs.writeFile(source, bytes);
  const input = await fs.open(source, 'r');
  const output = await fs.open(stage, 'wx');
  let sealedFile;
  try {
    sealedFile = await sealFriendsFile(input, output, { plaintextBytes: bytes.length, aad: friendsFileAAD(context) });
  } finally {
    await output.close();
    await input.close();
  }
  const file = buildFriendsFileManifest(context, sealedFile);
  const packetBytes = await fs.readFile(stage);
  const downloads = [];
  f.setMediaPersistence(selected => persistReceivedFriendsFile({ ...selected, directory,
    async download({ consume }) {
      downloads.push(selected.address.envelopeId);
      await consume(packetBytes);
    },
  }));

  f.setDownloadPolicy(() => false);
  const first = f.operations(address, file);
  await first.accept();
  assert.deepEqual(await first.finish(), { pending: true, duplicate: false });
  assert.deepEqual(downloads, []);
  assert.deepEqual(await f.tx(tx => tx.readIncomingFileLocator(query)).then(locator => locator.address), address);
  assert.equal(await f.tx(tx => readStoredDMIncomingFile(tx, query)), null);

  f.setDownloadPolicy(() => true);
  const alternate = { ...address, envelopeId: id('7') };
  const completion = f.operations(alternate, file, Buffer.of(7), { ...reference, objectId: id('8') });
  await completion.accept();
  assert.deepEqual(await completion.finish(), { receipt, duplicate: false });
  await f.reopen();
  const readPhysical = () => f.tx(tx => readStoredDMIncomingFile(tx, query));
  assert.deepEqual(await readPhysical(), { address: alternate, manifest: file });
  assert.deepEqual(downloads, [alternate.envelopeId]);
  const destination = path.join(root, 'offline-export');
  await saveReceivedFriendsFile({ ...await readPhysical(), directory, destination, requireCurrent: () => true,
    withCurrent: work => work() });
  assert.deepEqual(await fs.readFile(destination), bytes);

  const third = { ...address, envelopeId: id('9') };
  const duplicate = f.operations(third, file, Buffer.of(9), { ...reference, objectId: id('0') });
  await duplicate.accept();
  assert.deepEqual(await duplicate.finish(), { receipt, duplicate: false });
  assert.deepEqual(await readPhysical(), { address: alternate, manifest: file });
  assert.deepEqual(downloads, [alternate.envelopeId], 'a later copy reused the completed encrypted file without redirecting the locator');
  assert.equal((await f.tx(tx => tx.readConversationTimeline({ ...query, nowMs: 100 }))).items.length, 1);
});

test('the incoming attachment and text or reverse receipt cannot claim the same physical envelope', async t => {
  const f = await fixture(t);
  await f.operations().accept();
  const text = { messageId: id('9'), text: 'fixture', digest: digest(Buffer.from('distinct text packet')), receipt };
  await assert.rejects(f.tx(tx => tx.saveIncoming(address, text)), /reserved for a file/);
  await assert.rejects(f.tx(tx => tx.saveOutgoing(reverse, packet)), /already used by peer/);
  await assert.rejects(f.operations().accept(Buffer.from('different physical packet')), { code: 'DM_INCOMING_FILE_INVALID' });
  assert.deepEqual(f.counts(), { decryptions: 1, receipts: 0, persists: 0 });

  const beforeText = await fixture(t);
  await beforeText.tx(tx => tx.saveIncoming(address, text));
  await assert.rejects(beforeText.operations().accept(), /ciphertext conflict/);
  assert.equal(beforeText.counts().decryptions, 0);

  const beforeReverse = await fixture(t);
  await beforeReverse.tx(tx => tx.saveOutgoing(reverse, packet));
  await assert.rejects(beforeReverse.operations().accept(), /no matching message/);
  assert.equal(await beforeReverse.tx(tx => tx.getState('test-ratchet', 'decrypt')), null);
  assert.equal(await beforeReverse.tx(tx => tx.getIncomingFile(address)), null);
});

test('a file claiming a different route revision rolls back the receive ratchet', async t => {
  const f = await fixture(t);
  const bound = f.operations(address, manifest, packet, reference, reference.routeRevision + 1);
  await assert.rejects(bound.accept(), { code: 'DM_FILE_ENVELOPE_INVALID' });
  assert.equal(await f.tx(tx => tx.getState('test-ratchet', 'decrypt')), null);
  assert.equal(await f.tx(tx => tx.getIncomingFile(address)), null);
  const current = f.operations(address, manifest, packet, reference, reference.routeRevision);
  assert.deepEqual(await current.accept(), { kind: 'attachment', duplicate: false });
  assert.deepEqual(await current.finish(), { receipt, duplicate: false });
});

test('addressed copies can repeat the logical file core and a changed core rolls back ratchet writes', async t => {
  const f = await fixture(t);
  await f.operations().accept();
  await f.operations().finish();
  const alternate = { ...address, envelopeId: id('7') };
  const alternateRef = { ...reference, objectId: id('8'), routeRevision: reference.routeRevision + 1 };
  assert.deepEqual(await f.operations(alternate, manifest, Buffer.of(7), alternateRef).accept(), { kind: 'attachment', duplicate: false });
  assert.deepEqual(await f.operations(alternate, manifest, Buffer.of(7), alternateRef).finish(), { receipt, duplicate: false });
  assert.deepEqual(await f.tx(tx => readStoredDMIncomingFile(tx, query)), { address, manifest });
  const conflict = { ...address, envelopeId: id('9') };
  const changed = buildFriendsFileManifest({ ...context, originalName: 'different.bin' }, sealed);
  await assert.rejects(f.operations(conflict, changed, Buffer.of(9)).accept(), /Conflicting incoming DM file manifest/);
  assert.equal(await f.tx(tx => tx.getIncomingFile(conflict)), null);
  assert.deepEqual(await f.tx(tx => tx.getState('test-ratchet', 'decrypt')), Buffer.of(2));
  const text = encodeDMText(conflict, context.messageId, 'colliding logical text');
  await assert.rejects(f.tx(tx => tx.saveIncoming(conflict,
    { messageId: context.messageId, text: 'colliding logical text', digest: digest(text), receipt })), /reserved for a file/);
});
