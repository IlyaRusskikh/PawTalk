import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import outbox from '../electron/dm-outgoing-file.cjs';
import storageLayer from '../electron/dm-transactional-state.cjs';
import envelope from '../electron/dm-file-envelope.cjs';
import { decodeDMFilePreviewEnvelope } from '../electron/dm-file-preview-envelope.cjs';
import manifests from '../electron/friends-file-manifest.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import identities from '../electron/friends-root-public.cjs';

const { stageOutgoingDMFile, readStagedOutgoingDMFileFromTransaction, readExpiredOutgoingDMFileFromTransaction,
  listStagedOutgoingDMFiles } = outbox;
const { DMTransactionalState } = storageLayer;
const { decodeDMFileEnvelope, dmFileManifestDigest, dmFileCaptionDigest, dmFileGalleryDigest } = envelope;
const { buildFriendsFileManifest } = manifests;
const { FriendsPairStore } = pairs;
const { friendsProfileIdForRoot } = identities;
const id = value => value.repeat(64);
const senderProfileId = id('a');
const senderDeviceId = id('b');
const peerRoot = Buffer.alloc(32, 3).toString('base64url');
const address = { senderProfileId, senderDeviceId, recipientProfileId: friendsProfileIdForRoot(peerRoot),
  recipientDeviceId: id('c'), envelopeId: id('2') };
const binding = { recipientAuthorization: id('5'), reference: { relayId: id('d'), generationId: id('e'),
  objectId: id('6'), routeRevision: 4, expiresAtMs: 300 } };
const fileContext = { fileId: id('f'), messageId: id('7'), originProfileId: senderProfileId, originDeviceId: senderDeviceId,
  originAuthorization: id('8'), peerProfileId: address.recipientProfileId, plaintextBytes: 3,
  kind: 'file', mediaType: 'application/octet-stream', originalName: 'private-fixture.dat' };
const sealed = { plaintextBytes: 3, ciphertextBytes: 19, key: Buffer.alloc(32, 7), nonce: Buffer.alloc(12, 9),
  blobDigest: Buffer.alloc(32, 11) };
const manifest = buildFriendsFileManifest(fileContext, sealed);
const makeCiphertext = (input, attempt) => createHash('sha256').update(input).update(String(attempt)).digest();

async function fixture(t, { beforeEncrypt, onPut } = {}) {
  let committed = new Map();
  let working;
  let time = 100;
  let authority = true;
  let supports = true;
  const invocations = [];
  let sealedReads = 0;
  const connection = {
    begin() { assert.equal(working, undefined); working = new Map(committed); },
    commit() { committed = working; working = undefined; },
    rollback() { working = undefined; },
    get(key) { return working.has(key) ? Buffer.from(working.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && working.has(key)) throw new Error('Duplicate fixture record');
      onPut?.(key);
      working.set(key, Buffer.from(value));
    },
    remove(key) { working.delete(key); },
    close() {},
  };
  const raw = new DMTransactionalState(connection, senderProfileId);
  t.after(() => raw.close());
  const friends = new FriendsPairStore({ storage: raw, localProfileId: senderProfileId });
  const pair = { localProfileId: senderProfileId, peerProfileId: address.recipientProfileId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id('1'), requestDigest: id('3'), senderProfileId, recipientProfileId: address.recipientProfileId,
      issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  const initial = { peerRoot, peerTrust: 'tofu', pair };
  assert.equal(await friends.compareAndSetPair(senderProfileId, address.recipientProfileId, null, initial), true);
  await raw.transaction(tx => tx.insertState('friends-sealed-fixture', fileContext.fileId, Buffer.from(manifest.ciphertextDigest, 'hex')));
  const bound = raw.delivery(tx => ({
    async encryptMessage(selected, plaintext, options) {
      assert.deepEqual(options, { requireWhisper: true });
      const version = JSON.parse(plaintext).version;
      const decode = version === 5 ? decodeDMFilePreviewEnvelope : decodeDMFileEnvelope;
      invocations.push({ selected, version, decoded: decode(selected, plaintext, {
        originAuthorization: fileContext.originAuthorization, recipientAuthorization: binding.recipientAuthorization,
        reference: referenceFor(selected.envelopeId),
      }), borrowed: plaintext });
      await tx.putState('test-ratchet', 'current', Buffer.of(invocations.length));
      await beforeEncrypt?.();
      return makeCiphertext(plaintext, invocations.length);
    },
  }));
  const references = new Map([[address.envelopeId, binding.reference]]);
  function referenceFor(envelopeId) { return references.get(envelopeId); }
  const options = {
    storage: bound, address, manifest, binding,
    requireCurrent(scope) {
      assert.ok(Object.isFrozen(scope) && Object.isFrozen(scope.address) && Object.isFrozen(scope.binding.reference));
      assert.deepEqual(scope.address.senderProfileId, senderProfileId);
      const reference = referenceFor(scope.address.envelopeId);
      return authority && scope.manifest.file.originAuthorization === fileContext.originAuthorization &&
        scope.binding.recipientAuthorization === binding.recipientAuthorization && reference !== undefined &&
        Object.keys(reference).every(field => reference[field] === scope.binding.reference[field]);
    },
    supportsRecipient(scope) { return scope.address.recipientDeviceId === address.recipientDeviceId ? supports : false; },
    async verifySealed(scope, tx) {
      sealedReads++;
      const row = await tx.getState('friends-sealed-fixture', scope.manifest.file.fileId);
      return row?.toString('hex') === scope.manifest.ciphertextDigest;
    },
    now: () => time,
  };
  return { raw, options, invocations,
    stage: overrides => stageOutgoingDMFile({ ...options, ...overrides }),
    read: (selected = address, allowPreviewReplay) => raw.transaction(tx => readStagedOutgoingDMFileFromTransaction(tx,
      { storage: bound, address: selected, nowMs: time, allowPreviewReplay })),
    list: overrides => listStagedOutgoingDMFiles({ storage: bound, senderProfileId, senderDeviceId, nowMs: time, ...overrides }),
    allow(selected, reference) { references.set(selected.envelopeId, reference); },
    setTime(value) { time = value; },
    setAuthority(value) { authority = value; },
    setSupports(value) { supports = value; },
    sealedReads: () => sealedReads,
    snapshot: () => new Map(committed),
    async reopenRead(selected = address, allowPreviewReplay) {
      await raw.close();
      const reopened = new DMTransactionalState({ ...connection }, senderProfileId);
      t.after(() => reopened.close());
      return reopened.transaction(tx => readStagedOutgoingDMFileFromTransaction(tx,
        { storage: reopened, address: selected, nowMs: time, allowPreviewReplay }));
    },
    async block() {
      const { decision, nextState } = applyFriendshipEvent({ localProfileId: senderProfileId,
        peerProfileId: address.recipientProfileId, previous: pair, nowMs: time, maximumRequests: 2,
        event: { kind: 'block', actorProfileId: senderProfileId, expectedRevision: pair.revision } });
      assert.equal(decision, 'blocked');
      assert.equal(await friends.compareAndSetPair(senderProfileId, address.recipientProfileId, initial,
        { ...initial, pair: nextState }), true);
    },
  };
}

test('addressed file packet, ratchet, marker and discovery index commit together and an exact restart read keeps the same packet', async t => {
  const f = await fixture(t);
  const reordered = { ...binding, reference: Object.fromEntries(Object.entries(binding.reference).reverse()) };
  assert.deepEqual(await Promise.all([f.stage(), f.stage({ binding: reordered })]), [{ status: 'staged' }, { status: 'already-staged' }]);
  assert.equal(f.invocations.length, 1);
  assert.equal(f.sealedReads(), 2);
  assert.ok(f.invocations[0].borrowed.every(byte => byte === 0));
  assert.deepEqual(f.invocations[0].decoded, { manifest, reference: binding.reference });
  const prepared = await f.read();
  assert.deepEqual(await f.read(), prepared);
  assert.equal(prepared.receiptDigest, null);
  assert.equal(prepared.descriptor.fileId, fileContext.fileId);
  assert.deepEqual(prepared.descriptor.reference, binding.reference);
  const page = await f.list();
  assert.deepEqual(page, { items: [{ address, ...prepared.descriptor }], nextCursor: null });
  const discovered = JSON.stringify(page);
  assert.equal(discovered.includes(manifest.key) || discovered.includes(manifest.nonce) || discovered.includes(fileContext.originalName), false);
  await f.raw.transaction(tx => tx.markDelivered(address, id('a')));
  assert.deepEqual(await f.list(), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'already-staged' });
  assert.equal(f.invocations.length, 1);
  assert.equal((await f.read()).receiptDigest, id('a'));
  assert.deepEqual(await f.reopenRead(), { ...prepared, receiptDigest: id('a') });
});

test('withdrawing preview support keeps only the exact authorized retry across reopen', async t => {
  const f = await fixture(t);
  const photo = buildFriendsFileManifest({ ...fileContext, kind: 'image', mediaType: 'image/jpeg' }, sealed);
  let live = true;
  const allowPreviewReplay = scope => {
    assert.ok(Object.isFrozen(scope) && Object.isFrozen(scope.address) && Object.isFrozen(scope.reference));
    assert.deepEqual(scope, { address, reference: binding.reference, recipientAuthorization: binding.recipientAuthorization });
    return true;
  };
  const supportsPreview = scope => live && allowPreviewReplay(scope);
  assert.deepEqual(await f.stage({ manifest: photo, previewJPEG: jpeg, supportsPreview }), { status: 'staged' });
  const prepared = await f.read(address, allowPreviewReplay);
  assert.equal(prepared.preview, true);
  assert.equal(f.invocations[0].version, 5);
  assert.equal(f.invocations[0].decoded.preview.bytes, jpeg.toString('base64'));
  assert.deepEqual(f.invocations[0].decoded.reference, binding.reference);
  assert.equal(await f.read(), null);
  const changedJPEG = Buffer.from('new preview candidate');
  assert.deepEqual(await f.stage({ manifest: photo, previewJPEG: changedJPEG, supportsPreview, allowPreviewReplay }), { status: 'already-staged' });
  live = false;
  assert.deepEqual(await f.stage({ manifest: photo, supportsPreview, allowPreviewReplay: () => false }), { status: 'unavailable' });
  assert.equal(await f.read(address, () => false), null);
  assert.deepEqual(await f.stage({ manifest: photo, supportsPreview, allowPreviewReplay }), { status: 'already-staged' });
  assert.deepEqual(await f.reopenRead(address, allowPreviewReplay), prepared);
  assert.equal(f.invocations.length, 1);
});

test('malformed or unsupported previews leave the outgoing legacy file envelope unchanged', async t => {
  const photo = buildFriendsFileManifest({ ...fileContext, kind: 'image', mediaType: 'image/jpeg' }, sealed);
  for (const [previewJPEG, supportsPreview] of [[jpeg, () => false], [jpeg.subarray(0, -1), () => true]]) {
    const f = await fixture(t);
    assert.deepEqual(await f.stage({ manifest: photo, previewJPEG, supportsPreview }), { status: 'staged' });
    assert.equal(f.invocations[0].version, 3);
    assert.deepEqual(f.invocations[0].decoded, { manifest: photo, reference: binding.reference });
    assert.equal((await f.read()).preview, undefined);
    assert.deepEqual(await f.stage({ manifest: photo, previewJPEG: jpeg, supportsPreview: () => true }), { status: 'already-staged' });
    assert.equal(f.invocations.length, 1);
  }
});

test('losing exact-device preview support during encryption rolls back the packet and ratchet', async t => {
  let live = true;
  const f = await fixture(t, { beforeEncrypt() { live = false; } });
  const photo = buildFriendsFileManifest({ ...fileContext, kind: 'image', mediaType: 'image/jpeg' }, sealed);
  const original = f.snapshot();
  assert.deepEqual(await f.stage({ manifest: photo, previewJPEG: jpeg, supportsPreview: () => live }), { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), original);
  assert.equal(f.invocations[0].version, 5);
  assert.deepEqual(await f.stage({ manifest: photo }), { status: 'staged' });
  assert.equal(f.invocations[1].version, 3);
});

test('a prepared gallery envelope resumes only with the exact member binding', async t => {
  const f = await fixture(t);
  const photo = buildFriendsFileManifest({ ...fileContext, kind: 'image', mediaType: 'image/png', originalName: 'one.png' }, sealed);
  const group = { groupId: id('a'), index: 0, members: [
    { messageId: photo.file.messageId, manifestDigest: dmFileManifestDigest(photo) },
    { messageId: id('3'), manifestDigest: id('4') },
  ], captionDigest: dmFileCaptionDigest('First caption'), caption: 'First caption' };
  const stage = value => f.stage({ manifest: photo, binding: { ...binding, ...value } });
  assert.deepEqual(await stage({ group }), { status: 'staged' });
  assert.deepEqual(f.invocations[0].decoded.group, group);
  assert.deepEqual(await stage({ group }), { status: 'already-staged' });
  assert.deepEqual(await stage({}), { status: 'unavailable' });
  assert.deepEqual(await stage({ group: { ...group, caption: 'Changed', captionDigest: dmFileCaptionDigest('Changed') } }),
    { status: 'unavailable' });
  assert.equal(f.invocations.length, 1);
  const packet = await f.reopenRead();
  assert.equal(packet.descriptor.groupDigest, dmFileGalleryDigest(group));
  assert.equal(JSON.stringify(packet.descriptor).includes(group.caption), false);
});

test('wrong reference, absent positive device support, mismatched recipient, and expiry change no state', async t => {
  const f = await fixture(t);
  const initial = f.snapshot();
  assert.deepEqual(await f.stage({ binding: { ...binding, reference: { ...binding.reference, objectId: id('4') } } }),
    { status: 'unavailable' });
  assert.deepEqual(await f.stage({ address: { ...address, recipientDeviceId: id('9') } }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ binding: { ...binding, recipientAuthorization: id('4') } }), { status: 'unavailable' });
  await assert.rejects(f.stage({ address: { ...address, recipientProfileId: id('c') } }), { code: 'DM_FILE_ENVELOPE_INVALID' });
  f.setSupports('true');
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  f.setSupports(true);
  f.setTime(binding.reference.expiresAtMs);
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), initial);
  assert.equal(f.sealedReads(), 0);
  assert.equal(f.invocations.length, 0);
});

test('an expired exact outgoing attachment proves its manifest without returning ciphertext', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  const before = f.snapshot();
  const expiry = binding.reference.expiresAtMs;
  const proof = (target, nowMs) => f.raw.transaction(tx => readExpiredOutgoingDMFileFromTransaction(tx, { address: target, nowMs }));
  assert.equal(await proof(address, expiry - 1), null);
  for (const field of ['senderDeviceId', 'recipientDeviceId', 'envelopeId']) {
    assert.equal(await proof({ ...address, [field]: id('0') }, expiry), null);
  }
  assert.deepEqual(await proof(address, expiry), {
    fileId: fileContext.fileId, messageId: fileContext.messageId, originAuthorization: fileContext.originAuthorization,
    ciphertextBytes: manifest.ciphertextBytes, ciphertextDigest: manifest.ciphertextDigest,
    recipientAuthorization: binding.recipientAuthorization, reference: binding.reference,
    manifestDigest: createHash('sha256').update(JSON.stringify(manifest)).digest('hex'), pairRevision: 1,
  });
  assert.deepEqual(f.snapshot(), before);
  assert.equal(f.invocations.length, 1);
  await f.raw.transaction(tx => tx.markDelivered(address, id('a')));
  assert.equal(await proof(address, expiry), null);
});

test('an expired attachment rejects a mismatched protected packet digest', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  const physical = [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
    address.recipientDeviceId, address.envelopeId].join('.');
  await f.raw.transaction(async tx => {
    const marker = JSON.parse(await tx.getState('dm-outgoing-file', physical));
    marker.packetDigest = id('0');
    await tx.putState('dm-outgoing-file', physical, Buffer.from(JSON.stringify(marker)));
  });
  await assert.rejects(f.raw.transaction(tx => readExpiredOutgoingDMFileFromTransaction(tx, {
    address, nowMs: binding.reference.expiresAtMs,
  })), /Invalid outgoing Friends attachment index/);
});

test('a binding replacement needs a new envelope and the same immutable sealed file', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  const original = await f.read();
  const reference = { ...binding.reference, objectId: id('3'), expiresAtMs: 330, routeRevision: 5 };
  const replacement = { ...address, envelopeId: id('9') };
  const changed = { ...binding, reference };
  f.allow(address, reference);
  const snapshot = f.snapshot();
  assert.deepEqual(await f.stage({ binding: changed }), { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), snapshot);
  f.allow(replacement, reference);
  const otherManifest = buildFriendsFileManifest({ ...fileContext, originalName: 'other.dat' }, sealed);
  assert.deepEqual(await f.stage({ address: replacement, binding: changed, manifest: otherManifest, verifySealed: async () => true }),
    { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), snapshot);
  assert.deepEqual(await f.stage({ address: replacement, binding: changed }), { status: 'staged' });
  assert.deepEqual(await f.read(), original);
  assert.deepEqual((await f.read(replacement)).descriptor.reference, reference);
  assert.equal((await f.read(replacement)).descriptor.fileId, original.descriptor.fileId);
  const firstPage = await f.list({ limit: 1 });
  assert.equal(firstPage.items[0].address.envelopeId, address.envelopeId);
  assert.equal((await f.list({ limit: 1, cursor: firstPage.nextCursor })).items[0].address.envelopeId, replacement.envelopeId);
  f.setTime(binding.reference.expiresAtMs);
  assert.equal(await f.read(), null);
  assert.equal((await f.list()).items.length, 1);
  await f.block();
  assert.deepEqual(await f.list(), { items: [], nextCursor: null });
  assert.equal(await f.read(replacement), null);
});

test('sealed verification and authorization before and after ratchet work are required in the same transaction', async t => {
  const f = await fixture(t, { beforeEncrypt() { f.setAuthority(false); } });
  const initial = f.snapshot();
  assert.deepEqual(await f.stage({ verifySealed: async () => false }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ verifySealed: async (scope, tx) => {
    assert.equal(await f.options.verifySealed(scope, tx), true);
    f.setTime(binding.reference.expiresAtMs);
    return true;
  } }), { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), initial);
  assert.equal(f.invocations.length, 0);
  f.setTime(100);
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(f.invocations.length, 1);
  assert.ok(f.invocations[0].borrowed.every(byte => byte === 0));
  assert.deepEqual(f.snapshot(), initial);
  assert.equal(await f.read(), null);
  assert.deepEqual(await f.list(), { items: [], nextCursor: null });
});

test('an index/marker write error rolls back the encrypted packet and ratchet', async t => {
  let fail = true;
  const failure = new Error('synthetic failed marker write');
  const f = await fixture(t, { onPut(key) {
    if (fail && key.startsWith('state.dm-outgoing-file.')) throw failure;
  } });
  const initial = f.snapshot();
  await assert.rejects(f.stage(), error => error === failure);
  assert.deepEqual(f.snapshot(), initial);
  assert.equal(await f.read(), null);
  fail = false;
  assert.deepEqual(await f.stage(), { status: 'staged' });
  assert.equal(f.invocations.length, 2);
  assert.ok(await f.read());
});

test('a physical envelope used by another message kind cannot be claimed for a file', async t => {
  const f = await fixture(t);
  await f.raw.transaction(tx => tx.saveOutgoing(address, Buffer.of(3)));
  const initial = f.snapshot();
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), initial);
  assert.equal(f.invocations.length, 0);
  assert.equal(await f.read(), null);
});

test('a full discovery index preserves active entries and reclaims only a settled slot', async t => {
  const f = await fixture(t);
  function candidate(index) {
    const selected = { ...address, envelopeId: index.toString(16).padStart(64, '0') };
    const reference = { ...binding.reference, objectId: (index + 1000).toString(16).padStart(64, '0') };
    f.allow(selected, reference);
    return { address: selected, binding: { ...binding, reference } };
  }
  const first = candidate(1);
  assert.deepEqual(await f.stage(first), { status: 'staged' });
  for (let index = 2; index <= 128; index++) assert.deepEqual(await f.stage(candidate(index)), { status: 'staged' });
  const overflow = candidate(129);
  const full = f.snapshot();
  assert.deepEqual(await f.stage(overflow), { status: 'unavailable' });
  assert.deepEqual(f.snapshot(), full);
  assert.equal(f.invocations.length, 128);
  assert.ok(await f.read(first.address));
  await f.raw.transaction(tx => tx.markDelivered(first.address, id('a')));
  assert.deepEqual(await f.stage(overflow), { status: 'staged' });
  assert.equal(f.invocations.length, 129);
  assert.equal((await f.read(first.address)).receiptDigest, id('a'));
  assert.equal((await f.list({ limit: 1 })).items[0].address.envelopeId, candidate(2).address.envelopeId);
});
