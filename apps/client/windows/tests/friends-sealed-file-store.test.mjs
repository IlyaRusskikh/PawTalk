import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import sealedStore from '../electron/friends-sealed-file-store.cjs';
import transactionalState from '../electron/dm-transactional-state.cjs';
import outbox from '../electron/dm-outgoing-file.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';

const { persistFriendsSealedFile, persistFriendsSealedFiles, readFriendsSealedManifestFromTransaction,
  verifyFriendsSealedFile, withFriendsSealedUploadSource } = sealedStore;
const { DMTransactionalState } = transactionalState;
const id = char => char.repeat(64);
const ownerProfileId = id('a');
const plaintext = Buffer.from('Synthetic EAR-06 attachment marker');
const context = Object.freeze({ fileId: id('b'), messageId: id('c'), originProfileId: ownerProfileId,
  originDeviceId: id('d'), originAuthorization: id('e'), peerProfileId: id('f'), plaintextBytes: plaintext.length,
  kind: 'file', mediaType: 'text/plain', originalName: 'test-attachment.txt' });

async function fixture(t, native, payload = plaintext) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-sealed-store-'));
  const directory = path.join(root, 'media');
  await fs.mkdir(directory);
  const input = path.join(root, 'test-input');
  await fs.writeFile(input, payload);
  const source = await fs.open(input, 'r');
  let committed = new Map();
  let staged;
  let rejectCommit = false;
  const database = path.join(root, 'messenger.db');
  const open = (mode = 'open') => new DMTransactionalState(native ?
    native.open(database, Buffer.alloc(32, 23), mode) : {
    begin() { staged = new Map(committed); },
    commit() {
      if (rejectCommit && staged.has(`state.friends-sealed-file.${context.fileId}`)) throw new Error('fixture commit failed');
      committed = staged;
    },
    rollback() { staged = undefined; },
    close() {},
    get(key) { return staged.has(key) ? Buffer.from(staged.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && staged.has(key)) throw new Error('fixture duplicate');
      staged.set(key, Buffer.from(value));
    },
    remove(key) { staged.delete(key); },
  }, ownerProfileId);
  let storage = open('initialize');
  t.after(async () => {
    await storage.close();
    await source.close();
    for (const name of await fs.readdir(directory)) await fs.unlink(path.join(directory, name));
    await fs.rmdir(directory);
    await fs.unlink(input);
    if (native) await fs.unlink(database);
    await fs.rmdir(root);
  });
  return {
    directory,
    storage: () => storage,
    final: path.join(directory, `${context.fileId}.sealed`),
    persist: changes => persistFriendsSealedFile({ directory, storage, ownerProfileId, source,
      context: { ...context, plaintextBytes: payload.length },
      requireCurrent: () => true, ...changes }),
    persistGroup: changes => persistFriendsSealedFiles({ directory, storage, ownerProfileId,
      files: [context, { ...context, fileId: id('9') }].map(file => ({ source, context: file })),
      requireCurrent: () => true, ...changes }),
    verify: manifest => storage.transaction(tx => verifyFriendsSealedFile({ directory, tx, manifest })),
    upload: (manifest, upload, changes) => withFriendsSealedUploadSource({ directory, storage, manifest,
      requireCurrent: () => true, ...changes }, upload),
    rejectCommit: () => { rejectCommit = true; },
    async reopen() {
      await storage.close();
      rejectCommit = false;
      storage = open();
    },
  };
}

test('publish durable ciphertext and verify that exact protected manifest and file', async t => {
  const f = await fixture(t);
  const manifest = await f.persist();
  const ciphertext = await fs.readFile(f.final);
  assert.equal(ciphertext.length, plaintext.length + 16);
  assert.equal(ciphertext.includes(plaintext), false);
  assert.equal(manifest.ciphertextDigest, createHash('sha256').update(ciphertext).digest('hex'));
  assert.equal(await f.verify(manifest), true);
  assert.equal(await f.verify({ ...manifest, file: { ...manifest.file, originalName: 'different.txt' } }), false);
  assert.deepEqual(await fs.readdir(f.directory), [path.basename(f.final)]);
  ciphertext[0] ^= 1;
  await fs.writeFile(f.final, ciphertext);
  assert.equal(await f.verify(manifest), false);
  await fs.unlink(f.final);
  assert.equal(await f.verify(manifest), false);
  await assert.rejects(f.persist(), { code: 'DM_FILE_ALREADY_EXISTS' });
  assert.deepEqual(await fs.readdir(f.directory), []);
});

test('concurrent creation keeps a single immutable manifest and ciphertext', async t => {
  const f = await fixture(t);
  const results = await Promise.allSettled([f.persist(), f.persist()]);
  const manifest = results.find(result => result.status === 'fulfilled').value;
  assert.equal(results.find(result => result.status === 'rejected').reason.code, 'DM_FILE_ALREADY_EXISTS');
  assert.equal(await f.verify(manifest), true);
  assert.deepEqual(await fs.readdir(f.directory), [path.basename(f.final)]);
});

test('upload reuses exact bytes across attempts and verifies each requested range from the disk', async t => {
  const block = 1024 * 1024;
  const f = await fixture(t, undefined, Buffer.alloc(block + 32, 7));
  const manifest = await f.persist();
  const expected = await fs.readFile(f.final);
  const readRange = async (source, offset, length) => {
    const bytes = [];
    for await (const chunk of await source(offset, length)) bytes.push(chunk);
    return Buffer.concat(bytes);
  };
  for (let attempt = 0; attempt < 2; attempt++) {
    await f.upload(manifest, async open => {
      assert.deepEqual(await readRange(open, block - 3, 6), expected.subarray(block - 3, block + 3));
      assert.deepEqual(await readRange(open, block + 32, 16), expected.subarray(block + 32));
      await assert.rejects(open(expected.length - 1, 2), { code: 'DM_FILE_SEALED_INTEGRITY' });
    });
  }
  await f.upload(manifest, async open => {
    const bytes = Buffer.from(expected);
    bytes[block] ^= 1;
    await fs.writeFile(f.final, bytes);
    await assert.rejects(open(block - 3, 6), { code: 'DM_FILE_SEALED_INTEGRITY' });
  });
  await assert.rejects(f.upload(manifest, () => assert.fail('must not start upload')),
    { code: 'DM_FILE_SEALED_INTEGRITY' });
});

test('denied publication and failed commit keep protected metadata and ciphertext fail-closed', async t => {
  const f = await fixture(t);
  await assert.rejects(f.persist({ ownerProfileId: id('1') }), TypeError);
  let checks = 0;
  await assert.rejects(f.persist({ requireCurrent: () => ++checks === 1 }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  assert.deepEqual(await fs.readdir(f.directory), []);

  f.rejectCommit();
  await assert.rejects(f.persist(), /fixture commit failed/);
  await f.reopen();
  const orphan = await fs.readFile(f.final);
  assert.equal((await fs.readdir(f.directory)).length, 2, 'failed commit retains the hard-link witness');
  assert.equal(await f.verify(await f.persist()), true);
  assert.notDeepEqual(await fs.readFile(f.final), orphan);
  assert.deepEqual(await fs.readdir(f.directory), [path.basename(f.final)]);
});

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;

test('a sealed group and its outbox commit together and survive reopening', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, native);
  const groupSlot = ['test-gallery', 'outbox'];
  const readGroup = () => f.storage().transaction(tx => tx.getState(...groupSlot));
  await assert.rejects(f.persistGroup({
    async commit(tx) {
      await tx.putState(...groupSlot, Buffer.of(1));
      throw new Error('group outbox failed');
    },
  }), /group outbox failed/);
  assert.equal(await readGroup(), null);
  assert.deepEqual(await fs.readdir(f.directory), []);

  const manifests = await f.persistGroup({
    async commit(tx, saved) {
      assert.equal(Object.isFrozen(saved), true);
      await tx.putState(...groupSlot, Buffer.of(saved.length));
    },
  });
  assert.deepEqual(manifests.map(manifest => manifest.file.fileId), [context.fileId, id('9')]);
  await f.reopen();
  assert.deepEqual(await readGroup(), Buffer.of(2));
  assert.deepEqual(await fs.readdir(f.directory), [`${id('9')}.sealed`, path.basename(f.final)]);
  for (const manifest of manifests) assert.equal(await f.verify(manifest), true);
});

test('native protected manifest and exact sealed bytes survive closing and reopening storage', { skip: !nativePath }, async t => {
  const native = createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, native);
  const manifest = await f.persist();
  const bytes = await fs.readFile(f.final);
  await f.reopen();
  assert.equal(await f.verify(manifest), true);
  await assert.rejects(f.persist(), { code: 'DM_FILE_ALREADY_EXISTS' });
  assert.deepEqual(await fs.readFile(f.final), bytes);
  bytes[bytes.length - 1] ^= 1;
  await fs.writeFile(f.final, bytes);
  assert.equal(await f.verify(manifest), false);
});

test('the addressed outbox and upload source share the durable file across retries and reject a changed local file', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, native);
  const peerRoot = Buffer.alloc(32, 11).toString('base64url');
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const savedManifest = await f.persist({ context: { ...context, peerProfileId } });
  const address = { senderProfileId: ownerProfileId, senderDeviceId: context.originDeviceId,
    recipientProfileId: peerProfileId, recipientDeviceId: id('1'), envelopeId: id('2') };
  const reference = { relayId: id('3'), generationId: id('4'), objectId: id('5'), routeRevision: 1, expiresAtMs: 300 };
  const pair = { localProfileId: ownerProfileId, peerProfileId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id('6'), requestDigest: id('7'), senderProfileId: ownerProfileId,
      recipientProfileId: peerProfileId, issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  const friends = new pairStore.FriendsPairStore({ storage: f.storage(), localProfileId: ownerProfileId });
  assert.equal(await friends.compareAndSetPair(ownerProfileId, peerProfileId, null, { peerRoot, peerTrust: 'tofu', pair }), true);
  let encryptions = 0;
  const stage = manifest => outbox.stageOutgoingDMFile({
    storage: f.storage().delivery(tx => ({
      async encryptMessage(_address, bytes) {
        await tx.putState('test-ratchet', 'current', Buffer.of(++encryptions));
        return createHash('sha256').update(bytes).digest();
      },
    })),
    address, manifest, binding: { reference, recipientAuthorization: id('8') },
    requireCurrent: () => true, supportsRecipient: () => true, now: () => 100,
    verifySealed: (scope, tx) => verifyFriendsSealedFile({ directory: f.directory, tx, manifest: scope.manifest }),
  });
  assert.deepEqual(await stage(savedManifest), { status: 'staged' });
  await f.reopen();
  const storage = f.storage();
  const readManifest = input => storage.transaction(tx => readFriendsSealedManifestFromTransaction(tx, input));
  const { items } = await outbox.listStagedOutgoingDMFiles({ storage, senderProfileId: ownerProfileId,
    senderDeviceId: context.originDeviceId, nowMs: 100 });
  assert.equal(items.length, 1);
  assert.deepEqual(items[0].address, address);
  const { fileId } = items[0];
  const manifest = await readManifest({ ownerProfileId, fileId });
  assert.deepEqual(manifest, savedManifest);
  await assert.rejects(readManifest({ ownerProfileId: peerProfileId, fileId }), { code: 'DM_FILE_SEALED_INTEGRITY' });
  assert.equal(await readManifest({ ownerProfileId, fileId: id('9') }), null);
  assert.deepEqual(await stage(manifest), { status: 'already-staged' });
  const bytes = await fs.readFile(f.final);
  await f.upload(manifest, async open => {
    const chunks = [];
    for await (const chunk of await open(0, bytes.length)) chunks.push(chunk);
    assert.deepEqual(Buffer.concat(chunks), bytes);
  });
  bytes[0] ^= 1;
  await fs.writeFile(f.final, bytes);
  assert.deepEqual(await stage(manifest), { status: 'unavailable' });
  assert.equal(encryptions, 1);
});
