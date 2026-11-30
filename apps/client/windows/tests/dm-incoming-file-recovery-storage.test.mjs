import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';

const id = digit => digit.repeat(64);
const original = { senderProfileId: id('a'), senderDeviceId: id('b'), recipientProfileId: id('c'),
  recipientDeviceId: id('d'), envelopeId: id('e') };
const logical = { profileId: original.recipientProfileId, peerId: original.senderProfileId, messageId: id('1') };
const downloadPair = { pairRevision: 5, friendSinceMs: 100 };
const manifestDigest = id('2');
const requestEnvelopeId = id('3');
const reservation = { ...logical, ...downloadPair, sourceDeviceId: original.senderDeviceId,
  originalEnvelopeId: original.envelopeId, manifestDigest, nowMs: 300, expiresAtMs: 500, requestEnvelopeId };
const metadata = { name: 'report.bin', bytes: 32, mediaType: 'application/octet-stream', kind: 'file' };

function memoryConnection() {
  let saved = new Map();
  let pending;
  return {
    begin() { pending = new Map(saved); },
    commit() { saved = pending; pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes, unique) {
      if (unique && pending.has(key)) throw new Error('duplicate state');
      pending.set(key, Buffer.from(bytes));
    },
    remove(key) { pending.delete(key); },
  };
}

async function fixture(t, native) {
  const root = native && await fs.mkdtemp(path.join(tmpdir(), 'pawtalk-incoming-recovery-'));
  const database = root && path.join(root, 'protected.db');
  const memory = native ? null : memoryConnection();
  const open = (mode = 'open') => new DMTransactionalState(native ? native.open(database, Buffer.alloc(32, 29), mode) : { ...memory },
    logical.profileId);
  let store = open('initialize');
  t.after(async () => {
    await store.close();
    if (database) { await fs.unlink(database); await fs.rmdir(root); }
  });
  async function stage(address, expiresAtMs) {
    await store.transaction(async tx => {
      await tx.reserveIncomingFile(address, { messageId: logical.messageId, manifestDigest, record: Buffer.of(1) });
      if (expiresAtMs !== undefined) await tx.publishIncomingFileHistory(address, { messageId: logical.messageId,
        manifestDigest, metadata, pending: true, expiresAtMs });
    });
  }
  return {
    use: work => store.transaction(work), stage,
    reserve: input => store.transaction(tx => tx.reserveIncomingFileRecovery({ ...reservation, ...input })),
    current: input => store.transaction(tx => tx.isIncomingFileRecoveryCurrent({ ...reservation, ...input })),
    eligible: (address, input) => store.transaction(tx => tx.isIncomingFileDownloadRequested({ address, ...downloadPair,
      manifestDigest, messageId: logical.messageId, nowMs: 350, expiresAtMs: 450, ...input })),
    history: (nowMs, pair = downloadPair) => store.transaction(tx =>
      tx.readIncomingFileDownloadHistoryItem({ ...logical, nowMs, downloadPair: pair })),
    async reopen() { await store.close(); store = open(); },
  };
}

async function verifyRecoveryStorage(t, native) {
  const f = await fixture(t, native);
  assert.deepEqual(await f.reserve(), { status: 'none' });
  await f.stage(original, 300);
  assert.deepEqual(await f.reserve({ nowMs: 299 }), { status: 'none' });
  for (const wrong of [{ originalEnvelopeId: id('4') }, { sourceDeviceId: id('5') }, { manifestDigest: id('6') }]) {
    assert.deepEqual(await f.reserve(wrong), { status: 'none' });
  }
  assert.equal((await f.history(300)).attachmentDownload, 'expired');
  await assert.rejects(f.use(async tx => {
    assert.equal((await tx.reserveIncomingFileRecovery(reservation)).status, 'reserved');
    throw new Error('outbox did not commit');
  }), /outbox did not commit/);
  assert.equal(await f.current(), false);
  assert.deepEqual(await f.reserve(), { status: 'reserved', expiresAtMs: 500 });
  assert.deepEqual(await f.reserve({ expiresAtMs: 700, requestEnvelopeId: id('7') }), { status: 'recovering', expiresAtMs: 500 });
  await f.reopen();
  assert.equal(await f.current(), true);
  assert.equal(await f.current({ requestEnvelopeId: id('7') }), false);
  assert.equal(await f.current({ sourceDeviceId: id('5') }), false);
  assert.equal(await f.current({ nowMs: 500 }), false);
  const active = await f.history(310);
  assert.equal(active.attachmentDownload, 'recovering');
  assert.equal(active.attachmentExpiresAtMs, 300);
  assert.equal(active.attachmentRequestExpiresAtMs, 500);
  assert.equal((await f.history(310, { ...downloadPair, pairRevision: 6 })).attachmentDownload, 'expired');
  assert.equal((await f.history(500)).attachmentDownload, 'expired');
  assert.equal(await f.eligible(original), false);
  const fresh = { ...original, envelopeId: id('8') };
  const wrongDevice = { ...fresh, senderDeviceId: id('5') };
  const replacedLocal = { ...fresh, recipientDeviceId: id('9') };
  await f.stage(fresh);
  await f.stage(wrongDevice, 470);
  await f.stage(replacedLocal);
  assert.deepEqual(await f.reserve({ nowMs: 330, expiresAtMs: 700, requestEnvelopeId: id('7') }),
    { status: 'recovering', expiresAtMs: 500 });
  assert.equal(await f.eligible(wrongDevice), false);
  assert.equal(await f.eligible(replacedLocal), false);
  assert.equal(await f.eligible(fresh, { expiresAtMs: 350 }), false);
  assert.equal(await f.eligible(fresh, { nowMs: 500, expiresAtMs: 510 }), false);
  assert.equal(await f.eligible(fresh, { pairRevision: 6 }), false);
  assert.equal(await f.eligible(fresh, { manifestDigest: id('6') }), false);
  assert.equal(await f.eligible(fresh), true);
  await f.use(tx => tx.publishIncomingFileHistory(fresh, { messageId: logical.messageId, metadata, manifestDigest }));
  assert.equal(await f.current(), false);
  assert.equal(await f.eligible(fresh), false);
  const complete = await f.history(360);
  assert.equal(complete.attachmentDownload, undefined);
  assert.equal(complete.attachmentRequestExpiresAtMs, undefined);
  assert.deepEqual((await f.use(tx => tx.readIncomingFileLocator(logical))).address, fresh);
}

test('an incoming recovery grant stays bound to both devices, the manifest and the current friendship', t => verifyRecoveryStorage(t));

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher preserves the exact recovery grant and clears it once the file is stored', { skip: !nativePath }, t =>
  verifyRecoveryStorage(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('deleting the pending attachment revokes both outgoing and incoming recovery', async t => {
  const f = await fixture(t);
  await f.stage(original, 300);
  assert.equal((await f.reserve()).status, 'reserved');
  const next = { ...original, envelopeId: id('8') };
  await f.stage(next);
  assert.equal(await f.eligible(next), true);
  assert.equal(await f.use(tx => tx.removeIncomingHistory(logical)), true);
  assert.equal(await f.current(), false);
  assert.equal(await f.eligible(next), false);
  assert.deepEqual(await f.reserve(), { status: 'none' });
  assert.equal(await f.history(350), null);
});
