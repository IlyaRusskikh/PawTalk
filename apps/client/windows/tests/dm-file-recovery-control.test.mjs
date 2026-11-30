import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  createDMFileRecoveryReceiver, encodeDMFileRecoveryRequest, readDMFileRecoveryRecord,
} from '../electron/dm-file-recovery-control.cjs';
import { encodeDMReceipt } from '../electron/dm-message-delivery.cjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';

const id = digit => digit.repeat(64);
const address = { envelopeId: id('a'), senderProfileId: id('b'), senderDeviceId: id('c'),
  recipientProfileId: id('d'), recipientDeviceId: id('e') };
const request = { originalEnvelopeId: id('f'), messageId: id('1'), manifestDigest: id('2'), expiresAtMs: 200 };
const packetDigest = id('3');
const expected = { address: { envelopeId: request.originalEnvelopeId, senderProfileId: address.recipientProfileId,
  senderDeviceId: address.recipientDeviceId, recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId },
  messageId: request.messageId, manifestDigest: request.manifestDigest };
const invalid = { code: 'DM_FILE_RECOVERY_INVALID' };

function memoryConnection() {
  let saved = new Map();
  let transaction;
  return {
    begin() { transaction = new Map(saved); },
    commit() { saved = transaction; transaction = undefined; },
    rollback() { transaction = undefined; },
    close() {},
    get(key) { return transaction.has(key) ? Buffer.from(transaction.get(key)) : null; },
    put(key, bytes, unique) {
      if (unique && transaction.has(key)) throw new Error('fixture duplicate');
      transaction.set(key, Buffer.from(bytes));
    },
    remove(key) { transaction.delete(key); },
  };
}

async function fixture(t, native, ciphertext = Buffer.from('fixture protected receipt')) {
  const root = native && await fs.mkdtemp(path.join(tmpdir(), 'pawtalk-file-recovery-control-'));
  const database = root && path.join(root, 'protected.db');
  const memory = native ? null : memoryConnection();
  const open = (mode = 'open') => new DMTransactionalState(native ? native.open(database, Buffer.alloc(32, 25), mode) : { ...memory },
    address.recipientProfileId);
  let state = open('initialize');
  let active = false;
  let receipts = 0;
  let clock = 100;
  let current = true;
  const storage = { transaction: (work, beforeCommit) => state.transaction(async tx => {
    active = true;
    try {
      return await work({ ...tx, encryptReceipt(target, plaintext) {
        assert.deepEqual(target, address);
        assert.deepEqual(plaintext, encodeDMReceipt(address, packetDigest));
        receipts++;
        return Buffer.from(ciphertext);
      } });
    } finally { active = false; }
  }, beforeCommit) };
  t.after(async () => {
    await state.close();
    if (root) {
      await fs.unlink(database);
      await fs.rmdir(root);
    }
  });
  return { storage, ciphertext, count: () => receipts, setTime(value) { clock = value; }, revoke() { current = false; },
    async reopen() { await state.close(); state = open(); },
    receiver(apply, target = address, expiresAtMs = request.expiresAtMs) {
      return createDMFileRecoveryReceiver({ storage, address: target, expiresAtMs, now: () => clock,
        requireCurrent: () => current, async apply(payload) {
          assert.equal(active, false, 'the durable queue may open its own writer');
          return apply(payload);
        } });
    } };
}

test('the addressed recovery request has one strict encoding and exact reverse direction', async t => {
  const f = await fixture(t);
  const receiver = f.receiver(payload => { assert.deepEqual(payload, expected); return { status: 'queued' }; });
  const encode = (target = address, selected = request) => encodeDMFileRecoveryRequest(target, selected);
  const plaintext = encode();
  assert.deepEqual(JSON.parse(plaintext), { version: 1, kind: 'friends-file-recovery', ...address, ...request });
  assert.throws(() => encode(address, { ...request, unexpected: true }), invalid);
  assert.throws(() => encode(address, { ...request, originalEnvelopeId: address.envelopeId }), invalid);
  assert.throws(() => encode(address, { ...request, expiresAtMs: -1 }), invalid);
  for (const malformed of [encode({ ...address, senderDeviceId: id('4') }), encode(address, { ...request, expiresAtMs: 201 }),
    Buffer.concat([plaintext, Buffer.of(32)])]) {
    await assert.rejects(f.storage.transaction(tx => receiver.stage(tx, address, malformed, packetDigest)), invalid);
  }
  assert.equal(await f.storage.transaction(tx => readDMFileRecoveryRecord(tx, address)), null);
  assert.deepEqual(await f.storage.transaction(tx => receiver.stage(tx, address, plaintext, packetDigest)),
    { kind: 'friends-file-recovery', duplicate: false });
  assert.deepEqual(await receiver.finish(packetDigest), { receipt: f.ciphertext, duplicate: false });
});

async function settleAfterReopen(t, native) {
  const f = await fixture(t, native);
  let applications = 0;
  let status = 'busy';
  const receiver = () => f.receiver(async payload => {
    applications++;
    assert.deepEqual(payload, expected);
    await f.storage.transaction(tx => tx.putState('fixture', 'applied', Buffer.of(applications)));
    return { status };
  });
  let incoming = receiver();
  const plaintext = encodeDMFileRecoveryRequest(address, request);
  await f.storage.transaction(async tx => {
    await tx.putState('fixture', 'ratchet', Buffer.of(1));
    await incoming.stage(tx, address, plaintext, packetDigest);
  });
  assert.deepEqual(await incoming.finish(packetDigest), { pending: true });
  assert.equal(f.count(), 0);
  await f.reopen();
  incoming = receiver();
  await f.storage.transaction(async tx => {
    assert.deepEqual(await tx.getState('fixture', 'ratchet'), Buffer.of(1));
    const record = await incoming.read(tx, address);
    await assert.rejects(async () => incoming.retry(tx, address, record, id('9')), invalid);
    assert.deepEqual(incoming.retry(tx, address, record, packetDigest), { kind: 'friends-file-recovery', duplicate: true });
    record.fill(0);
  });
  status = 'already-queued';
  assert.deepEqual(await incoming.finish(packetDigest), { receipt: f.ciphertext, duplicate: false });
  await f.reopen();
  incoming = receiver();
  assert.deepEqual(await incoming.finish(packetDigest), { receipt: f.ciphertext, duplicate: true });
  assert.equal(f.count(), 1);
  assert.equal(applications, 2);
  f.setTime(request.expiresAtMs);
  await assert.rejects(incoming.finish(packetDigest), invalid);
}

test('busy recovery keeps a durable request and one eventual receipt across reopen', t => settleAfterReopen(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher preserves exact recovery and its receipt across reopen', { skip: !nativePath }, t =>
  settleAfterReopen(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('loss of authority after applying recovery prevents a receipt', async t => {
  const f = await fixture(t);
  const receiver = f.receiver(() => { f.revoke(); return { status: 'queued' }; });
  await f.storage.transaction(tx => receiver.stage(tx, address, encodeDMFileRecoveryRequest(address, request), packetDigest));
  await assert.rejects(receiver.finish(packetDigest), invalid);
  assert.equal(f.count(), 0);
  assert.ok(await f.storage.transaction(tx => readDMFileRecoveryRecord(tx, address)));
});

test('a recovery receipt exceeding its protected record bound does not settle the request', async t => {
  const f = await fixture(t, undefined, Buffer.alloc(4 * 1024 + 1));
  const receiver = f.receiver(() => ({ status: 'already-queued' }));
  await f.storage.transaction(tx => receiver.stage(tx, address, encodeDMFileRecoveryRequest(address, request), packetDigest));
  await assert.rejects(receiver.finish(packetDigest), invalid);
  const raw = await f.storage.transaction(tx => readDMFileRecoveryRecord(tx, address));
  assert.equal(JSON.parse(raw.toString('utf8')).receipt, null);
  raw.fill(0);
});

test('the recovery index bounds entries and retires expired records only', async t => {
  const f = await fixture(t);
  const targetAt = nth => ({ ...address, envelopeId: nth.toString(16).padStart(64, '0') });
  const stage = async (nth, expiresAtMs) => {
    const target = targetAt(nth);
    const receiver = f.receiver(() => assert.fail('stage cannot apply'), target, expiresAtMs);
    await f.storage.transaction(tx => receiver.stage(tx, target,
      encodeDMFileRecoveryRequest(target, { ...request, expiresAtMs }), packetDigest));
  };
  for (let nth = 1; nth <= 128; nth++) await stage(nth, nth < 128 ? 110 : request.expiresAtMs);
  await assert.rejects(stage(129, request.expiresAtMs), invalid);
  f.setTime(110);
  await stage(129, request.expiresAtMs);
  await f.storage.transaction(async tx => {
    for (const nth of [1, 127]) assert.equal(await readDMFileRecoveryRecord(tx, targetAt(nth)), null);
    for (const nth of [128, 129]) assert.ok(await readDMFileRecoveryRecord(tx, targetAt(nth)));
  });
});
