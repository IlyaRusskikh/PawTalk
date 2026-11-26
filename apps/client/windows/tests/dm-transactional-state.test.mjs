import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import storage from '../electron/dm-transactional-state.cjs';
import delivery from '../electron/dm-message-delivery.cjs';

const { DMTransactionalState, openDMTransactionalState } = storage;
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
