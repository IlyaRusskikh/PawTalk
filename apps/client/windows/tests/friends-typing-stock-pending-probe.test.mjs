import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import protectedState from '../electron/dm-transactional-state.cjs';

const require = createRequire(import.meta.url);
const { createFriendsTypingStockPendingProbe } = require('../electron/friends-typing-stock-pending-probe.cjs');
const { createFriendsTypingPriorityScheduler } = require('../electron/friends-typing-priority-scheduler.cjs');
const { DMTransactionalState } = protectedState;
const categories = ['text', 'interactive', 'file', 'receipt'];
const profileId = 'a'.repeat(64);
const deviceId = 'b'.repeat(64);

test('one protected read snapshots all stock queues at one time and does not write', async () => {
  const reads = [];
  let transactions = 0;
  let clockReads = 0;
  const tx = { async getState(namespace, key) { reads.push([namespace, key]); return null; },
    async getOutgoing() { return null; }, async readInboxActivityHead() { return 0; },
    async putState() { assert.fail('pending probe must remain read-only'); } };
  const storage = { async transaction(work) { transactions++; return work(tx); } };
  const probe = createFriendsTypingStockPendingProbe({ storage, profileId, deviceId,
    interactiveOutbox: { async hasPendingFromTransaction(current) {
      assert.equal(current, tx);
      return true;
    } }, now() { clockReads++; return 100; } });
  assert.deepEqual(await probe(categories), { text: false, interactive: true, file: false, receipt: false });
  assert.equal(transactions, 1);
  assert.equal(clockReads, 1);
  assert.ok(reads.length >= 4, 'each stock index is inspected');
  await assert.rejects(probe(['text']), /Incomplete/);
  assert.equal(transactions, 1);
});

test('missing exact interactive scope and invalid clock refuse the stock snapshot', async () => {
  const storage = { async transaction() { assert.fail('must fail before opening the writer'); } };
  assert.throws(() => createFriendsTypingStockPendingProbe({ storage, profileId, deviceId }), /scope/);
  const probe = createFriendsTypingStockPendingProbe({ storage, profileId, deviceId,
    interactiveOutbox: { hasPendingFromTransaction() { return false; } }, now: () => 0 });
  assert.throws(() => probe(categories), /time/);
});

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native protected reopen preserves ordinary receipt priority after a pre-commit race',
  { skip: !nativePath }, async t => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-typing-priority-'));
    const native = createRequire(import.meta.url)(path.resolve(nativePath));
    const database = path.join(root, 'priority.db');
    const key = Buffer.alloc(32, 7);
    let state = new DMTransactionalState(native.open(database, key, 'initialize'), profileId);
    t.after(async () => { await state.close(); key.fill(0); await fs.rm(root, { recursive: true, force: true }); });
    const interactiveOutbox = { hasPendingFromTransaction: async () => false };
    const makeProbe = () => createFriendsTypingStockPendingProbe({ storage: state, profileId, deviceId,
      interactiveOutbox, now: () => 100 });
    const gate = createFriendsTypingPriorityScheduler({ pendingProbe: makeProbe(), now: () => 100,
      quietMs: 0 });
    const hooks = Object.fromEntries(categories.map(category => [category, gate.cover(category)]));
    assert.equal(await gate.qualify(), true);
    const done = hooks.receipt.begin();
    assert.equal(gate.idle(), false);
    const address = [profileId, deviceId, 'c'.repeat(64), 'd'.repeat(64), 'e'.repeat(64)].join('.');
    try {
      await state.transaction(tx => tx.putState('dm-read-outbox-index', profileId + '.' + deviceId,
        Buffer.from(JSON.stringify([[address, 200]]))));
    } finally { done(); }
    assert.equal(await gate.qualify(), false);
    await state.close();
    state = new DMTransactionalState(native.open(database, key, 'open'), profileId);
    assert.deepEqual(await makeProbe()(categories), { text: false, interactive: false, file: false, receipt: true });
    assert.equal(await gate.qualify(), false);
    gate.close();
  });
