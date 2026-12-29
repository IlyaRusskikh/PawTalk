import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createFriendsTypingStockPendingProbe } = require('../electron/friends-typing-stock-pending-probe.cjs');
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
