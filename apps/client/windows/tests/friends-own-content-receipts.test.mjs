import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { readOwnContentReceipt, recordOwnContentReceipt } from '../electron/friends-own-content-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');

function store() {
  const states = new Map();
  return { states, tx: {
    async getState(space, key) { const bytes = states.get(`${space}.${key}`); return bytes ? Buffer.from(bytes) : null; },
    async putState(space, key, bytes) { states.set(`${space}.${key}`, Buffer.from(bytes)); },
    async removeState(space, key) { states.delete(`${space}.${key}`); },
  } };
}

test('protected receipt shards retain exact old content retries beyond the 32-entry inbox', async () => {
  const { states, tx } = store();
  const binding = id('exact content session');
  const nowMs = 86_400_000 + 1000;
  const expiresAtMs = nowMs + 5000;
  const packets = Array.from({ length: 3300 }, (_, index) => ({ binding,
    envelopeId: id(`envelope-${index}`), digest: id(`ciphertext-${index}`), expiresAtMs, nowMs }));
  for (const packet of packets) assert.equal(await recordOwnContentReceipt(tx, packet), 'recorded');
  assert.equal((await readOwnContentReceipt(tx, packets[0])).digest, packets[0].digest);
  assert.equal((await readOwnContentReceipt(tx, packets.at(-1))).digest, packets.at(-1).digest);
  assert.equal(await recordOwnContentReceipt(tx, packets[0]), 'duplicate');
  await assert.rejects(recordOwnContentReceipt(tx, { ...packets[0], digest: id('tampered') }));
  assert.ok(states.size <= 257, 'one index and 256 bounded shards');
  assert.equal(await readOwnContentReceipt(tx, { ...packets[0], nowMs: expiresAtMs }), null);
  const next = { binding, envelopeId: id('next-day'), digest: id('next-ciphertext'),
    nowMs: expiresAtMs + 86_400_000, expiresAtMs: expiresAtMs + 86_401_000 };
  await recordOwnContentReceipt(tx, next);
  assert.ok(states.size <= 2, 'expired receipt shards are removed on the next write');
});
