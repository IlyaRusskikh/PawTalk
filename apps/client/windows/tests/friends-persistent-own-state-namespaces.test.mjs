import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import state from '../electron/dm-transactional-state.cjs';
import contentReceipts from '../electron/friends-own-content-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const files = [
  'friends-persistent-own-device-content-consent.cjs',
  'friends-persistent-own-device-content-votes.cjs',
  'friends-persistent-own-device-content-transport.cjs',
  'friends-persistent-own-transfer-receipts.cjs',
  'friends-persistent-own-text-inbox.cjs',
  'friends-persistent-own-text-send.cjs',
  'friends-persistent-own-preview-inbox.cjs',
  'friends-persistent-own-preview-send.cjs',
  'friends-persistent-own-interactive-inbox.cjs',
  'friends-persistent-own-interactive-send.cjs',
  'friends-persistent-own-interactive-author.cjs',
  'friends-own-content-receipts.cjs',
];

test('every protected own-device namespace writes beside an older transactional slice', async () => {
  const records = new Map();
  let pending;
  const connection = {
    begin() { pending = new Map(records); },
    get(key) { const bytes = pending.get(key); return bytes ? Buffer.from(bytes) : null; },
    put(key, bytes) { pending.set(key, Buffer.from(bytes)); },
    remove(key) { pending.delete(key); },
    commit() { records.clear(); for (const [key, value] of pending) records.set(key, value); pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
  };
  const store = new state.DMTransactionalState(connection, id('profile'));
  await store.transaction(tx => tx.putState('session', 'old-ratchet', Buffer.from('old')));
  const namespaces = new Set();
  for (const file of files) {
    const source = readFileSync(new URL(`../electron/${file}`, import.meta.url), 'utf8');
    for (const match of source.matchAll(/['"](odm3-[a-z0-9-]+)['"]/gu)) namespaces.add(match[1]);
  }
  assert.ok(namespaces.size >= 15);
  await store.transaction(async tx => {
    for (const namespace of namespaces) {
      assert.ok(namespace.length <= 32, namespace);
      await tx.putState(namespace, id(namespace), Buffer.from('v1'));
    }
  });
  assert.deepEqual(await store.transaction(tx => tx.getState('session', 'old-ratchet')), Buffer.from('old'));
  for (const namespace of namespaces) assert.deepEqual(
    await store.transaction(tx => tx.getState(namespace, id(namespace))), Buffer.from('v1'));
  const packet = { binding: id('old approved content binding'), envelopeId: id('envelope'),
    digest: id('ciphertext'), nowMs: 1000, expiresAtMs: 2000 };
  assert.equal(await store.transaction(tx => contentReceipts.recordOwnContentReceipt(tx, packet)), 'recorded');
  assert.equal((await store.transaction(tx => contentReceipts.readOwnContentReceipt(tx, packet))).digest,
    packet.digest);
  assert.equal(await store.transaction(tx => contentReceipts.recordOwnContentReceipt(tx, packet)), 'duplicate');
  await assert.rejects(store.transaction(tx => contentReceipts.recordOwnContentReceipt(tx,
    { ...packet, digest: id('tampered') })));
  assert.deepEqual(await store.transaction(tx => tx.getState('session', 'old-ratchet')), Buffer.from('old'));
});
