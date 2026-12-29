import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import transactional from '../electron/dm-transactional-state.cjs';
import completion from '../electron/friends-own-transfer-dispatch.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1');
const approval = { profileId, deviceId: id('2'), peerDeviceId: id('3'), category: 'poll',
  consentDigest: id('4'), rosterHead: id('5'), relayId: id('6'), generationId: id('7'), expiresAtMs: 20000 };
const peerId = id('8');
const episodeId = id('9');
const transferId = 'a'.repeat(32);
const eventId = id('b');
const snapshotDigest = id('c');

function connection(rows) {
  let pending;
  return {
    begin() { pending = new Map(rows); },
    commit() { rows.clear(); for (const [key, value] of pending) rows.set(key, value); },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture row');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); }, close() {},
  };
}

async function fixture(t, native) {
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-own-completion-'));
  const database = directory && path.join(directory, 'completion.db');
  const key = Buffer.alloc(32, 71);
  const rows = new Map();
  const open = mode => new transactional.DMTransactionalState(native ? native.open(database, key, mode) : connection(rows), profileId);
  let raw = open('initialize');
  t.after(async () => { await raw.close(); key.fill(0); if (directory) await fs.rm(directory, { recursive: true, force: true }); });
  return { transaction: work => raw.transaction(work), async reopen() { await raw.close(); raw = open('open'); } };
}

async function verify(t, native) {
  const storage = await fixture(t, native);
  const read = (scope = {}) => storage.transaction(tx => completion.readOwnInteractiveCompletionFromTransaction(tx,
    scope.approval ?? approval, scope.peerId ?? peerId, scope.episodeId ?? episodeId,
    scope.transferId ?? transferId, scope.eventId ?? eventId));
  const write = (digest = snapshotDigest) => storage.transaction(tx => completion.writeOwnInteractiveCompletionFromTransaction(tx,
    approval, peerId, episodeId, transferId, eventId, digest));
  assert.equal(await read(), null);
  assert.equal(await write(), 'applied');
  assert.equal(await write(), 'duplicate');
  await assert.rejects(write(id('d')), /Conflicting interactive completion marker/);
  assert.equal(await read(), snapshotDigest);
  assert.equal(await read({ episodeId: id('d') }), null);
  assert.equal(await read({ transferId: 'd'.repeat(32) }), null);
  assert.equal(await read({ approval: { ...approval, generationId: id('d') } }), null);
  assert.equal(await read({ approval: { ...approval, peerDeviceId: id('d') } }), null);
  await storage.reopen();
  assert.equal(await read(), snapshotDigest, 'application completion survives process restart');
}

test('durable interactive completion is exact, idempotent and scope-bound', t => verify(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('SQLCipher keeps exact interactive completion after restart', { skip: !nativePath },
  t => verify(t, createRequire(import.meta.url)(path.resolve(nativePath))));
