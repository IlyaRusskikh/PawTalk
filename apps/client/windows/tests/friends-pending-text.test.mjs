import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import pending from '../electron/friends-pending-text.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { enqueuePendingFriendsTextFromTransaction, listPendingFriendsTextFromTransaction,
  consumePendingFriendsTextFromTransaction } = pending;
const { DMTransactionalState } = transactional;
const id = number => number.toString(16).padStart(64, '0');
const localProfileId = id(1);
const localDeviceId = id(2);
const nowMs = 1_800_000_000_000;
const namespace = 'friends-pending-text';

function openStorage(path = ':memory:') {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); },
    commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) {
      const row = get.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); },
    close() { db.close(); },
  }, localProfileId);
}

function intent(number, extras = {}) {
  return { localDeviceId, peerProfileId: id(3), peerRosterHead: id(4), localRosterHead: id(5),
    route: { relayId: id(6), generationId: id(7), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(8) },
    selectionRevision: 1, grantId: 'test-grant', grantRevision: 2, pairRevision: 3,
    friendSinceMs: nowMs - 100, messageId: id(number), text: 'Текст около защищённой очереди.',
    createdAtMs: nowMs, expiresAtMs: nowMs + 1000, ...extras };
}

const enqueue = (tx, value, at = nowMs) => enqueuePendingFriendsTextFromTransaction(tx, { localProfileId, intent: value, nowMs: at });
const list = (tx, device) => listPendingFriendsTextFromTransaction(tx, { localProfileId, localDeviceId: device });
const consume = (tx, value) => consumePendingFriendsTextFromTransaction(tx, { localProfileId, intent: value });

test('protected pending text preserves exact content and the first deadline across close and reopen', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-pending-text-'));
  const path = join(directory, 'pending.sqlite');
  let storage = openStorage(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });

  const message = intent(30);
  const other = intent(20, { localDeviceId: id(31) });
  assert.deepEqual(await storage.transaction(tx => enqueue(tx, message)), { status: 'queued', intent: message });
  assert.deepEqual(await storage.transaction(tx => enqueue(tx, other)), { status: 'queued', intent: other });
  await storage.close();
  storage = openStorage(path);
  const discovered = await storage.transaction(tx => list(tx));
  assert.deepEqual(discovered, [other, message]);
  assert.equal(Object.isFrozen(discovered), true);
  assert.equal(Object.isFrozen(discovered[1].route), true);
  assert.deepEqual(await storage.transaction(tx => list(tx, localDeviceId)), [message]);
  assert.deepEqual(await storage.transaction(tx => list(tx, id(32))), []);

  const retry = { ...message, createdAtMs: nowMs + 100, expiresAtMs: nowMs + 2000 };
  assert.deepEqual(await storage.transaction(tx => enqueue(tx, retry, nowMs + 100)), { status: 'already-queued', intent: message });
  for (const changed of [{ text: 'different' }, { peerRosterHead: id(90) }, { localDeviceId: id(91) },
    { selectionRevision: 2 }, { grantRevision: 4 }, { pairRevision: 4 }]) {
    assert.deepEqual(await storage.transaction(tx => enqueue(tx, { ...retry, ...changed }, nowMs + 100)), { status: 'conflict' });
  }
  assert.deepEqual(await storage.transaction(tx => enqueue(tx, retry, nowMs + 1000)), { status: 'expired' });
  assert.deepEqual(await storage.transaction(tx => list(tx)), discovered, 'expiry does not silently rewrite or extend the original row');
  assert.equal(await storage.transaction(tx => consume(tx, retry)), false);
  assert.equal(await storage.transaction(tx => consume(tx, message)), true);
  assert.deepEqual(await storage.transaction(tx => list(tx)), [other]);
});

test('exact pending text consumption and adjacent state share the caller transaction', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const message = intent(32);
  const revoked = new Error('fixture scope lost before commit');
  await assert.rejects(storage.transaction(tx => enqueue(tx, message), () => { throw revoked; }), revoked);
  assert.deepEqual(await storage.transaction(tx => list(tx)), []);
  assert.equal((await storage.transaction(tx => enqueue(tx, message))).status, 'queued');

  async function promote(tx) {
    assert.equal(await consume(tx, message), true);
    await tx.putState('fixture-adjacent', message.messageId, Buffer.of(1));
  }
  await assert.rejects(storage.transaction(promote, () => { throw revoked; }), revoked);
  assert.deepEqual(await storage.transaction(tx => list(tx)), [message]);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-adjacent', message.messageId)), null);
  await storage.transaction(promote);
  assert.deepEqual(await storage.transaction(tx => list(tx)), []);
  assert.equal(await storage.transaction(tx => tx.getState(namespace, localProfileId)), null);
  assert.deepEqual(await storage.transaction(tx => tx.getState('fixture-adjacent', message.messageId)), Buffer.of(1));
});

test('public and opaque temporary pending entries can coexist without changing public storage', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const persistent = intent(33);
  const { route: _route, grantId: _grant, grantRevision: _grantRevision, ...ordinary } = intent(34);
  const temporary = { ...ordinary, selectionRevision: 0, cohortDigest: id(42),
    temporaryRoom: { serverId: '4'.repeat(32), authorityId: id(43), relayId: id(44), generationId: id(45) } };
  await storage.transaction(async tx => {
    assert.equal((await enqueue(tx, persistent)).status, 'queued');
    assert.equal((await enqueue(tx, temporary)).status, 'queued');
    assert.deepEqual(await list(tx), [persistent, temporary]);
    assert.deepEqual(JSON.parse((await tx.getState(namespace, localProfileId)).toString()).intents[0], persistent);
    assert.equal((await enqueue(tx, { ...temporary, cohortDigest: id(46) })).status, 'conflict');
    assert.equal((await enqueue(tx, { ...persistent, messageId: temporary.messageId })).status, 'conflict');
    assert.equal(await consume(tx, { ...temporary, temporaryRoom: { ...temporary.temporaryRoom, generationId: id(46) } }), false);
    assert.equal(await consume(tx, temporary), true);
    assert.deepEqual(await list(tx), [persistent]);
  });
});

test('pending text bounds both queue size and canonical index bytes without evicting entries', async t => {
  const storage = openStorage();
  const largeQueue = openStorage();
  t.after(async () => { await Promise.all([storage.close(), largeQueue.close()]); });
  await storage.transaction(async tx => {
    for (let number = 100; number < 228; number++) assert.equal((await enqueue(tx, intent(number))).status, 'queued');
    assert.deepEqual(await enqueue(tx, intent(229)), { status: 'capacity' });
    assert.equal((await list(tx)).length, 128);
    assert.equal((await enqueue(tx, intent(100))).status, 'already-queued');
  });
  await largeQueue.transaction(async tx => {
    const text = '\u0410'.repeat(30_000);
    for (let number = 100; number < 117; number++) assert.equal((await enqueue(tx, intent(number, { text }))).status, 'queued');
    assert.deepEqual(await enqueue(tx, intent(117, { text })), { status: 'capacity' });
    assert.equal((await list(tx)).length, 17);
  });
});

test('pending text denies foreign profile scope, invalid wire size and malformed protected records', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const message = intent(40);
  const foreign = id(41);
  await assert.rejects(storage.transaction(tx => enqueuePendingFriendsTextFromTransaction(tx, {
    localProfileId: foreign, intent: message, nowMs,
  })), /Wrong DM inbox profile/);
  await assert.rejects(storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, {
    localProfileId: foreign,
  })), /Wrong DM inbox profile/);
  for (const bad of [{ ...message, surprise: true }, { ...message, text: 'a'.repeat(65536) },
    { ...message, text: '\\'.repeat(40_000) }, { ...message, createdAtMs: nowMs + 10 }]) {
    await assert.rejects(storage.transaction(tx => enqueue(tx, bad)), /Invalid protected pending Friends text/);
  }
  await storage.transaction(tx => tx.putState(namespace, localProfileId,
    Buffer.from(JSON.stringify({ version: 1, localProfileId, intents: [message, message] }))));
  await assert.rejects(storage.transaction(tx => list(tx)), /Invalid protected pending Friends text/);
  await assert.rejects(storage.transaction(tx => consume(tx, message)), /Invalid protected pending Friends text/);
});
