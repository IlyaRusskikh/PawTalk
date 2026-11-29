import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import revocations from '../electron/friends-consent-revocations.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { trackFriendsConsentFromTransaction, queueFriendsConsentRevocationsFromTransaction, listFriendsConsentRevocations,
  readFriendsConsentRevocationFromTransaction, settleFriendsConsentRevocationFromTransaction } = revocations;
const { DMTransactionalState } = transactional;
const id = number => number.toString(16).padStart(64, '0');
const localProfileId = id(1);
const localDeviceId = id(2);
const peerProfileId = id(3);
const peerDeviceId = id(4);
const route = { origin: 'https://relay.pawtalk.net', relayId: id(5), generationId: id(6), tlsFingerprint: id(7) };
const nowMs = 1_800_000_000_000;
const namespace = 'friends-consent-revocations';

function openSQLite(path = ':memory:', owner = localProfileId) {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const read = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); },
    commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = read.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); },
    close() { db.close(); },
  }, owner);
}

function offer(number, overrides = {}) {
  return { localProfileId, job: { localDeviceId, peerProfileId, peerDeviceId, route, requestId: id(number + 1000) },
    digest: id(number), routeExpiresAtMs: nowMs + 10_000, nowMs, ...overrides };
}

function track(storage, input) { return storage.transaction(tx => trackFriendsConsentFromTransaction(tx, input)); }
function queue(storage, overrides) {
  return storage.transaction(tx => queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs, ...overrides }));
}
function list(storage, extra) { return listFriendsConsentRevocations({ storage, localProfileId, nowMs, ...extra }); }
function settle(storage, fields) {
  return storage.transaction(tx => settleFriendsConsentRevocationFromTransaction(tx, { localProfileId, nowMs, ...fields }));
}
function read(storage, fields) {
  return storage.transaction(tx => readFriendsConsentRevocationFromTransaction(tx, { localProfileId, nowMs, ...fields }));
}

test('revocation retains several exact live offers from older jobs and durably settles only the authenticated ID', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-consent-revocations-'));
  const path = join(directory, 'revocations.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const old = offer(20);
  const recent = offer(21);
  recent.job.route = { ...route, generationId: id(8) };
  const other = offer(22);
  other.job.peerProfileId = id(9);
  assert.equal(await track(storage, old), true);
  assert.equal(await track(storage, old), true);
  assert.equal(await track(storage, { ...old, routeExpiresAtMs: old.routeExpiresAtMs + 1 }), false);
  assert.equal(await track(storage, { ...old, job: { ...old.job, requestId: id(10) } }), false);
  assert.equal(await track(storage, recent), true);
  assert.equal(await track(storage, other), true);
  assert.deepEqual(await list(storage), []);
  assert.equal(await read(storage, { digest: old.digest }), null);
  assert.equal(await queue(storage), 2);
  assert.equal(await queue(storage), 0);
  assert.equal(await track(storage, old), false, 'a pending revocation cannot become a new confirmation');

  const [first, second] = await list(storage);
  assert.deepEqual(first, { localProfileId, localDeviceId, peerProfileId, peerDeviceId,
    route, digest: old.digest, routeExpiresAtMs: old.routeExpiresAtMs, requestId: first.requestId });
  assert.match(first.requestId, /^[0-9a-f]{64}$/);
  assert.notEqual(first.requestId, second.requestId);
  assert.deepEqual(second.route, recent.job.route);
  assert.deepEqual(await read(storage, { digest: first.digest }), first);
  assert.equal(await settle(storage, { digest: first.digest, requestId: second.requestId }), false);
  assert.equal(await settle(storage, { digest: first.digest, requestId: first.requestId }), true);
  assert.equal(await settle(storage, { digest: first.digest, requestId: first.requestId }), false);

  await storage.close();
  storage = openSQLite(path);
  assert.deepEqual(await list(storage), [second]);
  assert.deepEqual(await read(storage, { digest: second.digest }), second);
  assert.equal(await queue(storage, { peerProfileId: other.job.peerProfileId }), 1);
  assert.deepEqual((await list(storage)).map(item => item.digest), [recent.digest, other.digest]);
});

test('tracking and queuing follow their writer transaction on rollback', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = offer(24);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, input), true);
    throw new Error('fixture tracking failure');
  }), /fixture tracking failure/);
  assert.equal(await queue(storage), 0);
  assert.equal(await track(storage, input), true);
  await assert.rejects(storage.transaction(async tx => {
    await tx.putState('fixture-relationship', peerProfileId, Buffer.of(1));
    assert.equal(await queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs }), 1);
  }, () => { throw new Error('fixture retirement before commit'); }), /fixture retirement before commit/);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-relationship', peerProfileId)), null);
  assert.deepEqual(await list(storage), []);
  assert.equal(await queue(storage), 1);
  const [item] = await list(storage);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await settleFriendsConsentRevocationFromTransaction(tx, { localProfileId, ...item, nowMs }), true);
    throw new Error('fixture acknowledgement write failure');
  }), /fixture acknowledgement write failure/);
  assert.deepEqual(await list(storage), [item]);
});

test('expired offers are not returned or extended and their records are pruned', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = offer(25, { routeExpiresAtMs: nowMs + 1 });
  assert.equal(await track(storage, input), true);
  assert.equal(await queue(storage), 1);
  const [item] = await list(storage);
  assert.equal(await read(storage, { digest: item.digest, nowMs: input.routeExpiresAtMs }), null);
  assert.equal(await settle(storage, { digest: item.digest, requestId: item.requestId, nowMs: input.routeExpiresAtMs }), false);
  assert.deepEqual(await list(storage, { nowMs: input.routeExpiresAtMs }), []);
  assert.equal(await storage.transaction(tx => tx.getState(namespace, localProfileId)), null);
  assert.equal(await track(storage, { ...input, nowMs: input.routeExpiresAtMs }), false);
});

test('the index rejects cross-profile reads and noncanonical protected records', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  assert.equal(await track(storage, offer(26)), true);
  assert.equal(await queue(storage), 1);
  await assert.rejects(list(storage, { localProfileId: id(30) }), /Wrong DM inbox profile/);
  await storage.transaction(async tx => {
    const raw = await tx.getState(namespace, localProfileId);
    const value = JSON.parse(raw.toString('utf8'));
    value.entries[0].requestId = id(31);
    await tx.putState(namespace, localProfileId, Buffer.from(JSON.stringify(value)));
  });
  await assert.rejects(list(storage), /Invalid protected Friends consent revocation index/);
});
