import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import journal from '../electron/friends-lifecycle-journal.cjs';
import transactionalState from '../electron/dm-transactional-state.cjs';

const profileId = 'a'.repeat(64);
const peerId = 'b'.repeat(64);
const rosterHead = 'c'.repeat(64);
const episode = character => character.repeat(64);

function storage(path) {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const find = db.prepare('SELECT value FROM records WHERE key=?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const update = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
  return new transactionalState.DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = find.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : update).run(key, value); },
    remove(key) { db.prepare('DELETE FROM records WHERE key=?').run(key); }, close() { db.close(); },
  });
}

function signer() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const identity = { deviceId, deviceKey, rosterHead };
  return { deviceId, sign: async input => input.preview === true ? identity :
    { ...identity, signature: sign(null, journal.closureFrame(input), privateKey).toString('base64url') } };
}

function input(signClosure, episodeId, pairRevision, changedAtMs) {
  return { profileId, peerId, episodeId, action: 'block', pairRevision, changedAtMs, sign: signClosure };
}

test('signed exact-device closure chain survives reopen and rejects replay, fork and rollback', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-lifecycle-journal-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'protected.db');
  let db = storage(path);
  const author = signer();
  const read = () => db.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx,
    { profileId, deviceId: author.deviceId, peerId }));
  const first = input(author.sign, episode('1'), 4, 1000);
  const second = input(author.sign, episode('2'), 9, 2000);
  assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx, first)), true);
  assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx, first)), false);
  assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
    input(author.sign, episode('3'), 4, 2001))), false);
  assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx, second)), true);
  let entries = await read();
  assert.deepEqual(entries.map(row => row.sequence), [1, 2]);
  assert.equal(entries[1].predecessor, journal.entryDigest(entries[0]));
  assert.ok(entries.every(journal.verifiedEntry));
  db.close();
  db = storage(path);
  entries = await read();
  assert.deepEqual(entries.map(row => row.episodeId), [episode('1'), episode('2')]);

  const key = `${profileId}.${author.deviceId}.${peerId}`;
  await db.transaction(async tx => {
    const raw = await tx.getState('friends-lifecycle-journal-v1', key);
    const parsed = JSON.parse(raw.toString('utf8'));
    raw.fill(0);
    parsed.entries[0].action = 'remove';
    await tx.putState('friends-lifecycle-journal-v1', key, Buffer.from(JSON.stringify(parsed)));
  });
  assert.equal(await read(), null);
  assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
    input(author.sign, episode('4'), 10, 3000))), false);
  db.close();
});

test('journal evidence joins its protected writer and unavailable signing does not veto local closure', async () => {
  const db = storage(':memory:');
  try {
    const author = signer();
    const scope = { profileId, deviceId: author.deviceId, peerId };
    await assert.rejects(db.transaction(async tx => {
      await tx.putState('fixture-pair', 'current', Buffer.of(1));
      assert.equal(await journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
        input(author.sign, episode('1'), 4, 1000)), true);
      throw new Error('simulated crash before commit');
    }), /simulated crash/);
    assert.equal(await db.transaction(tx => tx.getState('fixture-pair', 'current')), null);
    assert.deepEqual(await db.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx, scope)), []);
    await db.transaction(async tx => {
      await tx.putState('fixture-pair', 'current', Buffer.of(2));
      assert.equal(await journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
        input(async () => null, episode('1'), 4, 1000)), false);
    });
    assert.deepEqual(await db.transaction(tx => tx.getState('fixture-pair', 'current')), Buffer.of(2));
    assert.deepEqual(await db.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx, scope)), []);
    const concurrent = await Promise.all([db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
      input(author.sign, episode('1'), 4, 1000))), db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
      input(author.sign, episode('1'), 4, 1000)))]);
    assert.deepEqual(concurrent.sort(), [false, true]);
    assert.equal((await db.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx, scope))).length, 1);
  } finally { db.close(); }
});

test('a later signed block upgrades the same closed episode without replaying remove', async () => {
  const db = storage(':memory:');
  try {
    const author = signer();
    const base = input(author.sign, episode('5'), 7, 1000);
    assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
      { ...base, action: 'remove' })), true);
    assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
      { ...base, action: 'block', pairRevision: 8, changedAtMs: 1001 })), true);
    assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
      { ...base, action: 'remove', pairRevision: 9, changedAtMs: 1002 })), false);
    const rows = await db.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx,
      { profileId, deviceId: author.deviceId, peerId }));
    assert.deepEqual(rows.map(row => row.action), ['remove', 'block']);
    assert.equal(rows[1].predecessor, journal.entryDigest(rows[0]));
  } finally { db.close(); }
});
