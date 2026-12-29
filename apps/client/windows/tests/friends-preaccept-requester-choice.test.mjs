import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import state from '../electron/dm-transactional-state.cjs';
import choice from '../electron/friends-preaccept-requester-choice.cjs';

test('protected requester serializes acceptance against transfer ACK and reuses exact bytes', async () => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE records (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT');
  const connection = { begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = db.prepare('SELECT value FROM records WHERE key=?').get(key);
      return row ? Buffer.from(row.value) : null; },
    put(key, value, only) { db.prepare(only ? 'INSERT INTO records VALUES (?, ?)' :
      'INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, value); },
    remove(key) { db.prepare('DELETE FROM records WHERE key=?').run(key); }, close() { db.close(); } };
  const scope = { localProfileId: 'a'.repeat(64), peerProfileId: 'b'.repeat(64),
    requestId: 'c'.repeat(64), requestDigest: 'd'.repeat(64) };
  const storage = new state.DMTransactionalState(connection, scope.localProfileId);
  try {
    const common = { storage, scope, epoch: 1, head: 'e'.repeat(64),
      proofDigest: 'f'.repeat(64), requireCurrent: () => true };
    let builds = 0;
    const ack = { ...common, kind: 'transfer-ack', buildWire: () => {
      builds++;
      return Buffer.from('exact encrypted bytes');
    } };
    const first = await choice.commitRequesterChoice(ack);
    assert.equal(first.status, 'committed');
    assert.deepEqual(first.wireBytes, Buffer.from('exact encrypted bytes'));
    assert.equal((await choice.commitRequesterChoice(ack)).status, 'already-committed');
    assert.equal(builds, 1);
    assert.equal((await choice.commitRequesterChoice({ ...common, kind: 'accept',
      buildWire: () => Buffer.from('other') })).status, 'conflict');
    assert.equal((await choice.commitRequesterChoice({ ...ack,
      proofDigest: '1'.repeat(64) })).status, 'conflict');
    const contested = { ...common, scope: { ...scope, requestId: '1'.repeat(64) } };
    const race = await Promise.all([
      choice.commitRequesterChoice({ ...contested, kind: 'accept',
        buildWire: () => Buffer.from('accepted') }),
      choice.commitRequesterChoice({ ...contested, kind: 'transfer-ack',
        buildWire: () => Buffer.from('handoff') }),
    ]);
    assert.deepEqual(race.map(result => result.status).sort(), ['committed', 'conflict']);
  } finally { await storage.close(); }
});
