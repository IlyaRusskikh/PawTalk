import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import returnState from '../electron/friends-first-contact-return.cjs';
import identity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { saveFirstContactReturnFromTransaction, readFirstContactReturnFromTransaction, findFirstContactReturnFromTransaction,
  loadFirstContactReturn } = returnState;
const { friendsProfileIdForRoot } = identity;
const { DMTransactionalState } = transactional;
const namespace = 'friends-first-contact-return';
const now = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const signalKey = prefix => Buffer.concat([Buffer.of(prefix), Buffer.alloc(32, 42)]).toString('base64url');

function example() {
  const peerRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  return {
    direction: 'outgoing', localProfileId: id(1), localDeviceId: id(2),
    peerProfileId: friendsProfileIdForRoot(peerRoot), peerDeviceId: id(3),
    requestId: id(4), requestDigest: id(5), expiresAtMs: now + 60_000,
    peerRoot, peerSignalPublicKey: signalKey(5),
    route: { relayId: id(6), generationId: id(7), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(8) },
  };
}

function scopeOf({ direction, localProfileId, localDeviceId, peerProfileId, requestId }) {
  return { direction, localProfileId, localDeviceId, peerProfileId, requestId };
}

function openStorage(profileId, path = ':memory:') {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) {
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    put(key, bytes, insertOnly) { (insertOnly ? insert : put).run(key, bytes); },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, profileId);
}

test('a return context survives reopening for the exact scope and expires at its signed deadline', async () => {
  const record = example();
  const scope = scopeOf(record);
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-friend-return-'));
  const path = join(directory, 'state.sqlite');
  let storage = openStorage(record.localProfileId, path);
  try {
    assert.equal(await loadFirstContactReturn({ storage, ...scope, nowMs: now }), null);
    assert.equal(await storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, record)), true);
    await storage.close();
    storage = openStorage(record.localProfileId, path);

    const loaded = await loadFirstContactReturn({ storage, ...scope, nowMs: record.expiresAtMs - 1 });
    assert.deepEqual(loaded, record);
    assert.ok(Object.isFrozen(loaded));
    assert.ok(Object.isFrozen(loaded.route));
    for (const otherScope of [
      { direction: 'incoming' }, { localProfileId: id(9) }, { localDeviceId: id(9) },
      { peerProfileId: id(9) }, { requestId: id(9) },
    ]) assert.equal(await loadFirstContactReturn({ storage, ...scope, ...otherScope, nowMs: now }), null);
    assert.equal(await loadFirstContactReturn({ storage, ...scope, nowMs: record.expiresAtMs }), null);
  } finally {
    await storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('exact duplicate writes are idempotent and cannot replace the device or route', async t => {
  const record = example();
  const storage = openStorage(record.localProfileId);
  t.after(() => storage.close());
  const save = context => storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, context));
  assert.deepEqual(await Promise.all([save(record), save(structuredClone(record))]), [true, true]);
  assert.equal(await save({ ...record, localDeviceId: id(9) }), false);
  assert.equal(await save({ ...record, peerDeviceId: id(9) }), false);
  assert.equal(await save({ ...record, requestDigest: id(9) }), false);
  assert.equal(await save({ ...record, expiresAtMs: record.expiresAtMs + 1 }), false);
  assert.equal(await save({ ...record, route: { ...record.route, tlsFingerprint: id(9) } }), false);
  assert.deepEqual(await storage.transaction(tx => readFirstContactReturnFromTransaction(tx, scopeOf(record), now)), record);
});

test('a failing caller transaction rolls back the locator together with adjacent request state', async t => {
  const record = { ...example(), direction: 'incoming' };
  const storage = openStorage(record.localProfileId);
  t.after(() => storage.close());
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, record), true);
    await tx.insertState('test-request', record.requestId, Buffer.of(1));
    throw new Error('test interrupted request commit');
  }), /test interrupted request commit/);
  await storage.transaction(async tx => {
    assert.equal(await readFirstContactReturnFromTransaction(tx, scopeOf(record), now), null);
    assert.equal(await tx.getState('test-request', record.requestId), null);
  });
});

test('a temporary return locator requires exact local authority and cannot replace a public locator', async t => {
  const publicRecord = example();
  const { route, ...common } = publicRecord;
  const temporaryRoom = { serverId: 'a'.repeat(32), authorityId: id(10), relayId: route.relayId, generationId: route.generationId };
  const record = { ...common, temporaryRoom };
  const scope = scopeOf(record);
  const storage = openStorage(record.localProfileId);
  t.after(() => storage.close());
  const save = context => storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, context));
  const load = binding => loadFirstContactReturn({ storage, ...scope, temporaryRoom: binding, nowMs: now });
  assert.equal(await save(record), true);
  assert.equal(await save(record), true);
  assert.equal(await save(publicRecord), false);
  assert.equal(await load(undefined), null);
  assert.equal(await load(true), null);
  assert.equal(await load({ ...temporaryRoom, authorityId: id(11) }), null);
  assert.equal(await load({ ...temporaryRoom, generationId: id(12) }), null);
  assert.deepEqual(await load(temporaryRoom), record);
  assert.deepEqual(await storage.transaction(tx => findFirstContactReturnFromTransaction(tx, scope, now)), record);
  assert.equal(await storage.transaction(tx => findFirstContactReturnFromTransaction(tx, { ...scope, localDeviceId: id(22) }, now)), null);
  await assert.rejects(save({ ...record, temporaryRoom: { ...temporaryRoom, origin: 'https://192.168.1.1' } }),
    /Invalid first-contact return context/);
});

test('strict writes reject extra credentials, unbound roots, malformed Signal keys, and unsafe routes', async t => {
  const record = example();
  const storage = openStorage(record.localProfileId);
  t.after(() => storage.close());
  for (const invalid of [
    { ...record, friendCode: 'synthetic' },
    { ...record, peerProfileId: id(9) },
    { ...record, expiresAtMs: -1 },
    { ...record, peerSignalPublicKey: signalKey(4) },
    { ...record, peerSignalPublicKey: signalKey(5).slice(1) },
    { ...record, route: { ...record.route, origin: 'https://127.0.0.1' } },
    { ...record, route: { ...record.route, origin: 'https://relay.pawtalk.net/' } },
    { ...record, route: { ...record.route, generationId: 'other' } },
  ]) {
    await assert.rejects(storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, invalid)), /Invalid first-contact return context/);
  }
  assert.equal(await loadFirstContactReturn({ storage, ...scopeOf(record), nowMs: now }), null);
  const longOrigin = 'https://' + ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(55), 'net'].join('.') + ':9443';
  assert.equal(await storage.transaction(tx => saveFirstContactReturnFromTransaction(tx,
    { ...record, route: { ...record.route, origin: longOrigin } })), true);
});

test('protected read refuses to use or overwrite corrupt or noncanonical bytes', async t => {
  const record = example();
  const storage = openStorage(record.localProfileId);
  t.after(() => storage.close());
  const key = [record.direction, record.localProfileId, record.peerProfileId, record.requestId].join('.');
  for (const bytes of [Buffer.alloc(1600, 1), Buffer.from('{'), Buffer.from(JSON.stringify({ version: 2, ...record }))]) {
    await storage.transaction(tx => tx.putState(namespace, key, bytes));
    await assert.rejects(loadFirstContactReturn({ storage, ...scopeOf(record), nowMs: now }), /Invalid first-contact return context/);
    await assert.rejects(storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, record)), /Invalid first-contact return context/);
  }
  // Duplicate JSON properties survive ordinary parsing but violate the
  // protected canonical record format.
  await storage.transaction(async tx => {
    const other = [record.direction, record.localProfileId, record.peerProfileId, id(9)].join('.');
    assert.equal(await saveFirstContactReturnFromTransaction(tx, { ...record, requestId: id(9) }), true);
    const canonical = await tx.getState(namespace, other);
    const duplicate = canonical.toString('utf8').replace('{"version":1,', '{"version":1,"version":1,');
    await tx.putState(namespace, other, Buffer.from(duplicate));
  });
  await assert.rejects(loadFirstContactReturn({ storage, ...scopeOf(record), requestId: id(9), nowMs: now }),
    /Invalid first-contact return context/);
});
