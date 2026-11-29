import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import setup from '../electron/friends-signal-local-setup.cjs';
import binding from '../electron/dm-signal-binding.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { ensureFriendsSignalIdentity, inspectFriendsSignalIdentity, readFriendsSignalIdentity } = setup;
const { provisionDMSignalIdentity } = binding;
const { DMTransactionalState } = transactional;
const scope = { profileId: '1'.repeat(64), deviceId: '2'.repeat(64) };
const name = `${scope.profileId}.${scope.deviceId}`;
const receiptNamespace = 'friends-signal-local-init';
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const invalid = { code: 'FRIENDS_SIGNAL_IDENTITY_INVALID' };
const unavailable = { status: 'unavailable' };

function signalFixture() {
  let generated = 0;
  const borrowed = [];
  class PrivateKey {
    static generate() { generated++; return new PrivateKey(randomBytes(32)); }
    static deserialize(bytes) {
      borrowed.push(bytes);
      if (!bytes.some(Boolean)) throw new Error('fixture corrupt private key');
      return new PrivateKey(bytes);
    }
    constructor(secret) { this.secret = Buffer.from(secret); }
    serialize() {
      const bytes = Buffer.from(this.secret);
      borrowed.push(bytes);
      return bytes;
    }
    getPublicKey() {
      return { serialize: () => Buffer.concat([Buffer.of(5), createHash('sha256').update(this.secret).digest()]) };
    }
  }
  return { api: { PrivateKey }, generated: () => generated, borrowed };
}

function sqliteConnection(path) {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return { begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = select.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, only) { (only ? insert : put).run(key, value); }, remove(key) { remove.run(key); }, close() { db.close(); } };
}

function fixture(t, native) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-signal-setup-'));
  const path = join(directory, 'signal.db');
  const storageKey = randomBytes(32);
  const open = mode => new DMTransactionalState(native ? native.open(path, storageKey, mode) : sqliteConnection(path), scope.profileId);
  let storage = open('initialize');
  t.after(async () => { await storage.close(); storageKey.fill(0); rmSync(directory, { recursive: true, force: true }); });
  return { get storage() { return storage; },
    read: namespace => storage.transaction(tx => tx.getState(namespace, name)),
    async reopen() { await storage.close(); storage = open('open'); } };
}

const ensure = (f, api, options) => ensureFriendsSignalIdentity({ storage: f.storage, api, ...scope, requireCurrent: () => true, ...options });
const inspect = (f, api) => f.storage.transaction(tx => inspectFriendsSignalIdentity(api, tx, scope));

async function verifyDurableSetup(t, api, native) {
  const f = fixture(t, native);
  assert.equal(await inspect(f, api), 'missing');
  assert.equal(await f.storage.transaction(tx => readFriendsSignalIdentity(api, tx, scope)), null);
  assert.deepEqual(await ensure(f, api), unavailable);
  assert.equal(await f.read(receiptNamespace), null);
  const [first, second] = await Promise.all([ensure(f, api, { allowCreate: true }), ensure(f, api, { allowCreate: true })]);
  assert.deepEqual(first, second);
  assert.equal(first.status, 'ready');
  assert.deepEqual(Object.keys(first), ['status', 'registrationId', 'signalPublicKey']);
  assert.ok(first.registrationId >= 1 && first.registrationId <= 0x3fff);
  assert.equal(Buffer.from(first.signalPublicKey, 'base64url').length, 33);
  const receipt = await f.read(receiptNamespace);
  assert.deepEqual(JSON.parse(receipt.toString('utf8')), { version: 1, ...scope,
    registrationId: first.registrationId, signalPublicKey: first.signalPublicKey });
  receipt.fill(0);

  await f.reopen();
  assert.equal(await inspect(f, api), 'ready');
  assert.deepEqual(await ensure(f, api), first);
  await f.storage.transaction(async tx => {
    const trusted = await readFriendsSignalIdentity(api, tx, scope);
    assert.ok(trusted.privateKey instanceof api.PrivateKey);
    assert.equal(trusted.registrationId, first.registrationId);
    assert.equal(trusted.signalPublicKey, first.signalPublicKey);
    assert.equal(await readFriendsSignalIdentity(api, tx, { ...scope, deviceId: '3'.repeat(64) }), null);
  });
  return f;
}

test('only explicit setup creates one identity, which survives transactional reopen without exposing its key', async t => {
  const signal = signalFixture();
  await verifyDurableSetup(t, signal.api);
  assert.equal(signal.generated(), 1);
  assert.ok(signal.borrowed.length > 0);
  assert.ok(signal.borrowed.every(bytes => bytes.every(byte => byte === 0)));
});

test('qualified native libsignal and SQLCipher reopen the exact trusted identity', { skip: !nativePath || !signalPath }, async t => {
  const load = createRequire(import.meta.url);
  await verifyDurableSetup(t, load(resolve(signalPath)), load(resolve(nativePath)));
});

test('existing legacy identity gets a receipt without generating or rewriting its key or registration', async t => {
  const signal = signalFixture();
  const f = fixture(t);
  const original = new signal.api.PrivateKey(Buffer.alloc(32, 23));
  await f.storage.transaction(tx => provisionDMSignalIdentity(tx, { ...scope, registrationId: 0 }, original));
  assert.equal(await inspect(f, signal.api), 'legacy');
  assert.equal(await f.read(receiptNamespace), null);
  const result = await ensure(f, signal.api);
  assert.deepEqual(result, { status: 'ready', registrationId: 0, signalPublicKey: original.getPublicKey().serialize().toString('base64url') });
  const keyBytes = await f.read('identity-local');
  assert.deepEqual(keyBytes, Buffer.alloc(32, 23));
  keyBytes.fill(0);
  assert.equal(signal.generated(), 0);
  assert.ok(await f.read(receiptNamespace));
  assert.equal(await inspect(f, signal.api), 'ready');
});

test('legacy adoption cannot create a replacement when both legacy rows vanish after inspection', async t => {
  const signal = signalFixture();
  const f = fixture(t);
  await f.storage.transaction(tx => provisionDMSignalIdentity(tx, { ...scope, registrationId: 0 },
    new signal.api.PrivateKey(Buffer.alloc(32, 23))));
  assert.equal(await inspect(f, signal.api), 'legacy');
  await f.storage.transaction(async tx => {
    await tx.removeState('identity-local', name);
    await tx.removeState('identity-registration', name);
  });
  assert.deepEqual(await ensure(f, signal.api, { allowCreate: false }), unavailable);
  assert.equal(await inspect(f, signal.api), 'missing');
  assert.equal(await f.read(receiptNamespace), null);
  assert.equal(signal.generated(), 0);
});

test('missing, replaced or corrupt identity rows cannot be regenerated over a known receipt', async t => {
  for (const [label, corrupt] of [
    ['lost registration', tx => tx.removeState('identity-registration', name)],
    ['lost key and registration', async tx => {
      await tx.removeState('identity-local', name);
      await tx.removeState('identity-registration', name);
    }],
    ['a different valid private key', tx => tx.putState('identity-local', name, Buffer.alloc(32, 14))],
    ['a different valid registration', tx => tx.putState('identity-registration', name, Buffer.of(0, 0, 0, 0))],
    ['corrupt receipt', tx => tx.putState(receiptNamespace, name, Buffer.from('bad receipt'))],
  ]) await t.test(label, async sub => {
    const signal = signalFixture();
    const f = fixture(sub);
    await ensure(f, signal.api, { allowCreate: true });
    await f.storage.transaction(corrupt);
    await assert.rejects(ensure(f, signal.api, { allowCreate: true }), invalid);
    await assert.rejects(inspect(f, signal.api), invalid);
    await assert.rejects(f.storage.transaction(tx => readFriendsSignalIdentity(signal.api, tx, scope)), invalid);
    assert.equal(signal.generated(), 1);
  });
});

test('partial or invalid legacy identity remains unchanged and cannot get an initialization receipt', async t => {
  const f = fixture(t);
  const signal = signalFixture();
  await f.storage.transaction(tx => tx.putState('identity-local', name, Buffer.alloc(32, 12)));
  await assert.rejects(inspect(f, signal.api), invalid);
  await assert.rejects(ensure(f, signal.api, { allowCreate: true }), invalid);
  await f.storage.transaction(tx => tx.putState('identity-registration', name, Buffer.of(0, 0, 0x40, 0)));
  await assert.rejects(ensure(f, signal.api, { allowCreate: true }), invalid);
  await f.storage.transaction(async tx => {
    await tx.putState('identity-local', name, Buffer.alloc(32));
    await tx.putState('identity-registration', name, Buffer.of(0, 0, 0, 1));
  });
  await assert.rejects(ensure(f, signal.api, { allowCreate: true }), invalid);
  assert.equal(await f.read(receiptNamespace), null);
  assert.equal(signal.generated(), 0);
});

test('beforeCommit retirement rolls back the complete initialization so a fresh authorized attempt can start', async t => {
  const signal = signalFixture();
  const f = fixture(t);
  let current = true;
  const revoking = { transaction: (work, beforeCommit) => f.storage.transaction(work, () => {
    current = false;
    beforeCommit();
  }) };
  assert.deepEqual(await ensure(f, signal.api, { storage: revoking, requireCurrent: () => current, allowCreate: true }), unavailable);
  for (const namespace of ['identity-local', 'identity-registration', receiptNamespace]) assert.equal(await f.read(namespace), null);
  assert.equal((await ensure(f, signal.api, { allowCreate: true })).status, 'ready');
  assert.equal(signal.generated(), 2);
});
