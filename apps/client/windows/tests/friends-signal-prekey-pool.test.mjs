import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import pool from '../electron/friends-signal-prekey-pool.cjs';
import setup from '../electron/friends-signal-local-setup.cjs';
import signal from '../electron/dm-signal-binding.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { prepareFriendsSignalPreKey, markFriendsSignalPreKeyPublished } = pool;
const { ensureFriendsSignalIdentity } = setup;
const { createDMSignalBinding } = signal;
const { DMTransactionalState } = transactional;
const id = digit => digit.repeat(64);
const profileId = id('a');
const deviceId = id('b');
const name = `${profileId}.${deviceId}`;
const route = { origin: 'https://relay.pawtalk.net', relayId: id('c'), generationId: id('d'), tlsFingerprint: id('e') };
const rosterHead = id('1');
const authorityId = id('8');
const nowMs = 1_800_000_000_000;
const expiresAtMs = nowMs + 10_000;
const requireCurrent = () => true;
const poolOptions = { profileId, deviceId, route, authorityId, rosterHead, nowMs, expiresAtMs, requireCurrent };
const prekeyIds = ({ ecPreKeyId, signedPreKeyId, pqPreKeyId }) => [ecPreKeyId, signedPreKeyId, pqPreKeyId];

function openSQLite(path = ':memory:', owner = profileId) {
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

function syntheticSignal() {
  let next = 0;
  const publicBytes = (tag, length, value) => ({ serialize: () => Buffer.concat([Buffer.of(tag), Buffer.alloc(length - 1, value)]) });
  class PrivateKey {
    constructor(value) { this.value = value; }
    static generate() { return new PrivateKey(++next); }
    static deserialize(bytes) { return new PrivateKey(bytes[0]); }
    serialize() { return Buffer.alloc(32, this.value); }
    getPublicKey() { return publicBytes(5, 33, this.value); }
    sign(bytes) { return createHash('sha512').update(this.serialize()).update(bytes).digest(); }
  }
  class KeyRecord {
    constructor(id, key, signature) { this.fields = { id, key: Buffer.from(key).toString('base64url'), signature: Buffer.from(signature ?? []).toString('base64url') }; }
    id() { return this.fields.id; }
    publicKey() { return { serialize: () => Buffer.from(this.fields.key, 'base64url') }; }
    signature() { return Buffer.from(this.fields.signature, 'base64url'); }
    serialize() { return Buffer.from(JSON.stringify(this.fields)); }
    static deserialize(bytes) {
      const { id, key, signature } = JSON.parse(bytes.toString('utf8'));
      return new KeyRecord(id, Buffer.from(key, 'base64url'), Buffer.from(signature, 'base64url'));
    }
  }
  return {
    PrivateKey,
    KEMKeyPair: { generate: () => { const value = ++next; return { getPublicKey: () => publicBytes(8, 1569, value) }; } },
    PreKeyRecord: { new: (id, key) => new KeyRecord(id, key.serialize()), deserialize: KeyRecord.deserialize },
    SignedPreKeyRecord: { new: (id, _time, key, _private, signature) => new KeyRecord(id, key.serialize(), signature), deserialize: KeyRecord.deserialize },
    KyberPreKeyRecord: { new: (id, _time, pair, signature) => new KeyRecord(id, pair.getPublicKey().serialize(), signature), deserialize: KeyRecord.deserialize },
  };
}

test('a pending ordinary pair survives SQLite reopen and a lost acknowledgement', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-prekey-pool-'));
  const path = join(directory, 'pool.sqlite');
  const api = syntheticSignal();
  let storage = openSQLite(path);
  const prepare = extra => prepareFriendsSignalPreKey({ ...poolOptions, storage, api, ...extra });
  const published = (fields, extra) => markFriendsSignalPreKeyPublished({ storage, route, fields, authorityId, requireCurrent, ...extra });
  try {
    assert.equal(await prepare(), null);
    assert.equal((await ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate: true })).status, 'ready');
    const first = await prepare();
    assert.equal(first.published, false);
    assert.equal(first.fields.classification, 'ordinary');
    await storage.close();
    storage = openSQLite(path);
    assert.deepEqual(await prepare({ nowMs: nowMs + 1, expiresAtMs: expiresAtMs + 1 }), first);
    assert.equal(await prepare({ expiresAtMs: expiresAtMs - 1 }), null, 'a caller cannot republish past its controlling lease');
    assert.equal(await published(first.fields, { route: { ...route, tlsFingerprint: id('4') } }), false);
    assert.equal(await published({ ...first.fields, rosterHead: id('3') }), false);
    assert.equal(await published(first.fields), true);
    assert.equal(await published(first.fields), true);
    assert.deepEqual(await prepare(), { ...first, published: true });

    const others = await Promise.all([prepare({ slot: 1 }), prepare({ route: { ...route, generationId: id('2') } }),
      prepare({ route: { ...route, tlsFingerprint: id('6') } })]);
    const ids = [first, ...others].flatMap(item => prekeyIds(item.fields));
    assert.equal(new Set(ids).size, ids.length);
    assert.equal(new Set([first, ...others].map(item => item.fields.ecPreKeyPublic)).size, 4);
    assert.equal(new Set([first, ...others].map(item => item.fields.pqPreKeyPublic)).size, 4);

    const replacement = await prepare({ nowMs: expiresAtMs, expiresAtMs: expiresAtMs + 1000, rosterHead: id('3') });
    assert(replacement.fields.ecPreKeyId > Math.max(...ids));
    assert.equal(replacement.published, false);
    assert.equal(await published(first.fields), false, 'a late acknowledgement must not mark the replacement');
    assert(await storage.transaction(tx => tx.getState('prekey-ec', `${name}:${first.fields.ecPreKeyId}`)), 'old EC key remains for pending ciphertext');
    assert(await storage.transaction(tx => tx.getState('prekey-pq', `${name}:${first.fields.pqPreKeyId}`)), 'old PQ key remains for pending ciphertext');
  } finally {
    await storage.close();
    rmSync(directory, { recursive: true });
  }
});

test('durable preparation rolls back both public and private records on revocation before commit', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const api = syntheticSignal();
  await ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate: true });
  await storage.transaction(tx => tx.putState('prekey-ec-id', `${name}:1`, Buffer.of(1)));
  let active = true;
  const fault = { transaction: (work, beforeCommit) => storage.transaction(work, () => { active = false; beforeCommit(); }) };
  const prepare = extra => prepareFriendsSignalPreKey({ ...poolOptions, storage, api, ...extra });
  assert.equal(await prepare({ storage: fault, requireCurrent: () => active }), null);
  assert.equal(await storage.transaction(tx => tx.getState('prekey-ec-id', `${name}:2`)), null);
  assert.equal(await storage.transaction(tx => tx.getState('friends-signal-prekey-counter', name)), null);
  const first = await prepare();
  assert.deepEqual(prekeyIds(first.fields), [2, 3, 4]);
  active = true;
  assert.equal(await markFriendsSignalPreKeyPublished({ storage: fault, fields: first.fields, route, authorityId, requireCurrent: () => active }), false);
  assert.equal((await prepare()).published, false);
  await storage.transaction(tx => tx.removeState('prekey-pq', `${name}:${first.fields.pqPreKeyId}`));
  await assert.rejects(prepare(), /Invalid protected Friends Signal prekey pool/);
});

test('renewed roster or exact replacement authority creates new pairs and discards stale acknowledgements', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const api = syntheticSignal();
  await ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate: true });
  const prepare = extra => prepareFriendsSignalPreKey({ ...poolOptions, storage, api, ...extra });
  const published = (fields, extra) => markFriendsSignalPreKeyPublished({ storage, route, fields, authorityId, requireCurrent, ...extra });
  const first = await prepare();
  assert.equal(await published(first.fields), true);
  const newHead = id('7');
  const second = await prepare({ rosterHead: newHead });
  assert.notDeepEqual(prekeyIds(second.fields), prekeyIds(first.fields));
  assert.equal(second.fields.rosterHead, newHead);
  assert.equal(second.published, false);
  assert.equal(await published(first.fields), false);
  const freshAuthority = id('9');
  const third = await prepare({ rosterHead: newHead, authorityId: freshAuthority });
  assert.notDeepEqual(prekeyIds(third.fields), prekeyIds(second.fields));
  assert.equal(await published(second.fields, { authorityId: freshAuthority }), false);
  assert.equal(await published(third.fields), false);
  assert.equal(await published(third.fields, { authorityId: freshAuthority }), true);
  assert.deepEqual(await prepare({ rosterHead: newHead, authorityId: freshAuthority }), { ...third, published: true });
  for (const { fields } of [first, second]) {
    assert(await storage.transaction(tx => tx.getState('prekey-ec', `${name}:${fields.ecPreKeyId}`)));
    assert(await storage.transaction(tx => tx.getState('prekey-pq', `${name}:${fields.pqPreKeyId}`)));
  }
});

test('a temporary pool keeps the same prepared fields only within its protected room authority', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const api = syntheticSignal();
  await ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate: true });
  const temporaryRoom = { endpointId: id('2'), relayId: route.relayId, generationId: route.generationId };
  const prepare = overrides => prepareFriendsSignalPreKey({ ...poolOptions, storage, api, route: undefined, temporaryRoom, ...overrides });
  const mark = (fields, overrides) => markFriendsSignalPreKeyPublished({ storage, fields, authorityId, requireCurrent, temporaryRoom, ...overrides });
  const permanent = await prepareFriendsSignalPreKey({ ...poolOptions, storage, api });
  const pending = await prepare();
  assert.deepEqual(await prepare(), pending);
  assert.equal(pending.fields.relayId, route.relayId);
  assert.equal(pending.fields.generationId, route.generationId);
  assert.equal(new Set([permanent, pending].flatMap(item => prekeyIds(item.fields))).size, 6);
  assert.equal(await mark(permanent.fields), false);
  assert.equal(await mark(pending.fields, { temporaryRoom: undefined, route }), false);
  assert.equal(await mark(pending.fields, { temporaryRoom: { ...temporaryRoom, endpointId: id('3') } }), false);
  assert.equal(await mark(pending.fields, { temporaryRoom: { ...temporaryRoom, generationId: id('3') } }), false);
  await assert.rejects(prepare({ route }), /Invalid Friends Signal prekey pool scope/);
  await assert.rejects(prepare({ temporaryRoom: { ...temporaryRoom, origin: 'https://192.168.10.2:8443' } }),
    /Invalid Friends Signal prekey pool scope/);

  const storageKey = binding => `${name}.${createHash('sha256').update(JSON.stringify(binding)).digest('hex')}.0`;
  await storage.transaction(async tx => {
    const publicRoute = { relayId: route.relayId, generationId: route.generationId, origin: route.origin, tlsFingerprint: route.tlsFingerprint };
    const publicRecord = await tx.getState('friends-signal-prekey-pool', storageKey(publicRoute));
    assert(publicRecord?.equals(Buffer.from(JSON.stringify({ version: 1, route: publicRoute, authorityId,
      fields: permanent.fields, published: false }))));
    const temporaryRecord = await tx.getState('friends-temp-signal-prekey-pool', storageKey(temporaryRoom));
    assert.deepEqual(JSON.parse(temporaryRecord), { version: 1, temporaryRoom, authorityId, fields: pending.fields, published: false });
  });

  let live = true;
  const fault = { transaction: (work, beforeCommit) => storage.transaction(work, () => { live = false; beforeCommit(); }) };
  assert.equal(await mark(pending.fields, { storage: fault, requireCurrent: () => live }), false);
  assert.deepEqual(await prepare(), pending);
  assert.equal(await mark(pending.fields), true);
  assert.deepEqual(await prepare(), { ...pending, published: true });
  const replacementAuthority = id('9');
  const replacement = await prepare({ authorityId: replacementAuthority });
  assert.notDeepEqual(prekeyIds(replacement.fields), prekeyIds(pending.fields));
  assert.equal(await mark(pending.fields, { authorityId: replacementAuthority }), false);
  assert.equal(await mark(replacement.fields), false);
  assert.equal(await mark(replacement.fields, { authorityId: replacementAuthority }), true);
});

test('a long run of legacy prekey IDs cannot stall allocation or be repurposed', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const api = syntheticSignal();
  await ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate: true });
  await storage.transaction(async tx => {
    for (let legacyId = 1; legacyId <= 128; legacyId++) await tx.putState('prekey-pq-id', `${name}:${legacyId}`, Buffer.of(1));
  });
  const prepared = await prepareFriendsSignalPreKey({ ...poolOptions, storage, api });
  assert(prekeyIds(prepared.fields).every(value => value > 128));
});

const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('qualified libsignal consumes a published pair and the native store never repurposes its IDs', { skip: !signalPath }, async t => {
  const require = createRequire(import.meta.url);
  const api = require(resolve(signalPath));
  const native = nativePath && require(resolve(nativePath));
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-prekey-native-'));
  const key = Buffer.alloc(32, 81);
  const receiver = { profileId, deviceId };
  const sender = { profileId: id('5'), deviceId: id('6') };
  const database = join(directory, 'recipient.db');
  const openReceiver = mode => native
    ? new DMTransactionalState(native.open(database, key, mode), receiver.profileId) : openSQLite(database, receiver.profileId);
  let receiving = openReceiver('initialize');
  const sending = openSQLite(':memory:', sender.profileId);
  t.after(async () => {
    await receiving.close();
    await sending.close();
    key.fill(0);
    rmSync(directory, { recursive: true });
  });
  Object.assign(receiver, await ensureFriendsSignalIdentity({ api, storage: receiving, ...receiver, requireCurrent, allowCreate: true }));
  Object.assign(sender, await ensureFriendsSignalIdentity({ api, storage: sending, ...sender, requireCurrent, allowCreate: true }));
  const prepare = () => prepareFriendsSignalPreKey({ ...poolOptions, api, storage: receiving });
  const { fields } = await prepare();
  assert.equal(await markFriendsSignalPreKeyPublished({ storage: receiving, route, fields, authorityId, requireCurrent }), true);
  const decode = value => Buffer.from(value, 'base64url');
  const publicKey = value => api.PublicKey.deserialize(decode(value));
  const bind = (local, peer) => createDMSignalBinding({ api, local,
    peer: { profileId: peer.profileId, deviceId: peer.deviceId, publicKey: publicKey(peer.signalPublicKey) } });
  const bundle = api.PreKeyBundle.new(fields.registrationId, 1, fields.ecPreKeyId, publicKey(fields.ecPreKeyPublic),
    fields.signedPreKeyId, publicKey(fields.signedPreKeyPublic), decode(fields.signedPreKeySignature), publicKey(fields.signalPublicKey),
    fields.pqPreKeyId, api.KEMPublicKey.deserialize(decode(fields.pqPreKeyPublic)), decode(fields.pqPreKeySignature));
  const address = { senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
    recipientProfileId: receiver.profileId, recipientDeviceId: receiver.deviceId, envelopeId: id('7') };
  const text = Buffer.from('ordinary prekey fixture');
  const ciphertext = await sending.transaction(async tx => {
    const senderBinding = bind(sender, receiver)(tx);
    await senderBinding.prepareSession(bundle);
    return senderBinding.encryptMessage(address, text);
  });
  assert.deepEqual(await receiving.transaction(tx => bind(receiver, sender)(tx).decryptMessage(address, ciphertext)), text);
  await receiving.close();
  receiving = openReceiver('open');
  const secondSender = { profileId: id('9'), deviceId: id('a') };
  const secondSending = openSQLite(':memory:', secondSender.profileId);
  t.after(() => secondSending.close());
  Object.assign(secondSender, await ensureFriendsSignalIdentity({ api, storage: secondSending,
    ...secondSender, requireCurrent, allowCreate: true }));
  const secondAddress = { ...address, senderProfileId: secondSender.profileId,
    senderDeviceId: secondSender.deviceId, envelopeId: id('8') };
  const reissued = await secondSending.transaction(async tx => {
    const senderBinding = bind(secondSender, receiver)(tx);
    await senderBinding.prepareSession(bundle);
    return senderBinding.encryptMessage(secondAddress, text);
  });
  await assert.rejects(receiving.transaction(tx => bind(receiver, secondSender)(tx)
    .decryptMessage(secondAddress, reissued)), /prekey|decryption/i,
  'a different initiator cannot consume the same pair after reopening the protected store');
  assert.equal(await receiving.transaction(tx => bind(receiver, secondSender)(tx).hasCurrentSession()), false);
  const replacement = await prepare();
  assert.equal(replacement.published, false);
  assert(replacement.fields.ecPreKeyId > fields.pqPreKeyId);
  assert.equal(await receiving.transaction(tx => tx.getState('prekey-ec', `${name}:${fields.ecPreKeyId}`)), null);
  assert.deepEqual(await receiving.transaction(tx => tx.getState('prekey-ec-id', `${name}:${fields.ecPreKeyId}`)), Buffer.of(1));
  assert.deepEqual(await receiving.transaction(tx => tx.getState('prekey-pq-id', `${name}:${fields.pqPreKeyId}`)), Buffer.of(1));
  assert.equal(await markFriendsSignalPreKeyPublished({ storage: receiving, route, fields, authorityId, requireCurrent }), false);
});
