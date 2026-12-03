import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import inviteJournal from '../electron/friends-own-invite-store.cjs';
import reception from '../electron/friends-temporary-reception.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { createFriendsOwnInviteStore } = inviteJournal;
const { activateTemporaryFriendsReception, readTemporaryFriendsReception } = reception;
const { DMTransactionalState } = transactional;
const id = number => number.toString(16).padStart(64, '0');
const profileId = id(1);
const deviceId = id(2);
const route = Object.freeze({ relayId: id(3), generationId: id(4), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(5) });
const createdAtMs = 1_800_000_000_000;
const expiresAtMs = createdAtMs + 60_000;
const allowed = () => true;
const empty = { items: [], nextCursor: null };
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const namespace = 'friends-own-invite';
const routeDigest = createHash('sha256').update(JSON.stringify(route)).digest('hex');
const prefix = `${profileId}.${deviceId}.${routeDigest}`;

function openFixtureSqlite(path) {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = db.prepare('SELECT value FROM records WHERE key = ?');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return { begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = select.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value) { put.run(key, value); }, remove(key) { remove.run(key); }, close() { db.close(); } };
}

async function fixture(t, native) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-own-invite-journal-'));
  const path = join(directory, 'journal.db');
  const key = randomBytes(32);
  const open = mode => new DMTransactionalState(native ? native.open(path, key, mode) : openFixtureSqlite(path), profileId);
  let storage = open('initialize');
  t.after(async () => { await storage.close(); key.fill(0); rmSync(directory, { recursive: true, force: true }); });
  const journal = (options = {}) => createFriendsOwnInviteStore({ storage, profileId, deviceId, ...options });
  return { journal, raw: (work, beforeCommit) => storage.transaction(work, beforeCommit),
    async reopen() { await storage.close(); storage = open('open'); } };
}

const reserve = (store, codeId, extra) => store.reserve({ route, codeId, createdAtMs, requireCurrent: allowed, ...extra });
const remove = (store, codeId, extra) => store.remove({ route, codeId, requireCurrent: allowed, ...extra });
const list = (store, extra) => store.list({ route, requireCurrent: allowed, ...extra });

test('explicit temporary reception survives reopen and never retargets an older room', async t => {
  const native = nativePath ? createRequire(import.meta.url)(resolve(nativePath)) : undefined;
  const f = await fixture(t, native);
  let live = true;
  let interrupt = false;
  const storage = { transaction: (work, beforeCommit) => f.raw(work, beforeCommit && (() => {
    if (interrupt) live = false;
    beforeCommit();
  })) };
  const scope = { storage, profileId, localDeviceId: deviceId, requireCurrent: () => live };
  const room = { serverId: 'a'.repeat(32), expected: { endpointId: id(27), authorityId: id(28), relayId: id(29), generationId: id(30) } };
  const read = ({ nowMs = createdAtMs, device = deviceId } = {}) =>
    readTemporaryFriendsReception({ storage, deviceId: device, nowMs, requireCurrent: allowed });
  const activate = (temporaryRoute, validUntilMs = expiresAtMs) =>
    activateTemporaryFriendsReception({ scope, temporaryRoute, validUntilMs, requireCurrent: allowed, clock: () => createdAtMs });
  assert.deepEqual(await read(), []);
  interrupt = true;
  assert.equal(await activate(room), false);
  assert.deepEqual(await read(), []);
  interrupt = false;
  live = true;
  assert.equal(await activate(room), true);
  await f.reopen();
  assert.deepEqual(await read(), [{ ...room, validUntilMs: expiresAtMs }]);
  assert.deepEqual(await read({ device: id(31) }), []);
  assert.equal(await activate(room, expiresAtMs - 1), true);
  assert.deepEqual(await read({ nowMs: expiresAtMs - 1 }), [{ ...room, validUntilMs: expiresAtMs }]);
  const replacement = { ...room, expected: { ...room.expected, authorityId: id(32), generationId: id(33) } };
  assert.equal(await activate(replacement), true);
  assert.deepEqual(await read(), [{ ...replacement, validUntilMs: expiresAtMs }]);
  assert.deepEqual(await read({ nowMs: expiresAtMs }), []);
});

async function assertRecovery(t, native) {
  const f = await fixture(t, native);
  let store = f.journal();
  const uncertain = id(10);
  const confirmed = id(11);
  const secret = 'synthetic-private-bearer-excluded-from-storage';
  assert.equal(await reserve(store, uncertain, { friendCode: secret, card: `private-card-${secret}` }), true);
  assert.equal(await reserve(store, uncertain), false, 'a retry may not authorize a second issue');
  assert.equal(await reserve(store, confirmed), true);
  assert.equal(await store.markIssued({ route, codeId: confirmed, expiresAtMs, requireCurrent: allowed, friendCode: secret }), true);
  assert.equal(await store.markIssued({ route, codeId: confirmed, expiresAtMs, requireCurrent: allowed }), true);
  assert.equal(await store.markIssued({ route, codeId: confirmed, expiresAtMs: expiresAtMs + 1, requireCurrent: allowed }), false);
  assert.equal(await store.markIssued({ route, codeId: uncertain, expiresAtMs: createdAtMs, requireCurrent: allowed }), false);
  assert.equal(await store.markIssued({ route, codeId: id(12), expiresAtMs, requireCurrent: allowed }), false);

  await f.reopen();
  store = f.journal();
  assert.deepEqual(await list(store), { items: [{ codeId: uncertain, createdAtMs, expiresAtMs: null },
    { codeId: confirmed, createdAtMs, expiresAtMs }], nextCursor: null });
  const saved = await f.raw(tx => tx.getState(namespace, `${prefix}.c${confirmed}`));
  assert.equal(saved.toString('utf8'), JSON.stringify({ version: 1, profileId, deviceId, route, codeId: confirmed,
    ordinal: 1, createdAtMs, expiresAtMs }));
  saved.fill(0);
  assert.equal(await remove(store, uncertain), true);
  assert.equal(await remove(store, uncertain), false);
  assert.equal(await f.raw(tx => tx.getState(namespace, `${prefix}.c${uncertain}`)), null);
  assert.deepEqual(await list(store), { items: [{ codeId: confirmed, createdAtMs, expiresAtMs }], nextCursor: null });
}

test('only exact issue IDs and deadlines survive reopen, including uncertain issuance', t => assertRecovery(t));
test('native SQLCipher retains secret-free recovery after reopen', { skip: !nativePath },
  t => assertRecovery(t, createRequire(import.meta.url)(resolve(nativePath))));

test('route quartet, device, and storage owner independently restrict recovery', async t => {
  const f = await fixture(t);
  const store = f.journal();
  const codeId = id(10);
  assert.equal(await reserve(store, codeId), true);
  for (const changed of [{ ...route, relayId: id(21) }, { ...route, generationId: id(22) },
    { ...route, tlsFingerprint: id(23) }, { ...route, origin: 'https://alternate.pawtalk.net' }]) {
    assert.deepEqual(await list(store, { route: changed }), empty);
    assert.equal(await remove(store, codeId, { route: changed }), false);
    assert.equal(await store.markIssued({ route: changed, codeId, expiresAtMs, requireCurrent: allowed }), false);
  }
  const otherDevice = f.journal({ deviceId: id(24) });
  assert.deepEqual(await list(otherDevice), empty);
  assert.equal(await remove(otherDevice, codeId), false);
  assert.equal(await reserve(otherDevice, codeId), true);
  assert.equal(await remove(otherDevice, codeId), true);
  assert.deepEqual(await list(store), { items: [{ codeId, createdAtMs, expiresAtMs: null }], nextCursor: null });
  await assert.rejects(list(f.journal({ profileId: id(25) })), /Wrong DM inbox profile/);
});

test('temporary issue records reopen only under their exact room scope and contain no address or bearer', async t => {
  const native = nativePath && createRequire(import.meta.url)(resolve(nativePath));
  const f = await fixture(t, native);
  let store = f.journal();
  const temporaryRoom = { serverId: 'a'.repeat(32), endpointId: id(20), authorityId: id(21),
    relayId: route.relayId, generationId: route.generationId };
  const scope = { temporaryRoom, requireCurrent: allowed };
  const codeId = id(10);
  const bearer = 'synthetic-temporary-bearer';
  const lan = 'https://192.168.10.2:8443';
  assert.equal(await reserve(store, codeId), true);
  assert.equal(await store.reserve({ ...scope, codeId, createdAtMs, friendCode: bearer, origin: lan }), true);
  assert.equal(await store.reserve({ ...scope, codeId, createdAtMs }), false);
  assert.equal(await store.reserve({ ...scope, route, codeId, createdAtMs }), false);
  await assert.rejects(store.list({ ...scope, temporaryRoom: { ...temporaryRoom, origin: lan } }), /Invalid protected Friends invite journal/);
  assert.equal(await store.markIssued({ ...scope, codeId, expiresAtMs }), true);
  assert.equal(await store.markIssued({ ...scope, codeId, expiresAtMs }), true);
  assert.equal(await store.markIssued({ ...scope, codeId, expiresAtMs: expiresAtMs + 1 }), false);

  await f.reopen();
  store = f.journal();
  assert.deepEqual(await store.list(scope), { items: [{ codeId, createdAtMs, expiresAtMs }], nextCursor: null });
  for (const [field, value] of Object.entries({ serverId: 'b'.repeat(32), endpointId: id(22), authorityId: id(23),
    relayId: id(24), generationId: id(25) })) {
    const changed = { ...scope, temporaryRoom: { ...temporaryRoom, [field]: value } };
    assert.deepEqual(await store.list(changed), empty);
    assert.equal(await store.markIssued({ ...changed, codeId, expiresAtMs }), false);
    assert.equal(await store.remove({ ...changed, codeId }), false);
  }
  const roomDigest = createHash('sha256').update('pawtalk-private-temporary-own-invite-v1\0')
    .update(JSON.stringify(temporaryRoom)).digest('hex');
  const saved = await f.raw(tx => tx.getState('friends-temp-own-invite', `${profileId}.${deviceId}.${roomDigest}.c${codeId}`));
  assert.equal(saved.toString('utf8'), JSON.stringify({ version: 1, profileId, deviceId, temporaryRoom, codeId,
    ordinal: 0, createdAtMs, expiresAtMs }));
  saved.fill(0);
  assert.equal(await store.remove({ ...scope, codeId }), true);
  assert.deepEqual(await store.list(scope), empty);
  assert.deepEqual(await list(store), { items: [{ codeId, createdAtMs, expiresAtMs: null }], nextCursor: null });
});

test('append pages keep positions stable when old codes are removed and new codes arrive', async t => {
  const f = await fixture(t);
  const store = f.journal();
  const codeIds = Array.from({ length: 65 }, (_, index) => id(index + 10));
  assert.deepEqual(await Promise.all(codeIds.map(codeId => reserve(store, codeId))), codeIds.map(() => true));
  const firstPage = await list(store);
  assert.deepEqual(firstPage.items.map(item => item.codeId), codeIds.slice(0, 32));
  assert.equal(firstPage.nextCursor, 1);
  for (const codeId of codeIds.slice(0, 32)) await remove(store, codeId);
  assert.deepEqual(await list(store), { items: [], nextCursor: firstPage.nextCursor });
  assert.equal(await reserve(store, id(90)), true);
  const secondPage = await list(store, { cursor: firstPage.nextCursor });
  assert.deepEqual(secondPage.items.map(item => item.codeId), codeIds.slice(32, 64));
  const lastPage = await list(store, { cursor: secondPage.nextCursor });
  assert.deepEqual(lastPage.items.map(item => item.codeId), [codeIds.at(-1), id(90)]);
  assert.equal(lastPage.nextCursor, null);
  await assert.rejects(list(store, { cursor: Number.MAX_SAFE_INTEGER }), /Invalid protected Friends invite journal/);
});

test('protected commit guard rolls back reservation, confirmation and removal on foreground loss', async t => {
  const f = await fixture(t);
  const store = f.journal();
  const codeId = id(10);
  let current = true;
  const fenced = f.journal({ storage: { transaction: (work, beforeCommit) => f.raw(work, () => {
    current = false;
    beforeCommit();
  }) } });
  const requireCurrent = () => current;
  assert.equal(await reserve(fenced, codeId, { requireCurrent }), false);
  assert.deepEqual(await list(store), empty);
  assert.equal(await reserve(store, codeId), true);
  current = true;
  assert.equal(await fenced.markIssued({ route, codeId, expiresAtMs, requireCurrent }), false);
  current = true;
  assert.equal(await remove(fenced, codeId, { requireCurrent }), false);
  assert.deepEqual(await list(store), { items: [{ codeId, createdAtMs, expiresAtMs: null }], nextCursor: null });
  assert.equal(await list(store, { requireCurrent: () => false }), null);
});

test('corrupt page and record bindings do not expose an unrelated saved issue ID', async t => {
  const f = await fixture(t);
  const store = f.journal();
  const codeId = id(10);
  assert.equal(await reserve(store, codeId), true);
  const raw = await f.raw(tx => tx.getState(namespace, `${prefix}.c${codeId}`));
  const modified = Buffer.from(raw.toString('utf8').replace(`"deviceId":"${deviceId}"`, `"deviceId":"${id(25)}"`));
  await f.raw(tx => tx.putState(namespace, `${prefix}.c${codeId}`, modified));
  await assert.rejects(list(store), /Invalid protected Friends invite journal/);
  await f.raw(async tx => {
    await tx.putState(namespace, `${prefix}.c${codeId}`, raw);
    await tx.putState(namespace, `${prefix}.p0`, Buffer.from(id(99), 'hex'));
  });
  raw.fill(0);
  modified.fill(0);
  await assert.rejects(list(store), /Invalid protected Friends invite journal/);
  await assert.rejects(reserve(store, codeId), /Invalid protected Friends invite journal/);
  await assert.rejects(remove(store, codeId), /Invalid protected Friends invite journal/);
});
