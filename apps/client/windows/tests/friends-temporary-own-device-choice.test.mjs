import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import choice from '../electron/friends-temporary-own-device-choice.cjs';
import identities from '../electron/friends-protected-store-identity.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { readTemporaryOwnDeviceChoice: read, beginTemporaryOwnDeviceChoice: begin, settleTemporaryOwnDeviceChoice: settle,
  closeTemporaryOwnDeviceChoice: close, acquireTemporaryOwnDeviceApproval: acquire,
  readTemporaryOwnDeviceSelection: selection, acknowledgeTemporaryOwnDeviceRevocation: acknowledge } = choice;
const { registerFriendsStoreScope } = identities;
const { DMTransactionalState } = transactional;
const id = value => String(value).repeat(64);
const now = 1_800_000_000_000;
const first = { digest: id('a'), rosterHead: id('b'), permissionRevisions: [1, 4], permissionExpiresAtMs: now + 60_000 };
const second = { ...first, digest: id('c'), permissionRevisions: [2, 5] };
const result = (status, approval) => ({ status, digest: approval.digest, approval });
const options = expectedRevision => ({ expectedRevision, clock: () => now });

function open(path) {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = db.prepare('SELECT value FROM records WHERE key = ?');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin: () => db.exec('BEGIN IMMEDIATE'),
    commit: () => db.exec('COMMIT'),
    rollback: () => db.exec('ROLLBACK'),
    get(key) {
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    put: (key, value) => put.run(key, value),
    remove: key => remove.run(key),
    close: () => db.close(),
  }, id('1'));
}

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-temp-own-choice-'));
  const path = join(directory, 'protected-state-fixture.db');
  let state = open(path);
  const lifetime = new AbortController();
  let live = true;
  let interruptNextCommit = false;
  const storage = {
    transaction(work, beforeCommit) {
      return state.transaction(work, beforeCommit && (() => {
        if (interruptNextCommit) {
          live = false;
          interruptNextCommit = false;
        }
        beforeCommit();
      }));
    },
  };
  t.after(async () => {
    lifetime.abort();
    await state.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const scope = { storage, profileId: id('1'), deviceId: id('2'), peerDeviceId: id('3'),
    temporaryRoom: { serverId: '4'.repeat(32), authorityId: id('5'), relayId: id('6'), generationId: id('7') },
    signal: lifetime.signal, requireCurrent: () => live };
  return { scope, interruptCommit: () => { interruptNextCommit = true; }, restore: () => { live = true; },
    async reopen() { await state.close(); state = open(path); } };
}

test('waiting evidence survives reopen and can reconcile one exact offer', async t => {
  const f = fixture(t);
  const { scope } = f;
  assert.deepEqual(await read(scope), { revision: 0, status: 'closed', digest: null, approval: null });
  const pending = await begin(scope, { expectedRevision: 0, digest: first.digest, approval: first });
  assert.deepEqual(pending, { revision: 1, ...result('waiting', first) });
  await f.reopen();
  assert.deepEqual(await read(scope), pending);
  assert.equal(await acquire(scope, options(1)), null);
  const recovery = await acquire(scope, { ...options(1), allowWaiting: true });
  assert.equal(await recovery.withCurrent(() => recovery.requireCurrent()), true);
  assert.deepEqual(recovery.permissionRevisions, first.permissionRevisions);
  assert.equal(await settle(scope, { expectedRevision: 1,
    result: result('active', { ...first, permissionRevisions: [1, 5] }) }), null);
  const active = await settle(scope, { expectedRevision: 1, result: result('active', first) });
  assert.deepEqual(active, { revision: 2, ...result('active', first) });
  assert.equal(recovery.signal.aborted, true);
  assert.deepEqual(await settle(scope, { expectedRevision: 2, result: result('waiting', first) }), active);
  assert.deepEqual(await read({ ...scope, temporaryRoom: { ...scope.temporaryRoom, generationId: id('8') } }),
    { revision: 0, status: 'closed', digest: null, approval: null });
  assert.equal(await acquire({ ...scope, peerDeviceId: id('9') }, options(2)), null);
});

test('a later offer and local revoke immediately retire older capability leases', async t => {
  const { scope } = fixture(t);
  await begin(scope, { expectedRevision: 0, digest: first.digest, approval: first });
  await settle(scope, { expectedRevision: 1, result: result('active', first) });
  const old = await acquire(scope, options(2));
  const handedOff = Promise.withResolvers();
  const finishHandoff = Promise.withResolvers();
  const running = old.withCurrent(async () => {
    assert.equal((await read(scope)).status, 'active', 'a retained choice does not hold a SQLite transaction');
    handedOff.resolve();
    await finishHandoff.promise;
    return true;
  });
  await handedOff.promise;
  const secondStage = begin(scope, { expectedRevision: 2, digest: second.digest, approval: second });
  assert.equal(old.requireCurrent(), true);
  finishHandoff.resolve();
  assert.equal(await running, true);
  assert.deepEqual(await secondStage, { revision: 3, ...result('waiting', second) });
  assert.equal(old.signal.aborted, true);
  assert.equal(await old.withCurrent(() => assert.fail('superseded lease')), null);
  assert.equal(await settle(scope, { expectedRevision: 3, result: result('active', first) }), null);
  const pending = await acquire(scope, { ...options(3), allowWaiting: true });
  const closed = await close(scope, { expectedRevision: 3, digest: second.digest });
  assert.deepEqual(closed, { revision: 4, status: 'closed', digest: second.digest, approval: null, revocationPending: true });
  assert.equal(pending.signal.aborted, true);
  assert.equal(await begin(scope, { expectedRevision: 4, digest: second.digest, approval: second }), null);
  assert.equal(await settle(scope, { expectedRevision: 4, result: result('active', second) }), null);
  assert.deepEqual(await close(scope, { expectedRevision: 4, digest: second.digest }), closed);
  assert.deepEqual(await acknowledge(scope, { expectedRevision: 4, digest: second.digest }),
    { ...closed, revision: 5, revocationPending: false });
});

test('one opaque offer needs a fresh bilateral category choice and retires the prior lease', async t => {
  const f = fixture(t);
  const { scope } = f;
  const nickname = { ...first, category: 'nickname' };
  const friendship = { ...first, category: 'friendship' };
  await begin(scope, { expectedRevision: 0, digest: first.digest, approval: nickname });
  await settle(scope, { expectedRevision: 1, result: result('active', nickname) });
  const prior = await acquire(scope, options(2));
  assert.equal(prior.category, 'nickname');
  assert.equal(await settle(scope, { expectedRevision: 2, result: result('active', friendship) }), null);
  assert.deepEqual(await begin(scope, { expectedRevision: 2, digest: first.digest, approval: friendship }),
    { revision: 3, ...result('waiting', friendship) });
  assert.equal(prior.signal.aborted, true);
  assert.equal(await acquire(scope, options(3)), null);
  await f.reopen();
  assert.deepEqual((await selection(scope)).choice.approval, friendship);
  const active = await settle(scope, { expectedRevision: 3, result: result('active', friendship) });
  assert.equal(active.approval.category, 'friendship');
  const current = await acquire(scope, options(4));
  assert.equal(current.category, 'friendship');
  assert.equal(await begin(scope, { expectedRevision: 3, digest: first.digest, approval: nickname }), null);
  await close(scope, { expectedRevision: 4, digest: first.digest });
  assert.equal(current.signal.aborted, true);
  assert.equal(await acquire(scope, options(5)), null);
});

test('switching rooms across separate protected-store scopes atomically invalidates the old room', async t => {
  const f = fixture(t);
  const { scope } = f;
  const identity = {};
  const otherStorage = { transaction: scope.storage.transaction };
  registerFriendsStoreScope(scope.storage, identity);
  registerFriendsStoreScope(otherStorage, identity);
  const otherRoom = { ...scope, storage: otherStorage, temporaryRoom: { ...scope.temporaryRoom, generationId: id('8') } };
  await begin(scope, { expectedRevision: 0, digest: first.digest, approval: first });
  await settle(scope, { expectedRevision: 1, result: result('active', first) });
  const old = await acquire(scope, options(2));
  f.interruptCommit();
  await assert.rejects(() => begin(otherRoom, { expectedRevision: 0, digest: second.digest, approval: second }));
  f.restore();
  assert.equal(old.requireCurrent(), true);
  assert.deepEqual((await selection(scope)).temporaryRoom, scope.temporaryRoom);
  await begin(otherRoom, { expectedRevision: 0, digest: second.digest, approval: second });
  assert.equal(old.signal.aborted, true);
  assert.equal(await acquire(scope, options(2)), null);
  assert.equal(await begin(scope, { expectedRevision: 2, digest: first.digest, approval: first }), null);
  await f.reopen();
  assert.deepEqual(await selection(scope), { temporaryRoom: otherRoom.temporaryRoom, choice: { revision: 1, ...result('waiting', second) } });
});

test('interrupted choice commit rolls back and an evidence-free waiting row cannot mint a lease', async t => {
  const f = fixture(t);
  const { scope } = f;
  await begin(scope, { expectedRevision: 0, digest: first.digest });
  assert.equal(await acquire(scope, { ...options(1), allowWaiting: true }), null);
  f.interruptCommit();
  await assert.rejects(() => settle(scope, { expectedRevision: 1, result: result('active', first) }),
    /Invalid protected temporary own-device choice/);
  f.restore();
  await f.reopen();
  assert.deepEqual(await read(scope), { revision: 1, status: 'waiting', digest: first.digest, approval: null });
  const enriched = await settle(scope, { expectedRevision: 1, result: result('waiting', first) });
  assert.equal(enriched.revision, 2);
  let observed = now + 1;
  const retained = await acquire(scope, { expectedRevision: 2, allowWaiting: true, clock: () => observed });
  assert.ok(retained);
  observed = now;
  assert.equal(retained.requireCurrent(), false);
  assert.equal(retained.signal.aborted, true);
  assert.equal(await acquire(scope, { expectedRevision: 2, allowWaiting: true, clock: () => first.permissionExpiresAtMs }), null);
});
