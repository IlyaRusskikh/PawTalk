import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setImmediate as nextTurn } from 'node:timers/promises';
import test from 'node:test';
import admissions from '../electron/friends-relay-admissions.cjs';
import routing from '../electron/friends-relay-selections.cjs';
import relayPolicy from '../electron/friends-relay-policy.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { FriendsRelayAdmissions } = admissions;
const { DMTransactionalState } = transactional;
const id = value => value.repeat(64);
const profileId = id('a');
const deviceId = id('b');
const relayId = id('c');
const origin = 'https://relay.pawtalk.net';
const at = 1_800_000_000_000;
const scope = { origin, relayId, generationId: id('1'), fingerprint: id('2'),
  grantId: 'member-enrollment-' + id('f'), profileId, deviceId };
const result = { ...scope, expiresAtMs: at + 1000 };
const requireCurrent = () => true;
const publicRoute = ({ origin, relayId, generationId, fingerprint }) => ({ origin, relayId, generationId, tlsFingerprint: fingerprint });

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
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); },
    close() { db.close(); },
  }, profileId);
}

test('admission persists the exact authenticated result across SQLite reopen', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-relay-admission-'));
  const path = join(directory, 'protected-fixture.sqlite');
  const storage = openStorage(path);
  let reopened;
  let clock = at;
  try {
    const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => clock });
    assert.deepEqual(await store.read(scope), { revision: 0, retired: false, result: null });
    assert.equal(await store.acquire({ scope, requireCurrent }), null);
    for (const invalid of [{ ...result, bearer: 'extra' }, { ...result, origin: origin + '/' },
      { ...result, fingerprint: 'short' }, { ...result, grantId: 'https://relay.pawtalk.net/' },
      { ...result, profileId: id('d') }, { ...result, expiresAtMs: Number.MAX_SAFE_INTEGER + 1 }]) {
      assert.throws(() => store.save({ result: invalid, expectedRevision: 0, requireCurrent }), /Invalid Friends Relay admission change/);
    }
    assert.deepEqual(await store.save({ result, expectedRevision: 0, requireCurrent }),
      { status: 'saved', admission: { revision: 1, retired: false, result } });
    await storage.close();
    reopened = openStorage(path);
    const restored = new FriendsRelayAdmissions({ storage: reopened, profileId, clock: () => clock });
    assert.deepEqual(await restored.listCurrentRoutes({ deviceId, requireCurrent }), { routes: [publicRoute(result)], nextCursor: null });
    const lease = await restored.acquire({ scope, requireCurrent });
    assert.deepEqual(lease.admission, { revision: 1, retired: false, result });
    assert.equal(await lease.withCurrentGrant(scope, current => current()), true);
    for (const mismatched of [{ ...scope, origin: 'https://changed.pawtalk.net' }, { ...scope, relayId: id('3') },
      { ...scope, generationId: id('3') }, { ...scope, fingerprint: id('3') }, { ...scope, grantId: 'another-grant' },
      { ...scope, profileId: id('3') }, { ...scope, deviceId: id('3') }]) {
      assert.equal(await restored.acquire({ scope: mismatched, requireCurrent }), null);
      assert.equal(await lease.withCurrentGrant(mismatched, () => assert.fail('mismatched snapshot entered the grant fence')), null);
    }
    clock = result.expiresAtMs;
    assert.deepEqual(await restored.listCurrentRoutes({ deviceId, requireCurrent }), { routes: [], nextCursor: null });
    assert.equal(await restored.acquire({ scope, requireCurrent }), null);
    assert.equal(await lease.withCurrentGrant(scope, () => assert.fail('expired grant entered the fence')), null);
  } finally {
    await storage.close();
    await reopened?.close();
    rmSync(directory, { recursive: true });
  }
});

test('locally denying a Relay tears down outstanding authority and never substitutes another admitted route', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-relay-denylist-'));
  const path = join(directory, 'protected-fixture.sqlite');
  let storage = openStorage(path);
  try {
    const make = () => ({ admissions: new FriendsRelayAdmissions({ storage, profileId, clock: () => at }),
      selections: new routing.FriendsRelaySelections({ storage, localProfileId: profileId, clock: () => at }) });
    const otherResult = { ...result, relayId: id('d'), origin: 'https://other.pawtalk.net', grantId: 'member-enrollment-' + id('9') };
    const selection = { localDeviceId: deviceId, peerProfileId: id('8'), route: publicRoute(result), requireCurrent };
    const set = denied => relayPolicy.changeFriendsRelayDenylist({ storage, profileId, relayId, denied, requireCurrent });
    let active = make();
    assert.equal((await active.admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
    assert.equal((await active.admissions.save({ result: otherResult, expectedRevision: 0, requireCurrent })).status, 'saved');
    const selected = (await active.selections.select({ ...selection, expectedRevision: 0 })).selection;
    const open = await active.admissions.acquire({ scope, requireCurrent });
    const chosen = await active.selections.acquire(selection);
    assert.ok(open && chosen);
    const entered = Promise.withResolvers();
    const resume = Promise.withResolvers();
    const inflight = open.withCurrentGrant(scope, async live => {
      entered.resolve();
      await resume.promise;
      return live();
    });
    await entered.promise;
    assert.equal(await set(true), 'updated');
    assert.equal(open.policySignal.aborted, true);
    assert.equal(chosen.policySignal.aborted, true);
    resume.resolve();
    assert.equal(await inflight, false);
    await storage.close();
    storage = openStorage(path);
    active = make();
    assert.deepEqual(await active.admissions.listCurrentRoutes({ deviceId, requireCurrent }), { routes: [publicRoute(otherResult)], nextCursor: null });
    assert.deepEqual(await active.selections.read(selection), selected);
    assert.equal(await active.selections.acquire(selection), null);
    assert.equal(await active.selections.acquire({ ...selection, route: publicRoute(otherResult) }), null);
    assert.equal(await active.admissions.acquire({ scope, requireCurrent }), null);
    assert.equal((await active.admissions.save({ result: { ...result, generationId: id('0'), grantId: 'member-enrollment-' + id('7') },
      expectedRevision: 1, requireCurrent })).status, 'unavailable');
    assert.equal(await set(false), 'updated');
    assert.equal(await open.withCurrentGrant(scope, () => assert.fail('denied old grant lease revived')), null);
    assert.equal(await chosen.withCurrent(() => assert.fail('denied old selection lease revived')), null);
    assert.deepEqual((await active.selections.acquire(selection)).selection, selected);
    assert.equal((await active.admissions.acquire({ scope, requireCurrent })).admission.revision, 1);
  } finally {
    await storage.close();
    rmSync(directory, { recursive: true });
  }
});

test('explicit exact re-enrollment discovers a legacy admission without changing its revision', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => at });
  const legacy = { revision: 9, retired: false, result };
  await storage.transaction(tx => tx.putState('friends-relay-admission', `${profileId}.${deviceId}.${relayId}`,
    Buffer.from(JSON.stringify({ version: 1, ...legacy }))));
  const list = () => store.listCurrentRoutes({ deviceId, requireCurrent });
  assert.deepEqual(await store.read(scope), legacy);
  assert.equal((await store.acquire({ scope, requireCurrent }))?.admission.revision, legacy.revision);
  assert.deepEqual(await list(), { routes: [], nextCursor: null });
  assert.equal((await store.save({ result, expectedRevision: 8, requireCurrent })).status, 'conflict');
  assert.deepEqual(await list(), { routes: [], nextCursor: null });
  for (let attempt = 0; attempt < 2; attempt++) {
    assert.deepEqual(await store.save({ result, expectedRevision: 9, requireCurrent }), { status: 'unchanged', admission: legacy });
  }
  assert.deepEqual(await list(), { routes: [publicRoute(result)], nextCursor: null });
  assert.deepEqual(await store.read(scope), legacy);
});

test('bounded discovery preserves cursors across append and retirement and isolates devices', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => at });
  const records = Array.from({ length: 34 }, (_, index) => ({ ...result,
    relayId: index.toString(16).padStart(64, '0'), origin: `https://relay${index}.pawtalk.net` }));
  const otherDevice = id('4');
  const otherRecord = { ...records[0], deviceId: otherDevice, generationId: id('3') };
  for (const record of [...records.slice(0, 33), otherRecord]) {
    assert.equal((await store.save({ result: record, expectedRevision: 0, requireCurrent })).status, 'saved');
  }
  const list = cursor => store.listCurrentRoutes({ deviceId, cursor, requireCurrent });
  const first = await list();
  assert.deepEqual(first, { routes: records.slice(0, 32).map(publicRoute), nextCursor: 1 });
  assert.deepEqual(await store.listCurrentRoutes({ deviceId: otherDevice, requireCurrent }),
    { routes: [publicRoute(otherRecord)], nextCursor: null });
  for (const record of records.slice(0, 32)) {
    assert.equal((await store.retire({ result: record, expectedRevision: 1, requireCurrent })).status, 'retired');
  }
  assert.equal((await store.save({ result: records[33], expectedRevision: 0, requireCurrent })).status, 'saved');
  const replacement = { ...records[32], grantId: 'replacement-admission', generationId: id('6'), fingerprint: id('7') };
  assert.equal((await store.save({ result: replacement, expectedRevision: 1, requireCurrent })).status, 'saved');
  assert.deepEqual(await list(), { routes: [], nextCursor: first.nextCursor });
  assert.deepEqual(await list(first.nextCursor), { routes: [publicRoute(replacement), publicRoute(records[33])], nextCursor: null });

  const attacker = await storage.transaction(tx => tx.getState('friends-relay-admission-index', `${profileId}.${deviceId}.p1`));
  attacker.fill(0, 32, 64);
  await storage.transaction(tx => tx.putState('friends-relay-admission-index', `${profileId}.${deviceId}.p1`, attacker));
  await assert.rejects(list(first.nextCursor), /Invalid protected Friends Relay admission index/);
  await assert.rejects(store.save({ result: records[33], expectedRevision: 1, requireCurrent }),
    /Invalid protected Friends Relay admission index/);
});

test('discovery never releases partial results after authority loss or clock rollback', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  let now = at;
  const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => now });
  assert.equal((await store.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  let checks = 0;
  assert.equal(await store.listCurrentRoutes({ deviceId, requireCurrent: () => ++checks < 4 }), null);
  const controller = new AbortController();
  checks = 0;
  assert.equal(await store.listCurrentRoutes({ deviceId, signal: controller.signal, requireCurrent() {
    if (++checks === 3) controller.abort();
    return true;
  } }), null);
  checks = 0;
  assert.equal(await store.listCurrentRoutes({ deviceId, requireCurrent() {
    if (++checks === 3) now--;
    return true;
  } }), null);
});

test('loss at index commit rolls back both discovery and the new protected admission', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  let live = true;
  const fenced = { transaction: (work, beforeCommit) => storage.transaction(work, beforeCommit && (() => {
    live = false;
    beforeCommit();
  })) };
  const store = new FriendsRelayAdmissions({ storage: fenced, profileId, clock: () => at });
  assert.deepEqual(await store.save({ result, expectedRevision: 0, requireCurrent: () => live }), { status: 'unavailable' });
  assert.deepEqual(await store.read(scope), { revision: 0, retired: false, result: null });
  assert.deepEqual(await store.listCurrentRoutes({ deviceId, requireCurrent }), { routes: [], nextCursor: null });
});

test('admission CAS and exact retirement reject late writes and do not revive the same retired grant', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  let now = at;
  const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => now });
  const input = (record, expectedRevision) => ({ result: record, expectedRevision, requireCurrent });
  const wrong = { ...result, expiresAtMs: at + 2000 };
  assert.equal((await store.save(input(result, 0))).status, 'saved');
  const old = await store.acquire({ scope, requireCurrent });
  assert.equal((await store.save(input(result, 0))).status, 'conflict');
  assert.equal((await store.save(input(result, 1))).status, 'unchanged');
  assert.equal((await store.save(input(wrong, 1))).status, 'conflict');
  assert.equal((await store.retire(input(wrong, 1))).status, 'conflict');
  now = result.expiresAtMs;
  assert.equal((await store.retire(input(result, 1))).status, 'retired', 'an expired grant can still be retired');
  assert.equal((await store.retire(input(result, 2))).status, 'unchanged');
  assert.equal((await store.save(input(wrong, 2))).status, 'conflict');
  const replacement = { ...wrong, grantId: 'another-admission', generationId: id('4') };
  assert.equal((await store.save(input(replacement, 2))).status, 'saved');
  assert.deepEqual(await store.read(scope), { revision: 3, retired: false, result: replacement });
  assert.equal(await store.acquire({ scope, requireCurrent }), null);
  assert.equal(await old.withCurrentGrant(scope, () => assert.fail('a replaced admission reused its old fence')), null);
  let checks = 0;
  assert.equal((await store.retire({ ...input(replacement, 3), requireCurrent: () => ++checks < 3 })).status, 'unavailable');
  assert.equal((await store.read(scope)).retired, false, 'lost authority rolls back the retirement');
});

test('the shared grant gate releases the writer before handoff and orders retirement before subsequent use', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => at });
  const other = new FriendsRelayAdmissions({ storage: { transaction: work => storage.transaction(work) }, profileId, clock: () => at });
  assert.equal((await store.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  const lease = await store.acquire({ scope, requireCurrent });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let retained;
  let retired = false;
  const guarded = lease.withCurrentGrant(scope, async current => {
    retained = current;
    entered.resolve();
    await release.promise;
    return storage.transaction(async tx => {
      assert.equal(current(), true);
      await tx.putState('fixture-handoff', 'record', Buffer.of(1));
      return 'handed-off';
    });
  });
  await entered.promise;
  const retirement = other.retire({ result, expectedRevision: 1, requireCurrent }).then(value => { retired = true; return value; });
  const late = lease.withCurrentGrant(scope, () => assert.fail('late holder must observe retirement'));
  try {
    await nextTurn();
    assert.equal(retired, false);
  } finally { release.resolve(); }
  assert.equal(await guarded, 'handed-off');
  assert.equal(retained(), false);
  assert.equal((await retirement).status, 'retired');
  assert.equal(await late, null);
  assert.deepEqual(await storage.transaction(tx => tx.getState('fixture-handoff', 'record')), Buffer.of(1));
});

test('the admission fence binds a revision even when replacement later restores the same grant fields', async t => {
  const storage = openStorage();
  t.after(() => storage.close());
  const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => at });
  const save = (result, expectedRevision) => store.save({ result, expectedRevision, requireCurrent });
  assert.equal((await save(result, 0)).status, 'saved');
  const old = await store.acquire({ scope, requireCurrent });
  assert.equal((await save({ ...result, grantId: 'intervening-admission' }, 1)).status, 'saved');
  assert.equal((await save(result, 1)).status, 'conflict', 'a response still carrying the previous revision cannot overwrite');
  assert.equal((await save(result, 2)).status, 'saved');
  assert.equal(await old.withCurrentGrant(scope, () => assert.fail('old revision entered the fence')), null);
  const current = await store.acquire({ scope, requireCurrent });
  assert.equal(current.admission.revision, 3);
  assert.equal(await current.withCurrentGrant(scope, permit => permit()), true);
});

test('the final handoff predicate observes expiry, clock rollback and abort during roster checks', async t => {
  for (const loss of ['expiry', 'rollback', 'abort', 'profile']) {
    await t.test(loss, async subtest => {
      const storage = openStorage();
      subtest.after(() => storage.close());
      let now = at;
      let active = true;
      const controller = new AbortController();
      const store = new FriendsRelayAdmissions({ storage, profileId, clock: () => now });
      assert.equal((await store.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
      const lease = await store.acquire({ scope, requireCurrent: () => active, signal: controller.signal });
      assert.equal(await lease.withCurrentGrant(scope, async current => {
        assert.equal(current(), true);
        await nextTurn();
        if (loss === 'expiry') now = result.expiresAtMs;
        if (loss === 'rollback') now = at - 1;
        if (loss === 'abort') controller.abort();
        if (loss === 'profile') active = false;
        return current();
      }), false);
    });
  }
});
