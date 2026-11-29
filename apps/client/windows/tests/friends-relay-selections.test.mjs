import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setImmediate as nextTurn } from 'node:timers/promises';
import test from 'node:test';
import revocations from '../electron/friends-consent-revocations.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { FriendsRelaySelections } = selections;
const { listFriendsConsentRevocations, trackFriendsConsentFromTransaction } = revocations;
const { DMTransactionalState } = transactional;
const id = value => value.repeat(64);
const localProfileId = id('a');
const localDeviceId = id('b');
const peerProfileId = id('c');
const scope = { localDeviceId, peerProfileId };
const route = { relayId: id('1'), generationId: id('2'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('3') };
const requireCurrent = () => true;

function openStorage(profileId, path = ':memory:') {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, profileId);
}

test('protected Relay choices survive reopen and require the exact profile, peer, device, origin, generation and pin', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-relay-selection-'));
  const path = join(directory, 'protected-fixture.sqlite');
  const first = openStorage(localProfileId, path);
  let reopened;
  try {
    const choices = new FriendsRelaySelections({ storage: first, localProfileId });
    assert.deepEqual(await choices.read(scope), { ...scope, localProfileId, route: null, revision: 0 });
    assert.equal(await choices.acquire({ ...scope, route, requireCurrent }), null);
    for (const unselected of [{ version: 1, purpose: 'identity-only', routes: [] },
      { ...route, generationId: 'legacy-generation' }, { ...route, origin: 'https://127.0.0.1' },
      { ...route, accessToken: 'a network grant is not a local preference' }]) {
      assert.throws(() => choices.select({ ...scope, route: unselected, expectedRevision: 0, requireCurrent }), /Invalid selected Relay route/);
    }
    const chosen = await choices.select({ ...scope, route, expectedRevision: 0, requireCurrent });
    assert.deepEqual(chosen, { status: 'selected', selection: { ...scope, localProfileId, route, revision: 1 } });
    await first.close();
    reopened = openStorage(localProfileId, path);
    const restored = new FriendsRelaySelections({ storage: reopened, localProfileId });
    assert.deepEqual(await restored.read(scope), chosen.selection);
    for (const changed of [{ ...scope, peerProfileId: id('d'), route }, { ...scope, localDeviceId: id('e'), route },
      { ...scope, route: { ...route, relayId: id('4') } }, { ...scope, route: { ...route, generationId: id('4') } },
      { ...scope, route: { ...route, origin: 'https://other.pawtalk.net' } },
      { ...scope, route: { ...route, tlsFingerprint: id('4') } }]) {
      assert.equal(await restored.acquire({ ...changed, requireCurrent }), null);
    }
    const other = openStorage(id('f'));
    try {
      const otherProfile = new FriendsRelaySelections({ storage: other, localProfileId: id('f') });
      assert.equal(await otherProfile.acquire({ ...scope, route, requireCurrent }), null);
      assert.equal(await otherProfile.withCurrent(chosen.selection, () => assert.fail('wrong profile'), requireCurrent), null);
    } finally { await other.close(); }
    const lease = await restored.acquire({ ...scope, route, requireCurrent });
    assert.deepEqual(await lease.withCurrent(current => current), chosen.selection);
  } finally {
    await first.close();
    await reopened?.close();
    rmSync(directory, { recursive: true });
  }
});

test('an explicit local opt-out retains its revision and an old lease stays revoked after reselecting the same Relay', async t => {
  const storage = openStorage(localProfileId);
  t.after(() => storage.close());
  const choices = new FriendsRelaySelections({ storage, localProfileId });
  const change = (expectedRevision, live = requireCurrent) => ({ ...scope, expectedRevision, requireCurrent: live });
  assert.equal((await choices.revoke(change(0))).status, 'revoked');
  assert.equal((await choices.select({ ...change(0), route })).status, 'conflict');
  assert.deepEqual(await choices.revoke(change(1)), { status: 'unchanged', selection: { localProfileId, ...scope, route: null, revision: 1 } });
  assert.equal((await choices.select({ ...change(1), route })).status, 'selected');
  const lease = await choices.acquire({ ...scope, route, requireCurrent });
  assert.ok(lease);
  assert.equal((await choices.revoke(change(2))).status, 'revoked');
  assert.equal(await choices.acquire({ ...scope, route, requireCurrent }), null);
  assert.equal((await choices.select({ ...change(3), route })).status, 'selected');
  assert.equal(await lease.withCurrent(() => assert.fail('old revision cannot act')), null);
  assert.equal((await choices.acquire({ ...scope, route, requireCurrent })).selection.revision, 4);

  let checks = 0;
  assert.equal((await choices.revoke(change(4, () => ++checks < 3))).status, 'locked');
  assert.equal((await choices.read(scope)).revision, 4, 'lost authority rolls back the SQLite write');
  assert.deepEqual((await choices.read(scope)).route, route);
});

test('the selection fence orders revoke after an existing writer handoff across service wrappers', async t => {
  const storage = openStorage(localProfileId);
  t.after(() => storage.close());
  const choices = new FriendsRelaySelections({ storage, localProfileId });
  const parallel = new FriendsRelaySelections({ storage: { transaction: work => storage.transaction(work) }, localProfileId });
  assert.equal((await choices.select({ ...scope, route, expectedRevision: 0, requireCurrent })).status, 'selected');
  const lease = await choices.acquire({ ...scope, route, requireCurrent });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let revoked = false;
  const handoff = lease.withCurrent(() => storage.transaction(async tx => {
    entered.resolve();
    await release.promise;
    await tx.putState('fixture-handoff', 'record', Buffer.of(1));
    return true;
  }));
  await entered.promise;
  const optOut = parallel.revoke({ ...scope, expectedRevision: 1, requireCurrent }).then(result => { revoked = true; return result; });
  const late = lease.withCurrent(() => assert.fail('queued handoff must observe revocation'));
  try {
    await nextTurn();
    assert.equal(revoked, false);
  } finally { release.resolve(); }
  assert.equal(await handoff, true);
  assert.equal((await optOut).status, 'revoked');
  assert.equal(await late, null);
  assert.deepEqual(await storage.transaction(tx => tx.getState('fixture-handoff', 'record')), Buffer.of(1));
});

test('changing a selection durably revokes only the exact previous route and keeps stale leases fenced', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-selection-revocations-'));
  const path = join(directory, 'protected-fixture.sqlite');
  let storage = openStorage(localProfileId, path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const nowMs = 1_800_000_000_000;
  let choices = new FriendsRelaySelections({ storage, localProfileId, clock: () => nowMs });
  const replacing = { ...route, generationId: id('4') };
  const offer = (digest, override) => ({ localProfileId, nowMs, routeExpiresAtMs: nowMs + 30_000, digest,
    job: { ...scope, peerDeviceId: id('d'), route, requestId: id('e'), ...override } });
  const original = offer(id('1'));
  const replacement = offer(id('2'), { route: replacing });
  const otherPin = offer(id('3'), { route: { ...route, tlsFingerprint: id('5') } });
  const otherOrigin = offer(id('4'), { route: { ...route, origin: 'https://other.pawtalk.net' } });
  const otherDevice = offer(id('5'), { localDeviceId: id('f') });
  const otherPeer = offer(id('6'), { peerProfileId: id('f') });
  const change = expectedRevision => ({ ...scope, expectedRevision, requireCurrent });
  const pending = () => listFriendsConsentRevocations({ storage, localProfileId, nowMs });
  assert.equal((await choices.select({ ...change(0), route })).status, 'selected');
  for (const item of [original, replacement, otherPin, otherOrigin, otherDevice, otherPeer]) {
    assert.equal(await storage.transaction(tx => trackFriendsConsentFromTransaction(tx, item)), true);
  }
  const lease = await choices.acquire({ ...scope, route, requireCurrent });
  assert.equal((await choices.select({ ...change(1), route })).status, 'unchanged');
  assert.deepEqual(await pending(), []);
  assert.equal((await choices.select({ ...change(0), route: replacing })).status, 'conflict');
  assert.deepEqual(await pending(), []);

  let checks = 0;
  assert.equal((await choices.select({ ...change(1), route: replacing, requireCurrent: () => ++checks < 3 })).status, 'locked');
  assert.deepEqual(await pending(), [], 'a stale selection writer must roll back its queued revocation too');
  assert.deepEqual((await choices.read(scope)).route, route);
  assert.equal((await choices.select({ ...change(1), route: replacing })).status, 'selected');
  const operations = await pending();
  assert.deepEqual(operations.map(item => item.digest), [original.digest]);

  await storage.close();
  storage = openStorage(localProfileId, path);
  choices = new FriendsRelaySelections({ storage, localProfileId, clock: () => nowMs });
  assert.deepEqual(await pending(), operations);
  assert.equal((await choices.revoke(change(2))).status, 'revoked');
  assert.equal((await choices.select({ ...change(3), route })).status, 'selected');
  assert.equal(await choices.withCurrent(lease.selection, () => assert.fail('reselection must not revive the old consent'), requireCurrent), null);
  assert.equal(await storage.transaction(tx => trackFriendsConsentFromTransaction(tx, original)), false);
  assert.deepEqual((await pending()).map(item => item.digest), [original.digest, replacement.digest]);
});
