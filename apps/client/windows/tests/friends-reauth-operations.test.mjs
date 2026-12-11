import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import revocations from '../electron/friends-consent-revocations.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import operations from '../electron/friends-reauth-operations.cjs';
import episodes from '../electron/friends-accepted-episode.cjs';

const id = number => number.toString(16).padStart(64, '0');
const localProfileId = id(1);
const localDeviceId = id(2);
const peerProfileId = id(3);
const peerDeviceId = id(4);
const nowMs = 1_800_000_000_000;
const route = { relayId: id(5), generationId: id(6), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(7) };
const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 42)]).toString('base64url');
const { DMTransactionalState } = transactional;
const { acceptedConsentBinding, trackFriendsConsentFromTransaction, noteFriendsDirectRouteFromTransaction,
  captureFriendsReauthPredecessorFromTransaction, queueFriendsConsentRevocationsFromTransaction } = revocations;
const { stageFriendsReauthOperationFromTransaction, readFriendsReauthOperationFromTransaction,
  approveFriendsReauthOperationFromTransaction, noteFriendsReauthResultFromTransaction,
  closeFriendsReauthOperationFromTransaction } = operations;

function openSQLite(path) {
  const db = new DatabaseSync(path);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const read = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = read.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); }, close() { db.close(); },
  }, localProfileId);
}

async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-reauth-operation-'));
  const path = join(directory, 'protected.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 3,
    changedAtMs: nowMs - 100, friendSinceMs: nowMs - 100, requests: [{ requestId: id(80),
      requestDigest: id(81), senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: nowMs - 200, expiresAtMs: nowMs + 1000, status: 'accepted' }] };
  const pairStore = { async readPairFromTransaction() { return { pair }; } };
  const job = { peerProfileId, localDeviceId, peerDeviceId, requestId: id(100), requestDigest: id(101),
    acceptanceDigest: id(102), returnBinding: id(103), pairRevision: pair.revision,
    friendSinceMs: pair.friendSinceMs, expiresAtMs: nowMs + 300, direction: 'outgoing', route,
    selectionRevision: 7 };
  const digest = id(104);
  const direct = { context: { localProfileId, ...job }, binding: acceptedConsentBinding(localProfileId, job),
    pin, authority: { grantId: 'admission-42', grantRevision: 6, localRosterHead: id(50), peerRosterHead: id(51) } };
  assert.equal(await storage.transaction(tx => trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest,
    routeExpiresAtMs: nowMs + 10_000, nowMs, direct })), true);
  assert.equal(await storage.transaction(tx => noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest,
    binding: direct.binding, observedAtMs: nowMs + 1, expiresAtMs: nowMs + 10_000,
    sendRevision: 11, receiveRevision: 13 })), true);
  assert.equal(await storage.transaction(tx => captureFriendsReauthPredecessorFromTransaction(tx, {
    localProfileId, digest, nowMs: nowMs + 2, pairStore })), true);
  const terms = { operationId: id(105), offerDigest: id(106), predecessorDigest: digest, predecessorFence: 1,
    episodeId: episodes.acceptedFriendsEpisode(pair, localProfileId, peerProfileId),
    localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, pin, selectionRevision: 7,
    pairRevision: 3, localGrantId: 'admission-42', peerGrantId: 'admission-43',
    localRosterHead: id(50), peerRosterHead: id(51), sendRevision: 11, receiveRevision: 13,
    scope: 'direct-text', challengeExpiresAtMs: nowMs + 20_000, leaseExpiresAtMs: nowMs + 30_000 };
  return { path, pair, pairStore, terms, get storage() { return storage; }, async reopen() {
    await storage.close(); storage = openSQLite(path);
  } };
}

test('EAR-15 protected operation keeps immutable terms through expiry, restart, and duplicate results', async t => {
  const f = await fixture(t);
  const invoke = (fn, input) => f.storage.transaction(tx => fn(tx, input));
  const scope = { localProfileId, operationId: f.terms.operationId };
  const stage = () => invoke(stageFriendsReauthOperationFromTransaction,
    { terms: f.terms, nowMs: nowMs + 10_001, pairStore: f.pairStore });
  assert.equal(await stage(), true, 'pre-expiry evidence permits a later offer');
  assert.equal(await stage(), true, 'same offer is idempotent');
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: { ...f.terms, offerDigest: id(110) }, nowMs: nowMs + 10_002, pairStore: f.pairStore }), false);
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: { ...f.terms, operationId: id(109), offerDigest: id(110) },
      nowMs: nowMs + 10_002, pairStore: f.pairStore }), false,
  'a second pending operation for the exact route is rejected');
  await f.reopen();
  assert.equal((await invoke(readFriendsReauthOperationFromTransaction, scope)).status, 'pending');
  assert.equal(await invoke(approveFriendsReauthOperationFromTransaction,
    { ...scope, offerDigest: f.terms.offerDigest, nowMs: nowMs + 10_003, pairStore: f.pairStore }), true);
  assert.equal((await invoke(readFriendsReauthOperationFromTransaction, scope)).approvedAtMs, nowMs + 10_003);
  const result = { consentDigest: id(111), sendRevision: 12, receiveRevision: 14,
    expiresAtMs: nowMs + 29_000, committedAtMs: nowMs + 10_004 };
  assert.equal(await invoke(noteFriendsReauthResultFromTransaction,
    { ...scope, offerDigest: f.terms.offerDigest, result, nowMs: nowMs + 10_005, pairStore: f.pairStore }), true);
  await f.reopen();
  assert.deepEqual((await invoke(readFriendsReauthOperationFromTransaction, scope)).result, result);
  assert.equal(await invoke(noteFriendsReauthResultFromTransaction,
    { ...scope, offerDigest: f.terms.offerDigest, result, nowMs: nowMs + 10_006, pairStore: f.pairStore }), true);
  assert.equal(await invoke(noteFriendsReauthResultFromTransaction,
    { ...scope, offerDigest: f.terms.offerDigest, result: { ...result, consentDigest: id(112) },
      nowMs: nowMs + 10_006, pairStore: f.pairStore }), false);
  assert.equal(await invoke(closeFriendsReauthOperationFromTransaction,
    { ...scope, status: 'invalidated', nowMs: nowMs + 10_007 }), false,
  'a committed result cannot be reopened or overwritten');
});

test('EAR-15 operation rollback, one-sided expiry, and revocation fail closed', async t => {
  const f = await fixture(t);
  const invoke = (fn, input) => f.storage.transaction(tx => fn(tx, input));
  const scope = { localProfileId, operationId: f.terms.operationId };
  await assert.rejects(f.storage.transaction(async tx => {
    assert.equal(await stageFriendsReauthOperationFromTransaction(tx,
      { terms: f.terms, nowMs: nowMs + 10_001, pairStore: f.pairStore }), true);
    throw new Error('injected crash');
  }), /injected crash/);
  assert.equal(await invoke(readFriendsReauthOperationFromTransaction, scope), null);
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: f.terms, nowMs: nowMs + 10_001, pairStore: f.pairStore }), true);
  assert.equal(await invoke(closeFriendsReauthOperationFromTransaction,
    { ...scope, status: 'expired', nowMs: nowMs + 19_999 }), false);
  assert.equal(await invoke(closeFriendsReauthOperationFromTransaction,
    { ...scope, status: 'expired', nowMs: nowMs + 20_000 }), true);
  assert.equal(await invoke(approveFriendsReauthOperationFromTransaction,
    { ...scope, offerDigest: f.terms.offerDigest, nowMs: nowMs + 20_001, pairStore: f.pairStore }), false);
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: f.terms, nowMs: nowMs + 10_001, pairStore: f.pairStore }), false,
  'terminal operation ID is retained');
  const next = { ...f.terms, operationId: id(107), offerDigest: id(108),
    challengeExpiresAtMs: nowMs + 40_000, leaseExpiresAtMs: nowMs + 50_000 };
  f.pair.revision++;
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: next, nowMs: nowMs + 20_001, pairStore: f.pairStore }), false,
  'a changed friendship revision invalidates the retained predecessor');
  f.pair.revision--;
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: next, nowMs: nowMs + 20_001, pairStore: f.pairStore }), true);
  await invoke(queueFriendsConsentRevocationsFromTransaction,
    { localProfileId, peerProfileId, nowMs: nowMs + 20_002 });
  assert.equal(await invoke(approveFriendsReauthOperationFromTransaction,
    { localProfileId, operationId: next.operationId, offerDigest: next.offerDigest,
      nowMs: nowMs + 20_003, pairStore: f.pairStore }), false,
  'revoked predecessor cannot approve a pending operation');
  assert.equal(await invoke(closeFriendsReauthOperationFromTransaction,
    { localProfileId, operationId: next.operationId, status: 'invalidated', nowMs: nowMs + 20_003 }), true);
});

test('EAR-15 protected operation rejects malformed and unknown versions without touching legacy state', async t => {
  const f = await fixture(t);
  const invoke = (fn, input) => f.storage.transaction(tx => fn(tx, input));
  await assert.rejects(invoke(stageFriendsReauthOperationFromTransaction,
    { terms: { ...f.terms, scope: 'all-messages' }, nowMs: nowMs + 10_001, pairStore: f.pairStore }),
  /Invalid protected Friends reauthorization operation/);
  assert.equal(await invoke(stageFriendsReauthOperationFromTransaction,
    { terms: f.terms, nowMs: nowMs + 10_001, pairStore: f.pairStore }), true);
  await f.storage.transaction(tx => tx.putState('friends-reauth-operations', localProfileId,
    Buffer.from('{"version":2,"records":[]}')));
  await assert.rejects(invoke(readFriendsReauthOperationFromTransaction,
    { localProfileId, operationId: f.terms.operationId }), /Invalid protected Friends reauthorization operation/);
  const legacy = await f.storage.transaction(tx => tx.getState('friends-consent-revocations', localProfileId));
  assert.ok(legacy?.length > 0);
});
