import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import revocations from '../electron/friends-consent-revocations.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import acceptedConsent from '../electron/friends-accepted-consent.cjs';
import siblingRequests from '../electron/friends-sibling-consent-request.cjs';
import siblingIntents from '../electron/friends-sibling-consent-intent-store.cjs';
import friendsPairs from '../electron/friends-pair-store.cjs';
import friendsRoot from '../electron/friends-root-public.cjs';
import { acceptedFriendsEpisode } from '../electron/friends-accepted-episode.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { FriendsRelaySelections } from '../electron/friends-relay-selections.cjs';
import { readFirstContactReturnFromTransaction, saveFirstContactReturnFromTransaction } from '../electron/friends-first-contact-return.cjs';

const { trackFriendsConsentFromTransaction, queueFriendsConsentRevocationsFromTransaction, listFriendsConsentRevocations,
  readFriendsConsentRevocationFromTransaction, readFriendsTrackedConsentFromTransaction, settleFriendsConsentRevocationFromTransaction, acceptedConsentBinding,
  siblingConsentBinding,
  noteFriendsDirectRouteFromTransaction, readFriendsDirectRouteFromTransaction, listFriendsDirectRoutes,
  retireFriendsDirectRouteFromTransaction, listFriendsConsentRefreshAnchorsFromTransaction,
  readFriendsConsentRefreshAnchorFromTransaction, readFriendsConsentRefreshProposalFromTransaction,
  stageFriendsConsentRefreshFromTransaction, activateFriendsConsentRefreshFromTransaction,
  findFriendsConsentRefreshProposalFromTransaction, rememberHistoricalFriendsConsentRefreshFromTransaction,
  readFriendsConsentReceiptOriginFromTransaction } = revocations;
const { captureFriendsReauthPredecessorFromTransaction, readFriendsReauthPredecessorFromTransaction } = revocations;
const { DMTransactionalState } = transactional;
const { readPendingSiblingConsentIntentsFromTransaction, reconcileSiblingConsentIntentsFromTransaction } = acceptedConsent;
const { createFriendsSiblingConsentRequestWorker } = siblingRequests;
const { FriendsPairStore } = friendsPairs;
const { friendsProfileIdForRoot } = friendsRoot;
const id = number => number.toString(16).padStart(64, '0');
const localProfileId = id(1);
const localDeviceId = id(2);
const peerProfileId = id(3);
const peerDeviceId = id(4);
const route = { origin: 'https://relay.pawtalk.net', relayId: id(5), generationId: id(6), tlsFingerprint: id(7) };
const nowMs = 1_800_000_000_000;
const namespace = 'friends-consent-revocations';

function siblingFixture() {
  const sibling = id(10);
  const route = { relayId: id(5), generationId: id(6), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(7) };
  const scope = { localProfileId, peerProfileId, nowMs, roster: {
    localDeviceId, route, deviceIds: [peerDeviceId, sibling], rosterHead: id(11), expiresAtMs: nowMs + 30_000,
    authority: { grantId: 'test-grant', grantRevision: 2, localRosterHead: id(12), peerRosterHead: id(11) },
    pairRevision: 3, friendSinceMs: nowMs - 1000, selectionRevision: 4,
    requireCurrent: () => true, async verifyPair() { return true; },
  } };
  return { scope, sibling };
}

async function activeSiblingFixtureConsent(storage, scope, deviceId, { guard, digest = id(24) } = {}) {
  const { localProfileId, peerProfileId, roster } = scope;
  const job = { peerProfileId, localDeviceId, peerDeviceId: deviceId, requestId: id(20), requestDigest: id(21), acceptanceDigest: id(22),
    returnBinding: id(23), pairRevision: roster.pairRevision, friendSinceMs: roster.friendSinceMs,
    expiresAtMs: scope.nowMs + 20_000, direction: 'outgoing', route: roster.route, selectionRevision: roster.selectionRevision };
  const binding = acceptedConsentBinding(localProfileId, job);
  await storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest, routeExpiresAtMs: job.expiresAtMs,
      nowMs: scope.nowMs, direct: { context: { localProfileId, ...job }, binding, authority: roster.authority,
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url') } }), true);
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding,
      observedAtMs: scope.nowMs, expiresAtMs: job.expiresAtMs, sendRevision: 5, receiveRevision: 6 }), true);
  }, guard);
}

test('sibling consent intent retains one stable operation across reopen under the exact current scope', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-sibling-consent-'));
  const path = join(directory, 'consent.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const { sibling, scope } = siblingFixture();
  const reconcile = input => storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, input));
  const pending = input => storage.transaction(tx => readPendingSiblingConsentIntentsFromTransaction(tx, input));
  await activeSiblingFixtureConsent(storage, scope, peerDeviceId);
  const first = await reconcile(scope);
  assert.equal(first.length, 1);
  assert.equal(first[0].kind, 'existing-friend-device');
  assert.equal(first[0].peerDeviceId, sibling);
  assert.match(first[0].operationId, /^[a-f0-9]{64}$/);
  await storage.close();
  storage = openSQLite(path);
  assert.deepEqual(await pending(scope), first);
  assert.deepEqual(await reconcile({ ...scope, nowMs: nowMs + 20 }), first);
  assert.deepEqual(await pending({ ...scope, nowMs: nowMs - 1 }), []);
  assert.deepEqual(await reconcile({ ...scope, nowMs: nowMs - 1 }), []);
  assert.deepEqual(await pending({ ...scope, nowMs: scope.roster.expiresAtMs }), []);
  assert.deepEqual(await pending({ ...scope, roster: { ...scope.roster, verifyPair: async () => false } }), []);
  assert.deepEqual(await pending({ ...scope, roster: { ...scope.roster, requireCurrent: () => false } }), []);
  assert.deepEqual(await pending({ ...scope, roster: { ...scope.roster, selectionRevision: 5 } }), []);
  assert.deepEqual(await pending({ ...scope, roster: { ...scope.roster, deviceIds: [peerDeviceId] } }), []);

  const updatedRoster = { ...scope.roster, rosterHead: id(31), authority: { ...scope.roster.authority, peerRosterHead: id(31) } };
  const updated = { ...scope, roster: updatedRoster };
  assert.deepEqual(await pending(updated), []);
  const renewed = await reconcile(updated);
  assert.deepEqual(renewed.map(item => item.peerDeviceId), [peerDeviceId, sibling], 'old roster consent cannot authorize a renewed roster');
  assert.notEqual(renewed[1].operationId, first[0].operationId);
  assert.deepEqual(await pending(scope), []);
});


test('sibling request persists its active anchor before network and retries the exact attempt after a lost reply', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const { sibling, scope: preset } = siblingFixture();
  const peerRoot = Buffer.alloc(32, 1).toString('base64url');
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const scope = { ...preset, peerProfileId, roster: { ...preset.roster, pairRevision: 1 } };
  const { roster } = scope;
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: roster.pairRevision,
    changedAtMs: roster.friendSinceMs, friendSinceMs: roster.friendSinceMs,
    requests: [{ requestId: id(50), requestDigest: id(51), senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: roster.friendSinceMs - 1, expiresAtMs: nowMs + 20_000, status: 'accepted' }] };
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null, {
    peerRoot, peerTrust: 'tofu', pair,
  }), true);
  await activeSiblingFixtureConsent(storage, scope, peerDeviceId);
  const [intent] = await storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, scope));

  const sent = [];
  let current = true;
  let afterSend;
  let wrongPeer = false;
  let offerDigest = id(52);
  const request = createFriendsSiblingConsentRequestWorker({ clock: () => nowMs, consent: {
    withTextRoster(input, work) { return input.requireCurrent() ? work(roster) : null; },
    authorize({ context, binding, expectedAuthority, requireCurrent }) {
      assert.equal(context.peerDeviceId, peerDeviceId);
      assert.deepEqual(expectedAuthority, roster.authority);
      return { binding, requireCurrent, withCurrent: work => work(), mailbox: {
        supportsSiblingConsent: true,
        async requestSiblingConsent(fields, { withSend }) {
          await withSend(() => sent.push(fields));
          if (sent.length === 1) throw Object.assign(new Error('discarded fixture reply'), { code: 'DM_RELAY_MAILBOX_CLOSED' });
          await afterSend?.();
          return { state: 'ready', digest: offerDigest, peerProfileId: wrongPeer ? id(90) : peerProfileId, peerDeviceId: sibling,
            challengeExpiresAtMs: nowMs + 1000, routeExpiresAtMs: nowMs + 3000 };
        },
      } };
    },
  } });
  const input = { storage, profileId: localProfileId, peerId: peerProfileId, operationId: intent.operationId,
    signal: new AbortController().signal, requireCurrent: () => current };
  assert.deepEqual(await request(input), { status: 'retry' });
  const [pinned] = await storage.transaction(tx => readPendingSiblingConsentIntentsFromTransaction(tx, scope));
  assert.equal(pinned.operationId, intent.operationId);
  assert.equal(pinned.anchorDigest, id(24));
  assert.deepEqual(await request(input), { status: 'ready', digest: id(52), peerProfileId, peerDeviceId: sibling,
    challengeExpiresAtMs: nowMs + 1000, routeExpiresAtMs: nowMs + 3000, expiresAtMs: nowMs + 1000 });
  assert.deepEqual(sent, [sent[0], sent[0]]);
  const readOffer = async () => (await storage.transaction(tx => readPendingSiblingConsentIntentsFromTransaction(tx, scope)))[0].offer;
  const savedOffer = { digest: id(52), challengeExpiresAtMs: nowMs + 1000, routeExpiresAtMs: nowMs + 3000 };
  assert.deepEqual(await readOffer(), savedOffer);
  offerDigest = id(53);
  assert.deepEqual(await request(input), { status: 'unavailable' });
  assert.deepEqual(await readOffer(), savedOffer, 'a different reply cannot replace an unexpired offer');
  offerDigest = id(52);
  wrongPeer = true;
  assert.deepEqual(await request(input), { status: 'unavailable' });
  wrongPeer = false;
  afterSend = () => { current = false; };
  assert.deepEqual(await request(input), { status: 'unavailable' });
  assert.equal(sent.length, 5);
  assert.deepEqual(await readOffer(), savedOffer);

  current = true;
  const anchor = (await listFriendsDirectRoutes({ storage, localProfileId, nowMs }))[0];
  assert.equal(await storage.transaction(tx => retireFriendsDirectRouteFromTransaction(tx, { localProfileId,
    digest: anchor.digest, binding: anchor.direct.binding, nowMs })), true);
  assert.deepEqual(await request(input), { status: 'unavailable' });
  assert.equal(sent.length, 5, 'a lost anchor cannot redirect the pinned attempt');
});

test('sibling intent writer rolls back and current exact consent suppresses queued work', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const { scope } = siblingFixture();
  const legacyPayload = Buffer.from('legacy job scope');
  await storage.transaction(tx => tx.putState('friends-accepted-consent', localProfileId, legacyPayload));
  const pending = () => storage.transaction(tx => readPendingSiblingConsentIntentsFromTransaction(tx, scope));
  const retire = new Error('foreground revoked before commit');
  await assert.rejects(storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, scope), () => { throw retire; }), retire);
  assert.deepEqual(await pending(), []);
  const initial = await storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, scope));
  assert.equal(initial.length, 2);
  const stale = { ...scope, roster: { ...scope.roster, authority: { ...scope.roster.authority, localRosterHead: id(35) } } };
  await activeSiblingFixtureConsent(storage, stale, peerDeviceId, { digest: id(36) });
  assert.deepEqual(await pending(), initial, 'observation under another roster does not consume a pending attempt');
  await assert.rejects(activeSiblingFixtureConsent(storage, scope, peerDeviceId, { guard() { throw retire; } }), retire);
  assert.deepEqual(await pending(), initial, 'consumption rolls back with the positive observation');
  await activeSiblingFixtureConsent(storage, scope, peerDeviceId);
  assert.deepEqual((await pending()).map(job => job.peerDeviceId), [scope.roster.deviceIds[1]]);
  const afterExpiry = { ...scope, nowMs: scope.nowMs + 21_000 };
  assert.deepEqual(await storage.transaction(tx => readPendingSiblingConsentIntentsFromTransaction(tx, afterExpiry)), [initial[1]],
    'expiry does not make the old operation appear pending again');
  const replacement = await storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, afterExpiry));
  assert.equal(replacement.length, 2);
  assert.notEqual(replacement[0].operationId, initial[0].operationId);
  assert.deepEqual(replacement[1], initial[1]);
  assert.deepEqual(await storage.transaction(tx => tx.getState('friends-accepted-consent', localProfileId)), legacyPayload);
});

function openSQLite(path = ':memory:', owner = localProfileId) {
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

test('a crossed job binds its exact episode, both live locators, selected route and expiry through durable tracking', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const peerRoot = Buffer.alloc(32, 1).toString('base64url');
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const friendSinceMs = nowMs - 20;
  const requests = [
    { requestId: id(50), requestDigest: id(51), senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: friendSinceMs - 1, expiresAtMs: nowMs + 1200, status: 'accepted' },
    { requestId: id(52), requestDigest: id(53), senderProfileId: peerProfileId, recipientProfileId: localProfileId,
      issuedAtMs: friendSinceMs - 1, expiresAtMs: nowMs + 900, status: 'accepted' },
  ];
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs: friendSinceMs, friendSinceMs, requests };
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null, { peerRoot, peerTrust: 'tofu', pair }), true);
  const episodeId = acceptedFriendsEpisode(pair, localProfileId, peerProfileId);
  let locator = { direction: 'outgoing', localProfileId, localDeviceId, peerProfileId, peerDeviceId, peerRoot, route,
    requestId: requests[0].requestId, requestDigest: requests[0].requestDigest, expiresAtMs: requests[0].expiresAtMs,
    peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url') };
  const opposite = { ...locator, direction: 'incoming', requestId: requests[1].requestId,
    requestDigest: requests[1].requestDigest, expiresAtMs: requests[1].expiresAtMs };
  const proof = { kind: 'accept', requestId: locator.requestId, requestDigest: locator.requestDigest, actorProfileId: peerProfileId };
  const stage = changes => storage.transaction(tx => acceptedConsent.stageAcceptedConsentFromTransaction(tx, {
    locator, proof, pair, nowMs, expiresAtMs: nowMs + 1000, episodeId, ...changes,
  }));
  const list = (at = nowMs) => storage.transaction(tx => acceptedConsent.listPendingAcceptedConsentsFromTransaction(tx, {
    storage, localProfileId, peerProfileId, nowMs: at,
  }));
  await storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, locator));
  locator = await storage.transaction(tx => readFirstContactReturnFromTransaction(tx, locator, nowMs));
  assert.equal(await stage(), false);
  await storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, opposite));
  assert.equal(await stage(), false, 'a crossed job never creates an implicit route selection');
  const requireCurrent = () => true;
  const selections = new FriendsRelaySelections({ storage, localProfileId, clock: () => nowMs });
  const selection = { localDeviceId, peerProfileId, route, requireCurrent };
  assert.equal((await selections.select({ ...selection, expectedRevision: 0 })).status, 'selected');
  const admissions = new FriendsRelayAdmissions({ storage, profileId: localProfileId, clock: () => nowMs });
  const result = { ...route, fingerprint: route.tlsFingerprint, profileId: localProfileId, deviceId: localDeviceId,
    grantId: 'approved-grant', expiresAtMs: nowMs + 800 };
  delete result.tlsFingerprint;
  assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  assert.equal(await stage({ episodeId: id(88) }), false);
  assert.equal(await stage(), true);
  assert.equal(await stage(), true, 'an exact durable retransmission is safe to acknowledge');
  assert.equal(await stage({ expiresAtMs: nowMs + 700 }), false, 'a changed deadline cannot reuse the same receipt');
  const [job] = await list();
  assert.equal(job.episodeId, episodeId);
  assert.equal(job.selectionRevision, 1);
  assert.equal(job.expiresAtMs, result.expiresAtMs);
  assert.deepEqual(await list(job.expiresAtMs), []);
  const binding = acceptedConsentBinding(localProfileId, job);
  const digest = id(89);
  const direct = { context: { localProfileId, ...job }, binding, pin: locator.peerSignalPublicKey,
    authority: { grantId: result.grantId, grantRevision: 1, localRosterHead: id(90), peerRosterHead: id(91) } };
  assert.equal(await track(storage, { localProfileId, job, digest, routeExpiresAtMs: job.expiresAtMs, nowMs, direct }), true);
  const [tracked] = await listFriendsDirectRoutes({ storage, localProfileId, nowMs });
  assert.equal(tracked.direct.context.episodeId, episodeId);
  assert.equal(tracked.direct.binding, binding);
  assert.equal((await selections.revoke({ ...selection, expectedRevision: 1 })).status, 'revoked');
  assert.equal((await selections.select({ ...selection, expectedRevision: 2 })).status, 'selected');
  assert.deepEqual(await list(), [], 'restoring the same route does not restore an old crossed choice');
  assert.equal(await stage(), false);
});

function offer(number, overrides = {}) {
  return { localProfileId, job: { localDeviceId, peerProfileId, peerDeviceId, route, requestId: id(number + 1000) },
    digest: id(number), routeExpiresAtMs: nowMs + 10_000, nowMs, ...overrides };
}

function track(storage, input) { return storage.transaction(tx => trackFriendsConsentFromTransaction(tx, input)); }
function queue(storage, overrides) {
  return storage.transaction(tx => queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs, ...overrides }));
}
function list(storage, extra) { return listFriendsConsentRevocations({ storage, localProfileId, nowMs, ...extra }); }
function settle(storage, fields) {
  return storage.transaction(tx => settleFriendsConsentRevocationFromTransaction(tx, { localProfileId, nowMs, ...fields }));
}
function read(storage, fields) {
  return storage.transaction(tx => readFriendsConsentRevocationFromTransaction(tx, { localProfileId, nowMs, ...fields }));
}

test('revocation retains several exact live offers from older jobs and durably settles only the authenticated ID', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-consent-revocations-'));
  const path = join(directory, 'revocations.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const old = offer(20);
  const recent = offer(21);
  recent.job.route = { ...route, generationId: id(8) };
  const other = offer(22);
  other.job.peerProfileId = id(9);
  const readTracked = (digest, at = nowMs) => storage.transaction(tx =>
    readFriendsTrackedConsentFromTransaction(tx, { localProfileId, digest, nowMs: at }));
  assert.equal(await readTracked(old.digest), null);
  assert.equal(await track(storage, old), true);
  assert.equal((await readTracked(old.digest)).offerRequestId, old.job.requestId);
  assert.equal(await readTracked(old.digest, old.routeExpiresAtMs), null);
  assert.equal(await track(storage, old), true);
  assert.equal(await track(storage, { ...old, routeExpiresAtMs: old.routeExpiresAtMs + 1 }), false);
  assert.equal(await track(storage, { ...old, job: { ...old.job, requestId: id(10) } }), false);
  assert.equal(await track(storage, recent), true);
  assert.equal(await track(storage, other), true);
  assert.deepEqual(await list(storage), []);
  assert.equal(await read(storage, { digest: old.digest }), null);
  assert.equal(await queue(storage), 2);
  assert.equal(await queue(storage), 0);
  assert.equal(await readTracked(old.digest), null);
  assert.equal(await track(storage, old), false, 'a pending revocation cannot become a new confirmation');

  const [first, second] = await list(storage);
  assert.deepEqual(first, { localProfileId, localDeviceId, peerProfileId, peerDeviceId,
    route, digest: old.digest, routeExpiresAtMs: old.routeExpiresAtMs, requestId: first.requestId });
  assert.match(first.requestId, /^[0-9a-f]{64}$/);
  assert.notEqual(first.requestId, second.requestId);
  assert.deepEqual(second.route, recent.job.route);
  assert.deepEqual(await read(storage, { digest: first.digest }), first);
  assert.equal(await settle(storage, { digest: first.digest, requestId: second.requestId }), false);
  assert.equal(await settle(storage, { digest: first.digest, requestId: first.requestId }), true);
  assert.equal(await settle(storage, { digest: first.digest, requestId: first.requestId }), false);
  assert.equal(await readTracked(first.digest), null);

  await storage.close();
  storage = openSQLite(path);
  assert.deepEqual(await list(storage), [second]);
  assert.deepEqual(await read(storage, { digest: second.digest }), second);
  assert.equal(await queue(storage, { peerProfileId: other.job.peerProfileId }), 1);
  assert.deepEqual((await list(storage)).map(item => item.digest), [recent.digest, other.digest]);
});

test('tracking and queuing follow their writer transaction on rollback', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = offer(24);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, input), true);
    throw new Error('fixture tracking failure');
  }), /fixture tracking failure/);
  assert.equal(await queue(storage), 0);
  assert.equal(await track(storage, input), true);
  await assert.rejects(storage.transaction(async tx => {
    await tx.putState('fixture-relationship', peerProfileId, Buffer.of(1));
    assert.equal(await queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs }), 1);
  }, () => { throw new Error('fixture retirement before commit'); }), /fixture retirement before commit/);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-relationship', peerProfileId)), null);
  assert.deepEqual(await list(storage), []);
  assert.equal(await queue(storage), 1);
  const [item] = await list(storage);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await settleFriendsConsentRevocationFromTransaction(tx, { localProfileId, ...item, nowMs }), true);
    throw new Error('fixture acknowledgement write failure');
  }), /fixture acknowledgement write failure/);
  assert.deepEqual(await list(storage), [item]);
});

test('expired offers are not returned or extended and their records are pruned', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = offer(25, { routeExpiresAtMs: nowMs + 1 });
  assert.equal(await track(storage, input), true);
  assert.equal(await queue(storage), 1);
  const [item] = await list(storage);
  assert.equal(await read(storage, { digest: item.digest, nowMs: input.routeExpiresAtMs }), null);
  assert.equal(await settle(storage, { digest: item.digest, requestId: item.requestId, nowMs: input.routeExpiresAtMs }), false);
  assert.deepEqual(await list(storage, { nowMs: input.routeExpiresAtMs }), []);
  assert.equal(await storage.transaction(tx => tx.getState(namespace, localProfileId)), null);
  assert.equal(await track(storage, { ...input, nowMs: input.routeExpiresAtMs }), false);
});

test('the index rejects cross-profile reads and noncanonical protected records', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  assert.equal(await track(storage, offer(26)), true);
  assert.equal(await queue(storage), 1);
  await assert.rejects(list(storage, { localProfileId: id(30) }), /Wrong DM inbox profile/);
  await storage.transaction(async tx => {
    const raw = await tx.getState(namespace, localProfileId);
    const value = JSON.parse(raw.toString('utf8'));
    value.entries[0].requestId = id(31);
    await tx.putState(namespace, localProfileId, Buffer.from(JSON.stringify(value)));
  });
  await assert.rejects(list(storage), /Invalid protected Friends consent revocation index/);
});

function directOffer(number) {
  const normalizedRoute = { relayId: route.relayId, generationId: route.generationId, origin: route.origin,
    tlsFingerprint: route.tlsFingerprint };
  const job = { peerProfileId, localDeviceId, peerDeviceId, requestId: id(number + 1000), requestDigest: id(100),
    acceptanceDigest: id(101), returnBinding: id(102), pairRevision: 3, friendSinceMs: nowMs - 100,
    expiresAtMs: nowMs + 300, direction: 'outgoing', route: normalizedRoute, selectionRevision: 7 };
  const direct = { context: { localProfileId, ...job }, binding: acceptedConsentBinding(localProfileId, job),
    pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 42)]).toString('base64url'),
    authority: { grantId: 'admission-42', grantRevision: 6, localRosterHead: id(50), peerRosterHead: id(51) } };
  return offer(number, { job, direct });
}

function directRoutes(storage, now = nowMs) {
  return listFriendsDirectRoutes({ storage, localProfileId, nowMs: now });
}

function directRoute(storage, input, now = nowMs) {
  return storage.transaction(tx => readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest: input.digest, nowMs: now }));
}

function sampleObservation(input, changes) {
  return { localProfileId, digest: input.digest, binding: input.direct.binding, sendRevision: 11, receiveRevision: 13,
    observedAtMs: nowMs + 1, expiresAtMs: input.routeExpiresAtMs, ...changes };
}

function observe(storage, input, changes) {
  return storage.transaction(tx => noteFriendsDirectRouteFromTransaction(tx, sampleObservation(input, changes)));
}

function retire(storage, input, changes) {
  return storage.transaction(tx => retireFriendsDirectRouteFromTransaction(tx, { localProfileId, digest: input.digest,
    binding: input.direct.binding, nowMs: nowMs + 2, ...changes }));
}

test('EAR-15 predecessor is captured before expiry, survives pruning and reopen, and closes on revocation', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-reauth-predecessor-'));
  const path = join(directory, 'protected.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const input = directOffer(91);
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 3,
    changedAtMs: nowMs - 100, friendSinceMs: nowMs - 100, requests: [{ requestId: id(80), requestDigest: id(81),
      senderProfileId: localProfileId, recipientProfileId: peerProfileId, issuedAtMs: nowMs - 200,
      expiresAtMs: nowMs + 1000, status: 'accepted' }] };
  const pairStore = { async readPairFromTransaction() { return { pair }; } };
  const readPredecessor = (now = nowMs + 1) => storage.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: now }));
  assert.equal(await track(storage, input), true);
  assert.equal(await observe(storage, input), true);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await captureFriendsReauthPredecessorFromTransaction(tx,
      { localProfileId, digest: input.digest, nowMs: nowMs + 1, pairStore }), true);
    throw new Error('injected crash before commit');
  }), /injected crash/);
  assert.equal(await readPredecessor(), null);
  assert.equal(await storage.transaction(tx => captureFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 1, pairStore })), true);
  const captured = await readPredecessor();
  assert.equal(captured.episodeId, acceptedFriendsEpisode(pair, localProfileId, peerProfileId));
  assert.equal(captured.entry.active.sendRevision, 11);
  await storage.close();
  storage = openSQLite(path);
  assert.equal((await readPredecessor(nowMs + 10_001)).entry.digest, input.digest);
  assert.deepEqual(await directRoutes(storage, nowMs + 10_001), []);
  assert.deepEqual(await list(storage, { nowMs: nowMs + 10_001 }), []);
  assert.equal((await readPredecessor(nowMs + 10_001)).state, 'captured');
  await assert.rejects(storage.transaction(async tx => {
    await queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs: nowMs + 10_002 });
    throw new Error('injected rollback after revocation');
  }), /injected rollback/);
  assert.equal((await readPredecessor(nowMs + 10_001)).state, 'captured');
  await queue(storage, { nowMs: nowMs + 10_002 });
  assert.equal(await readPredecessor(nowMs + 10_003), null);
  const raw = await storage.transaction(tx => tx.getState('friends-reauth-predecessors', localProfileId));
  assert.equal(JSON.parse(raw.toString('utf8')).entries[0].state, 'revoked');
});

test('EAR-15 predecessor fails closed for legacy expiry, changed pair, and malformed protected record', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = directOffer(92);
  const pairStore = { async readPairFromTransaction() { return null; } };
  assert.equal(await track(storage, input), true);
  assert.equal(await observe(storage, input), true);
  assert.equal(await storage.transaction(tx => captureFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 1, pairStore })), false);
  assert.equal(await storage.transaction(tx => captureFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 301, pairStore })), false);
  assert.equal(await storage.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 301 })), null);
  await storage.transaction(tx => tx.putState('friends-reauth-predecessors', localProfileId,
    Buffer.from('{"version":2,"entries":[]}')));
  await assert.rejects(storage.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 301 })), /Invalid protected Friends reauthorization predecessor/);
});

test('exact direct route provenance and observation survive reopening past first-contact expiry', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-consent-direct-'));
  const path = join(directory, 'direct.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const input = directOffer(32);
  const { direct, ...legacy } = input;
  assert.equal(await track(storage, legacy), true);
  assert.equal(await observe(storage, input), false, 'legacy entry has no authenticated pin or authority');
  assert.deepEqual(await directRoutes(storage), []);
  assert.equal(await track(storage, { ...input, nowMs: input.job.expiresAtMs }), false);
  assert.equal(await track(storage, input), true, 'fresh matching evidence can qualify the same live offer');
  assert.equal(await retire(storage, input), false, 'an inactive unconfirmed candidate can still later become active');
  const [candidate] = await directRoutes(storage);
  assert.deepEqual(candidate.direct, direct);
  assert.equal(candidate.active, undefined);
  assert.equal(await observe(storage, input, { binding: id(68) }), false);
  assert.equal(await observe(storage, input, { sendRevision: 0 }), false);
  assert.equal(await observe(storage, input, { expiresAtMs: input.routeExpiresAtMs + 1 }), false);
  assert.equal(await observe(storage, input), true);
  assert.equal(await observe(storage, input), true);
  assert.equal(await track(storage, input), true, 'matching retries preserve prior observations');
  assert.equal(await track(storage, { ...input, direct: { ...direct,
    authority: { ...direct.authority, grantRevision: direct.authority.grantRevision + 1 } } }), false);
  assert.equal(await observe(storage, input, { observedAtMs: nowMs }), false);
  assert.equal(await observe(storage, input, { sendRevision: 12, observedAtMs: nowMs + 3 }), false);
  assert.equal(await observe(storage, input, { expiresAtMs: input.routeExpiresAtMs - 2, observedAtMs: nowMs + 3 }), true);
  assert.equal(await observe(storage, input, { observedAtMs: nowMs + 4 }), false, 'the same offer cannot extend an observation');

  await storage.close();
  storage = openSQLite(path);
  const afterRequestExpiry = input.job.expiresAtMs + 1;
  const [active] = await directRoutes(storage, afterRequestExpiry);
  assert.deepEqual(active, { ...candidate, active: { sendRevision: 11, receiveRevision: 13,
    observedAtMs: nowMs + 3, expiresAtMs: input.routeExpiresAtMs - 2 } });
  assert.deepEqual(await directRoute(storage, input, afterRequestExpiry), active);
  assert.equal((await directRoute(storage, input, active.active.expiresAtMs)).active, undefined);
  assert.equal(await directRoute(storage, input, input.routeExpiresAtMs), null);
});

test('atomic block and an authenticated inactive observation both retire direct use without impairing revocation', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = directOffer(33);
  const other = directOffer(34);
  assert.equal(await track(storage, input), true);
  assert.equal(await track(storage, other), true);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx, sampleObservation(input)), true);
    throw new Error('fixture rollback after active observation');
  }), /fixture rollback/);
  assert.equal((await directRoute(storage, input)).active, undefined);
  assert.equal(await observe(storage, input), true);
  assert.equal(await observe(storage, other), true);
  assert.equal(await retire(storage, input, { binding: id(99) }), false);
  assert.equal(await retire(storage, input), true);
  assert.equal(await retire(storage, input), false);
  assert.equal(await directRoute(storage, input, nowMs + 3), null);
  assert.equal(await observe(storage, input, { observedAtMs: nowMs + 3 }), false);
  assert.equal(await track(storage, input), false);
  assert.deepEqual((await directRoutes(storage, nowMs + 3)).map(item => item.digest), [other.digest]);

  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs: nowMs + 4 }), 2);
    throw new Error('fixture rollback after block');
  }), /fixture rollback/);
  assert.equal((await directRoute(storage, other, nowMs + 4)).active.sendRevision, 11);
  assert.equal(await queue(storage, { nowMs: nowMs + 4 }), 2);
  assert.deepEqual(await directRoutes(storage, nowMs + 4), []);
  const revocable = await list(storage, { nowMs: nowMs + 4 });
  assert.deepEqual(revocable.map(item => item.digest), [input.digest, other.digest]);
  assert.ok(revocable.every(item => !Object.hasOwn(item, 'direct') && !Object.hasOwn(item, 'active') && !Object.hasOwn(item, 'retired')));
});

test('direct route provenance refuses another job, noncanonical pin, and changed stored binding', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = directOffer(35);
  await assert.rejects(track(storage, { ...input, direct: { ...input.direct, pin: `${input.direct.pin.slice(0, -1)}=` } }),
    /Invalid protected Friends consent revocation index/);
  assert.equal(await track(storage, { ...input, job: { ...input.job, acceptanceDigest: id(125) } }), false);
  assert.equal(await track(storage, input), true);
  await storage.transaction(async tx => {
    const raw = await tx.getState(namespace, localProfileId);
    const value = JSON.parse(raw.toString('utf8'));
    value.entries[0].direct.context.selectionRevision++;
    await tx.putState(namespace, localProfileId, Buffer.from(JSON.stringify(value)));
  });
  await assert.rejects(directRoutes(storage), /Invalid protected Friends consent revocation index/);
});

function siblingOffer(number, bootstrapRole, requestId = id(number + 1000), overrides = {}) {
  const legacy = directOffer(number);
  const job = { kind: 'sibling', localProfileId, peerProfileId, localDeviceId, peerDeviceId,
    requestId, pairRevision: 3, friendSinceMs: nowMs - 100, expiresAtMs: nowMs + 6000,
    route: legacy.job.route, selectionRevision: 7, ...overrides };
  const direct = { context: job, pin: legacy.direct.pin, authority: legacy.direct.authority, bootstrapRole,
    binding: siblingConsentBinding(job, bootstrapRole) };
  return { ...legacy, job, direct };
}

test('EAR-15 sibling predecessor requires the exact current friendship episode', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const input = siblingOffer(93, 'initiator');
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 3,
    changedAtMs: nowMs - 100, friendSinceMs: nowMs - 100, requests: [{ requestId: id(82), requestDigest: id(83),
      senderProfileId: localProfileId, recipientProfileId: peerProfileId, issuedAtMs: nowMs - 200,
      expiresAtMs: nowMs + 1000, status: 'accepted' }] };
  const pairStore = { async readPairFromTransaction() { return { pair }; } };
  assert.equal(await track(storage, input), true);
  assert.equal(await observe(storage, input), true);
  assert.equal(await storage.transaction(tx => captureFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 1, pairStore })), true);
  const captured = await storage.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 10_001 }));
  assert.equal(captured.episodeId, acceptedFriendsEpisode(pair, localProfileId, peerProfileId));
  assert.equal(captured.entry.direct.context.kind, 'sibling');
  assert.equal(await storage.transaction(tx => captureFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId, digest: input.digest, nowMs: nowMs + 10_001, pairStore })), false);
});

test('sibling promotion retains an exact durable role and attempt alongside unchanged first-contact provenance', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-sibling-direct-'));
  const path = join(directory, 'direct.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const legacy = directOffer(40);
  const sibling = siblingOffer(41, 'receiver');
  const { direct, ...unqualified } = sibling;
  const readRaw = () => storage.transaction(async tx => JSON.parse((await tx.getState(namespace, localProfileId)).toString('utf8')));
  assert.equal(await track(storage, legacy), true);
  const previous = (await readRaw()).entries[0];
  assert.equal(await track(storage, unqualified), true);
  assert.equal(await observe(storage, sibling), false);
  assert.equal(await track(storage, sibling), true);
  assert.equal(await observe(storage, sibling), true);
  assert.deepEqual((await readRaw()).entries[0], previous);
  assert.equal(await track(storage, siblingOffer(41, 'initiator')), false);

  await storage.close();
  storage = openSQLite(path);
  const restored = await directRoute(storage, sibling, nowMs + 2);
  assert.deepEqual(restored.direct, direct);
  assert.equal(restored.active.receiveRevision, 13);
  assert.equal(await directRoute(storage, sibling, sibling.job.expiresAtMs), null);
  assert.equal(await queue(storage, { nowMs: sibling.job.expiresAtMs }), 2);
  const revoked = await list(storage, { nowMs: sibling.job.expiresAtMs });
  assert.deepEqual(revoked.map(item => item.digest), [legacy.digest, sibling.digest]);
  assert.ok(revoked.every(item => !Object.hasOwn(item, 'direct')));
});

test('sibling provenance rejects a different exact attempt and detects persisted role changes', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const sibling = siblingOffer(42, 'initiator');
  assert.throws(() => siblingConsentBinding({ ...sibling.job, requestDigest: id(70) }, 'initiator'),
    /Invalid protected Friends consent revocation index/);
  assert.throws(() => siblingConsentBinding(sibling.job, undefined), /Invalid protected Friends consent revocation index/);
  const reordered = { ...sibling.job, route };
  assert.equal(siblingConsentBinding(reordered, 'initiator'), sibling.direct.binding);
  assert.equal(await track(storage, { ...sibling, job: { ...sibling.job, selectionRevision: 8 } }), false);
  assert.equal(await track(storage, sibling), true);
  assert.equal(await track(storage, siblingOffer(42, 'initiator', id(100))), false);
  await storage.transaction(async tx => {
    const raw = await tx.getState(namespace, localProfileId);
    const value = JSON.parse(raw.toString('utf8'));
    value.entries[0].direct.bootstrapRole = 'receiver';
    await tx.putState(namespace, localProfileId, Buffer.from(JSON.stringify(value)));
  });
  await assert.rejects(directRoutes(storage), /Invalid protected Friends consent revocation index/);
});

test('a sibling observation consumes its exact operation and preserves a newer same-device attempt', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const { scope } = siblingFixture();
  const { roster } = scope;
  const [pending] = await storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, scope));
  assert.equal(pending.peerDeviceId, peerDeviceId);
  const observeAttempt = async (number, attemptId) => {
    const offer = siblingOffer(number, 'initiator', attemptId, { route: roster.route, pairRevision: roster.pairRevision,
      friendSinceMs: roster.friendSinceMs, selectionRevision: roster.selectionRevision });
    offer.direct.authority = roster.authority;
    assert.equal(await track(storage, offer), true);
    assert.equal(await observe(storage, offer), true);
  };
  const storedOperations = () => storage.transaction(async tx => {
    const stored = await siblingIntents.readSiblingJobs(tx, { localProfileId, localDeviceId, peerProfileId });
    return stored.jobs.map(job => job.operationId);
  });
  await observeAttempt(43, id(43));
  assert.ok((await storedOperations()).includes(pending.operationId));
  await observeAttempt(44, pending.operationId);
  assert.equal((await storedOperations()).includes(pending.operationId), false);
});

function refreshTerms(original, digest, overrides) {
  return { localProfileId, anchorDigest: original.digest, digest,
    authority: { ...original.direct.authority, peerRosterHead: id(71) },
    challengeExpiresAtMs: nowMs + 20, routeExpiresAtMs: nowMs + 900, nowMs: nowMs + 3, ...overrides };
}

function refreshActivation(proposal, overrides) {
  return { localProfileId, anchorDigest: proposal.anchorDigest, digest: proposal.digest, nowMs: nowMs + 30,
    sendRevision: 12, receiveRevision: 14, expiresAtMs: proposal.routeExpiresAtMs, ...overrides };
}

test('refresh retains the exact retired anchor, activates atomically and preserves original receipt provenance', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-consent-refresh-'));
  const path = join(directory, 'refresh.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const original = directOffer(60);
  const proposal = refreshTerms(original, id(61));
  const activate = input => storage.transaction(tx => activateFriendsConsentRefreshFromTransaction(tx, input));
  const stage = input => storage.transaction(tx => stageFriendsConsentRefreshFromTransaction(tx, input));
  const anchors = now => storage.transaction(tx => listFriendsConsentRefreshAnchorsFromTransaction(tx, { localProfileId, nowMs: now }));
  const anchor = (digest, now) => storage.transaction(tx =>
    readFriendsConsentRefreshAnchorFromTransaction(tx, { localProfileId, digest, nowMs: now }));
  const readProposal = ({ anchorDigest, digest }, now) => storage.transaction(tx =>
    readFriendsConsentRefreshProposalFromTransaction(tx, { localProfileId, anchorDigest, digest, nowMs: now }));
  const origin = (digest, now) => storage.transaction(tx =>
    readFriendsConsentReceiptOriginFromTransaction(tx, { localProfileId, digest, nowMs: now }));

  assert.equal(await track(storage, original), true);
  assert.deepEqual(await anchors(nowMs + 3), []);
  assert.equal(await stage(proposal), false, 'unconfirmed entries cannot authorize refresh');
  assert.equal(await observe(storage, original, { expiresAtMs: nowMs + 100 }), true);
  assert.equal(await retire(storage, original), true);
  assert.equal(await directRoute(storage, original, nowMs + 3), null);
  assert.deepEqual((await anchors(nowMs + 3)).map(entry => entry.digest), [original.digest]);
  assert.equal(await stage({ ...proposal, authority: original.direct.authority }), false);
  assert.equal(await stage({ ...proposal, authority: { ...proposal.authority, grantRevision: 7 } }), false);
  assert.equal(await stage({ ...proposal, authority: { ...proposal.authority, grantId: 'different-grant' } }), false);
  assert.equal(await stage({ ...proposal, routeExpiresAtMs: original.routeExpiresAtMs + 1 }), false);
  assert.equal(await stage(proposal), true);
  assert.equal(await stage(proposal), true);
  assert.equal(await directRoute(storage, proposal, nowMs + 3), null);
  assert.equal(await origin(proposal.digest, nowMs + 3), null);
  assert.equal(await observe(storage, { ...proposal, direct: original.direct }, { observedAtMs: nowMs + 4 }), false);
  assert.deepEqual((await anchors(nowMs + 3)).map(entry => entry.digest), [original.digest]);

  await storage.close();
  storage = openSQLite(path);
  const staged = await readProposal(proposal, nowMs + 30);
  assert.equal(staged.active, undefined);
  assert.equal(staged.refreshOf, original.digest);
  assert.equal(staged.receiptOriginDigest, original.digest);
  assert.equal(staged.challengeExpiresAtMs, proposal.challengeExpiresAtMs);
  assert.deepEqual(staged.direct, { ...original.direct, authority: proposal.authority });
  const activation = refreshActivation(proposal);
  assert.equal(await activate({ ...activation, receiveRevision: 15 }), false);
  assert.equal(await activate({ ...activation, expiresAtMs: proposal.routeExpiresAtMs + 1 }), false);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await activateFriendsConsentRefreshFromTransaction(tx, activation), true);
    throw new Error('fixture activation rolled back');
  }), /activation rolled back/);
  assert.deepEqual(await readProposal(proposal, nowMs + 30), staged);
  assert.equal((await anchor(original.digest, nowMs + 30)).digest, original.digest);

  assert.equal(await activate(activation), true);
  assert.equal(await activate(activation), true);
  assert.equal(await anchor(original.digest, nowMs + 30), null);
  assert.equal(await readProposal(proposal, nowMs + 30), null);
  const [current] = await anchors(nowMs + 30);
  assert.equal(current.digest, proposal.digest);
  assert.deepEqual(await directRoute(storage, proposal, nowMs + 30), current);
  const historical = await origin(proposal.digest, nowMs + 200);
  assert.equal(historical.digest, original.digest);
  assert.equal(historical.active.expiresAtMs, nowMs + 100, 'old observation and original lease are distinct');
  assert.equal(historical.routeExpiresAtMs, original.routeExpiresAtMs);

  const next = refreshTerms(current, id(62), { nowMs: nowMs + 40, challengeExpiresAtMs: nowMs + 100,
    routeExpiresAtMs: nowMs + 700, authority: { ...current.direct.authority, localRosterHead: id(72) } });
  assert.equal(await stage(next), true);
  assert.equal(await activate(refreshActivation(next, { nowMs: nowMs + 50, sendRevision: 13, receiveRevision: 15 })), true);
  const [latest] = await anchors(nowMs + 50);
  assert.equal(latest.refreshOf, proposal.digest);
  assert.equal(latest.receiptOriginDigest, original.digest);
  assert.equal((await origin(next.digest, nowMs + 250)).digest, original.digest);
  assert.equal(await origin(proposal.digest, nowMs + 250), null);
  await list(storage, { nowMs: next.routeExpiresAtMs });
  assert.deepEqual(await anchors(next.routeExpiresAtMs), [], 'pruning a successor cannot restore any superseded ancestor');
});

test('a rotated challenge leaves an expired proposal revocable and rejects its delayed activation', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const original = directOffer(64);
  assert.equal(await track(storage, original), true);
  assert.equal(await observe(storage, original), true);
  const first = refreshTerms(original, id(65), { nowMs: nowMs + 40 });
  const replacement = refreshTerms(original, id(66), { nowMs: nowMs + 40, challengeExpiresAtMs: nowMs + 80 });
  const stage = input => storage.transaction(tx => stageFriendsConsentRefreshFromTransaction(tx, input));
  const activate = input => storage.transaction(tx => activateFriendsConsentRefreshFromTransaction(tx, input));
  const readProposal = ({ digest, anchorDigest }, now) => storage.transaction(tx =>
    readFriendsConsentRefreshProposalFromTransaction(tx, { localProfileId, digest, anchorDigest, nowMs: now }));
  assert.equal(await stage(first), true, 'a protected worker may recover an offer after its challenge expires');
  assert.ok(await readProposal(first, nowMs + 40));
  assert.equal(await stage({ ...replacement, nowMs: nowMs + 5 }), false);
  assert.equal(await stage(replacement), true);
  assert.equal(await stage(first), false);
  assert.equal(await readProposal(first, nowMs + 40), null);
  assert.ok(await readProposal(replacement, nowMs + 40));
  assert.equal(await activate(refreshActivation(first, { nowMs: nowMs + 40 })), false);
  assert.equal(await queue(storage, { nowMs: nowMs + 50 }), 3);
  assert.equal(await readProposal(replacement, nowMs + 50), null);
  assert.equal(await activate(refreshActivation(replacement, { nowMs: nowMs + 50 })), false);
  const revocable = await list(storage, { nowMs: nowMs + 50 });
  assert.deepEqual(revocable.map(entry => entry.digest), [original.digest, first.digest, replacement.digest]);
  assert.ok(revocable.every(entry => !Object.hasOwn(entry, 'superseded') && !Object.hasOwn(entry, 'receiptOriginDigest')));
});

test('a completed historical refresh is durable only as an anchor and keeps the first receipt origin', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-consent-historical-refresh-'));
  const path = join(directory, 'refresh.sqlite');
  let storage = openSQLite(path);
  t.after(async () => { await storage.close(); rmSync(directory, { recursive: true }); });
  const original = directOffer(67);
  const missed = refreshTerms(original, id(68));
  const stage = input => storage.transaction(tx => stageFriendsConsentRefreshFromTransaction(tx, input));
  const activate = input => storage.transaction(tx => activateFriendsConsentRefreshFromTransaction(tx, input));
  const remember = input => storage.transaction(tx => rememberHistoricalFriendsConsentRefreshFromTransaction(tx, input));
  const find = (anchorDigest, now) => storage.transaction(tx =>
    findFriendsConsentRefreshProposalFromTransaction(tx, { localProfileId, anchorDigest, nowMs: now }));
  const anchors = now => storage.transaction(tx => listFriendsConsentRefreshAnchorsFromTransaction(tx, { localProfileId, nowMs: now }));
  const origin = (digest, now) => storage.transaction(tx =>
    readFriendsConsentReceiptOriginFromTransaction(tx, { localProfileId, digest, nowMs: now }));
  const historical = { localProfileId, anchorDigest: missed.anchorDigest, digest: missed.digest, nowMs: nowMs + 30,
    sendRevision: 12, receiveRevision: 14, routeExpiresAtMs: missed.routeExpiresAtMs };

  assert.equal(await track(storage, original), true);
  assert.equal(await observe(storage, original), true);
  assert.equal(await retire(storage, original), true);
  assert.equal(await find(original.digest, nowMs + 30), null);
  assert.equal(await remember(historical), false);
  assert.equal(await stage(missed), true);
  assert.equal((await find(original.digest, nowMs + 30)).digest, missed.digest, 'expired challenge still permits authenticated lookup');
  assert.equal(await find(original.digest, missed.routeExpiresAtMs), null);
  assert.equal(await remember({ ...historical, routeExpiresAtMs: missed.routeExpiresAtMs - 1 }), false);
  assert.equal(await remember({ ...historical, routeExpiresAtMs: missed.routeExpiresAtMs + 1 }), false);
  assert.equal(await remember({ ...historical, receiveRevision: historical.receiveRevision + 1 }), false);
  assert.equal(await remember({ ...historical, anchorDigest: id(99) }), false);
  assert.equal(await remember({ ...historical, nowMs: missed.routeExpiresAtMs }), false);
  await assert.rejects(storage.transaction(async tx => {
    assert.equal(await rememberHistoricalFriendsConsentRefreshFromTransaction(tx, historical), true);
    throw new Error('fixture historical commit aborted');
  }), /historical commit aborted/);
  assert.equal((await find(original.digest, nowMs + 30)).digest, missed.digest);
  assert.deepEqual((await anchors(nowMs + 30)).map(entry => entry.digest), [original.digest]);

  assert.equal(await remember(historical), true);
  await storage.close();
  storage = openSQLite(path);
  assert.equal(await remember(historical), true);
  assert.equal(await remember({ ...historical, routeExpiresAtMs: missed.routeExpiresAtMs - 1 }), false);
  assert.equal(await find(original.digest, nowMs + 40), null);
  assert.equal(await activate(refreshActivation(missed, { nowMs: nowMs + 40 })), false, 'historical completion cannot install delivery');
  assert.equal(await directRoute(storage, missed, nowMs + 40), null);
  assert.deepEqual(await directRoutes(storage, nowMs + 40), []);
  assert.equal(await origin(missed.digest, nowMs + 40), null);
  const [anchor] = await anchors(nowMs + 40);
  assert.equal(anchor.digest, missed.digest);
  assert.equal(anchor.refreshOf, original.digest);
  assert.equal(anchor.active.sendRevision, historical.sendRevision);
  assert.equal(anchor.active.receiveRevision, historical.receiveRevision);

  const next = refreshTerms(anchor, id(69), { nowMs: nowMs + 40, challengeExpiresAtMs: nowMs + 100,
    routeExpiresAtMs: nowMs + 700, authority: { ...anchor.direct.authority, localRosterHead: id(73) } });
  assert.equal(await stage(next), true);
  assert.equal(await activate(refreshActivation(next, { nowMs: nowMs + 50, sendRevision: 13, receiveRevision: 15 })), true);
  assert.equal((await origin(next.digest, nowMs + 50)).digest, original.digest);
  assert.equal(await remember({ ...historical, nowMs: nowMs + 50 }), false, 'superseded history cannot become the current anchor');
});

test('historical lookup and completion reject a superseded proposal or pending revocation', async t => {
  const storage = openSQLite();
  t.after(() => storage.close());
  const original = directOffer(74);
  const old = refreshTerms(original, id(75));
  const latest = refreshTerms(original, id(76), { nowMs: nowMs + 40, challengeExpiresAtMs: nowMs + 50 });
  const stage = input => storage.transaction(tx => stageFriendsConsentRefreshFromTransaction(tx, input));
  const find = () => storage.transaction(tx =>
    findFriendsConsentRefreshProposalFromTransaction(tx, { localProfileId, anchorDigest: original.digest, nowMs: nowMs + 45 }));
  const remember = proposal => storage.transaction(tx => rememberHistoricalFriendsConsentRefreshFromTransaction(tx, {
    localProfileId, anchorDigest: proposal.anchorDigest, digest: proposal.digest, nowMs: nowMs + 45,
    sendRevision: 12, receiveRevision: 14, routeExpiresAtMs: proposal.routeExpiresAtMs,
  }));

  assert.equal(await track(storage, original), true);
  assert.equal(await observe(storage, original), true);
  assert.equal(await stage(old), true);
  assert.equal(await stage(latest), true);
  assert.equal((await find()).digest, latest.digest);
  assert.equal(await remember(old), false);
  assert.equal(await queue(storage, { nowMs: nowMs + 45 }), 3);
  assert.equal(await find(), null);
  assert.equal(await remember(latest), false);
});
