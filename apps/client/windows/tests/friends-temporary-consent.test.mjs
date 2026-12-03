import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { saveFirstContactReturnFromTransaction, firstContactReturnBinding } from '../electron/friends-first-contact-return.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { createTemporaryConsentPacing } from '../electron/friends-temporary-consent-worker.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { stageTemporaryAcceptedConsentFromTransaction, listTemporaryConsentsFromTransaction,
  readCurrentTemporaryConsentFromTransaction, isTemporaryConsentPairCurrentFromTransaction,
  readTemporaryConsentLocatorFromTransaction, saveTemporaryConsentFromTransaction,
  updateTemporaryConsentRefreshFromTransaction } from '../electron/friends-temporary-consent.cjs';

const id = value => value.toString(16).padStart(64, '0');
const now = 1_800_000_000_000;
const initialExpiry = now + 10_000;
const routeExpiry = now + 30_000;
const offer = { digest: id(20), challengeExpiresAtMs: now + 5_000, routeExpiresAtMs: routeExpiry };
const active = { sendRevision: 7, receiveRevision: 8, expiresAtMs: routeExpiry };

test('consent attempts rotate in the selected room and give pending revocations priority', () => {
  const pacing = createTemporaryConsentPacing();
  const firstRoom = 'a'.repeat(32);
  const item = (peer, serverId = firstRoom) => ({ binding: { serverId },
    job: { localProfileId: id(1), peerProfileId: id(peer), requestId: id(peer + 10) } });
  const first = item(2), second = item(3), independent = item(4, 'b'.repeat(32));
  const entries = [first, second, independent];
  assert.equal(pacing.claim(first, now), true);
  assert.equal(pacing.claim(second, now + 9999), false);
  assert.equal(pacing.claim(independent, now + 9999), true);
  assert.deepEqual(pacing.order(entries, new Set(), now + 10000), [second, first, independent]);
  assert.deepEqual(pacing.order(entries, new Set([first]), now + 10000), [first, second, independent]);
  assert.equal(pacing.claim(second, now + 10000), true);
  assert.equal(pacing.claim(first, now + 10000), false);
});

async function fixture(t, direction = 'incoming') {
  const root = () => generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const localRoot = root();
  const peerRoot = root();
  const localProfileId = friendsProfileIdForRoot(localRoot);
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE state (key TEXT PRIMARY KEY, bytes BLOB NOT NULL) STRICT');
  const read = sqlite.prepare('SELECT bytes FROM state WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO state VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO state VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET bytes = excluded.bytes');
  const remove = sqlite.prepare('DELETE FROM state WHERE key = ?');
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); }, commit() { sqlite.exec('COMMIT'); }, rollback() { sqlite.exec('ROLLBACK'); },
    get(key) { const row = read.get(key); return row ? Buffer.from(row.bytes) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); }, close() { sqlite.close(); },
  }, localProfileId);
  t.after(() => storage.close());
  const request = { requestId: id(2), requestDigest: id(3),
    senderProfileId: direction === 'incoming' ? peerProfileId : localProfileId,
    recipientProfileId: direction === 'incoming' ? localProfileId : peerProfileId,
    issuedAtMs: now - 20, expiresAtMs: initialExpiry };
  const policy = { localProfileId, peerProfileId, policy: 'community-members', maximumRequests: 8 };
  const pending = applyFriendshipEvent({ ...policy, previous: null, nowMs: now - 10, event: { kind: 'request',
    actorProfileId: request.senderProfileId, proofKind: 'targeted-friend-code', request } });
  assert.equal(pending.decision, 'pending');
  const proof = { kind: 'accept', actorProfileId: request.recipientProfileId, actorRoot: direction === 'incoming' ? localRoot : peerRoot,
    requestId: request.requestId, requestDigest: request.requestDigest, issuedAtMs: now, signature: Buffer.alloc(64).toString('base64url') };
  const resolved = applyFriendshipEvent({ ...policy, nowMs: now, previous: pending.nextState, event: proof });
  assert.equal(resolved.decision, 'friends');
  const locator = { direction, localProfileId, localDeviceId: id(4), peerProfileId, requestId: request.requestId,
    peerDeviceId: id(5), requestDigest: request.requestDigest, expiresAtMs: request.expiresAtMs, peerRoot,
    peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'),
    temporaryRoom: { serverId: 'a'.repeat(32), authorityId: id(6), relayId: id(7), generationId: id(8) } };
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const previous = { peerRoot, peerTrust: 'tofu', pair: pending.nextState };
  const next = { ...previous, pair: resolved.nextState };
  assert.equal(await storage.transaction(async tx => {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, locator), true);
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, null, previous), true);
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, previous, next), true);
    return stageTemporaryAcceptedConsentFromTransaction(tx, { locator, proof, pair: resolved.nextState, nowMs: now, expiresAtMs: initialExpiry });
  }), true);
  return { locator, proof, pair: resolved.nextState, storage, localProfileId,
    list: (nowMs = now) => storage.transaction(tx => listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs })),
    read: (entry, nowMs = now) => storage.transaction(tx => readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId, entry, nowMs })),
    historical: (entry, nowMs) => storage.transaction(tx => readTemporaryConsentLocatorFromTransaction(tx, { localProfileId, entry, nowMs })),
    pairCurrent: (entry, nowMs) => storage.transaction(tx => isTemporaryConsentPairCurrentFromTransaction(tx, { storage, localProfileId, entry, nowMs })),
    save: (entry, changes, nowMs = now) => storage.transaction(tx => saveTemporaryConsentFromTransaction(tx, { localProfileId, entry, nowMs, ...changes })),
    async block(at) {
      const { nextState } = applyFriendshipEvent({ ...policy, nowMs: at, previous: next.pair,
        event: { kind: 'block', actorProfileId: localProfileId, expectedRevision: next.pair.revision } });
      assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, next, { ...next, pair: nextState }), true);
    },
  };
}

test('only the exact live job can stage a consent offer and install its active route', async t => {
  for (const direction of ['incoming', 'outgoing']) {
    await t.test(direction, async subtest => {
      const f = await fixture(subtest, direction);
      const [entry] = await f.list();
      assert.deepEqual(entry.binding, f.locator.temporaryRoom);
      assert.equal(entry.job.acceptanceDigest, createHash('sha256').update(JSON.stringify(f.proof)).digest('hex'));
      assert.equal(entry.job.returnBinding, firstContactReturnBinding(f.locator));
      assert.deepEqual(await f.read(entry), f.locator);
      assert.equal(await f.read({ ...entry, binding: { ...entry.binding, generationId: id(30) } }), null);
      assert.equal(await f.save(entry, { offer, active }), null, 'the offer has to commit before the confirmation');
      const withOffer = await f.save(entry, { offer });
      assert.equal(await f.read(entry), null, 'the original entry is no longer current');
      assert.equal(await f.save(entry, { offer }), null, 'a stale writer cannot overwrite the current entry');
      assert.equal(await f.read(withOffer, initialExpiry), null);
      assert.equal(await f.pairCurrent(withOffer, initialExpiry), true);
      assert.deepEqual(await f.historical(withOffer, initialExpiry), f.locator);
      const installed = await f.save(withOffer, { active });
      assert.deepEqual(await f.read(installed, initialExpiry), f.locator);
      assert.equal(await f.read(installed, routeExpiry), null);
      assert.deepEqual(await f.list(routeExpiry), []);
      const raw = await f.storage.transaction(tx => tx.getState('friends-temp-accepted-consent', f.localProfileId));
      assert.deepEqual(JSON.parse(raw), { version: 1, entries: [installed] });
      raw.fill(0);
    });
  }
});

test('offer replacement requires an expired challenge and CAS, and never replaces an installed route', async t => {
  const f = await fixture(t);
  const [entry] = await f.list();
  const storedOffer = await f.save(entry, { offer });
  const renewalAt = offer.challengeExpiresAtMs;
  const replacement = { ...offer, digest: id(24), challengeExpiresAtMs: renewalAt + 1_000 };
  assert.equal(await f.save(storedOffer, { offer: replacement, replaceExpiredOffer: true }, renewalAt - 1), null);
  assert.equal(await f.save(storedOffer, { offer: replacement }, renewalAt), null);
  const renewed = await f.save(storedOffer, { offer: replacement, replaceExpiredOffer: true }, renewalAt);
  assert.deepEqual(renewed.offer, replacement);
  assert.equal(await f.save(storedOffer, { active }, renewalAt), null);
  const installed = await f.save(renewed, { active }, renewalAt);
  assert.ok(installed);
  assert.equal(await f.save(installed, { offer: { ...offer, digest: id(25), challengeExpiresAtMs: renewalAt + 2_000 },
    replaceExpiredOffer: true }, renewalAt + 1_000), null);
});

test('an invalidated friendship closes active use and retains only exact offer provenance for revocation', async t => {
  const f = await fixture(t);
  const [entry] = await f.list();
  const withOffer = await f.save(entry, { offer });
  const installed = await f.save(withOffer, { active });
  const at = initialExpiry + 1;
  assert.equal(await f.pairCurrent(installed, at), true);
  await f.block(at);
  assert.equal(await f.pairCurrent(installed, at), false);
  assert.equal(await f.read(installed, at), null);
  assert.deepEqual(await f.historical(installed, at), f.locator);
  const revoked = await f.save(installed, { revoked: true }, at);
  assert.deepEqual(revoked, { ...installed, revoked: true });
  assert.equal(await f.historical(revoked, at), null);
  assert.equal(await f.save(revoked, { active }, at), null);
  assert.deepEqual(await f.list(at), [revoked]);
  assert.deepEqual(await f.list(routeExpiry), []);
});

test('a same-room roster refresh keeps the exact old terms until both observed revisions advance', async t => {
  const f = await fixture(t);
  const [entry] = await f.list();
  const before = await f.save(await f.save(entry, { offer }), { active });
  const localRosterHead = id(44);
  const oldHeads = { localRosterHead, peerRosterHead: id(45) };
  const rosterHeads = { localRosterHead, peerRosterHead: id(46) };
  const afterRequest = initialExpiry + 1;
  const update = (stored, change, nowMs = afterRequest) => f.storage.transaction(tx =>
    updateTemporaryConsentRefreshFromTransaction(tx, { storage: f.storage, localProfileId: f.localProfileId,
      entry: stored, nowMs, ...change }));
  const seeded = await update(before, { rosterHeads: oldHeads });
  const proposed = { ...offer, digest: id(51), challengeExpiresAtMs: afterRequest + 5000 };
  const switched = { sendRevision: active.sendRevision + 1, receiveRevision: active.receiveRevision + 1, expiresAtMs: routeExpiry - 1000 };
  assert.deepEqual(seeded.offer, offer);
  assert.deepEqual(seeded.active, active);
  assert.equal(await update(seeded, { rosterHeads, active: switched }), null, 'cannot install an unpersisted offer');
  assert.equal(await update(before, { rosterHeads, offer: proposed }), null, 'stale anchor cannot write');
  const pending = await update(seeded, { rosterHeads, offer: proposed });
  assert.deepEqual(pending.refresh, { offer: proposed, rosterHeads });
  assert.deepEqual(pending.offer, offer);
  assert.deepEqual(pending.active, active);
  assert.equal(await update(pending, { rosterHeads: oldHeads, active: switched }), null);
  assert.equal(await update(pending, { rosterHeads, active: { ...switched, receiveRevision: active.receiveRevision } }), null);
  const installed = await update(pending, { rosterHeads, active: switched });
  assert.deepEqual(installed, { ...seeded, offer: proposed, rosterHeads, active: switched });
  assert.deepEqual(await f.read(installed, afterRequest), f.locator);
  assert.equal(await f.read(pending, afterRequest), null);
  await f.block(afterRequest + 1);
  assert.equal(await update(installed, { rosterHeads: { ...rosterHeads, peerRosterHead: id(47) },
    offer: { ...proposed, digest: id(52) } }, afterRequest + 2), null);
  assert.equal(await f.read(installed, afterRequest + 2), null);
});
