import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import acceptedConsent from '../electron/friends-accepted-consent.cjs';
import temporaryConsent from '../electron/friends-temporary-consent.cjs';
import crossedConsent from '../electron/friends-crossed-consent.cjs';
import signalBinding from '../electron/dm-signal-binding.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import resolutionInbox from '../electron/friends-first-contact-resolution-inbox.cjs';
import resolutionScanner from '../electron/friends-resolution-inbox-worker.cjs';
import returnStore from '../electron/friends-first-contact-return.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import relaySelections from '../electron/friends-relay-selections.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import identity from '../electron/friends-root-public.cjs';
import proofProtocol from '../electron/friends-request-proof.cjs';
import relationshipProof from '../electron/friends-relationship-proof.cjs';

const { DMTransactionalState } = transactional;
const { DMSignalPacketRejected } = signalBinding;
const { commitFirstContactResolutionPacket, createFirstContactResolutionOpener,
  encodeFirstContactResolutionPacket, loadFirstContactResolutionReceipt, markFirstContactResolutionAcknowledged } = resolutionInbox;
const { listIncomingFriendResolutions } = resolutionScanner;
const { firstContactReturnBinding, loadFirstContactReturn, saveFirstContactReturnFromTransaction } = returnStore;
const { listPendingAcceptedConsentsFromTransaction } = acceptedConsent;
const { listTemporaryConsentsFromTransaction } = temporaryConsent;
const { FriendsPairStore } = pairs;
const { FriendsRelaySelections } = relaySelections;
const { friendsProfileIdForRoot } = identity;
const { preparePrivateFriendRequest, preparePrivateFriendResolution } = proofProtocol;
const { saveFriendsRelationshipRequestFromTransaction, readFriendsRelationshipEvidenceFromTransaction } = relationshipProof;
const nowMs = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const namespace = 'friends-resolution-inbox';

function identityFixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  return { root, privateKey, profileId: friendsProfileIdForRoot(root) };
}

function signedRequest(sender, recipientProfileId, fields) {
  const prepared = preparePrivateFriendRequest({ ...fields, senderRoot: sender.root,
    senderProfileId: sender.profileId, recipientProfileId });
  return { proof: { ...prepared.proof, signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') },
    requestDigest: createHash('sha256').update(prepared.frame).digest('hex') };
}

function setup(kind = 'accept', localIsCanonical = false, retainRequest = false) {
  let local = identityFixture();
  let peer = identityFixture();
  if (localIsCanonical && local.profileId > peer.profileId) [local, peer] = [peer, local];
  const request = { requestId: id(3), requestDigest: id(4), senderProfileId: local.profileId,
    recipientProfileId: peer.profileId, issuedAtMs: nowMs - 3000, expiresAtMs: nowMs + 20_000, status: 'pending' };
  const signedInput = retainRequest ? signedRequest(local, peer.profileId, request) : null;
  if (signedInput) request.requestDigest = signedInput.requestDigest;
  const signed = preparePrivateFriendResolution({ request, kind, actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  assert.ok(signed);
  const proof = { ...signed.proof, signature: sign(null, signed.frame, peer.privateKey).toString('base64url') };
  const route = { origin: 'https://relay.pawtalk.net', relayId: id(5), generationId: id(6), tlsFingerprint: id(7) };
  const input = { localProfileId: local.profileId, localRoot: local.root, localDeviceId: id(1),
    peerProfileId: peer.profileId, peerDeviceId: id(2), requestId: request.requestId, envelopeId: request.requestId,
    expiresAtMs: nowMs + 10_000, route, ciphertext: Buffer.alloc(12, 7), now: () => nowMs, requireCurrent: () => true,
    policy: 'community-members', maximumRequests: 8, authorizePending: pending => pending.requestId === request.requestId };
  const locator = { direction: 'outgoing', localProfileId: input.localProfileId, localDeviceId: input.localDeviceId,
    peerProfileId: input.peerProfileId, peerDeviceId: input.peerDeviceId, requestId: input.requestId,
    requestDigest: request.requestDigest, expiresAtMs: request.expiresAtMs, peerRoot: peer.root,
    peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 44)]).toString('base64url'), route };
  const snapshot = { peerRoot: peer.root, peerTrust: 'tofu', pair: { localProfileId: local.profileId, peerProfileId: peer.profileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: request.issuedAtMs, friendSinceMs: null, requests: [request] } };
  return { input, locator, snapshot, proof, peer, requestProof: signedInput?.proof };
}

function openStore(t, profileId, path = ':memory:') {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  const listPairs = sqlite.prepare('SELECT key FROM records WHERE key >= ? AND key < ? ORDER BY key DESC LIMIT ?');
  let failReceipt = false;
  let failConsent = false;
  let failProof = false;
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) {
      (insertOnly ? insert : put).run(key, value);
      if (failReceipt && key.startsWith('state.' + namespace + '.')) throw new Error('Resolution receipt write failed');
      if (failConsent && /^state\.friends-(?:temp-)?accepted-consent\./.test(key)) throw new Error('Accepted consent write failed');
      if (failProof && key.startsWith('state.friends-relationship-proof.')) throw new Error('Acceptance proof write failed');
    },
    remove(key) { remove.run(key); },
    listFriendsPairPeers(owner, before, limit) {
      const prefix = `state.friends-pair.${owner}.`;
      return listPairs.all(prefix, prefix + (before || 'g'), limit).map(({ key }) => key.slice(prefix.length));
    },
    close() { sqlite.close(); },
  }, profileId);
  t.after(() => storage.close());
  return { storage, failReceipt: value => { failReceipt = value; }, failConsent: value => { failConsent = value; },
    failProof: value => { failProof = value; } };
}

async function seed(storage, { input, locator, snapshot, requestProof }, available = true) {
  const store = new FriendsPairStore({ storage, localProfileId: input.localProfileId });
  await storage.transaction(async tx => {
    assert.ok(await store.compareAndSetPairFromTransaction(tx, input.localProfileId, input.peerProfileId, null, snapshot));
    if (requestProof) assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { localProfileId: input.localProfileId,
      peerProfileId: input.peerProfileId, pair: snapshot.pair, proof: requestProof, nowMs }), true);
    if (available) assert.ok(await saveFirstContactReturnFromTransaction(tx, locator));
  });
  return store;
}

function openPacketFixture({ input, locator }, encoded, change = () => {}) {
  let plaintext;
  return {
    async openPacket({ tx, address, ciphertext, peerSignalPublicKey }) {
      assert.deepEqual(address, { senderProfileId: input.peerProfileId, senderDeviceId: input.peerDeviceId,
        recipientProfileId: input.localProfileId, recipientDeviceId: input.localDeviceId, envelopeId: input.envelopeId });
      assert.equal(peerSignalPublicKey, locator.peerSignalPublicKey);
      assert.deepEqual(ciphertext, input.ciphertext);
      await tx.insertState('fixture-signal', 'ratchet', Buffer.of(1));
      change();
      plaintext = Buffer.from(encoded);
      return plaintext;
    },
    wiped: () => plaintext?.every(byte => byte === 0),
  };
}

async function assertUncommitted({ input, snapshot }, storage, pairs) {
  assert.deepEqual(await pairs.readPair(input.localProfileId, input.peerProfileId), snapshot);
  assert.equal(await loadFirstContactResolutionReceipt({ ...input, storage }), null);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'ratchet')), null);
  assert.deepEqual(await storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
    { storage, localProfileId: input.localProfileId, nowMs })), []);
}

test('acceptance advances the exact pair and acknowledges one Signal open across SQLite reopen', async t => {
  const data = setup();
  const { input, proof } = data;
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-resolution-inbox-'));
  const path = join(directory, 'test.sqlite');
  const first = openStore(t, input.localProfileId, path);
  let reopened;
  const list = (store, extra) => listIncomingFriendResolutions({ store, profileId: input.localProfileId,
    localDeviceId: input.localDeviceId, now: input.now, requireCurrent: input.requireCurrent, ...extra });
  const candidate = expiresAtMs => ({ peerProfileId: input.peerProfileId, requestId: input.requestId, expiresAtMs });
  try {
    await seed(first.storage, data);
    assert.deepEqual(await list(first.storage), { items: [{ ...candidate(data.locator.expiresAtMs), pendingAck: false }], nextCursor: null });
    const opened = openPacketFixture(data, encodeFirstContactResolutionPacket(proof));
    const directConsentRoute = { ...input.route };
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, directConsentRoute,
      storage: first.storage, openPacket: opened.openPacket }),
      { status: 'committed', decision: 'friends' });
    assert.ok(opened.wiped());
    await first.storage.close();

    reopened = openStore(t, input.localProfileId, path);
    const { storage } = reopened;
    const replay = { ...input, storage, openPacket: () => assert.fail('a retained resolution entered Signal decryption') };
    const digest = createHash('sha256').update(input.ciphertext).digest('hex');
    assert.deepEqual(await loadFirstContactResolutionReceipt(replay), { digest });
    assert.equal(await loadFirstContactResolutionReceipt({ ...replay, now: () => input.expiresAtMs }), null);
    assert.deepEqual(await commitFirstContactResolutionPacket(replay), { status: 'duplicate' });
    for (const altered of [{ peerDeviceId: id(8) }, { localDeviceId: id(9) },
      { expiresAtMs: input.expiresAtMs - 1 }, { route: { ...input.route, generationId: id(11) } }]) {
      assert.equal(await loadFirstContactResolutionReceipt({ ...replay, ...altered }), null);
      assert.deepEqual(await commitFirstContactResolutionPacket({ ...replay, ...altered }), { status: 'packet-conflict' });
    }
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...replay, ciphertext: Buffer.alloc(12, 8) }),
      { status: 'packet-conflict' });
    assert.deepEqual(await storage.transaction(tx => tx.getState('fixture-signal', 'ratchet')), Buffer.of(1));
    const pair = await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
      .readPair(input.localProfileId, input.peerProfileId);
    assert.equal(pair.pair.revision, 2);
    assert.equal(pair.pair.requests[0].status, 'accepted');
    assert.deepEqual(await list(storage), { items: [{ ...candidate(input.expiresAtMs), pendingAck: true }], nextCursor: null });
    assert.deepEqual(await list(storage, { localDeviceId: id(20) }), { items: [], nextCursor: null });
    assert.equal(await markFirstContactResolutionAcknowledged({ ...replay, digest: id(21) }), false);
    assert.equal(await markFirstContactResolutionAcknowledged({ ...replay, digest, route: { ...input.route, tlsFingerprint: id(22) } }), false);
    const revoked = { transaction: (work, beforeCommit) => storage.transaction(work, () => { current = false; beforeCommit(); }) };
    let current = true;
    assert.equal(await markFirstContactResolutionAcknowledged({ ...replay, storage: revoked, digest, requireCurrent: () => current }), false);
    assert.deepEqual(await list(storage), { items: [{ ...candidate(input.expiresAtMs), pendingAck: true }], nextCursor: null });
    assert.equal(await markFirstContactResolutionAcknowledged({ ...replay, digest }), true);
    assert.equal(await markFirstContactResolutionAcknowledged({ ...replay, digest }), true);
    assert.deepEqual(await list(storage), { items: [], nextCursor: null });
    assert.deepEqual(await loadFirstContactResolutionReceipt(replay), { digest }, 'existing callers retain the durable receipt');
    const readJobs = time => storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
      { storage, localProfileId: input.localProfileId, nowMs: time }));
    assert.deepEqual(await readJobs(nowMs), [{ peerProfileId: input.peerProfileId, localDeviceId: input.localDeviceId,
      peerDeviceId: input.peerDeviceId, requestId: input.requestId, requestDigest: proof.requestDigest,
      acceptanceDigest: createHash('sha256').update(JSON.stringify(proof)).digest('hex'),
      returnBinding: firstContactReturnBinding(await loadFirstContactReturn({ storage, ...data.locator, nowMs })),
      pairRevision: 2, friendSinceMs: nowMs,
      expiresAtMs: input.expiresAtMs, direction: 'outgoing', route: input.route }]);
    assert.deepEqual(await readJobs(input.expiresAtMs), []);
    await storage.close();
    reopened = openStore(t, input.localProfileId, path);
    assert.deepEqual(await list(reopened.storage), { items: [], nextCursor: null }, 'a reopen does not bring back settled work');
  } finally {
    await first.storage.close();
    await reopened?.storage.close();
    rmSync(directory, { recursive: true });
  }
});

test('reverse acceptance retention shares the pair, Signal state and receipt transaction', async t => {
  const data = setup('accept', false, true);
  const { input, proof, snapshot, requestProof } = data;
  const { localProfileId, peerProfileId } = input;
  const { storage, failProof } = openStore(t, localProfileId);
  const pairs = await seed(storage, data);
  const accepted = { ...snapshot.pair, revision: 2, changedAtMs: nowMs, friendSinceMs: nowMs,
    requests: snapshot.pair.requests.map(row => ({ ...row, status: 'accepted' })) };
  const evidence = () => storage.transaction(tx => readFriendsRelationshipEvidenceFromTransaction(tx, {
    localProfileId, peerProfileId, pair: accepted, nowMs,
  }));
  const commit = patch => {
    const opened = openPacketFixture(data, encodeFirstContactResolutionPacket(proof));
    return commitFirstContactResolutionPacket({ ...input, storage, openPacket: opened.openPacket, ...patch });
  };
  failProof(true);
  await assert.rejects(commit(), /Acceptance proof write failed/);
  assert.equal(await evidence(), null);
  await assertUncommitted(data, storage, pairs);
  failProof(false);

  let current = true;
  const failingCommit = { transaction: (work, fence) => storage.transaction(work, () => { current = false; fence(); }) };
  assert.deepEqual(await commit({ storage: failingCommit, requireCurrent: () => current }), { status: 'authority-expired' });
  assert.equal(await evidence(), null);
  await assertUncommitted(data, storage, pairs);

  assert.deepEqual(await commit(), { status: 'committed', decision: 'friends' });
  assert.deepEqual((await evidence()).requests, [{ request: requestProof, acceptance: proof }]);
});

test('decline does not establish friendship and requires an exact outgoing locator before opening', async t => {
  const data = setup('decline');
  const { input, locator, proof } = data;
  const { storage } = openStore(t, input.localProfileId);
  const pairs = await seed(storage, data, false);
  const unusable = { ...input, storage, openPacket: () => assert.fail('an unauthenticated resolution was decrypted') };
  assert.deepEqual(await commitFirstContactResolutionPacket(unusable), { status: 'resolution-unavailable' });
  await storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, locator));
  const relabeled = { ...unusable, envelopeId: id(10) };
  assert.deepEqual(await commitFirstContactResolutionPacket(relabeled), { status: 'invalid-packet' });
  assert.equal(await loadFirstContactResolutionReceipt(relabeled), null);
  for (const altered of [{ peerDeviceId: id(8) }, { localDeviceId: id(9) }, { expiresAtMs: locator.expiresAtMs + 1 },
    { route: { ...input.route, tlsFingerprint: id(10) } }]) {
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...unusable, ...altered }), { status: 'resolution-unavailable' });
  }
  await assertUncommitted(data, storage, pairs);
  const opened = openPacketFixture(data, encodeFirstContactResolutionPacket(proof));
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, directConsentRoute: input.route, storage, openPacket: opened.openPacket }),
    { status: 'committed', decision: 'declined' });
  const pair = await pairs.readPair(input.localProfileId, input.peerProfileId);
  assert.equal(pair.pair.requests[0].status, 'declined');
  assert.equal(pair.pair.friendSinceMs, null);
  assert.deepEqual(await storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
    { storage, localProfileId: input.localProfileId, nowMs })), []);
});

test('temporary resolution keeps Signal, pair and opaque room receipt atomic through the final guard', async t => {
  const data = setup();
  const { route: publicRoute, ...input } = data.input;
  const { route: _route, ...locator } = data.locator;
  const temporaryRoom = { serverId: 'a'.repeat(32), authorityId: id(51), relayId: id(52), generationId: id(53) };
  const wrongRoom = { ...temporaryRoom, authorityId: id(54) };
  const { storage, failConsent } = openStore(t, input.localProfileId);
  const pairs = await seed(storage, { ...data, locator: { ...locator, temporaryRoom } });
  const receive = { ...input, storage, temporaryRoom, directConsentRoute: publicRoute, requireSelectedConsentRoute: true };
  const noOpen = () => assert.fail('Out-of-scope or already-committed resolution entered Signal');
  const caseInput = { ...receive, openPacket: noOpen };
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...caseInput, temporaryRoom: wrongRoom }), { status: 'resolution-unavailable' });
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...caseInput, temporaryRoom: undefined, route: publicRoute }),
    { status: 'resolution-unavailable' });
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...caseInput, route: publicRoute }), { status: 'invalid-packet' });

  const crossed = openPacketFixture(data, encodeFirstContactResolutionPacket(data.proof, id(55)));
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...receive, openPacket: crossed.openPacket }), { status: 'invalid-packet' });
  assert.ok(crossed.wiped());
  await assertUncommitted({ ...data, input: { ...input, temporaryRoom } }, storage, pairs);

  const ordinary = encodeFirstContactResolutionPacket(data.proof);
  const stale = openPacketFixture(data, ordinary);
  let valid = true;
  const lateLoss = { transaction: (work, beforeCommit) => storage.transaction(work, () => {
    valid = false;
    beforeCommit();
  }) };
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...receive, storage: lateLoss, openPacket: stale.openPacket,
    requireCurrent: () => valid }), { status: 'authority-expired' });
  assert.ok(stale.wiped());
  await assertUncommitted({ ...data, input: { ...input, temporaryRoom } }, storage, pairs);
  const consentJobs = () => storage.transaction(tx => listTemporaryConsentsFromTransaction(tx,
    { localProfileId: input.localProfileId, nowMs }));
  assert.deepEqual(await consentJobs(), []);
  failConsent(true);
  await assert.rejects(commitFirstContactResolutionPacket({ ...receive, openPacket: openPacketFixture(data, ordinary).openPacket }),
    /Accepted consent write failed/);
  await assertUncommitted({ ...data, input: { ...input, temporaryRoom } }, storage, pairs);
  assert.deepEqual(await consentJobs(), []);
  failConsent(false);

  const opened = openPacketFixture(data, ordinary);
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...receive, openPacket: opened.openPacket }),
    { status: 'committed', decision: 'friends' });
  const digest = createHash('sha256').update(input.ciphertext).digest('hex');
  assert.deepEqual(await commitFirstContactResolutionPacket(caseInput), { status: 'duplicate' });
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...caseInput, temporaryRoom: wrongRoom }), { status: 'packet-conflict' });
  assert.deepEqual(await loadFirstContactResolutionReceipt(receive), { digest });
  for (const altered of [{ temporaryRoom: wrongRoom }, { temporaryRoom: undefined, route: publicRoute }]) {
    assert.equal(await loadFirstContactResolutionReceipt({ ...receive, ...altered }), null);
    assert.equal(await markFirstContactResolutionAcknowledged({ ...receive, ...altered, digest }), false);
  }
  assert.equal(await markFirstContactResolutionAcknowledged({ ...receive, digest }), true);
  const stored = JSON.parse((await storage.transaction(tx => tx.getState(namespace,
    [input.localProfileId, input.peerProfileId, input.requestId].join('.')))).toString());
  assert.deepEqual(stored, { version: 3, localDeviceId: input.localDeviceId, peerDeviceId: input.peerDeviceId,
    envelopeId: input.envelopeId, expiresAtMs: input.expiresAtMs, temporaryScope: firstContactReturnBinding(temporaryRoom), digest });
  assert.deepEqual(await storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
    { storage, localProfileId: input.localProfileId, nowMs })), []);
  const jobs = await consentJobs();
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].job.requestId, input.requestId);
  assert.equal(jobs[0].job.direction, 'outgoing');
  assert.equal(jobs[0].offer, undefined);
  assert.equal(JSON.stringify(jobs).includes(publicRoute.origin), false);
});

test('incoming response scanning bounds skipped rows and preserves exact device and expiry across pages', async t => {
  const data = setup();
  const { input, snapshot, locator } = data;
  const { storage: store } = openStore(t, input.localProfileId);
  const pending = { ...snapshot.pair.requests[0], requestId: id(1000) };
  snapshot.pair.requests = [...Array.from({ length: 70 }, (_, index) => ({ ...pending, requestId: id(index + 10), status: 'withdrawn' })), pending];
  locator.requestId = pending.requestId;
  await seed(store, data);
  const query = { store, profileId: input.localProfileId, localDeviceId: input.localDeviceId, now: input.now, requireCurrent: input.requireCurrent };
  const first = await listIncomingFriendResolutions(query);
  assert.deepEqual(first.items, []);
  assert.ok(first.nextCursor, 'scan should pause on a bounded run of non-actionable request rows');
  assert(Object.isFrozen(first.nextCursor));
  await assert.rejects(listIncomingFriendResolutions({ ...query, cursor: first.nextCursor, localDeviceId: id(50) }), /Invalid incoming Friends resolution scope/);
  const second = await listIncomingFriendResolutions({ ...query, cursor: first.nextCursor });
  assert.deepEqual(second, { items: [{ peerProfileId: input.peerProfileId, requestId: pending.requestId,
    expiresAtMs: pending.expiresAtMs, pendingAck: false }], nextCursor: null });
  assert.deepEqual(await listIncomingFriendResolutions({ ...query, cursor: first.nextCursor, now: () => pending.expiresAtMs }),
    { items: [], nextCursor: null });
  const controller = new AbortController();
  let turns = 0;
  const revoked = await listIncomingFriendResolutions({ ...query, cursor: first.nextCursor, signal: controller.signal,
    requireCurrent() { if (++turns === 5) controller.abort(); return !controller.signal.aborted; } });
  assert.deepEqual(revoked, { items: [], nextCursor: null });
});

test('accepting a signed reverse resolution does not select the authenticated Relay implicitly', async t => {
  for (const choose of [() => undefined, route => ({ ...route, generationId: id(18) }),
    route => ({ ...route, tlsFingerprint: id(19) })]) {
    const data = setup();
    const { input, proof } = data;
    const { storage } = openStore(t, input.localProfileId);
    await seed(storage, data);
    const opened = openPacketFixture(data, encodeFirstContactResolutionPacket(proof));
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, storage, directConsentRoute: choose(input.route),
      openPacket: opened.openPacket }), { status: 'committed', decision: 'friends' });
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, storage, directConsentRoute: input.route,
      openPacket: () => assert.fail('a replay must not stage consent') }), { status: 'duplicate' });
    assert.deepEqual(await storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
      { storage, localProfileId: input.localProfileId, nowMs })), []);
  }
});

test('native reverse acceptance requires protected exact selection and does not backfill on replay', async t => {
  for (const [label, choose, expected] of [
    ['exact route', route => route, [1]],
    ['different route despite an injected match', route => ({ ...route, tlsFingerprint: id(21) }), []],
    ['missing selection', () => null, []],
  ]) await t.test(label, async subtest => {
    const data = setup();
    const { input, proof } = data;
    const { storage } = openStore(subtest, input.localProfileId);
    await seed(storage, data);
    const selections = new FriendsRelaySelections({ storage, localProfileId: input.localProfileId });
    const scope = { localDeviceId: input.localDeviceId, peerProfileId: input.peerProfileId, requireCurrent: input.requireCurrent };
    const picked = choose(input.route);
    if (picked) assert.equal((await selections.select({ ...scope, route: picked, expectedRevision: 0 })).status, 'selected');
    const opened = openPacketFixture(data, encodeFirstContactResolutionPacket(proof));
    const operation = { ...input, storage, requireSelectedConsentRoute: true, directConsentRoute: input.route };
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...operation, openPacket: opened.openPacket }),
      { status: 'committed', decision: 'friends' });
    const revisions = async () => (await storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
      { storage, localProfileId: input.localProfileId, nowMs }))).map(job => job.selectionRevision);
    assert.deepEqual(await revisions(), expected);
    if (!expected.length) {
      assert.equal((await selections.select({ ...scope, route: input.route, expectedRevision: picked ? 1 : 0 })).status, 'selected');
      assert.deepEqual(await commitFirstContactResolutionPacket({ ...operation,
        openPacket: () => assert.fail('accepted ciphertext was reopened') }), { status: 'duplicate' });
      assert.deepEqual(await revisions(), []);
    }
  });
});

test('v2 consent defers before crossing, verifies the exact episode without changing friendship, and holds the receipt to that selection', async t => {
  const data = setup('accept', true, true);
  const { input, proof, locator, snapshot } = data;
  const { storage } = openStore(t, input.localProfileId);
  const pairs = await seed(storage, data);
  const [request] = snapshot.pair.requests;
  const opposite = { ...request, requestId: id(12), requestDigest: id(13), senderProfileId: input.peerProfileId,
    recipientProfileId: input.localProfileId, status: 'accepted' };
  const signedOpposite = signedRequest(data.peer, input.localProfileId, opposite);
  opposite.requestDigest = signedOpposite.requestDigest;
  const crossed = { ...snapshot, pair: { ...snapshot.pair, revision: 2, changedAtMs: nowMs - 500, friendSinceMs: nowMs - 500,
    requests: [{ ...request, status: 'accepted' }, opposite] } };
  const { episodeId } = crossedConsent.crossedConsentAnchor(crossed.pair, nowMs);
  const commit = async (bytes, patch = {}) => {
    const opened = openPacketFixture(data, bytes);
    const result = await commitFirstContactResolutionPacket({ ...input, storage, openPacket: opened.openPacket, ...patch });
    assert.equal(opened.wiped(), true);
    return result;
  };
  const list = () => listIncomingFriendResolutions({ store: storage, profileId: input.localProfileId,
    localDeviceId: input.localDeviceId, now: input.now, requireCurrent: input.requireCurrent });
  const v2 = encodeFirstContactResolutionPacket(proof, episodeId);
  assert.deepEqual(await commit(v2), { status: 'crossed-consent-deferred' });
  await assertUncommitted(data, storage, pairs);

  const selections = new FriendsRelaySelections({ storage, localProfileId: input.localProfileId });
  const selection = { localDeviceId: input.localDeviceId, peerProfileId: input.peerProfileId, requireCurrent: input.requireCurrent };
  assert.equal((await selections.select({ ...selection, route: input.route, expectedRevision: 0 })).status, 'selected');
  const grantExpiry = nowMs + 7_000;
  const admissions = new FriendsRelayAdmissions({ storage, profileId: input.localProfileId, clock: input.now });
  assert.equal((await admissions.save({ result: { origin: input.route.origin, relayId: input.route.relayId,
    generationId: input.route.generationId, fingerprint: input.route.tlsFingerprint, grantId: 'approved-crossed-route',
    profileId: input.localProfileId, deviceId: input.localDeviceId, expiresAtMs: grantExpiry },
  expectedRevision: 0, requireCurrent: input.requireCurrent })).status, 'saved');
  await storage.transaction(async tx => {
    assert.ok(await saveFirstContactReturnFromTransaction(tx, { ...locator, direction: 'incoming',
      requestId: opposite.requestId, requestDigest: opposite.requestDigest }));
    assert.ok(await pairs.compareAndSetPairFromTransaction(tx, input.localProfileId, input.peerProfileId, snapshot, crossed));
    assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { localProfileId: input.localProfileId,
      peerProfileId: input.peerProfileId, pair: crossed.pair, proof: signedOpposite.proof, nowMs }), true);
  });
  assert.deepEqual((await list()).items, [{ peerProfileId: input.peerProfileId, requestId: input.requestId,
    expiresAtMs: grantExpiry, pendingAck: false }]);
  assert.deepEqual(await commit(encodeFirstContactResolutionPacket(proof)), { status: 'resolution-unavailable' });
  assert.deepEqual(await commit(encodeFirstContactResolutionPacket(proof, id(99))), { status: 'resolution-unavailable' });
  await assertUncommitted({ ...data, snapshot: crossed }, storage, pairs);
  assert.deepEqual(await commit(v2), { status: 'committed', decision: 'crossed-consent' });
  assert.deepEqual(await pairs.readPair(input.localProfileId, input.peerProfileId), crossed);
  assert.deepEqual(await storage.transaction(tx => readFriendsRelationshipEvidenceFromTransaction(tx, { localProfileId: input.localProfileId,
    peerProfileId: input.peerProfileId, pair: crossed.pair, nowMs })), { episodeId, requests: [
    { request: data.requestProof, acceptance: proof }, { request: signedOpposite.proof },
  ] });
  assert.deepEqual(await resolutionInbox.loadFirstContactResolutionState({ ...input, storage }), {
    digest: createHash('sha256').update(input.ciphertext).digest('hex'), expiresAtMs: input.expiresAtMs,
    acknowledged: false, episodeId, selectionRevision: 1,
  });
  const [job] = await storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
    { storage, localProfileId: input.localProfileId, nowMs }));
  assert.equal(job?.episodeId, episodeId);
  assert.equal(job?.expiresAtMs, grantExpiry, 'local consent expires before the peer packet when the local grant does');
  assert.deepEqual((await list()).items, [{ peerProfileId: input.peerProfileId, requestId: input.requestId,
    expiresAtMs: grantExpiry, pendingAck: true }]);
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, storage,
    openPacket: () => assert.fail('an exact retry must not advance the ratchet') }), { status: 'duplicate' });
  assert.equal((await selections.select({ ...selection, route: { ...input.route, tlsFingerprint: id(17) }, expectedRevision: 1 })).status, 'selected');
  assert.equal((await selections.select({ ...selection, route: input.route, expectedRevision: 2 })).status, 'selected');
  assert.deepEqual((await list()).items, [], 'changing away and back cannot renew the saved episode acknowledgement');
});

test('invalid signed responses, revocation and receipt failure roll back the protected pair and ratchet', async t => {
  const data = setup();
  const { input, proof } = data;
  const { storage, failReceipt, failConsent } = openStore(t, input.localProfileId);
  const pairs = await seed(storage, data);
  const canonical = encodeFirstContactResolutionPacket(proof);
  const malformed = [
    [' ' + canonical, { status: 'invalid-packet' }],
    [encodeFirstContactResolutionPacket({ ...proof, requestDigest: id(10) }), { status: 'invalid-packet' }],
    [encodeFirstContactResolutionPacket({ ...proof, signature: Buffer.alloc(64).toString('base64url') }),
      { status: 'resolution-rejected', decision: 'invalid-signature' }],
  ];
  for (const [content, expected] of malformed) {
    const opened = openPacketFixture(data, content);
    assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, directConsentRoute: input.route,
      storage, openPacket: opened.openPacket }), expected);
    assert.ok(opened.wiped());
    await assertUncommitted(data, storage, pairs);
  }
  let live = true;
  const revoked = openPacketFixture(data, canonical, () => { live = false; });
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, storage, openPacket: revoked.openPacket,
    requireCurrent: () => live }), { status: 'authority-expired' });
  assert.ok(revoked.wiped());
  await assertUncommitted(data, storage, pairs);

  const denied = openPacketFixture(data, canonical);
  assert.deepEqual(await commitFirstContactResolutionPacket({ ...input, storage, openPacket: denied.openPacket,
    authorizePending: () => false }), { status: 'resolution-rejected', decision: 'pending-admission-required' });
  assert.ok(denied.wiped());
  await assertUncommitted(data, storage, pairs);

  failReceipt(true);
  const failed = openPacketFixture(data, canonical);
  await assert.rejects(commitFirstContactResolutionPacket({ ...input, storage, openPacket: failed.openPacket }), /receipt write failed/);
  await assertUncommitted(data, storage, pairs);
  failReceipt(false);
  failConsent(true);
  const consent = { ...input, storage, directConsentRoute: input.route, openPacket: failed.openPacket };
  await assert.rejects(commitFirstContactResolutionPacket(consent), /Accepted consent write failed/);
  await assertUncommitted(data, storage, pairs);
  failConsent(false);
  assert.deepEqual(await commitFirstContactResolutionPacket(consent),
    { status: 'committed', decision: 'friends' });
});

test('the production opener refuses a prekey packet before loading any key', () => {
  const { input } = setup();
  const opener = createFirstContactResolutionOpener({ local: { profileId: input.localProfileId, deviceId: input.localDeviceId },
    api: { CiphertextMessageType: { Whisper: 2 }, PublicKey: { deserialize: () => assert.fail('prekey packet reached key setup') } } });
  assert.equal(opener({ address: { recipientProfileId: input.localProfileId, recipientDeviceId: input.localDeviceId },
    ciphertext: Buffer.of(3) }), null);
});

test('native rejections roll back resolution state without producing a receipt', async t => {
  const data = setup();
  const { input, proof } = data;
  const { storage } = openStore(t, input.localProfileId);
  const pairs = await seed(storage, data);
  const canonical = encodeFirstContactResolutionPacket(proof);
  for (const [error, status] of [
    [new DMSignalPacketRejected(), 'invalid-packet'],
    [new DMSignalPacketRejected('Could not open Signal packet', true), 'signal-session-unavailable'],
    [Object.assign(new Error('Invalid Signal packet'), { code: 0 }), null],
  ]) {
    const opened = openPacketFixture(data, canonical, () => { throw error; });
    const commit = commitFirstContactResolutionPacket({ ...input, storage, openPacket: opened.openPacket });
    if (status === null) await assert.rejects(commit, failure => failure === error);
    else assert.deepEqual(await commit, { status });
    await assertUncommitted(data, storage, pairs);
  }
});
