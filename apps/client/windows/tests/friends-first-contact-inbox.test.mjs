import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import cards from '../electron/friends-contact-card.cjs';
import inbox from '../electron/friends-first-contact-inbox.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import admissions from '../electron/friends-relay-admissions.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import service from '../electron/friends-proof-service.cjs';
import requests from '../electron/friends-request-proof.cjs';
import requestV2 from '../electron/friends-request-v2.cjs';
import requestCommitments from '../electron/friends-request-commitment.cjs';
import decisionGenesis from '../electron/friends-first-contact-decision-genesis.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import { readFriendsRelationshipRequestFromTransaction } from '../electron/friends-relationship-proof.cjs';
import withdrawalState from '../electron/friends-request-withdraw-pending.cjs';
import identity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { preparePrivateContactCard } = cards;
const { commitFirstContactPacket, loadFirstContactReceipt } = inbox;
const { FriendsPairStore } = pairs;
const { planPrivateFriendProof } = service;
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = requests;
const { rememberReceivedFriendWithdrawalFromTransaction, readReceivedFriendWithdrawalFromTransaction } = withdrawalState;
const { readFirstContactReturnFromTransaction, saveFirstContactReturnFromTransaction } = returnState;
const { FriendsRelayAdmissions } = admissions;
const { FriendsRelaySelections } = selections;
const { friendsProfileIdForRoot } = identity;
const { DMTransactionalState } = transactional;
const namespace = 'friends-first-contact-inbox';
const nowMs = 1_700_000_000_000;
const day = 24 * 60 * 60 * 1000;
const id = value => value.toString(16).padStart(64, '0');
const returnRoute = Object.freeze({ relayId: id(15), generationId: id(16), origin: 'https://relay.pawtalk.net',
  tlsFingerprint: id(17) });
const peerSignalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 5)]).toString('base64url');
const temporaryRoom = Object.freeze({ serverId: '5'.repeat(32), authorityId: id(26), relayId: id(27), generationId: id(28) });

function returnScope(input) {
  return { direction: 'incoming', localProfileId: input.localProfileId, localDeviceId: input.localDeviceId,
    peerProfileId: input.senderProfileId, requestId: input.requestId };
}

function rootKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  return { root, privateKey, profile: friendsProfileIdForRoot(root) };
}

function fixture() {
  const local = rootKey();
  const sender = rootKey();
  const issuedAtMs = nowMs - 2 * day;
  const requestId = id(9);
  const unsigned = preparePrivateFriendRequest({ requestId, senderProfileId: sender.profile,
    senderRoot: sender.root, recipientProfileId: local.profile, issuedAtMs, expiresAtMs: nowMs + 60_000 });
  const proof = { ...unsigned.proof, signature: sign(null, unsigned.frame, sender.privateKey).toString('base64url') };
  const makeCard = (time = issuedAtMs + 1000, purpose = 'identity-only') => {
    const unsignedCard = preparePrivateContactCard({ profileId: sender.profile, profileRoot: sender.root, purpose, routes: [],
      expiresAtMs: time + 15_000, maxLifetimeMs: day, clock: () => time });
    assert.equal(unsignedCard.status, 'prepared-card');
    return { ...unsignedCard.card, signature: sign(null, unsignedCard.frame, sender.privateKey).toString('base64url') };
  };
  const senderCard = makeCard();
  const packet = { version: 1, kind: 'friend-request', proof, senderCard };
  const input = { localProfileId: local.profile, localRoot: local.root, localDeviceId: id(1), senderProfileId: sender.profile,
    senderRoot: sender.root, senderDeviceId: id(2), requestId, ciphertext: Buffer.alloc(12, 7), expiresAtMs: nowMs + 30_000,
    now: () => nowMs, requireCurrent: () => true, policy: 'community-members', maximumRequests: 8 };
  return { packet, input, makeCard, senderPrivateKey: sender.privateKey, localPrivateKey: local.privateKey };
}

async function signedWithdrawal({ packet, input, senderPrivateKey }, issuedAtMs = nowMs - 1000) {
  const verified = await verifyPrivateFriendRequest({ proof: packet.proof,
    expectedSenderProfileId: input.senderProfileId, expectedRecipientProfileId: input.localProfileId,
    pinnedSenderRoot: input.senderRoot, nowMs });
  assert.equal(verified.status, 'verified');
  const prepared = preparePrivateFriendResolution({ request: verified.request, kind: 'withdraw',
    actorProfileId: input.senderProfileId, actorRoot: input.senderRoot, issuedAtMs });
  assert.ok(prepared);
  return { ...prepared.proof, signature: sign(null, prepared.frame, senderPrivateKey).toString('base64url') };
}

function storeFixture(t, profileId, path = ':memory:') {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  let rejectReceipt = false;
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) {
      (insertOnly ? insert : put).run(key, value);
      if (rejectReceipt && key.startsWith('state.' + namespace + '.')) throw new Error('Fixture receipt write failed');
    },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, profileId);
  t.after(() => storage.close());
  return { storage, rejectReceipt: () => { rejectReceipt = true; }, permitReceipt: () => { rejectReceipt = false; } };
}

function replayKey(input) {
  return [input.localProfileId, input.senderProfileId, input.requestId].join('.');
}

function opener(input, content, flip = () => {}) {
  let returned;
  let calls = 0;
  return {
    async openPacket({ tx, address, ciphertext }) {
      calls++;
      assert.deepEqual(address, { senderProfileId: input.senderProfileId, senderDeviceId: input.senderDeviceId,
        recipientProfileId: input.localProfileId, recipientDeviceId: input.localDeviceId, envelopeId: input.requestId });
      assert.deepEqual(ciphertext, input.ciphertext);
      await tx.insertState('fixture-native', 'session', Buffer.of(1));
      await tx.insertState('fixture-native', 'ec-spent', Buffer.of(1));
      await tx.insertState('fixture-native', 'pq-spent', Buffer.of(1));
      flip();
      returned = Buffer.from(typeof content === 'string' ? content : JSON.stringify(content));
      return returned;
    },
    calls: () => calls,
    wiped: () => returned?.every(byte => byte === 0),
  };
}

async function assertEmpty(storage, input) {
  assert.equal(await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
    .readPair(input.localProfileId, input.senderProfileId), null);
  await storage.transaction(async tx => {
    for (const item of ['session', 'ec-spent', 'pq-spent']) assert.equal(await tx.getState('fixture-native', item), null);
    assert.equal(await tx.getState(namespace, replayKey(input)), null);
    assert.equal(await readFirstContactReturnFromTransaction(tx, returnScope(input), nowMs), null);
    assert.equal(await readFriendsRelationshipRequestFromTransaction(tx, returnScope(input)), null);
  });
}

test('v2 first contact pins the exact recipient device and retains the decision floor', async t => {
  const base = fixture();
  const keys = generateKeyPairSync('ed25519');
  const deviceKey = keys.publicKey.export({ format: 'jwk' }).x;
  const localDeviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const senderDevice = generateKeyPairSync('ed25519');
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex');
  const senderRosterHead = 'c'.repeat(64);
  const input = { ...base.input, localDeviceId, localDeviceKey: deviceKey,
    senderDeviceId, senderDeviceKey, senderRosterHead };
  const fields = { requestId: input.requestId,
    senderProfileId: input.senderProfileId, senderRoot: input.senderRoot,
    senderDeviceId, senderDeviceKey, senderRosterHead,
    recipientProfileId: input.localProfileId, recipientDeviceId: localDeviceId,
    recipientDeviceKey: deviceKey, issuedAtMs: nowMs - 2 * day, expiresAtMs: nowMs + 60_000 };
  const deviceFrame = requestV2.preparePrivateFriendRequestDeviceV2(fields);
  const deviceSignature = sign(null, deviceFrame, senderDevice.privateKey).toString('base64url');
  const prepared = requestV2.preparePrivateFriendRequestV2({ ...fields, deviceSignature });
  const proof = { ...prepared.proof,
    signature: sign(null, prepared.frame, base.senderPrivateKey).toString('base64url') };
  const packet = { ...base.packet, version: 2, proof };
  const { storage } = storeFixture(t, input.localProfileId);
  const opened = () => Buffer.from(JSON.stringify(packet));
  const wrong = await commitFirstContactPacket({ ...input, localDeviceKey: null, storage,
    openPacket: opened, returnRoute, peerSignalPublicKey });
  assert.deepEqual(wrong, { status: 'wrong-recipient-device' });
  const commitmentFrame = requestCommitments.prepareFriendRequestCommitment({ request: proof,
    relayId: returnRoute.relayId, generationId: returnRoute.generationId,
    recipientDeviceId: localDeviceId, expiresAtMs: input.expiresAtMs });
  assert.ok(commitmentFrame);
  const requestCommitment = { ...commitmentFrame.proof,
    signature: sign(null, commitmentFrame.frame, base.senderPrivateKey).toString('base64url') };
  const guarded = { ...input, storage, openPacket: opened, returnRoute, peerSignalPublicKey,
    requireDecisionHead: true };
  assert.deepEqual(await commitFirstContactPacket(guarded), { status: 'decision-head-unverified' });
  assert.deepEqual(await commitFirstContactPacket({ ...guarded,
    requestCommitment: { ...requestCommitment, relayId: 'f'.repeat(64) } }),
  { status: 'decision-head-unverified' });
  assert.deepEqual(await commitFirstContactPacket({ ...guarded,
    requestCommitment: { ...requestCommitment, requestDigest: 'f'.repeat(64) } }),
  { status: 'decision-head-unverified' });
  await assert.rejects(commitFirstContactPacket({ ...guarded, requestCommitment,
    decisionGenesisSigner: { localDeviceKey: deviceKey, signReceipt() { throw new Error('device signing failed'); } },
    decisionGenesisRosterHead: id(39), decisionGenesisExpiresAtMs: input.expiresAtMs }),
  /device signing failed/);
  assert.equal(await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
    .readPair(input.localProfileId, input.senderProfileId), null);
  const result = await commitFirstContactPacket({ ...guarded, requestCommitment,
    decisionGenesisSigner: { localDeviceKey: deviceKey,
      signReceipt: frame => sign(null, frame, keys.privateKey).toString('base64url') },
    decisionGenesisRosterHead: id(39), decisionGenesisExpiresAtMs: input.expiresAtMs });
  assert.deepEqual(result, { status: 'committed', decision: 'pending' });
  const durable = await storage.transaction(tx => decisionGenesis.readDecisionGenesisFromTransaction(tx, {
    localProfileId: input.localProfileId, localDeviceId,
    peerProfileId: input.senderProfileId, requestId: input.requestId,
  }, requestCommitment.requestDigest));
  assert.equal(durable.scope.requestDigest, requestCommitment.requestDigest);
  assert.equal(durable.holderDeviceId, localDeviceId);
  const pair = await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
    .readPair(input.localProfileId, input.senderProfileId);
  assert.equal(pair.pair.requests[0].decisionFloor, 'decision-epoch-v2');
  assert.equal(pair.pair.requests[0].recipientDeviceId, localDeviceId);
  assert.equal(pair.pair.requests[0].senderDeviceId, senderDeviceId);
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket() {
    assert.fail('replay entered decryption'); }, returnRoute, peerSignalPublicKey }), { status: 'duplicate' });
});

test('a delayed sender card authenticates the queued request and exact replay survives SQLite reopen', async t => {
  const { packet, input } = fixture();
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-first-contact-inbox-'));
  const path = join(directory, 'test.sqlite');
  const first = storeFixture(t, input.localProfileId, path);
  let reopened;
  const spy = opener(input, packet);
  try {
    assert.deepEqual(await commitFirstContactPacket({ ...input, storage: first.storage, openPacket: spy.openPacket,
      returnRoute, peerSignalPublicKey }),
      { status: 'committed', decision: 'pending' });
    assert.equal(spy.calls(), 1);
    assert.ok(spy.wiped());
    await first.storage.close();
    reopened = storeFixture(t, input.localProfileId, path);
    const { storage } = reopened;
    const replay = { ...input, storage, openPacket() { assert.fail('a retained request entered native decryption'); } };
    assert.deepEqual(await commitFirstContactPacket(replay), { status: 'duplicate' });
    assert.deepEqual(await commitFirstContactPacket({ ...replay, ciphertext: Buffer.alloc(12, 8) }),
      { status: 'packet-conflict' });
    assert.deepEqual(await commitFirstContactPacket({ ...replay, senderDeviceId: id(5) }), { status: 'packet-conflict' });
    const pair = await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
      .readPair(input.localProfileId, input.senderProfileId);
    assert.equal(pair.peerRoot, input.senderRoot);
    assert.equal(pair.pair.revision, 1);
    assert.equal(pair.pair.requests[0].expiresAtMs, input.expiresAtMs);
    await storage.transaction(async tx => {
      const scope = returnScope(input);
      assert.deepEqual(await readFriendsRelationshipRequestFromTransaction(tx, scope), packet.proof);
      assert.deepEqual(await readFirstContactReturnFromTransaction(tx, scope, nowMs), {
        ...scope, peerDeviceId: input.senderDeviceId, peerRoot: input.senderRoot,
        requestDigest: pair.pair.requests[0].requestDigest, expiresAtMs: input.expiresAtMs,
        peerSignalPublicKey, route: returnRoute,
      });
      assert.equal(await readFirstContactReturnFromTransaction(tx, { ...scope, localDeviceId: id(8) }, nowMs), null);
      for (const item of ['session', 'ec-spent', 'pq-spent']) {
        assert.deepEqual(await tx.getState('fixture-native', item), Buffer.of(1));
      }
    });
  } finally {
    await first.storage.close();
    await reopened?.storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('signed withdraw received before request leaves a durable exact tombstone and no pending friendship', async t => {
  const setup = fixture();
  const { packet, input } = setup;
  const withdrawalProof = await signedWithdrawal(setup);
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-withdraw-first-'));
  const path = join(directory, 'test.sqlite');
  const first = storeFixture(t, input.localProfileId, path);
  let reopened;
  const remember = storage => storage.transaction(tx => rememberReceivedFriendWithdrawalFromTransaction(tx, {
    storage, localProfileId: input.localProfileId, localRoot: input.localRoot,
    senderProfileId: input.senderProfileId, senderRoot: input.senderRoot,
    requestProof: packet.proof, withdrawalProof, nowMs, policy: input.policy, maximumRequests: input.maximumRequests,
  }));
  try {
    assert.deepEqual(await remember(first.storage), { status: 'tombstoned' });
    assert.deepEqual(await remember(first.storage), { status: 'duplicate' });
    await first.storage.close();
    reopened = storeFixture(t, input.localProfileId, path);
    const { storage } = reopened;
    const exact = await storage.transaction(tx => readReceivedFriendWithdrawalFromTransaction(tx, {
      localProfileId: input.localProfileId, senderProfileId: input.senderProfileId, senderRoot: input.senderRoot,
      requestProof: packet.proof, nowMs,
    }));
    assert.deepEqual(exact.withdrawalProof, withdrawalProof);
    const spy = opener(input, packet);
    assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket: spy.openPacket }),
      { status: 'committed', decision: 'withdrawn' });
    assert.equal(spy.calls(), 1);
    assert.equal(spy.wiped(), true);
    assert.equal(await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
      .readPair(input.localProfileId, input.senderProfileId), null);
    assert.deepEqual(await commitFirstContactPacket({ ...input, storage,
      openPacket() { assert.fail('receipt replay must not decrypt'); } }), { status: 'duplicate' });
    await assert.rejects(storage.transaction(tx => readReceivedFriendWithdrawalFromTransaction(tx, {
      localProfileId: input.localProfileId, senderProfileId: input.senderProfileId, senderRoot: input.senderRoot,
      requestProof: { ...packet.proof, signature: 'A'.repeat(86) }, nowMs,
    })), /Invalid protected Friends withdrawal state/);
  } finally {
    await first.storage.close();
    await reopened?.storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('signed withdrawal closes only a pending exact request and cannot undo accepted friendship', async t => {
  const setup = fixture();
  const { packet, input } = setup;
  const { storage } = storeFixture(t, input.localProfileId);
  const proof = await signedWithdrawal(setup);
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage,
    openPacket: opener(input, packet).openPacket }), { status: 'committed', decision: 'pending' });
  const apply = withdrawalProof => storage.transaction(tx => rememberReceivedFriendWithdrawalFromTransaction(tx, {
    storage, localProfileId: input.localProfileId, localRoot: input.localRoot,
    senderProfileId: input.senderProfileId, senderRoot: input.senderRoot, requestProof: packet.proof,
    withdrawalProof, nowMs, policy: input.policy, maximumRequests: input.maximumRequests,
  }));
  assert.deepEqual(await apply({ ...proof, signature: 'A'.repeat(86) }), { status: 'invalid-proof' });
  assert.deepEqual(await apply(proof), { status: 'withdrawn-locally' });
  const pair = await new FriendsPairStore({ storage, localProfileId: input.localProfileId })
    .readPair(input.localProfileId, input.senderProfileId);
  assert.deepEqual(pair.pair.requests.map(row => row.status), ['withdrawn']);
  assert.deepEqual(await apply(proof), { status: 'duplicate' });
});

test('an accepted episode remains accepted when the original sender withdraws later', async t => {
  const setup = fixture();
  const { packet, input, localPrivateKey } = setup;
  const { storage } = storeFixture(t, input.localProfileId);
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage,
    openPacket: opener(input, packet).openPacket }), { status: 'committed', decision: 'pending' });
  const store = new FriendsPairStore({ storage, localProfileId: input.localProfileId });
  const before = await store.readPair(input.localProfileId, input.senderProfileId);
  const prepared = preparePrivateFriendResolution({ request: before.pair.requests[0], kind: 'accept',
    actorProfileId: input.localProfileId, actorRoot: input.localRoot, issuedAtMs: nowMs });
  assert.ok(prepared);
  const acceptance = { ...prepared.proof,
    signature: sign(null, prepared.frame, localPrivateKey).toString('base64url') };
  const planned = await planPrivateFriendProof({ store, localProfileId: input.localProfileId,
    localRoot: input.localRoot, peerProfileId: input.senderProfileId, actorProfileId: input.localProfileId,
    nowMs, policy: input.policy, maximumRequests: input.maximumRequests, type: 'resolution', proof: acceptance,
    authorizePending: async () => true });
  assert.equal(planned.status, 'friends');
  assert.equal(await store.compareAndSetPair(input.localProfileId, input.senderProfileId,
    planned.transition.previous, planned.transition.next), true);
  const withdrawalProof = await signedWithdrawal(setup);
  assert.deepEqual(await storage.transaction(tx => rememberReceivedFriendWithdrawalFromTransaction(tx, {
    storage, localProfileId: input.localProfileId, localRoot: input.localRoot,
    senderProfileId: input.senderProfileId, senderRoot: input.senderRoot,
    requestProof: packet.proof, withdrawalProof, nowMs, policy: input.policy, maximumRequests: input.maximumRequests,
  })), { status: 'accepted' });
  const after = await store.readPair(input.localProfileId, input.senderProfileId);
  assert.deepEqual(after, planned.transition.next);
});

test('a temporary incoming request stores only opaque room authority and settles only its exact receipt', async t => {
  const { packet, input } = fixture();
  const { storage, rejectReceipt, permitReceipt } = storeFixture(t, input.localProfileId);
  const spy = opener(input, packet);
  const options = { ...input, storage, temporaryRoom, peerSignalPublicKey, openPacket: spy.openPacket };
  assert.deepEqual(await commitFirstContactPacket({ ...options, returnRoute }), { status: 'invalid-packet' });
  assert.deepEqual(await commitFirstContactPacket({ ...options, temporaryRoom: { ...temporaryRoom, origin: returnRoute.origin } }),
    { status: 'invalid-packet' });
  assert.equal(spy.calls(), 0);

  rejectReceipt();
  await assert.rejects(commitFirstContactPacket(options), /receipt write failed/);
  const scope = returnScope(input);
  await storage.transaction(async tx => {
    assert.equal(await readFirstContactReturnFromTransaction(tx, { ...scope, temporaryRoom }, nowMs), null);
    assert.equal(await tx.getState('fixture-native', 'ec-spent'), null);
  });
  permitReceipt();
  assert.deepEqual(await commitFirstContactPacket(options), { status: 'committed', decision: 'pending' });

  const otherRoom = { ...temporaryRoom, generationId: id(29) };
  const receipt = { storage, localProfileId: scope.localProfileId, localDeviceId: scope.localDeviceId,
    senderProfileId: scope.peerProfileId, requestId: scope.requestId };
  assert.match((await loadFirstContactReceipt({ ...receipt, temporaryRoom })).digest, /^[0-9a-f]{64}$/);
  assert.equal(await loadFirstContactReceipt({ ...receipt, temporaryRoom: otherRoom }), null);
  assert.equal(await loadFirstContactReceipt(receipt), null);
  await storage.transaction(async tx => {
    const saved = await readFirstContactReturnFromTransaction(tx, { ...scope, temporaryRoom }, nowMs);
    assert.deepEqual(saved?.temporaryRoom, temporaryRoom);
    assert.equal(saved?.peerSignalPublicKey, peerSignalPublicKey);
    assert.equal(Object.hasOwn(saved, 'route'), false);
    assert.equal(await readFirstContactReturnFromTransaction(tx, { ...scope, temporaryRoom: otherRoom }, nowMs), null);
    assert.equal(await readFirstContactReturnFromTransaction(tx, scope, nowMs), null);
  });
  const replay = { ...options, openPacket() { assert.fail('an exact or conflicting replay entered decryption'); } };
  assert.deepEqual(await commitFirstContactPacket(replay), { status: 'duplicate' });
  assert.deepEqual(await commitFirstContactPacket({ ...replay, temporaryRoom: otherRoom }), { status: 'packet-conflict' });
  assert.deepEqual(await commitFirstContactPacket({ ...replay, temporaryRoom: undefined, returnRoute }), { status: 'packet-conflict' });
});

test('a legacy receipt still settles an exact replay without inventing return context', async t => {
  const { packet, input } = fixture();
  const { storage } = storeFixture(t, input.localProfileId);
  const spy = opener(input, packet);
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket: spy.openPacket }),
    { status: 'committed', decision: 'pending' });
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, returnRoute, peerSignalPublicKey,
    openPacket() { assert.fail('a legacy receipt entered native decryption again'); } }), { status: 'duplicate' });
  await storage.transaction(async tx => assert.equal(
    await readFirstContactReturnFromTransaction(tx, returnScope(input), nowMs), null));
});

test('malformed or unauthorized decrypted packets roll back Signal state and wipe plaintext', async t => {
  const { packet, input, makeCard } = fixture();
  const { storage } = storeFixture(t, input.localProfileId);
  const cases = [
    [JSON.stringify(packet).replace('"version":1', '"version":1,"version":1'), 'invalid-packet'],
    [' ' + JSON.stringify(packet), 'invalid-packet'],
    [{ ...packet, proof: { ...packet.proof, requestId: id(8) } }, 'invalid-packet'],
    [{ ...packet, senderCard: makeCard(nowMs, 'friend-request') }, 'invalid-packet'],
    [{ ...packet, senderCard: makeCard(nowMs + 500) }, 'request-rejected', 'invalid-card-window'],
    [{ ...packet, senderCard: makeCard(input.expiresAtMs) }, 'request-rejected', 'invalid-card-window'],
    [{ ...packet, proof: { ...packet.proof, signature: Buffer.alloc(64).toString('base64url') } },
      'request-rejected', 'invalid-signature'],
    [{ ...packet, senderCard: { ...packet.senderCard, signature: Buffer.alloc(64).toString('base64url') } },
      'request-rejected', 'invalid-card-signature'],
  ];
  for (const [content, status, decision] of cases) {
    const spy = opener(input, content);
    assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket: spy.openPacket }),
      decision ? { status, decision } : { status });
    assert.equal(spy.calls(), 1);
    assert.ok(spy.wiped());
    await assertEmpty(storage, input);
  }
  const plan = await planPrivateFriendProof({ store: { readPair: async () => null }, localProfileId: input.localProfileId,
    localRoot: input.localRoot, peerProfileId: input.senderProfileId, peerCard: packet.senderCard,
    maxCardLifetimeMs: day, actorProfileId: input.senderProfileId, nowMs, type: 'request', proof: packet.proof });
  assert.equal(plan.status, 'card-expired', 'the default processor still checks expiry against current time');
});

test('authority loss and late writer failure roll back all held state', async t => {
  const { packet, input } = fixture();
  const { storage, rejectReceipt, permitReceipt } = storeFixture(t, input.localProfileId);
  let live = true;
  const revoked = opener(input, packet, () => { live = false; });
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket: revoked.openPacket,
    requireCurrent: () => live }), { status: 'authority-expired' });
  assert.ok(revoked.wiped());
  await assertEmpty(storage, input);

  let time = nowMs;
  const expired = opener(input, packet, () => { time = input.expiresAtMs; });
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket: expired.openPacket,
    now: () => time }), { status: 'authority-expired' });
  assert.ok(expired.wiped());
  await assertEmpty(storage, input);

  rejectReceipt();
  const fails = opener(input, packet);
  await assert.rejects(commitFirstContactPacket({ ...input, storage, openPacket: fails.openPacket,
    returnRoute, peerSignalPublicKey }), /receipt write failed/);
  assert.ok(fails.wiped());
  await assertEmpty(storage, input);
  permitReceipt();
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, openPacket: fails.openPacket }),
    { status: 'committed', decision: 'pending' });
});

test('a locally blocked pair stops the packet before any native decryption', async t => {
  const { input } = fixture();
  const { storage } = storeFixture(t, input.localProfileId);
  const store = new FriendsPairStore({ storage, localProfileId: input.localProfileId });
  assert.ok(await store.compareAndSetPair(input.localProfileId, input.senderProfileId, null, {
    peerRoot: input.senderRoot, peerTrust: 'tofu', pair: { localProfileId: input.localProfileId,
      peerProfileId: input.senderProfileId, blocked: true, closedThroughMs: nowMs - 1, revision: 1,
      changedAtMs: nowMs - 1, friendSinceMs: null, requests: [] },
  }));
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage,
    openPacket() { assert.fail('blocked pair entered decryption'); } }),
  { status: 'request-rejected', decision: 'blocked' });
});

test('crossed consent needs local authorization before any new state can commit', async t => {
  const { packet, input } = fixture();
  const { storage } = storeFixture(t, input.localProfileId);
  assert.deepEqual(await commitFirstContactPacket({ ...input, storage, returnRoute, peerSignalPublicKey,
    establishedPacket: true, openPacket() { assert.fail('an established-session packet needs an outgoing request'); } }),
  { status: 'invalid-packet' });
  const store = new FriendsPairStore({ storage, localProfileId: input.localProfileId });
  const outgoing = { requestId: id(10), requestDigest: id(11), senderProfileId: input.localProfileId,
    recipientProfileId: input.senderProfileId, issuedAtMs: nowMs - 2, expiresAtMs: nowMs + 20_000, status: 'pending' };
  assert.ok(await store.compareAndSetPair(input.localProfileId, input.senderProfileId, null, {
    peerRoot: input.senderRoot, peerTrust: 'tofu', pair: { localProfileId: input.localProfileId,
      peerProfileId: input.senderProfileId, blocked: false, closedThroughMs: 0, revision: 1,
      changedAtMs: nowMs - 1, friendSinceMs: null, requests: [outgoing] },
  }));
  const spy = opener(input, packet);
  const args = { ...input, storage, openPacket: spy.openPacket };
  assert.deepEqual(await commitFirstContactPacket(args), { status: 'request-rejected', decision: 'pending-admission-required' });
  assert.deepEqual(await commitFirstContactPacket({ ...args, temporaryRoom, peerSignalPublicKey,
    authorizePending() { assert.fail('temporary requests cannot auto-accept crossed consent'); } }),
  { status: 'request-rejected', decision: 'pending-admission-required' });
  assert.deepEqual(await commitFirstContactPacket({ ...args, temporaryRoom, peerSignalPublicKey, establishedPacket: true,
    openPacket() { assert.fail('temporary crossed Whisper must not enter decryption'); } }), { status: 'invalid-packet' });
  assert.equal(await storage.transaction(tx => tx.getState('fixture-native', 'ec-spent')), null);
  let time = nowMs;
  assert.deepEqual(await commitFirstContactPacket({ ...args, now: () => time, authorizePending() {
    time = outgoing.expiresAtMs;
    return true;
  } }), { status: 'authority-expired' });
  assert.equal(await storage.transaction(tx => tx.getState('fixture-native', 'ec-spent')), null);
  const outgoingRoute = { ...returnRoute, relayId: id(24) };
  const scope = { localDeviceId: input.localDeviceId, peerProfileId: input.senderProfileId };
  const nativeArgs = { ...args, returnRoute, peerSignalPublicKey, establishedPacket: true };
  const denied = { status: 'request-rejected', decision: 'pending-admission-required' };
  await storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, {
    ...scope, localProfileId: input.localProfileId, peerDeviceId: input.senderDeviceId, peerRoot: input.senderRoot,
    direction: 'outgoing', route: outgoingRoute, peerSignalPublicKey, requestId: outgoing.requestId,
    requestDigest: outgoing.requestDigest, expiresAtMs: outgoing.expiresAtMs,
  }));
  const routes = new FriendsRelaySelections({ storage, localProfileId: input.localProfileId, clock: input.now });
  const grants = new FriendsRelayAdmissions({ storage, profileId: input.localProfileId, clock: input.now });
  assert.equal((await routes.select({ ...scope, route: returnRoute, expectedRevision: 0,
    requireCurrent: input.requireCurrent })).status, 'selected');
  assert.deepEqual(await commitFirstContactPacket(nativeArgs), denied);
  assert.equal((await routes.select({ ...scope, route: outgoingRoute, expectedRevision: 1,
    requireCurrent: input.requireCurrent })).status, 'selected');
  assert.deepEqual(await commitFirstContactPacket(nativeArgs), denied);
  const expiry = nowMs + 10_000;
  assert.equal((await grants.save({ expectedRevision: 0, requireCurrent: input.requireCurrent, result: {
    profileId: input.localProfileId, deviceId: input.localDeviceId, grantId: id(25), relayId: outgoingRoute.relayId,
    origin: outgoingRoute.origin, generationId: outgoingRoute.generationId, fingerprint: outgoingRoute.tlsFingerprint,
    expiresAtMs: expiry,
  } })).status, 'saved');
  assert.deepEqual(await commitFirstContactPacket({ ...nativeArgs, senderDeviceId: id(5),
    openPacket: opener({ ...input, senderDeviceId: id(5) }, packet).openPacket }), denied);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-native', 'ec-spent')), null);
  assert.deepEqual(await commitFirstContactPacket(nativeArgs), { status: 'committed', decision: 'friends' });
  const pair = await store.readPair(input.localProfileId, input.senderProfileId);
  assert.equal(pair.pair.friendSinceMs, nowMs);
  assert.deepEqual(pair.pair.requests.map(row => row.status), ['accepted', 'accepted']);
});
