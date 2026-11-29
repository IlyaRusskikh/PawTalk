import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import acceptedConsent from '../electron/friends-accepted-consent.cjs';
import signalBinding from '../electron/dm-signal-binding.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import resolutionInbox from '../electron/friends-first-contact-resolution-inbox.cjs';
import returnStore from '../electron/friends-first-contact-return.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';
import proofProtocol from '../electron/friends-request-proof.cjs';

const { DMTransactionalState } = transactional;
const { DMSignalPacketRejected } = signalBinding;
const { commitFirstContactResolutionPacket, createFirstContactResolutionOpener,
  encodeFirstContactResolutionPacket, loadFirstContactResolutionReceipt } = resolutionInbox;
const { firstContactReturnBinding, loadFirstContactReturn, saveFirstContactReturnFromTransaction } = returnStore;
const { listPendingAcceptedConsentsFromTransaction } = acceptedConsent;
const { FriendsPairStore } = pairs;
const { friendsProfileIdForRoot } = identity;
const { preparePrivateFriendResolution } = proofProtocol;
const nowMs = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const namespace = 'friends-resolution-inbox';

function identityFixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  return { root, privateKey, profileId: friendsProfileIdForRoot(root) };
}

function setup(kind = 'accept') {
  const local = identityFixture();
  const peer = identityFixture();
  const request = { requestId: id(3), requestDigest: id(4), senderProfileId: local.profileId,
    recipientProfileId: peer.profileId, issuedAtMs: nowMs - 3000, expiresAtMs: nowMs + 20_000, status: 'pending' };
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
  return { input, locator, snapshot, proof };
}

function openStore(t, profileId, path = ':memory:') {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  let failReceipt = false;
  let failConsent = false;
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) {
      (insertOnly ? insert : put).run(key, value);
      if (failReceipt && key.startsWith('state.' + namespace + '.')) throw new Error('Resolution receipt write failed');
      if (failConsent && key.startsWith('state.friends-accepted-consent.')) throw new Error('Accepted consent write failed');
    },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, profileId);
  t.after(() => storage.close());
  return { storage, failReceipt: value => { failReceipt = value; }, failConsent: value => { failConsent = value; } };
}

async function seed(storage, { input, locator, snapshot }, available = true) {
  const store = new FriendsPairStore({ storage, localProfileId: input.localProfileId });
  await storage.transaction(async tx => {
    assert.ok(await store.compareAndSetPairFromTransaction(tx, input.localProfileId, input.peerProfileId, null, snapshot));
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
  try {
    await seed(first.storage, data);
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
    const readJobs = time => storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
      { storage, localProfileId: input.localProfileId, nowMs: time }));
    assert.deepEqual(await readJobs(nowMs), [{ peerProfileId: input.peerProfileId, localDeviceId: input.localDeviceId,
      peerDeviceId: input.peerDeviceId, requestId: input.requestId, requestDigest: proof.requestDigest,
      acceptanceDigest: createHash('sha256').update(JSON.stringify(proof)).digest('hex'),
      returnBinding: firstContactReturnBinding(await loadFirstContactReturn({ storage, ...data.locator, nowMs })),
      pairRevision: 2, friendSinceMs: nowMs,
      expiresAtMs: input.expiresAtMs, direction: 'outgoing', route: input.route }]);
    assert.deepEqual(await readJobs(input.expiresAtMs), []);
  } finally {
    await first.storage.close();
    await reopened?.storage.close();
    rmSync(directory, { recursive: true });
  }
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
