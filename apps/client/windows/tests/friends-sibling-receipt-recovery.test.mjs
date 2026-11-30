import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import transactionalStore from '../electron/dm-transactional-state.cjs';
import outgoing from '../electron/dm-outgoing-text.cjs';
import delivery from '../electron/dm-message-delivery.cjs';
import rootPublic from '../electron/friends-root-public.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import ledger from '../electron/friends-consent-revocations.cjs';
import bootstrapId from '../electron/friends-sibling-bootstrap-id.cjs';
import bootstrapState from '../electron/friends-sibling-bootstrap-state.cjs';
import recovery from '../electron/friends-sibling-receipt-recovery.cjs';

const { DMTransactionalState } = transactionalStore;
const { recoverSavedSiblingReceipt } = recovery;
const { readFriendsDirectRouteFromTransaction, stageFriendsConsentRefreshFromTransaction, activateFriendsConsentRefreshFromTransaction,
  queueFriendsConsentRevocationsFromTransaction, trackFriendsConsentFromTransaction, noteFriendsDirectRouteFromTransaction,
  siblingConsentBinding } = ledger;
const { siblingBootstrapEnvelopeId } = bootstrapId;
const id = n => n.toString(16).padStart(64, '0');
const initial = 1_800_000_000_000;
const initialEnvelopeDeadline = initial + 100;
const originalDigest = id(10);
const refreshedDigest = id(11);

async function fixture(t, { beforeSend, afterSend, duringDecrypt, wrongReceipt = false, response = Buffer.from([2, 8, 9]),
  originalActiveDeadline = initial + 1000 } = {}) {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE records (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const upsert = db.prepare('INSERT OR REPLACE INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  const localProfileId = id(1);
  const peerRoot = Buffer.alloc(32, 7).toString('base64url');
  const peerProfileId = rootPublic.friendsProfileIdForRoot(peerRoot);
  const storage = new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); },
    commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : upsert).run(key, value); },
    remove(key) { remove.run(key); },
    close() { db.close(); },
  }, localProfileId);
  t.after(() => storage.close());
  const route = { relayId: id(5), generationId: id(6), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(7) };
  const context = { kind: 'sibling', localProfileId, peerProfileId, localDeviceId: id(3), peerDeviceId: id(4),
    requestId: id(8), pairRevision: 1, friendSinceMs: initial - 100, expiresAtMs: initial + 2000, route, selectionRevision: 1 };
  const binding = siblingConsentBinding(context, 'initiator');
  const pinnedPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]);
  const pin = pinnedPublicKey.toString('base64url');
  const oldAuthority = { grantId: 'fixture-grant', grantRevision: 4, localRosterHead: id(12), peerRosterHead: id(13) };
  const newAuthority = { ...oldAuthority, peerRosterHead: id(14) };
  const originalRouteDeadline = initial + 1000;
  const scope = { localProfileId, digest: originalDigest, nowMs: initial };
  const sender = { senderProfileId: localProfileId, senderDeviceId: context.localDeviceId,
    recipientProfileId: peerProfileId, recipientDeviceId: context.peerDeviceId };
  const address = { ...sender, envelopeId: siblingBootstrapEnvelopeId({ ...sender, digest: originalDigest, generationId: route.generationId }) };
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: context.friendSinceMs,
    friendSinceMs: context.friendSinceMs, requests: [{ requestId: id(26), requestDigest: id(27), senderProfileId: localProfileId,
      recipientProfileId: peerProfileId, issuedAtMs: initial - 200, expiresAtMs: initial + 2000, status: 'accepted' }] };
  const pairs = new pairStore.FriendsPairStore({ storage, localProfileId });
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null, { peerRoot, peerTrust: 'tofu', pair }), true);
  const messageId = id(20);
  const originalCiphertext = Buffer.of(3, 3, 6);
  let encrypted = 0;
  const staged = await outgoing.stageOutgoingDMText({ address, messageId, text: 'Expired test message', expiresAtMs: initialEnvelopeDeadline,
    storage: storage.delivery(() => ({ encryptMessage() { encrypted++; return originalCiphertext; } })),
    allowInitialPreKey: true, requireCurrent: () => true, now: () => initial });
  assert.deepEqual(staged, { status: 'staged' });

  const localName = localProfileId + '.' + context.localDeviceId;
  const peerName = peerProfileId + '.' + context.peerDeviceId;
  const sessionKey = localName + ':' + peerName;
  const registration = Buffer.alloc(4);
  registration.writeUInt32BE(42);
  const originalRecord = await storage.transaction(async tx => {
    await tx.putState('identity-local', localName, Buffer.of(42));
    await tx.putState('identity-registration', localName, registration);
    await tx.putState('identity-peer', sessionKey, pinnedPublicKey);
    await tx.putState('session', sessionKey, Buffer.of(10));
    await bootstrapState.settleSiblingBootstrap(tx, localProfileId, originalDigest, messageId, initialEnvelopeDeadline);
    assert.equal(await trackFriendsConsentFromTransaction(tx, { ...scope, job: context, routeExpiresAtMs: originalRouteDeadline,
      direct: { context, binding, pin, authority: oldAuthority, bootstrapRole: 'initiator' } }), true);
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { ...scope, binding, expiresAtMs: originalActiveDeadline,
      observedAtMs: initial, sendRevision: 1, receiveRevision: 1 }), true);
    return readFriendsDirectRouteFromTransaction(tx, scope);
  });
  let now = initial + 200;
  const record = await storage.transaction(async tx => {
    assert.equal(await stageFriendsConsentRefreshFromTransaction(tx, { localProfileId, anchorDigest: originalDigest,
      digest: refreshedDigest, authority: newAuthority, challengeExpiresAtMs: now + 100, routeExpiresAtMs: originalRouteDeadline, nowMs: now }), true);
    assert.equal(await activateFriendsConsentRefreshFromTransaction(tx, { localProfileId, anchorDigest: originalDigest,
      digest: refreshedDigest, expiresAtMs: originalRouteDeadline - 50, sendRevision: 2, receiveRevision: 2, nowMs: now }), true);
    assert.equal(await readFriendsDirectRouteFromTransaction(tx, { ...scope, nowMs: now }), null);
    return readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest: refreshedDigest, nowMs: now });
  });

  class PublicKey {
    constructor(bytes) { this.bytes = Buffer.from(bytes); }
    static deserialize(bytes) { return new PublicKey(bytes); }
    serialize() { return Buffer.from(this.bytes); }
    equals(key) { return this.bytes.equals(key.bytes); }
  }
  let decrypted = 0;
  const finalReceipt = delivery.encodeDMReceipt(wrongReceipt ? { ...address, envelopeId: id(21) } : address,
    createHash('sha256').update(originalCiphertext).digest('hex'));
  const api = { PublicKey, CiphertextMessageType: { Whisper: 2, PreKey: 3 },
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
    SessionStore: class {}, IdentityKeyStore: class {}, PreKeyStore: class {}, SignedPreKeyStore: class {}, KyberPreKeyStore: class {},
    SessionRecord: { deserialize: bytes => bytes[0] }, SignalMessage: { deserialize: bytes => Buffer.from(bytes) },
    async signalDecrypt(packet, remote, local, sessions, identity) {
      decrypted++;
      assert.deepEqual(packet, Buffer.from([8, 9]));
      assert.equal(remote.name(), peerName);
      assert.equal(local.name(), localName);
      assert.equal(await identity.getLocalRegistrationId(), 42);
      assert.equal(await sessions.getSession(remote), 10);
      await sessions.saveSession(remote, { serialize: () => Buffer.of(11) });
      await duringDecrypt?.(advance);
      return finalReceipt;
    },
    async signalEncrypt() { assert.fail('receipt recovery attempted to re-encrypt the first message'); },
    async signalDecryptPreKey() { assert.fail('receipt recovery attempted to consume another prekey'); },
  };
  const sent = [];
  const advance = at => { now = at; };
  const revoke = () => storage.transaction(tx =>
    queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs: now }));
  const authority = { binding, expiresAtMs: originalRouteDeadline, requireCurrent: () => true, withCurrent: work => work(), mailbox: {
    supportsConsentReceiptRecovery: true, supportsRefreshedConsentReceipt: true,
    async getConsentReceipt() { assert.fail('refreshed receipt used the original endpoint'); },
    async getRefreshedConsentReceipt(request, { withSend }) {
      await beforeSend?.(revoke, advance);
      await withSend(() => sent.push(request));
      await afterSend?.(revoke, advance);
      return response;
    },
  } };
  const input = { api, record, originalRecord, authority, storage, signal: new AbortController().signal,
    requireCurrent: () => true, clock: () => now };
  return { input, sent, address, packet: () => storage.transaction(tx => tx.getOutgoing(address)),
    session: () => storage.transaction(tx => tx.getState('session', sessionKey)), decrypted: () => decrypted, encrypted: () => encrypted };
}

test('uses the live successor only to read and apply the receipt to the original expired envelope', async t => {
  const { input, sent, session, packet, decrypted, encrypted } = await fixture(t);
  const first = await packet();
  assert.equal(first.receiptDigest, null);
  assert.equal(await recoverSavedSiblingReceipt(input), 'recovered');
  assert.equal(await recoverSavedSiblingReceipt(input), 'confirmed');
  assert.deepEqual(sent, [{ digest: refreshedDigest, anchorDigest: originalDigest }]);
  assert.deepEqual(await packet(), { ciphertext: first.ciphertext,
    receiptDigest: createHash('sha256').update(Buffer.from([2, 8, 9])).digest('hex') });
  assert.deepEqual(await session(), Buffer.of(11));
  assert.equal(decrypted(), 1);
  assert.equal(encrypted(), 1);
});

test('an absent saved receipt preserves the exact original packet, with no ratchet change', async t => {
  const { input, packet, session, sent, decrypted, encrypted } = await fixture(t, { response: null });
  assert.equal(await recoverSavedSiblingReceipt(input), 'waiting');
  assert.deepEqual(sent, [{ digest: refreshedDigest, anchorDigest: originalDigest }]);
  assert.equal((await packet()).receiptDigest, null);
  assert.deepEqual(await session(), Buffer.of(10));
  assert.equal(decrypted(), 0);
  assert.equal(encrypted(), 1);
});

test('a stale original digest or lost protected authority prevents receipt handoff and apply', async t => {
  const wrong = await fixture(t);
  assert.equal(await recoverSavedSiblingReceipt({ ...wrong.input, originalRecord: { ...wrong.input.originalRecord, digest: id(22) } }),
    'unavailable');
  assert.deepEqual(wrong.sent, []);
  const before = await fixture(t, { beforeSend: revoke => revoke() });
  assert.equal(await recoverSavedSiblingReceipt(before.input), 'unavailable');
  assert.deepEqual(before.sent, []);
  const after = await fixture(t, { afterSend: revoke => revoke() });
  assert.equal(await recoverSavedSiblingReceipt(after.input), 'unavailable');
  assert.deepEqual(after.sent, [{ digest: refreshedDigest, anchorDigest: originalDigest }]);
  for (const item of [wrong, before, after]) {
    assert.equal((await item.packet()).receiptDigest, null);
    assert.deepEqual(await item.session(), Buffer.of(10));
    assert.equal(item.decrypted(), 0);
  }
});

test('a conflicting original envelope or expired route rolls back receipt and ratchet together', async t => {
  const conflict = await fixture(t, { wrongReceipt: true });
  await assert.rejects(recoverSavedSiblingReceipt(conflict.input), /DM receipt address or digest mismatch/);
  const expired = await fixture(t, { duringDecrypt: advance => advance(initial + 950) });
  assert.equal(await recoverSavedSiblingReceipt(expired.input), 'unavailable');
  const originalExpired = await fixture(t, { originalActiveDeadline: initial + 900, duringDecrypt: advance => advance(initial + 900) });
  assert.equal(await recoverSavedSiblingReceipt(originalExpired.input), 'unavailable');
  for (const item of [conflict, expired, originalExpired]) {
    assert.equal(item.decrypted(), 1);
    assert.equal((await item.packet()).receiptDigest, null);
    assert.deepEqual(await item.session(), Buffer.of(10));
  }
});
