import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import transactional from '../electron/dm-transactional-state.cjs';
import revocations from '../electron/friends-consent-revocations.cjs';
import bootstrap from '../electron/friends-sibling-bootstrap-id.cjs';
import publication from '../electron/friends-sibling-receipt-publication.cjs';

const { DMTransactionalState } = transactional;
const { trackFriendsConsentFromTransaction, noteFriendsDirectRouteFromTransaction, siblingConsentBinding,
  readFriendsDirectRouteFromTransaction, queueFriendsConsentRevocationsFromTransaction } = revocations;
const { siblingBootstrapEnvelopeId } = bootstrap;
const { publishSavedSiblingReceipt } = publication;
const namespace = 'friends-sibling-signal-ingress';
const id = n => n.toString(16).padStart(64, '0');
const nowMs = 1_800_000_000_000;

async function fixture(t, { bootstrapRole = 'receiver', markerMode = 'exact', receipt = Buffer.from([2, 3, 4]) } = {}) {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE records (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const upsert = db.prepare('INSERT OR REPLACE INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  const profileId = id(1);
  const storage = new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); },
    commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : upsert).run(key, value); },
    remove(key) { remove.run(key); },
    close() { db.close(); },
  }, profileId);
  t.after(() => storage.close());
  const route = { relayId: id(5), generationId: id(6), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(7) };
  const context = { kind: 'sibling', localProfileId: profileId, peerProfileId: id(2), localDeviceId: id(3), peerDeviceId: id(4),
    requestId: id(8), pairRevision: 3, friendSinceMs: nowMs - 100, expiresAtMs: nowMs + 2000, route, selectionRevision: 7 };
  const binding = siblingConsentBinding(context, bootstrapRole);
  const offerDigest = id(9);
  const authority = { grantId: 'fixture-grant', grantRevision: 4, localRosterHead: id(10), peerRosterHead: id(11) };
  const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url');
  const exact = { senderProfileId: context.peerProfileId, senderDeviceId: context.peerDeviceId,
    recipientProfileId: profileId, recipientDeviceId: context.localDeviceId };
  const envelopeId = siblingBootstrapEnvelopeId({ ...exact, digest: offerDigest, generationId: route.generationId });
  const address = { ...exact, envelopeId };
  const packetDigest = createHash('sha256').update('original fixture PreKey packet').digest('hex');
  const record = await storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId: profileId, job: context,
      digest: offerDigest, routeExpiresAtMs: context.expiresAtMs, nowMs,
      direct: { context, binding, pin, authority, bootstrapRole } }), true);
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: offerDigest, binding,
      expiresAtMs: context.expiresAtMs, observedAtMs: nowMs, sendRevision: 12, receiveRevision: 13 }), true);
    if (markerMode !== 'missing') {
      const envelope = markerMode === 'wrong-address' ? id(14) : envelopeId;
      const digest = markerMode === 'wrong-digest' ? id(15) : packetDigest;
      await tx.putState(namespace, offerDigest, Buffer.from(envelope + digest, 'hex'));
    }
    if (markerMode !== 'missing-receipt') {
      await tx.saveIncoming(address, { messageId: id(13), digest: packetDigest, receipt, text: 'Saved earlier' });
    }
    return readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: offerDigest, nowMs });
  });
  const transferred = [];
  const mailbox = {
    supportsConsentReceiptRecovery: true,
    async publishConsentReceipt({ digest, ciphertext }, { withSend }) {
      await withSend(() => transferred.push({ digest, ciphertext: Buffer.from(ciphertext) }));
    },
  };
  const admitted = { binding, authority, requireCurrent: () => true, withCurrent: work => work(), mailbox };
  const input = { record, authority: admitted, storage, signal: new AbortController().signal,
    requireCurrent: () => true, clock: () => nowMs };
  return { input, mailbox, receipt, transferred, offerDigest, storage, address };
}

test('repeated publication uses the exact committed receipt, without crypto or protected state changes', async t => {
  const { input, receipt, transferred, offerDigest, storage, address } = await fixture(t);
  const readInbox = () => storage.transaction(tx => tx.getIncoming(address));
  const original = await readInbox();
  assert.equal(await publishSavedSiblingReceipt(input), true);
  assert.equal(await publishSavedSiblingReceipt(input), true);
  assert.deepEqual(transferred, Array.from({ length: 2 }, () => ({ digest: offerDigest, ciphertext: receipt })));
  assert.deepEqual(await readInbox(), original);
});

test('missing or contradictory protected evidence and the wrong endpoint prevent submission', async t => {
  for (const markerMode of ['missing', 'wrong-digest', 'wrong-address', 'missing-receipt']) {
    const { input, transferred } = await fixture(t, { markerMode });
    assert.equal(await publishSavedSiblingReceipt(input), false, markerMode);
    assert.deepEqual(transferred, []);
  }
  const { input, transferred, mailbox } = await fixture(t, { bootstrapRole: 'initiator' });
  assert.equal(await publishSavedSiblingReceipt(input), false);
  assert.deepEqual(transferred, []);
  const receiver = await fixture(t);
  assert.equal(await publishSavedSiblingReceipt({ ...receiver.input,
    authority: { ...receiver.input.authority, mailbox: { ...mailbox, supportsConsentReceiptRecovery: false } } }), false);
  for (const length of [1, 1025]) {
    const invalidSize = await fixture(t, { receipt: Buffer.alloc(length, 1) });
    assert.equal(await publishSavedSiblingReceipt(invalidSize.input), false);
    assert.deepEqual(invalidSize.transferred, []);
  }
});

test('restored bytes are withheld when exact authority closes before TLS handoff', async t => {
  const { input, mailbox, storage, transferred } = await fixture(t);
  const { localProfileId, peerProfileId } = input.record;
  const publish = mailbox.publishConsentReceipt;
  mailbox.publishConsentReceipt = async (message, guard) => {
    assert.equal(await storage.transaction(tx =>
      queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs })), 1);
    await publish(message, guard);
  };
  assert.equal(await publishSavedSiblingReceipt(input), false);
  assert.deepEqual(transferred, []);
});
