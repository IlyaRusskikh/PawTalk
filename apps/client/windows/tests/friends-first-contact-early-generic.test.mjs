import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import firstContact from '../electron/friends-first-contact-inbox.cjs';
import early from '../electron/friends-first-contact-v2-inbox.cjs';
import requestV2 from '../electron/friends-request-v2.cjs';
import withdrawalV2 from '../electron/friends-preaccept-withdraw-v2.cjs';
import deadline from '../electron/friends-preaccept-deadline-prototype.cjs';
import cards from '../electron/friends-contact-card.cjs';
import identity from '../electron/friends-root-public.cjs';
import receive from '../electron/friends-preaccept-receive.cjs';
import opaquePage from '../electron/friends-first-contact-opaque-page.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import eventFrame from '../electron/friends-preaccept-event-frame.cjs';

const id = digit => String(digit).padStart(64, '0');
const nowMs = 1_700_000_000_000;
const key = () => {
  const pair = generateKeyPairSync('ed25519');
  const publicKey = pair.publicKey.export({ format: 'jwk' }).x;
  return { ...pair, publicKeyString: publicKey,
    deviceId: createHash('sha256').update(Buffer.from(publicKey, 'base64url')).digest('hex') };
};
const root = () => {
  const result = key();
  return { ...result, profileId: identity.friendsProfileIdForRoot(result.publicKeyString) };
};
function storeAt(file, profileId) {
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new transactional.DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(name) { const row = get.get(name); return row ? Buffer.from(row.value) : null; },
    put(name, value, insertOnly) { (insertOnly ? insert : put).run(name, value); },
    remove(name) { remove.run(name); }, close() { db.close(); },
  }, profileId);
}

async function fixture(kind) {
  const sender = root(), local = root(), senderDevice = key(), localDevice = key();
  const requestId = id(1), eventId = id(2), relayId = id(3), generationId = id(4);
  const fields = { requestId, senderProfileId: sender.profileId,
    senderRoot: sender.publicKeyString, recipientProfileId: local.profileId,
    senderDeviceId: senderDevice.deviceId, senderDeviceKey: senderDevice.publicKeyString,
    senderRosterHead: id(5), recipientDeviceId: localDevice.deviceId,
    recipientDeviceKey: localDevice.publicKeyString,
    issuedAtMs: nowMs - 2000, expiresAtMs: nowMs + 60_000 };
  const prepared = requestV2.preparePrivateFriendRequestV2({ ...fields,
    deviceSignature: sign(null, requestV2.preparePrivateFriendRequestDeviceV2(fields),
      senderDevice.privateKey).toString('base64url') });
  const requestProof = { ...prepared.proof,
    signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const verified = await requestV2.verifyPrivateFriendRequestV2({ proof: requestProof,
    expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: local.profileId,
    pinnedSenderRoot: sender.publicKeyString, nowMs,
    verifySenderDevice: () => ({ authoritative: true, deviceId: senderDevice.deviceId,
      deviceKey: senderDevice.publicKeyString, rosterHead: fields.senderRosterHead }),
    verifyRecipientDevice: () => ({ authoritative: true, deviceId: localDevice.deviceId,
      deviceKey: localDevice.publicKeyString }) });
  assert.equal(verified.status, 'verified');
  let eventProof;
  if (kind === 'withdraw') {
    const preparedEvent = withdrawalV2.preparePreacceptWithdrawalV2({ request: verified.request,
      issuedAtMs: nowMs - 1000,
      deviceSignature: sign(null, withdrawalV2.preparePreacceptWithdrawalDeviceV2({
        request: verified.request, issuedAtMs: nowMs - 1000 }), senderDevice.privateKey).toString('base64url') });
    eventProof = { ...preparedEvent.proof,
      signature: sign(null, preparedEvent.frame, sender.privateKey).toString('base64url') };
  } else {
    const expiresAtMs = kind === 'shorten-expired' ? nowMs - 500 : nowMs + 20_000;
    const issuedAtMs = nowMs - 1000;
    const deviceFrame = deadline.prepareDeadlineDeviceFrame({ request: verified.request,
      issuedAtMs, revision: 1, expiresAtMs });
    const preparedEvent = deadline.prepareDeadlineRevision({ request: verified.request,
      senderRoot: sender.publicKeyString, issuedAtMs,
      revision: 1, expiresAtMs,
      deviceSignature: sign(null, deviceFrame, senderDevice.privateKey).toString('base64url') });
    eventProof = { ...preparedEvent.event,
      signature: sign(null, preparedEvent.frame, sender.privateKey).toString('base64url') };
  }
  const card = cards.preparePrivateContactCard({ profileId: sender.profileId,
    profileRoot: sender.publicKeyString, purpose: 'identity-only', routes: [],
    expiresAtMs: nowMs + 50_000, maxLifetimeMs: 24 * 60 * 60 * 1000,
    clock: () => nowMs - 1000 });
  const senderCard = { ...card.card,
    signature: sign(null, card.frame, sender.privateKey).toString('base64url') };
  const request = Buffer.from(JSON.stringify({ version: 2, kind: 'friend-request', proof: requestProof, senderCard }));
  const makeEvent = proof => eventFrame.encodeEvent({ scope: {
    localProfileId: sender.profileId, localDeviceId: senderDevice.deviceId,
    peerProfileId: local.profileId, relayId, generationId, requestId },
  targetDeviceId: localDevice.deviceId, eventId, proof });
  const event = makeEvent(eventProof);
  const input = { localProfileId: local.profileId, localRoot: local.publicKeyString,
    localDeviceId: localDevice.deviceId, senderProfileId: sender.profileId,
    senderRoot: sender.publicKeyString, senderDeviceId: senderDevice.deviceId,
    relayId, generationId, requestId, eventId, expiresAtMs: fields.expiresAtMs,
    requireCurrent: () => true, now: () => nowMs };
  const verifySenderDevice = () => ({ authoritative: true,
    deviceId: senderDevice.deviceId, deviceKey: senderDevice.publicKeyString,
    rosterHead: fields.senderRosterHead });
  const verifyRecipientDevice = () => ({ authoritative: true,
    deviceId: localDevice.deviceId, deviceKey: localDevice.publicKeyString });
  return { sender, local, senderDevice, localDevice, input,
    request, event, eventProof, makeEvent, requestProof, verifySenderDevice, verifyRecipientDevice };
}

for (const kind of ['shorten', 'shorten-expired', 'withdraw']) test(`early generic ${kind} and signed reverse receipt commit in one protected writer`, async t => {
  const f = await fixture(kind);
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-early-generic-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const file = join(home, 'protected.db');
  let storage = storeAt(file, f.local.profileId);
  try {
    assert.deepEqual(await early.stageOpaqueWithdrawal({ ...f.input, storage,
      ciphertext: Buffer.of(2, 8) }), { status: 'staged' });
    await storage.close();
    storage = storeAt(file, f.local.profileId);
    let opens = 0;
    const commit = () => firstContact.commitFirstContactPacket({ storage,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, localDeviceKey: f.localDevice.publicKeyString,
      senderProfileId: f.input.senderProfileId, senderDeviceId: f.input.senderDeviceId,
      senderDeviceKey: f.senderDevice.publicKeyString, senderRosterHead: id(5),
      senderRoot: f.input.senderRoot, requestId: f.input.requestId,
      expiresAtMs: f.input.expiresAtMs, ciphertext: Buffer.of(1, 7),
      returnRoute: { origin: 'https://relay.pawtalk.net', relayId: f.input.relayId,
        generationId: f.input.generationId, tlsFingerprint: id(9) },
      peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]).toString('base64url'),
      requireCurrent: () => true, now: () => nowMs, policy: 'community-members', maximumRequests: 8,
      deferOnOpaqueStage: true,
      async openPacket({ tx }) { opens++; await tx.putState('fixture-signal', 'chain', Buffer.of(opens));
        return Buffer.from(f.request); },
      pairedPreaccept: ({ tx, packet, nowMs: at, requireCurrent }) =>
        early.commitStagedGenericPreacceptFromTransaction({ tx, packet,
          input: { ...f.input, storage, requireCurrent }, nowMs: at, requireCurrent,
          localDeviceKey: f.localDevice.publicKeyString,
          verifySenderDevice: f.verifySenderDevice,
          verifyRecipientDevice: f.verifyRecipientDevice,
          signReceipt: frame => sign(null, frame, f.localDevice.privateKey).toString('base64url'),
          async openPacket({ tx }) { opens++; await tx.putState('fixture-signal', 'chain', Buffer.of(opens));
            return Buffer.from(f.event); },
          async sealReceipt({ tx, plaintext }) {
            assert.equal(plaintext.length, 2048);
            await tx.putState('fixture-signal', 'chain', Buffer.of(++opens));
            return Buffer.of(2, 9);
          },
        }),
    });
    const validEvent = Buffer.from(f.event);
    const forged = f.makeEvent({ ...f.eventProof, signature: 'A'.repeat(86) });
    forged.copy(f.event);
    await assert.rejects(commit(), /Invalid paired/);
    assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'chain')), null);
    assert.notEqual(await storage.transaction(tx => tx.getState('friends-first-contact-v2-stage',
      [f.local.profileId, f.localDevice.deviceId, f.sender.profileId].join('.'))), null);
    validEvent.copy(f.event);
    opens = 0;
    const result = await commit();
    assert.equal(result.status, 'committed');
    assert.equal(result.decision, kind === 'withdraw' ? 'withdrawn' :
      kind === 'shorten-expired' ? 'expired' : 'pending');
    assert.equal(opens, 3);
    const scope = { localProfileId: f.local.profileId, localDeviceId: f.localDevice.deviceId,
      peerProfileId: f.sender.profileId, peerDeviceId: f.senderDevice.deviceId,
      relayId: f.input.relayId, generationId: f.input.generationId, requestId: f.input.requestId };
    await storage.close();
    storage = storeAt(file, f.local.profileId);
    const saved = await storage.transaction(tx =>
      receive.readCommittedPreacceptEventFromTransaction(tx, scope, f.input.eventId));
    assert.deepEqual(saved.packet.ciphertext, Buffer.of(2, 9));
    assert.equal(saved.proof.outcome, kind === 'withdraw' ? 'closed' : 'shortened');
    assert.equal((await storage.transaction(tx => tx.getState('fixture-signal', 'chain')))[0], 3);
    const pair = await new pairs.FriendsPairStore({ storage,
      localProfileId: f.local.profileId }).readPair(f.local.profileId, f.sender.profileId);
    assert.equal(kind !== 'shorten' ? pair : pair?.pair.requests[0].status,
      kind !== 'shorten' ? null : 'pending');
    if (kind !== 'withdraw') {
      const observed = await storage.transaction(tx =>
        receive.readPreacceptDeadlineFromTransaction(tx, scope, {
          ...f.requestProof, requestDigest: saved.proof.requestDigest }));
      assert.equal(observed.expiresAtMs,
        kind === 'shorten-expired' ? nowMs - 500 : nowMs + 20_000);
    }
    let attempts = 0;
    const sent = [];
    const page = { items: [{ senderId: f.sender.profileId,
      senderDeviceId: f.senderDevice.deviceId, requestId: f.input.requestId,
      eventId: f.input.eventId, expiresAtMs: f.input.expiresAtMs }], nextCursor: null };
    const mailbox = { supportsPreacceptEvents: true,
      pendingOpaqueFriendEvents: async () => page,
      fetchOpaqueFriendEvent() { assert.fail('committed receipt must bypass fetch and Signal'); },
      async submitOpaqueFriendReceipt(packet) { sent.push(Buffer.from(packet.ciphertext)); },
      async ackOpaqueFriendEvent() { if (++attempts === 1) throw new Error('lost ACK'); },
    };
    const sweep = () => opaquePage.processEarlyOpaquePage({ mailbox, storage,
      localProfileId: f.local.profileId, localDeviceId: f.localDevice.deviceId,
      localDeviceKey: f.localDevice.publicKeyString,
      relayId: f.input.relayId, generationId: f.input.generationId,
      requireCurrent: () => true, withSend: start => start(), now: () => nowMs });
    await assert.rejects(sweep(), /lost ACK/);
    assert.deepEqual(await sweep(), { nextCursor: null, staged: 0, known: [] });
    assert.deepEqual(sent, [Buffer.of(2, 9), Buffer.of(2, 9)]);
    const receiptKey = createHash('sha256')
      .update('pawtalk-friends-preaccept-receive-state-v1\x00received\x00')
      .update(JSON.stringify([scope.localProfileId, scope.localDeviceId,
        scope.peerProfileId, scope.peerDeviceId, scope.relayId,
        scope.generationId, scope.requestId, f.input.eventId])).digest('hex');
    await storage.transaction(async tx => {
      const current = await tx.getState('friends-preaccept-received-v1', receiptKey);
      const damaged = JSON.parse(current.toString());
      damaged.proof.signature = 'A'.repeat(86);
      await tx.putState('friends-preaccept-received-v1', receiptKey,
        Buffer.from(JSON.stringify(damaged)));
    });
    await assert.rejects(sweep(), /receipt is unverified/);
    assert.equal(sent.length, 2);
  } finally { await storage.close(); }
});
