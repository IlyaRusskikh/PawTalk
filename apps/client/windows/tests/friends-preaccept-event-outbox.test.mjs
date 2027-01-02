import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import outbox from '../electron/friends-preaccept-event-outbox.cjs';
import requestProofs from '../electron/friends-request-proof.cjs';
import deadline from '../electron/friends-preaccept-deadline-prototype.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import relationship from '../electron/friends-relationship-proof.cjs';
import withdrawal from '../electron/friends-request-withdraw-pending.cjs';
import proofService from '../electron/friends-proof-service.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import outcomes from '../electron/friends-preaccept-outcome.cjs';
import receiptProofs from '../electron/friends-preaccept-receipt.cjs';
import requestV2 from '../electron/friends-request-v2.cjs';
import withdrawalV2 from '../electron/friends-preaccept-withdraw-v2.cjs';
import stockTransport from '../electron/friends-preaccept-stock-transport.cjs';
import stockPoll from '../electron/friends-preaccept-stock-poll.cjs';

const { stagePreacceptEvent, listStagedPreacceptEvents, plaintextBytes, maxEventsPerDevice } = outbox;
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = requestProofs;
const { prepareDeadlineRevision } = deadline;
const { FriendsPairStore } = pairStore;
const { saveFriendsRelationshipRequestFromTransaction } = relationship;
const { stagePendingFriendWithdrawal } = withdrawal;
const { planPrivateFriendProof } = proofService;
const { DMTransactionalState } = transactional;
const { commitPreacceptApplicationReceipt } = outcomes;
const { preparePreacceptReceipt } = receiptProofs;
const { sendStagedPreacceptEvent, sendStagedPreacceptFanout,
  receiveExactPreacceptReceipt } = stockTransport;
const { pollPreacceptPage } = stockPoll;
const id = character => character.repeat(64);
const at = 1_800_000_000_000;

function memory() {
  let saved = new Map();
  return {
    async transaction(work, beforeCommit) {
      const staged = new Map(saved);
      const key = (namespace, value) => namespace + '.' + value;
      const tx = {
        async getState(namespace, value) { return staged.has(key(namespace, value)) ? Buffer.from(staged.get(key(namespace, value))) : null; },
        async putState(namespace, value, bytes) { staged.set(key(namespace, value), Buffer.from(bytes)); },
        async insertState(namespace, value, bytes) {
          assert.equal(staged.has(key(namespace, value)), false);
          staged.set(key(namespace, value), Buffer.from(bytes));
        },
      };
      const result = await work(tx);
      beforeCommit?.();
      saved = staged;
      return result;
    },
  };
}

function realStore(file, profileId) {
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = db.prepare('SELECT value FROM records WHERE key=?');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key=?');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); }, close() { db.close(); },
  }, profileId);
}

async function fixture(open = () => memory()) {
  const sender = generateKeyPairSync('ed25519');
  const recipient = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const recipientRoot = recipient.publicKey.export({ format: 'jwk' }).x;
  const localProfileId = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', senderRoot)).digest('hex');
  const peerProfileId = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', recipientRoot)).digest('hex');
  const scope = { localProfileId, localDeviceId: id('a'), peerProfileId,
    requestId: id('b'), relayId: id('c'), generationId: id('d') };
  const prepared = preparePrivateFriendRequest({ requestId: scope.requestId, senderProfileId: localProfileId,
    senderRoot, recipientProfileId: peerProfileId, issuedAtMs: at - 100, expiresAtMs: at + 60_000 });
  assert.ok(prepared);
  const requestProof = { ...prepared.proof, signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const verified = await verifyPrivateFriendRequest({ proof: requestProof, expectedSenderProfileId: localProfileId,
    expectedRecipientProfileId: peerProfileId, pinnedSenderRoot: senderRoot, nowMs: at });
  assert.equal(verified.status, 'verified');
  const request = verified.request;
  const db = open(localProfileId);
  const pairs = new FriendsPairStore({ storage: db, localProfileId });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs: at - 100, friendSinceMs: null, requests: [{ requestId: scope.requestId,
      requestDigest: request.requestDigest, senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: at - 100, expiresAtMs: at + 60_000, status: 'pending' }] };
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null,
    { peerRoot: recipientRoot, peerTrust: 'tofu', pair }), true);
  await db.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
    localProfileId, peerProfileId, pair, proof: requestProof, nowMs: at,
  }));
  const revised = prepareDeadlineRevision({ request, senderRoot, issuedAtMs: at,
    revision: 1, expiresAtMs: at + 30_000 });
  assert.ok(revised);
  const shorten = { ...revised.event, signature: sign(null, revised.frame, sender.privateKey).toString('base64url') };
  const withdrawFrame = preparePrivateFriendResolution({ request, kind: 'withdraw', actorProfileId: localProfileId,
    actorRoot: senderRoot, issuedAtMs: at });
  assert.ok(withdrawFrame);
  const withdraw = { ...withdrawFrame.proof,
    signature: sign(null, withdrawFrame.frame, sender.privateKey).toString('base64url') };
  const recipients = [id('e'), id('f')].map(deviceId => ({ deviceId,
    opaqueBearer: randomBytes(32).toString('base64url') }));
  return { db, scope, requestProof, shorten, withdraw, recipients, pairs, localRoot: senderRoot };
}

test('real protected writer accepts compact outbox namespaces and recovers exact bytes after reopen', async t => {
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-preaccept-outbox-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const file = join(home, 'sender.db');
  const f = await fixture(profileId => realStore(file, profileId));
  const args = { storage: f.db, scope: f.scope, logicalId: id('1'), kind: 'shorten',
    proof: f.shorten, requestProof: f.requestProof, recipients: f.recipients,
    sealPacket: async () => Buffer.alloc(2101, 2), requireCurrent: () => true, now: () => at };
  const staged = await stagePreacceptEvent(args);
  assert.equal(staged.status, 'staged');
  await f.db.close();
  const reopened = realStore(file, f.scope.localProfileId);
  try {
    assert.deepEqual(await listStagedPreacceptEvents({ storage: reopened, scope: f.scope,
      requireCurrent: () => true, now: () => at + 1 }),
    [{ logicalId: args.logicalId, packets: staged.packets }]);
    assert.equal((await stagePreacceptEvent({ ...args, storage: reopened, now: () => at + 1 })).status,
      'already-staged');
  } finally { await reopened.close(); }
});

test('v2 sender stages exact E2EE bytes and local cancellation in one protected write', async t => {
  const sender = generateKeyPairSync('ed25519');
  const senderDevice = generateKeyPairSync('ed25519');
  const recipient = generateKeyPairSync('ed25519');
  const recipientDevice = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const recipientRoot = recipient.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const recipientDeviceKey = recipientDevice.publicKey.export({ format: 'jwk' }).x;
  const deviceId = key => createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex');
  const localProfileId = createHash('sha256').update(signatureFrame(
    'pawtalk-friends-profile-id-v1', senderRoot)).digest('hex');
  const peerProfileId = createHash('sha256').update(signatureFrame(
    'pawtalk-friends-profile-id-v1', recipientRoot)).digest('hex');
  const scope = { localProfileId, localDeviceId: deviceId(senderDeviceKey),
    peerProfileId, requestId: id('b'), relayId: id('c'), generationId: id('d') };
  const requestFields = { requestId: scope.requestId, senderProfileId: localProfileId,
    senderRoot, recipientProfileId: peerProfileId,
    senderDeviceId: scope.localDeviceId, senderDeviceKey, senderRosterHead: id('a'),
    recipientDeviceId: deviceId(recipientDeviceKey), recipientDeviceKey,
    issuedAtMs: at - 100, expiresAtMs: at + 60_000 };
  const deviceSignature = sign(null, requestV2.preparePrivateFriendRequestDeviceV2(requestFields),
    senderDevice.privateKey).toString('base64url');
  const preparedRequest = requestV2.preparePrivateFriendRequestV2({ ...requestFields, deviceSignature });
  const requestProof = { ...preparedRequest.proof,
    signature: sign(null, preparedRequest.frame, sender.privateKey).toString('base64url') };
  const verifySenderDevice = () => ({ authoritative: true, deviceId: scope.localDeviceId,
    deviceKey: senderDeviceKey, rosterHead: requestFields.senderRosterHead });
  const verifyRecipientDevice = () => ({ authoritative: true,
    deviceId: requestFields.recipientDeviceId, deviceKey: recipientDeviceKey });
  const checked = await requestV2.verifyPrivateFriendRequestV2({ proof: requestProof,
    expectedSenderProfileId: localProfileId, expectedRecipientProfileId: peerProfileId,
    pinnedSenderRoot: senderRoot, nowMs: at, verifySenderDevice, verifyRecipientDevice });
  assert.equal(checked.status, 'verified');
  const request = checked.request;
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-preaccept-v2-'));
  const file = join(home, 'state.sqlite');
  let db = realStore(file, localProfileId);
  t.after(async () => { await db.close(); rmSync(home, { recursive: true, force: true }); });
  const pairs = new FriendsPairStore({ storage: db, localProfileId });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: at - 100, friendSinceMs: null,
    requests: [{ version: 2, decisionFloor: 'decision-epoch-v2',
      recipientDeviceId: requestFields.recipientDeviceId,
      senderDeviceId: scope.localDeviceId, senderRosterHead: requestFields.senderRosterHead,
      requestId: scope.requestId, requestDigest: request.requestDigest,
      senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: at - 100, expiresAtMs: at + 60_000, status: 'pending' }] };
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null,
    { peerRoot: recipientRoot, peerTrust: 'tofu', pair }), true);
  await db.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
    localProfileId, peerProfileId, pair, proof: requestProof, nowMs: at }));
  const withdrawalFrame = withdrawalV2.preparePreacceptWithdrawalDeviceV2({ request,
    issuedAtMs: at });
  const preparedWithdrawal = withdrawalV2.preparePreacceptWithdrawalV2({ request,
    issuedAtMs: at, deviceSignature: sign(null, withdrawalFrame,
      senderDevice.privateKey).toString('base64url') });
  const proof = { ...preparedWithdrawal.proof,
    signature: sign(null, preparedWithdrawal.frame, sender.privateKey).toString('base64url') };
  const target = { deviceId: requestFields.recipientDeviceId,
    opaqueBearer: randomBytes(32).toString('base64url') };
  const input = { storage: db, scope, logicalId: id('e'), kind: 'withdraw', proof,
    requestProof, recipients: [target], verifySenderDevice, verifyRecipientDevice,
    requireCurrent: () => true, now: () => at + 1, newId: () => id('f'),
    sealPacket: async () => Buffer.from([2, 7]) };
  assert.equal((await stagePreacceptEvent({ ...input,
    recipients: [{ ...target, deviceId: id('9') }] })).status, 'unavailable');
  assert.equal((await stagePreacceptEvent({ ...input,
    recipients: [target, { deviceId: id('9'), opaqueBearer: randomBytes(32).toString('base64url') }],
    hostDecision: { matched: true, historicalHolderDeviceIds: [target.deviceId, id('9')],
      authoritative: true } })).status, 'unavailable');
  assert.equal((await stagePreacceptEvent({ ...input,
    verifySenderDevice: () => ({ authoritative: false }) })).status, 'unavailable');
  const first = await stagePreacceptEvent(input);
  assert.equal(first.status, 'staged');
  assert.equal((await pairs.readPair(localProfileId, peerProfileId)).pair.requests[0].status, 'withdrawn');
  await db.close();
  db = realStore(file, localProfileId);
  const retry = { ...input, storage: db };
  assert.equal((await stagePreacceptEvent({ ...retry,
    sealPacket: () => assert.fail('exact retry reencrypted') })).status, 'already-staged');
  assert.deepEqual(await listStagedPreacceptEvents({ storage: db, scope,
    requireCurrent: () => true, now: () => at + 2 }),
  [{ logicalId: input.logicalId, packets: first.packets }]);
  assert.equal((await stagePreacceptEvent({ ...retry, logicalId: id('1') })).status, 'unavailable');
});

test('real protected writer records two signed device reports without claiming global closure', async t => {
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-preaccept-outcome-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const file = join(home, 'sender.db');
  const f = await fixture(profileId => realStore(file, profileId));
  try {
    const devices = [generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519')]
      .map(keys => ({ ...keys, key: keys.publicKey.export({ format: 'jwk' }).x }));
    const recipients = devices.map(device => ({ deviceId: createHash('sha256')
      .update(Buffer.from(device.key, 'base64url')).digest('hex'),
    opaqueBearer: randomBytes(32).toString('base64url') }));
    const logicalId = id('1');
    const staged = await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
      kind: 'shorten', proof: f.shorten, requestProof: f.requestProof, recipients,
      sealPacket: async () => Buffer.alloc(2101, 2), requireCurrent: () => true, now: () => at });
    assert.equal(staged.status, 'staged');
    for (let index = 0; index < staged.packets.length; index++) {
      const packet = staged.packets[index];
      const device = devices.find(item => createHash('sha256').update(Buffer.from(item.key, 'base64url'))
        .digest('hex') === packet.recipientDeviceId);
      assert.ok(device);
      const receiptId = index.toString(16).padStart(64, '0');
      const value = { version: 1, requesterProfileId: f.scope.localProfileId,
        requesterDeviceId: f.scope.localDeviceId, recipientProfileId: f.scope.peerProfileId,
        recipientDeviceId: packet.recipientDeviceId, relayId: f.scope.relayId,
        generationId: f.scope.generationId, requestId: f.scope.requestId,
        eventId: packet.envelopeId, receiptId, requestDigest: f.shorten.requestDigest,
        eventDigest: createHash('sha256').update(packet.ciphertext).digest('hex'),
        outcome: 'shortened', issuedAtMs: at + 1, expiresAtMs: packet.expiresAtMs };
      const prepared = preparePreacceptReceipt(value);
      assert.ok(prepared);
      const proof = { ...value, signature: sign(null, prepared.frame, device.privateKey).toString('base64url') };
      const plain = Buffer.from(JSON.stringify({ version: 1, type: 'preaccept-receipt', proof }));
      const padded = Buffer.alloc(2048, 0x20);
      plain.copy(padded);
      const input = { storage: f.db, scope: f.scope, logicalId, eventId: packet.envelopeId,
        receiptId, senderDeviceId: packet.recipientDeviceId, deviceKey: device.key,
        expiresAtMs: packet.expiresAtMs, ciphertext: Buffer.from([2, index + 1]),
        openPacket: async ({ tx }) => {
          await tx.putState('fixture-signal', 'receipt-' + index, Buffer.of(index + 1));
          return Buffer.from(padded);
        }, requireCurrent: () => true, now: () => at + 2 };
      const result = await commitPreacceptApplicationReceipt(input);
      assert.equal(result.status, 'committed');
      assert.equal(result.addressed, index === 0 ? 'unconfirmed' : 'addressed-shortened-unverified');
      assert.deepEqual(await commitPreacceptApplicationReceipt({ ...input,
        openPacket() { assert.fail('exact receipt retry entered Signal'); } }),
      { status: 'already-committed', addressed: result.addressed });
    }
  } finally { await f.db.close(); }
});

test('one protected writer retains exact two-device packets and quota across retry', async () => {
  const f = await fixture();
  let seals = 0;
  const sealPacket = async ({ plaintext }) => {
    seals++;
    assert.equal(plaintext.length, plaintextBytes);
    return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, seals)]);
  };
  const args = { storage: f.db, scope: f.scope, logicalId: id('1'), kind: 'shorten',
    proof: f.shorten, requestProof: f.requestProof, recipients: f.recipients,
    sealPacket, requireCurrent: () => true, now: () => at };
  const first = await stagePreacceptEvent(args);
  assert.equal(first.status, 'staged');
  assert.equal(first.packets.length, 2);
  assert.equal(seals, 2);
  const retry = await stagePreacceptEvent(args);
  assert.equal(retry.status, 'already-staged');
  assert.deepEqual(retry.packets, first.packets);
  assert.equal(seals, 2);
  assert.deepEqual(await listStagedPreacceptEvents({ storage: f.db, scope: f.scope,
    requireCurrent: () => true, now: () => at }), [{ logicalId: args.logicalId, packets: first.packets }]);
  assert.equal((await stagePreacceptEvent({ ...args, kind: 'withdraw', proof: f.withdraw })).status, 'conflict');
  for (let index = 2; index <= maxEventsPerDevice; index++) {
    const next = await stagePreacceptEvent({ ...args, logicalId: index.toString(16).padStart(64, '0') });
    assert.equal(next.status, 'staged');
  }
  assert.equal((await stagePreacceptEvent({ ...args, logicalId: id('9') })).status, 'capacity');
});

test('failed second recipient rolls back all packets and quota; both real kinds keep one outer form', async () => {
  const f = await fixture();
  let attempts = 0;
  const args = { storage: f.db, scope: f.scope, logicalId: id('2'), kind: 'withdraw',
    proof: f.withdraw, requestProof: f.requestProof, recipients: f.recipients,
    requireCurrent: () => true, now: () => at };
  await assert.rejects(stagePreacceptEvent({ ...args, sealPacket: async () => {
    if (++attempts === 2) throw new Error('Signal failure');
    return Buffer.alloc(2101, 2);
  } }), /Signal failure/);
  const sealPacket = async () => Buffer.alloc(2101, 2);
  const withdrawn = await stagePreacceptEvent({ ...args, sealPacket });
  assert.equal(withdrawn.status, 'staged');
  const shortened = await stagePreacceptEvent({ ...args, logicalId: id('3'), kind: 'shorten', proof: f.shorten, sealPacket });
  assert.equal(shortened.status, 'staged');
  const outer = packets => packets.map(({ recipientId, recipientDeviceId, requestId, expiresAtMs, ciphertext }) =>
    ({ recipientId, recipientDeviceId, requestId, expiresAtMs, bytes: ciphertext.length }));
  assert.deepEqual(outer(withdrawn.packets), outer(shortened.packets));
  assert.equal((await stagePreacceptEvent({ ...args, logicalId: id('4'),
    requireCurrent: () => false, sealPacket })).status, 'unavailable');
});

test('restart after local withdrawal retains exact remote-pending packets without granting a new event', async () => {
  const f = await fixture();
  const args = { storage: f.db, scope: f.scope, logicalId: id('7'), kind: 'withdraw',
    proof: f.withdraw, requestProof: f.requestProof, recipients: f.recipients,
    requireCurrent: () => true, now: () => at + 1,
    sealPacket: async () => Buffer.alloc(2101, 2) };
  const staged = await stagePreacceptEvent(args);
  assert.equal(staged.status, 'staged');
  await f.db.transaction(tx => tx.insertState('friends-proof-outbox',
    [f.scope.localProfileId, f.scope.peerProfileId, 'request', f.scope.requestId].join('.'), Buffer.of(1)));
  assert.deepEqual(await stagePendingFriendWithdrawal({ storage: f.db,
    localProfileId: f.scope.localProfileId, localRoot: f.localRoot,
    peerProfileId: f.scope.peerProfileId, requestId: f.scope.requestId,
    issueResolution: async () => ({ status: 'issued-resolution', proof: f.withdraw }),
    requireCurrent: () => true, now: () => at + 1 }),
  { status: 'cancelling', requestId: f.scope.requestId });
  const transition = await planPrivateFriendProof({ store: f.pairs,
    localProfileId: f.scope.localProfileId, localRoot: f.localRoot,
    peerProfileId: f.scope.peerProfileId, actorProfileId: f.scope.localProfileId,
    type: 'resolution', proof: f.withdraw, nowMs: at + 2, maximumRequests: 16 });
  assert.equal(transition.status, 'withdrawn');
  assert.equal(await f.pairs.compareAndSetPair(f.scope.localProfileId, f.scope.peerProfileId,
    transition.transition.previous, transition.transition.next), true);
  assert.equal((await stagePreacceptEvent({ ...args, now: () => at + 3 })).status, 'already-staged');
  assert.deepEqual(await listStagedPreacceptEvents({ storage: f.db, scope: f.scope,
    requireCurrent: () => true, now: () => at + 3 }), [{ logicalId: args.logicalId, packets: staged.packets }]);
  assert.equal((await stagePreacceptEvent({ ...args, logicalId: id('8'), now: () => at + 3 })).status, 'unavailable');
});

test('stock preaccept transport retries protected bytes and checks the lease for every addressed device', async () => {
  const f = await fixture();
  const logicalId = id('6');
  const staged = await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
    kind: 'shorten', proof: f.shorten, requestProof: f.requestProof, recipients: f.recipients,
    sealPacket: async () => Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]),
    requireCurrent: () => true, now: () => at });
  assert.equal(staged.status, 'staged');
  let current = true;
  let lost = true;
  let audienceCurrent = true;
  const leases = [];
  const observed = [];
  const mailbox = { supportsPreacceptEvents: true,
    async submitOpaqueFriendEvent(packet, guard) {
      await guard.withSend(() => { observed.push({ ...packet, ciphertext: Buffer.from(packet.ciphertext) }); });
      if (lost) { lost = false; throw new Error('response lost'); }
      return '1';
    } };
  const run = () => sendStagedPreacceptFanout({ storage: f.db, scope: f.scope, logicalId,
    requireCurrent: () => current, requireAudience: ({ deviceIds }) =>
      audienceCurrent && JSON.stringify(deviceIds) === JSON.stringify(f.recipients.map(item => item.deviceId).sort()),
    acquireRecipient: async ({ deviceId }) => {
      leases.push(deviceId);
      return { deviceId, route: { relayId: f.scope.relayId,
        generationId: f.scope.generationId }, mailbox, requireCurrent: () => current,
        withCurrent: work => work(() => current), release() {} };
    }, now: () => at + 1 });
  await assert.rejects(run(), /response lost/);
  assert.deepEqual(await run(), { status: 'submitted', count: 2 });
  assert.deepEqual(leases, [f.recipients[0].deviceId,
    f.recipients[0].deviceId, f.recipients[1].deviceId]);
  assert.deepEqual(observed[0], observed[1]);
  assert.deepEqual(observed[2].ciphertext, observed[1].ciphertext);
  assert.deepEqual(await sendStagedPreacceptEvent({ mailbox, storage: f.db, scope: f.scope,
    logicalId, expectedRecipientDeviceId: f.recipients[0].deviceId,
    requireCurrent: () => true, withCurrent: work => work(() => true), now: () => at + 1 }),
  { status: 'unavailable' });
  assert.equal(observed.length, 3);
  assert.deepEqual(await sendStagedPreacceptFanout({ storage: f.db, scope: f.scope,
    logicalId, requireCurrent: () => true, requireAudience: () => true,
    acquireRecipient: async ({ deviceId }) => ({ deviceId, mailbox,
      route: { relayId: id('9'), generationId: f.scope.generationId },
      requireCurrent: () => true, withCurrent: work => work(() => true) }),
    now: () => at + 1 }), { status: 'unavailable', count: 0 });
  assert.equal(observed.length, 3);
  audienceCurrent = false;
  assert.deepEqual(await run(), { status: 'unavailable' });
  assert.equal(observed.length, 3);
  audienceCurrent = true;
  current = false;
  assert.deepEqual(await run(), { status: 'unavailable' });
  assert.equal(observed.length, 3);
});

test('multi-holder send stops before the next route after audience authority is revoked', async () => {
  const f = await fixture();
  const logicalId = id('7');
  assert.equal((await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
    kind: 'shorten', proof: f.shorten, requestProof: f.requestProof, recipients: f.recipients,
    sealPacket: async () => Buffer.alloc(2101, 2), requireCurrent: () => true,
    now: () => at })).status, 'staged');
  let audienceCurrent = true;
  const attempted = [];
  const result = await sendStagedPreacceptFanout({ storage: f.db, scope: f.scope,
    logicalId, requireCurrent: () => true,
    requireAudience: () => audienceCurrent,
    acquireRecipient: async ({ deviceId }) => ({ deviceId,
      route: { relayId: f.scope.relayId, generationId: f.scope.generationId },
      mailbox: { supportsPreacceptEvents: true,
        async submitOpaqueFriendEvent(packet, guard) {
          await guard.withSend(() => { attempted.push(packet.recipientDeviceId); });
          audienceCurrent = false;
        } },
      requireCurrent: () => true, withCurrent: work => work(() => true) }),
    now: () => at + 1 });
  assert.deepEqual(result, { status: 'unavailable', count: 1 });
  assert.deepEqual(attempted, [f.recipients[0].deviceId]);
});

test('stock reverse receipt checks protected audience before fetch and ACK', async () => {
  const f = await fixture();
  const device = generateKeyPairSync('ed25519');
  const deviceKey = device.publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const logicalId = id('7');
  const [target] = f.recipients;
  const staged = await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
    kind: 'shorten', proof: f.shorten, requestProof: f.requestProof,
    recipients: [{ deviceId, opaqueBearer: target.opaqueBearer }],
    sealPacket: async () => Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 3)]),
    requireCurrent: () => true, now: () => at });
  assert.equal(staged.status, 'staged');
  const packet = staged.packets[0];
  const receiptId = id('8');
  const value = { version: 1, requesterProfileId: f.scope.localProfileId,
    requesterDeviceId: f.scope.localDeviceId, recipientProfileId: f.scope.peerProfileId,
    recipientDeviceId: deviceId, relayId: f.scope.relayId,
    generationId: f.scope.generationId, requestId: f.scope.requestId,
    eventId: packet.envelopeId, receiptId, requestDigest: f.shorten.requestDigest,
    eventDigest: createHash('sha256').update(packet.ciphertext).digest('hex'),
    outcome: 'shortened', issuedAtMs: at + 1, expiresAtMs: packet.expiresAtMs };
  const prepared = preparePreacceptReceipt(value);
  const proof = { ...value, signature: sign(null, prepared.frame, device.privateKey).toString('base64url') };
  const plaintext = Buffer.alloc(2048, 0x20);
  Buffer.from(JSON.stringify({ version: 1, type: 'preaccept-receipt', proof })).copy(plaintext);
  const pending = { senderId: f.scope.peerProfileId, senderDeviceId: deviceId,
    requestId: packet.envelopeId, envelopeId: receiptId, expiresAtMs: packet.expiresAtMs };
  let fetches = 0;
  let acknowledgements = 0;
  let opens = 0;
  const mailbox = { supportsPreacceptEvents: true,
    async fetchOpaqueFriendReceipt(_request, guard) {
      await guard.withSend(() => { fetches++; });
      return { ciphertext: Buffer.from([2, 9]), expiresAtMs: packet.expiresAtMs };
    },
    async ackOpaqueFriendReceipt(_request, guard) {
      await guard.withSend(() => { acknowledgements++; });
    } };
  const args = { mailbox, pending, storage: f.db, scope: f.scope, logicalId,
    deviceKey, openPacket: async () => { opens++; return Buffer.from(plaintext); },
    requireCurrent: () => true, withCurrent: work => work(() => true), now: () => at + 2 };
  assert.deepEqual(await receiveExactPreacceptReceipt(args),
    { status: 'committed', addressed: 'addressed-shortened-unverified', transportAcknowledged: true });
  assert.deepEqual(await receiveExactPreacceptReceipt({ ...args,
    openPacket: () => assert.fail('receipt retry entered Signal') }),
  { status: 'already-committed', addressed: 'addressed-shortened-unverified', transportAcknowledged: true });
  assert.equal(opens, 1);
  assert.equal(fetches, 2);
  assert.equal(acknowledgements, 2);
  await assert.rejects(receiveExactPreacceptReceipt({ ...args,
    pending: { ...pending, requestId: id('0') } }), /authority changed/);
  assert.equal(fetches, 2);
});

test('stock preaccept send rejects a block installed after recovery and before HTTP handoff', async () => {
  const f = await fixture();
  const logicalId = id('9');
  assert.equal((await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
    kind: 'shorten', proof: f.shorten, requestProof: f.requestProof,
    recipients: [f.recipients[0]], sealPacket: async () => Buffer.alloc(2101, 2),
    requireCurrent: () => true, now: () => at })).status, 'staged');
  let handedOff = false;
  const mailbox = { supportsPreacceptEvents: true,
    async submitOpaqueFriendEvent(_packet, guard) {
      const previous = await f.pairs.readPair(f.scope.localProfileId, f.scope.peerProfileId);
      const transition = applyFriendshipEvent({ localProfileId: f.scope.localProfileId,
        peerProfileId: f.scope.peerProfileId, previous: previous.pair,
        event: { kind: 'block', actorProfileId: f.scope.localProfileId,
          expectedRevision: previous.pair.revision }, nowMs: at + 1,
        policy: 'community-members', maximumRequests: 16 });
      assert.equal(transition.decision, 'blocked');
      assert.equal(await f.pairs.compareAndSetPair(f.scope.localProfileId, f.scope.peerProfileId,
        previous, { ...previous, pair: transition.nextState }), true);
      await guard.withSend(() => { handedOff = true; });
    } };
  await assert.rejects(sendStagedPreacceptEvent({ mailbox, storage: f.db, scope: f.scope,
    logicalId, requireCurrent: () => true, requireAudience: () => true,
    withCurrent: work => work(() => true), now: () => at + 1 }),
  /authority changed/);
  assert.equal(handedOff, false);
});

test('reverse poll maps only a protected exact event to its logical operation', async () => {
  const f = await fixture();
  const logicalId = id('a');
  const staged = await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
    kind: 'shorten', proof: f.shorten, requestProof: f.requestProof,
    recipients: [f.recipients[0]], sealPacket: async () => Buffer.alloc(2101, 2),
    requireCurrent: () => true, now: () => at });
  assert.equal(staged.status, 'staged');
  const packet = staged.packets[0];
  const pending = { senderId: f.scope.peerProfileId, senderDeviceId: packet.recipientDeviceId,
    requestId: packet.envelopeId, envelopeId: id('b'), expiresAtMs: packet.expiresAtMs };
  const seen = [];
  const result = await pollPreacceptPage({ mailbox: { supportsPreacceptEvents: true,
    async pendingOpaqueFriendReceipts(_cursor, guard) {
      await guard.withSend(() => {});
      return { items: [{ ...pending, requestId: id('0') }, pending], nextCursor: null };
    } }, direction: 'receipt', scope: { ...f.scope, peerDeviceId: packet.recipientDeviceId },
  storage: f.db, requireCurrent: () => true, withCurrent: work => work(() => true),
  now: () => at + 1, receive: async item => {
    seen.push(item);
    return { status: 'committed', transportAcknowledged: true };
  } });
  assert.deepEqual(result, { status: 'page', processed: 1, nextCursor: null });
  assert.deepEqual(seen, [{ pending, logicalId }]);
});

test('accepted pair keeps exact reverse receipts discoverable after restart without reopening send', async t => {
  for (const kind of ['shorten', 'withdraw']) {
    const home = mkdtempSync(join(tmpdir(), 'pawtalk-preaccept-accepted-'));
    t.after(() => rmSync(home, { recursive: true, force: true }));
    const file = join(home, 'sender.db');
    const f = await fixture(profileId => realStore(file, profileId));
    const device = generateKeyPairSync('ed25519');
    const deviceKey = device.publicKey.export({ format: 'jwk' }).x;
    const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
    const logicalId = id('7');
    const staged = await stagePreacceptEvent({ storage: f.db, scope: f.scope, logicalId,
      kind, proof: f[kind], requestProof: f.requestProof,
      recipients: [{ deviceId, opaqueBearer: f.recipients[0].opaqueBearer }],
      sealPacket: async () => Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 3)]),
      requireCurrent: () => true, now: () => at });
    assert.equal(staged.status, 'staged');
    const packet = staged.packets[0];
    const before = await f.pairs.readPair(f.scope.localProfileId, f.scope.peerProfileId);
    assert.equal(await f.pairs.compareAndSetPair(f.scope.localProfileId, f.scope.peerProfileId,
      before, { ...before, pair: { ...before.pair, revision: before.pair.revision + 1,
        changedAtMs: at + 1, friendSinceMs: at + 1,
        requests: before.pair.requests.map(row => ({ ...row, status: 'accepted' })) } }), true);
    assert.deepEqual(await listStagedPreacceptEvents({ storage: f.db, scope: f.scope,
      requireCurrent: () => true, now: () => at + 2 }), []);
    await f.db.close();
    const reopened = realStore(file, f.scope.localProfileId);
    try {
      const receiptId = id('8');
      const value = { version: 1, requesterProfileId: f.scope.localProfileId,
        requesterDeviceId: f.scope.localDeviceId, recipientProfileId: f.scope.peerProfileId,
        recipientDeviceId: deviceId, relayId: f.scope.relayId,
        generationId: f.scope.generationId, requestId: f.scope.requestId,
        eventId: packet.envelopeId, receiptId, requestDigest: f[kind].requestDigest,
        eventDigest: createHash('sha256').update(packet.ciphertext).digest('hex'),
        outcome: 'accepted', issuedAtMs: at + 2, expiresAtMs: packet.expiresAtMs };
      const prepared = preparePreacceptReceipt(value);
      const proof = { ...value, signature: sign(null, prepared.frame, device.privateKey).toString('base64url') };
      const plaintext = Buffer.alloc(2048, 0x20);
      Buffer.from(JSON.stringify({ version: 1, type: 'preaccept-receipt', proof })).copy(plaintext);
      const pending = { senderId: f.scope.peerProfileId, senderDeviceId: deviceId,
        requestId: packet.envelopeId, envelopeId: receiptId, expiresAtMs: packet.expiresAtMs };
      let opens = 0, acknowledgements = 0;
      const mailbox = { supportsPreacceptEvents: true,
        async pendingOpaqueFriendReceipts(_cursor, guard) {
          await guard.withSend(() => {});
          return { items: [pending], nextCursor: null };
        },
        async fetchOpaqueFriendReceipt(_request, guard) {
          await guard.withSend(() => {});
          return { ciphertext: Buffer.from([2, 9]), expiresAtMs: packet.expiresAtMs };
        },
        async ackOpaqueFriendReceipt(_request, guard) {
          await guard.withSend(() => { acknowledgements++; });
        },
        async submitOpaqueFriendEvent() { assert.fail('accepted pair submitted event'); } };
      const scope = { ...f.scope, peerDeviceId: deviceId };
      const run = () => pollPreacceptPage({ mailbox, direction: 'receipt', scope,
        storage: reopened, requireCurrent: () => true, withCurrent: work => work(() => true),
        now: () => at + 3, receive: ({ pending: item, logicalId: owner }) =>
          receiveExactPreacceptReceipt({ mailbox, pending: item, storage: reopened,
            scope: f.scope, logicalId: owner, deviceKey,
            openPacket: async () => { opens++; return Buffer.from(plaintext); },
            requireCurrent: () => true, withCurrent: work => work(() => true), now: () => at + 3 }) });
      assert.deepEqual(await run(), { status: 'page', processed: 1, nextCursor: null });
      assert.deepEqual(await run(), { status: 'page', processed: 1, nextCursor: null });
      assert.equal(opens, 1);
      assert.equal(acknowledgements, 2);
    } finally { await reopened.close(); }
  }
});
