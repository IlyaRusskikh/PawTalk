import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import receiver from '../electron/friends-preaccept-receive.cjs';
import receipts from '../electron/friends-preaccept-receipt.cjs';
import requests from '../electron/friends-request-proof.cjs';
import deadlines from '../electron/friends-preaccept-deadline-prototype.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import relationship from '../electron/friends-relationship-proof.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import deviceIdentity from '../electron/friends-device-identity.cjs';
import stockReceive from '../electron/friends-preaccept-stock-receive.cjs';
import requestV2 from '../electron/friends-request-v2.cjs';
import decision from '../electron/friends-preaccept-decision-authority-prototype.cjs';
import decisionAck from '../electron/friends-preaccept-decision-ack.cjs';
import withdrawalV2 from '../electron/friends-preaccept-withdraw-v2.cjs';
import checkpointModule from '../electron/friends-preaccept-decision-checkpoint.cjs';
import eventFrame from '../electron/friends-preaccept-event-frame.cjs';

const { commitPreacceptEventAndReceipt, commitPreacceptHandoffAckAndReceipt,
  readPreacceptDeadlineFromTransaction, plaintextBytes } = receiver;
const { verifyPreacceptReceipt } = receipts;
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = requests;
const { prepareDeadlineRevision } = deadlines;
function prepareV2Deadline(f, issuedAtMs, expiresAtMs) {
  const revision = 1;
  const deviceFrame = deadlines.prepareDeadlineDeviceFrame({ request: f.request,
    issuedAtMs, revision, expiresAtMs });
  return prepareDeadlineRevision({ request: f.request, senderRoot: f.senderRoot,
    issuedAtMs, revision, expiresAtMs,
    deviceSignature: sign(null, deviceFrame, f.senderDevice.privateKey).toString('base64url') });
}
const { FriendsPairStore } = pairs;
const { saveFriendsRelationshipRequestFromTransaction } = relationship;
const { DMTransactionalState } = transactional;
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot, encodeFriendsDeviceCredential } = deviceIdentity;
const { receiveExactPreacceptEvent } = stockReceive;
const { encodeEvent } = eventFrame;
const at = 1_800_000_000_000;
const id = character => character.repeat(64);

function openStore(profileId) {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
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

async function fixture() {
  const sender = generateKeyPairSync('ed25519');
  const local = generateKeyPairSync('ed25519');
  const device = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const localRoot = local.publicKey.export({ format: 'jwk' }).x;
  const localDeviceKey = device.publicKey.export({ format: 'jwk' }).x;
  const profile = root => createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  const scope = { localProfileId: profile(localRoot),
    localDeviceId: createHash('sha256').update(Buffer.from(localDeviceKey, 'base64url')).digest('hex'),
    peerProfileId: profile(senderRoot), peerDeviceId: id('a'), relayId: id('b'),
    generationId: id('c'), requestId: id('d') };
  const prepared = preparePrivateFriendRequest({ requestId: scope.requestId,
    senderProfileId: scope.peerProfileId, senderRoot, recipientProfileId: scope.localProfileId,
    issuedAtMs: at - 100, expiresAtMs: at + 60_000 });
  assert.ok(prepared);
  const requestProof = { ...prepared.proof, signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const original = await verifyPrivateFriendRequest({ proof: requestProof,
    expectedSenderProfileId: scope.peerProfileId, expectedRecipientProfileId: scope.localProfileId,
    pinnedSenderRoot: senderRoot, nowMs: at });
  assert.equal(original.status, 'verified');
  const db = openStore(scope.localProfileId);
  const pair = { localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: at - 100,
    friendSinceMs: null, requests: [{ requestId: scope.requestId,
      requestDigest: original.request.requestDigest, senderProfileId: scope.peerProfileId,
      recipientProfileId: scope.localProfileId, issuedAtMs: at - 100,
      expiresAtMs: at + 60_000, status: 'pending' }] };
  const store = new FriendsPairStore({ storage: db, localProfileId: scope.localProfileId });
  assert.equal(await store.compareAndSetPair(scope.localProfileId, scope.peerProfileId, null,
    { peerRoot: senderRoot, peerTrust: 'tofu', pair }), true);
  await db.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
    localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
    pair, proof: requestProof, nowMs: at,
  }));
  const preparedShorten = prepareDeadlineRevision({ request: original.request, senderRoot,
    issuedAtMs: at, revision: 1, expiresAtMs: at + 30_000 });
  assert.ok(preparedShorten);
  const shorten = { ...preparedShorten.event,
    signature: sign(null, preparedShorten.frame, sender.privateKey).toString('base64url') };
  const preparedWithdraw = preparePrivateFriendResolution({ request: original.request,
    kind: 'withdraw', actorProfileId: scope.peerProfileId, actorRoot: senderRoot, issuedAtMs: at + 1 });
  assert.ok(preparedWithdraw);
  const withdraw = { ...preparedWithdraw.proof,
    signature: sign(null, preparedWithdraw.frame, sender.privateKey).toString('base64url') };
  const makeEvent = (proof, eventId) => {
    return encodeEvent({ scope: { localProfileId: scope.peerProfileId,
      localDeviceId: scope.peerDeviceId, peerProfileId: scope.localProfileId,
      relayId: scope.relayId, generationId: scope.generationId, requestId: scope.requestId },
    targetDeviceId: scope.localDeviceId, eventId, proof });
  };
  return { db, store, scope, original: original.request, localRoot, senderRoot, localDeviceKey, device,
    shorten, withdraw, makeEvent };
}

async function handoffFixture() {
  const sender = generateKeyPairSync('ed25519');
  const senderDevice = generateKeyPairSync('ed25519');
  const local = generateKeyPairSync('ed25519');
  const holder = generateKeyPairSync('ed25519');
  const successor = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const localRoot = local.publicKey.export({ format: 'jwk' }).x;
  const localDeviceKey = holder.publicKey.export({ format: 'jwk' }).x;
  const successorKey = successor.publicKey.export({ format: 'jwk' }).x;
  const profile = root => createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  const deviceId = key => createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex');
  const scope = { localProfileId: profile(localRoot), localDeviceId: deviceId(localDeviceKey),
    peerProfileId: profile(senderRoot), peerDeviceId: deviceId(senderDeviceKey), relayId: id('b'),
    generationId: id('c'), requestId: id('d') };
  const requestFields = { requestId: scope.requestId,
    senderProfileId: scope.peerProfileId, senderRoot, recipientProfileId: scope.localProfileId,
    senderDeviceId: scope.peerDeviceId, senderDeviceKey, senderRosterHead: id('7'),
    recipientDeviceId: scope.localDeviceId, recipientDeviceKey: localDeviceKey,
    issuedAtMs: at - 100, expiresAtMs: at + 60_000 };
  const deviceSignature = sign(null, requestV2.preparePrivateFriendRequestDeviceV2(requestFields),
    senderDevice.privateKey).toString('base64url');
  const prepared = requestV2.preparePrivateFriendRequestV2({ ...requestFields, deviceSignature });
  const requestProof = { ...prepared.proof,
    signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const verifyRecipientDevice = () => ({ authoritative: true, deviceId: scope.localDeviceId,
    deviceKey: localDeviceKey });
  const verifySenderDevice = () => ({ authoritative: true, deviceId: scope.peerDeviceId,
    deviceKey: senderDeviceKey, rosterHead: requestFields.senderRosterHead });
  const checked = await requestV2.verifyPrivateFriendRequestV2({ proof: requestProof,
    expectedSenderProfileId: scope.peerProfileId, expectedRecipientProfileId: scope.localProfileId,
    pinnedSenderRoot: senderRoot, nowMs: at, verifyRecipientDevice, verifySenderDevice });
  assert.equal(checked.status, 'verified');
  const request = checked.request;
  const storage = openStore(scope.localProfileId);
  const pair = { localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: at - 100,
    friendSinceMs: null, requests: [{ version: 2, decisionFloor: 'decision-epoch-v2',
      recipientDeviceId: scope.localDeviceId, senderDeviceId: scope.peerDeviceId,
      senderRosterHead: requestFields.senderRosterHead, requestId: scope.requestId,
      requestDigest: request.requestDigest, senderProfileId: scope.peerProfileId,
      recipientProfileId: scope.localProfileId, issuedAtMs: at - 100,
      expiresAtMs: at + 60_000, status: 'pending' }] };
  const pairStore = new FriendsPairStore({ storage, localProfileId: scope.localProfileId });
  assert.equal(await pairStore.compareAndSetPair(scope.localProfileId, scope.peerProfileId,
    null, { peerRoot: senderRoot, peerTrust: 'tofu', pair }), true);
  assert.equal(await storage.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
    localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
    pair, proof: requestProof, nowMs: at })), true);
  const decisionScope = { localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
    requestId: scope.requestId, requestDigest: request.requestDigest };
  const signed = (kind, value, signer) => ({ ...value, signature: sign(null,
    decision.prepareShadowDecisionFrame(kind, value), signer.privateKey).toString('base64url') });
  const genesis = signed('genesis', { version: 1, scope: decisionScope,
    holderDeviceId: scope.localDeviceId, holderDeviceKey: localDeviceKey,
    rosterHead: id('e'), issuedAtMs: at - 100, expiresAtMs: at + 60_000 }, holder);
  assert.equal((await decision.recordShadowDecisionGenesis({ storage, scope: decisionScope,
    requireCurrent: () => true, now: () => at, input: genesis })).status, 'recorded');
  const initial = await decision.readShadowDecisionEpoch({ storage, scope: decisionScope });
  const intent = signed('transfer', { version: 1, scope: decisionScope,
    fromEpoch: 1, toEpoch: 2, fromDeviceId: scope.localDeviceId,
    toDeviceId: deviceId(successorKey), toDeviceKey: successorKey,
    rosterHead: id('f'), predecessor: initial.head, issuedAtMs: at + 1,
    expiresAtMs: at + 50_000 }, holder);
  assert.equal((await decision.stageShadowDecisionTransfer({ storage, scope: decisionScope,
    requireCurrent: () => true, now: () => at + 2, input: intent })).status, 'recorded');
  const checkpointSaved = new Map();
  const checkpointFault = { failFinalize: false };
  const checkpoint = new checkpointModule.FriendsPreacceptDecisionCheckpoint({
    async load(key) { return checkpointSaved.get(key) ?? null; },
    async save(key, value) {
      if (checkpointFault.failFinalize && JSON.parse(value).ackDigest) {
        throw new Error('independent checkpoint write failed');
      }
      checkpointSaved.set(key, value);
    },
  });
  const currentRecord = await storage.transaction(tx =>
    decision.readShadowDecisionRecordFromTransaction(tx, decisionScope));
  assert.equal((await checkpoint.observe({ request, record: currentRecord })).decision, 'observed');
  const ackPrepared = decisionAck.preparePreacceptDecisionAck({ request, intent,
    issuedAtMs: at + 3 });
  const ack = { ...ackPrepared.proof,
    signature: sign(null, ackPrepared.frame, sender.privateKey).toString('base64url') };
  const confirmation = signed('confirm', { version: 1, scope: decisionScope,
    transferDigest: createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
    requesterAckDigest: createHash('sha256').update(JSON.stringify(ack)).digest('hex'),
    deviceId: deviceId(successorKey), issuedAtMs: at + 4 }, successor);
  const makeEvent = (proof, eventId) => {
    return encodeEvent({ scope: { localProfileId: scope.peerProfileId,
      localDeviceId: scope.peerDeviceId, peerProfileId: scope.localProfileId,
      relayId: scope.relayId, generationId: scope.generationId, requestId: scope.requestId },
    targetDeviceId: scope.localDeviceId, eventId, proof });
  };
  return { storage, scope, request, decisionScope, confirmation, ack, makeEvent,
    checkpoint, checkpointFault,
    localRoot, senderRoot, sender, senderDevice, localDeviceKey, holder,
    verifyRecipientDevice, verifySenderDevice };
}

test('v2 handoff ACK and addressed encrypted receipt share one protected receive commit', async () => {
  const f = await handoffFixture();
  try {
    const eventId = id('8');
    const event = f.makeEvent(f.ack, eventId);
    let opens = 0;
    const input = { storage: f.storage, scope: f.scope, eventId,
      expiresAtMs: f.request.expiresAtMs, ciphertext: Buffer.from([2, 7]),
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, verifyRecipientDevice: f.verifyRecipientDevice,
      verifySenderDevice: f.verifySenderDevice, checkpoint: f.checkpoint,
      requireCurrent: () => true, now: () => at + 5, newId: () => id('9'),
      signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url'),
      openAndSeal: async ({ tx, plaintext }) => {
        opens++;
        await tx.putState('fixture-signal', 'session', Buffer.from([opens]));
        const reply = await plaintext(Buffer.from(event));
        assert.equal(reply.length, plaintextBytes);
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } };
    assert.equal((await commitPreacceptHandoffAckAndReceipt({ ...input,
      verifyRecipientDevice: () => ({ authoritative: false }) })).status, 'deferred');
    assert.equal(opens, 0);
    assert.equal((await decision.confirmShadowDecisionTransfer({ storage: f.storage,
      scope: f.decisionScope, request: f.request, input: f.confirmation,
      requireCurrent: () => true, now: () => at + 5 })).status, 'invalid');
    const first = await commitPreacceptHandoffAckAndReceipt(input);
    assert.equal(first.status, 'committed');
    assert.equal(first.outcome, 'acknowledged');
    assert.equal(first.packet.requestId, eventId);
    assert.equal(opens, 1);
    const expected = { requesterProfileId: f.scope.peerProfileId,
      requesterDeviceId: f.scope.peerDeviceId, recipientProfileId: f.scope.localProfileId,
      recipientDeviceId: f.scope.localDeviceId, relayId: f.scope.relayId,
      generationId: f.scope.generationId, requestId: f.scope.requestId,
      eventId, receiptId: id('9'), requestDigest: f.request.requestDigest,
      eventDigest: createHash('sha256').update(input.ciphertext).digest('hex'),
      expiresAtMs: input.expiresAtMs };
    assert.equal(verifyPreacceptReceipt({ proof: first.proof, expected,
      deviceKey: f.localDeviceKey, nowMs: at + 5,
      eventKind: 'handoff-ack' }).outcome, 'acknowledged');
    const retry = await commitPreacceptHandoffAckAndReceipt({ ...input,
      openAndSeal: () => assert.fail('retry entered Signal') });
    assert.equal(retry.status, 'already-committed');
    assert.deepEqual(retry.packet, first.packet);
    assert.equal(opens, 1);
    assert.equal((await decision.confirmShadowDecisionTransfer({ storage: f.storage,
      scope: f.decisionScope, request: f.request, input: f.confirmation,
      requireCurrent: () => true, now: () => at + 5 })).status, 'recorded');
  } finally { await f.storage.close(); }
});

test('universal opaque receiver checkpoints v2 ACK before returning a receipt', async () => {
  const f = await handoffFixture();
  try {
    const eventId = id('8');
    const event = f.makeEvent(f.ack, eventId);
    let opens = 0;
    const input = { storage: f.storage, scope: f.scope, eventId,
      expiresAtMs: f.request.expiresAtMs, ciphertext: Buffer.from([2, 7]),
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, verifyRecipientDevice: f.verifyRecipientDevice,
      verifySenderDevice: f.verifySenderDevice, checkpoint: f.checkpoint,
      requireCurrent: () => true, now: () => at + 5, newId: () => id('9'),
      signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url'),
      openAndSeal: async ({ plaintext }) => {
        opens++;
        await plaintext(Buffer.from(event));
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } };
    const first = await commitPreacceptEventAndReceipt(input);
    assert.equal(first.status, 'committed');
    assert.equal(first.kind, 'handoff-ack');
    assert.equal((await commitPreacceptEventAndReceipt({ ...input,
      openAndSeal: () => assert.fail('exact retry entered Signal') })).status, 'already-committed');
    assert.equal(opens, 1);
    const record = await f.storage.transaction(tx => decision.readShadowDecisionRecordFromTransaction(tx,
      f.decisionScope));
    assert.equal((await f.checkpoint.observe({ request: f.request, record })).decision, 'observed');
  } finally { await f.storage.close(); }
});

test('versioned receiver applies v2 shortening and refuses legacy root-only withdrawal', async () => {
  const outputs = [];
  for (const kind of ['shorten', 'withdraw']) {
    const f = await handoffFixture();
    try {
      const eventId = id('8');
      const prepared = kind === 'shorten' ? prepareV2Deadline(f, at + 5,
        at + 30_000) : preparePrivateFriendResolution({ request: f.request,
        kind: 'withdraw', actorProfileId: f.scope.peerProfileId,
        actorRoot: f.senderRoot, issuedAtMs: at + 5 });
      if (kind === 'withdraw') {
        assert.equal(prepared, null);
        continue;
      }
      assert.ok(prepared);
      const proof = kind === 'shorten' ? { ...prepared.event,
        signature: sign(null, prepared.frame, f.sender.privateKey).toString('base64url') } :
        { ...prepared.proof,
          signature: sign(null, prepared.frame, f.sender.privateKey).toString('base64url') };
      const event = f.makeEvent(proof, eventId);
      const result = await commitPreacceptEventAndReceipt({ storage: f.storage,
        scope: f.scope, eventId, expiresAtMs: f.request.expiresAtMs,
        ciphertext: Buffer.from([2, 7]), localRoot: f.localRoot, senderRoot: f.senderRoot,
        localDeviceKey: f.localDeviceKey, verifyRecipientDevice: f.verifyRecipientDevice,
        verifySenderDevice: f.verifySenderDevice, requireCurrent: () => true,
        now: () => at + 5, newId: () => id('9'),
        signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url'),
        openAndSeal: async ({ plaintext }) => {
          await plaintext(Buffer.from(event));
          return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
        } });
      assert.equal(result.status, 'committed');
      outputs.push({ recipientId: result.packet.recipientId,
        recipientDeviceId: result.packet.recipientDeviceId,
        requestId: result.packet.requestId,
        envelopeId: result.packet.envelopeId,
        expiresAtMs: result.packet.expiresAtMs,
        ciphertextLength: result.packet.ciphertext.length });
    } finally { await f.storage.close(); }
  }
  assert.equal(outputs.length, 1);
  assert.equal(outputs[0].ciphertextLength, 2101);
});

test('v2 sender-device withdrawal closes only its protected pending pair', async () => {
  const f = await handoffFixture();
  try {
    const senderDevice = generateKeyPairSync('ed25519');
    const eventId = id('8');
    const deviceFrame = withdrawalV2.preparePreacceptWithdrawalDeviceV2({
      request: f.request, issuedAtMs: at + 5 });
    // A foreign device cannot borrow the root signature to close this pair.
    const wrongSignature = sign(null, deviceFrame, senderDevice.privateKey).toString('base64url');
    const wrongPrepared = withdrawalV2.preparePreacceptWithdrawalV2({ request: f.request,
      issuedAtMs: at + 5, deviceSignature: wrongSignature });
    const wrong = { ...wrongPrepared.proof,
      signature: sign(null, wrongPrepared.frame, f.sender.privateKey).toString('base64url') };
    const base = { storage: f.storage, scope: f.scope, eventId,
      expiresAtMs: f.request.expiresAtMs, ciphertext: Buffer.from([2, 7]),
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, verifyRecipientDevice: f.verifyRecipientDevice,
      verifySenderDevice: f.verifySenderDevice, requireCurrent: () => true,
      maximumRequests: 32,
      now: () => at + 5, newId: () => id('9'),
      signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url') };
    await assert.rejects(commitPreacceptEventAndReceipt({ ...base,
      openAndSeal: async ({ plaintext }) => {
        await plaintext(Buffer.from(f.makeEvent(wrong, eventId)));
        return Buffer.from([2, 7]);
      } }), /Invalid v2 preaccept withdrawal/);
    const pair = await new FriendsPairStore({ storage: f.storage,
      localProfileId: f.scope.localProfileId }).readPair(f.scope.localProfileId,
      f.scope.peerProfileId);
    assert.equal(pair.pair.requests[0].status, 'pending');
    const deviceSignature = sign(null, deviceFrame, f.senderDevice.privateKey).toString('base64url');
    const prepared = withdrawalV2.preparePreacceptWithdrawalV2({ request: f.request,
      issuedAtMs: at + 5, deviceSignature });
    const proof = { ...prepared.proof,
      signature: sign(null, prepared.frame, f.sender.privateKey).toString('base64url') };
    const first = await commitPreacceptEventAndReceipt({ ...base,
      openAndSeal: async ({ plaintext }) => {
        await plaintext(Buffer.from(f.makeEvent(proof, eventId)));
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } });
    assert.equal(first.status, 'committed');
    assert.equal(first.outcome, 'closed');
    const after = await new FriendsPairStore({ storage: f.storage,
      localProfileId: f.scope.localProfileId }).readPair(f.scope.localProfileId,
      f.scope.peerProfileId);
    assert.equal(after.pair.requests[0].status, 'withdrawn');
    assert.equal((await commitPreacceptEventAndReceipt({ ...base,
      openAndSeal: () => assert.fail('exact retry entered Signal') })).status, 'already-committed');
  } finally { await f.storage.close(); }
});

test('accepted v2 request produces the same encrypted receipt path for shorten and withdraw', async () => {
  const outer = [];
  for (const kind of ['shorten', 'withdraw']) {
    const f = await handoffFixture();
    try {
      const store = new FriendsPairStore({ storage: f.storage, localProfileId: f.scope.localProfileId });
      const before = await store.readPair(f.scope.localProfileId, f.scope.peerProfileId);
      const accepted = { ...before, pair: { ...before.pair, revision: before.pair.revision + 1,
        changedAtMs: at + 1, friendSinceMs: at + 1,
        requests: before.pair.requests.map(row => ({ ...row, status: 'accepted' })) } };
      assert.equal(await store.compareAndSetPair(f.scope.localProfileId, f.scope.peerProfileId,
        before, accepted), true);
      const prepared = kind === 'withdraw' ? (() => {
        const deviceFrame = withdrawalV2.preparePreacceptWithdrawalDeviceV2({ request: f.request,
          issuedAtMs: at + 5 });
        return withdrawalV2.preparePreacceptWithdrawalV2({ request: f.request,
          issuedAtMs: at + 5, deviceSignature: sign(null, deviceFrame,
            f.senderDevice.privateKey).toString('base64url') });
      })() : prepareV2Deadline(f, at + 5, at + 30_000);
      const proof = { ...(prepared.proof ?? prepared.event),
        signature: sign(null, prepared.frame, f.sender.privateKey).toString('base64url') };
      const eventId = id('8');
      let sealed = 0;
      const result = await commitPreacceptEventAndReceipt({ storage: f.storage, scope: f.scope,
        eventId, expiresAtMs: f.request.expiresAtMs, ciphertext: Buffer.from([2, 7]),
        localRoot: f.localRoot, senderRoot: f.senderRoot, localDeviceKey: f.localDeviceKey,
        verifyRecipientDevice: f.verifyRecipientDevice, verifySenderDevice: f.verifySenderDevice,
        requireCurrent: () => true, now: () => at + 5, newId: () => id('9'),
        signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url'),
        openAndSeal: async ({ plaintext }) => {
          sealed++;
          await plaintext(Buffer.from(f.makeEvent(proof, eventId)));
          return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
        } });
      assert.equal(result.status, 'committed');
      assert.equal(result.outcome, 'accepted');
      assert.equal(sealed, 1);
      assert.equal((await store.readPair(f.scope.localProfileId, f.scope.peerProfileId)).pair
        .requests[0].status, 'accepted');
      outer.push({ recipientId: result.packet.recipientId,
        recipientDeviceId: result.packet.recipientDeviceId, requestId: result.packet.requestId,
        expiresAtMs: result.packet.expiresAtMs, ciphertextBytes: result.packet.ciphertext.length });
    } finally { await f.storage.close(); }
  }
  for (const packet of outer) {
    assert.match(packet.recipientId, /^[a-f0-9]{64}$/);
    assert.match(packet.recipientDeviceId, /^[a-f0-9]{64}$/);
  }
  assert.deepEqual(outer.map(({ recipientId: _recipientId,
    recipientDeviceId: _recipientDeviceId, ...shape }) => shape),
  [{ requestId: id('8'), expiresAtMs: at + 60_000, ciphertextBytes: 2101 },
    { requestId: id('8'), expiresAtMs: at + 60_000, ciphertextBytes: 2101 }]);
});

test('stock opaque mailbox passes exact v2 roster and checkpoint before transport ACK', async () => {
  const f = await handoffFixture();
  try {
    const eventId = id('8');
    const event = f.makeEvent(f.ack, eventId);
    const sent = [];
    const mailbox = { supportsPreacceptEvents: true,
      async fetchOpaqueFriendEvent(_request, { withSend }) {
        await withSend(() => sent.push('fetch'));
        return { ciphertext: Buffer.from([2, 7]), expiresAtMs: f.request.expiresAtMs };
      },
      async submitOpaqueFriendReceipt(_packet, { withSend }) {
        await withSend(() => sent.push('receipt'));
      },
      async ackOpaqueFriendEvent(_ack, { withSend }) {
        await withSend(() => sent.push('ack'));
      } };
    const devices = { async usePreacceptReceiptSigner({ work }) {
      return work({ localDeviceKey: f.localDeviceKey,
        signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url') });
    }, createPreacceptDecisionCheckpoint: () => f.checkpoint };
    const input = { mailbox, devices, storage: f.storage, scope: f.scope,
      pending: { senderId: f.scope.peerProfileId, senderDeviceId: f.scope.peerDeviceId,
        requestId: f.scope.requestId, eventId, expiresAtMs: f.request.expiresAtMs },
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      peerDeviceKey: f.request.senderDeviceKey,
      peerRosterHead: f.request.senderRosterHead,
      withCurrent: work => work(() => true), requireCurrent: () => true,
      now: () => at + 5, openAndSeal: async ({ plaintext }) => {
        await plaintext(Buffer.from(event));
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } };
    assert.equal((await receiveExactPreacceptEvent(input)).status, 'committed');
    assert.deepEqual(sent, ['fetch', 'receipt', 'ack']);
    assert.equal((await receiveExactPreacceptEvent({ ...input,
      openAndSeal: () => assert.fail('stock retry entered Signal') })).status, 'already-committed');
  } finally { await f.storage.close(); }
});

test('stock opaque mailbox withholds transport ACK until independent FINALIZE recovers', async () => {
  const f = await handoffFixture();
  try {
    const eventId = id('8');
    const event = f.makeEvent(f.ack, eventId);
    let submissions = 0, acknowledgments = 0, opens = 0;
    const mailbox = { supportsPreacceptEvents: true,
      async fetchOpaqueFriendEvent(_request, { withSend }) {
        await withSend(() => {});
        return { ciphertext: Buffer.from([2, 7]), expiresAtMs: f.request.expiresAtMs };
      },
      async submitOpaqueFriendReceipt() { submissions++; },
      async ackOpaqueFriendEvent() { acknowledgments++; } };
    const devices = { async usePreacceptReceiptSigner({ work }) {
      return work({ localDeviceKey: f.localDeviceKey,
        signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url') });
    }, createPreacceptDecisionCheckpoint: () => f.checkpoint };
    const input = { mailbox, devices, storage: f.storage, scope: f.scope,
      pending: { senderId: f.scope.peerProfileId, senderDeviceId: f.scope.peerDeviceId,
        requestId: f.scope.requestId, eventId, expiresAtMs: f.request.expiresAtMs },
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      peerDeviceKey: f.request.senderDeviceKey, peerRosterHead: f.request.senderRosterHead,
      withCurrent: work => work(() => true), requireCurrent: () => true,
      now: () => at + 5, openAndSeal: async ({ plaintext }) => {
        opens++;
        await plaintext(Buffer.from(event));
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } };
    f.checkpointFault.failFinalize = true;
    await assert.rejects(receiveExactPreacceptEvent(input), /independent checkpoint write failed/);
    assert.equal(submissions, 0);
    assert.equal(acknowledgments, 0);
    f.checkpointFault.failFinalize = false;
    assert.equal((await receiveExactPreacceptEvent({ ...input,
      openAndSeal: () => assert.fail('recovery entered Signal') })).status, 'already-committed');
    assert.equal(opens, 1);
    assert.equal(submissions, 1);
    assert.equal(acknowledgments, 1);
  } finally { await f.storage.close(); }
});

test('crash before protected ACK commit preserves independent ambiguity and rolls back Signal', async () => {
  const f = await handoffFixture();
  try {
    const eventId = id('8');
    const input = { storage: f.storage, scope: f.scope, eventId,
      expiresAtMs: f.request.expiresAtMs, ciphertext: Buffer.from([2, 7]),
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, verifyRecipientDevice: f.verifyRecipientDevice,
      verifySenderDevice: f.verifySenderDevice, checkpoint: f.checkpoint,
      requireCurrent: () => true, now: () => at + 5, newId: () => id('9'),
      signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url') };
    const badEvent = f.makeEvent({ ...f.ack, signature: 'invalid' }, eventId);
    await assert.rejects(commitPreacceptHandoffAckAndReceipt({ ...input,
      openAndSeal: async ({ tx, plaintext }) => {
        await tx.putState('fixture-signal', 'session', Buffer.from([99]));
        await plaintext(Buffer.from(badEvent));
        return Buffer.from([2, 7]);
      } }), /V2 handoff ACK rejected/);
    await f.storage.transaction(async tx => assert.equal(await tx.getState('fixture-signal', 'session'), null));
    const record = await f.storage.transaction(tx => decision.readShadowDecisionRecordFromTransaction(tx,
      f.decisionScope));
    assert.equal((await f.checkpoint.observe({ request: f.request, record })).decision, 'commit-ambiguous');
    assert.equal((await commitPreacceptHandoffAckAndReceipt({ ...input,
      openAndSeal: () => assert.fail('ambiguous retry entered Signal') })).status, 'commit-ambiguous');
  } finally { await f.storage.close(); }
});

test('lost independent FINALIZE recovers only the exact committed ACK and receipt', async () => {
  const f = await handoffFixture();
  try {
    const eventId = id('8');
    const event = f.makeEvent(f.ack, eventId);
    const input = { storage: f.storage, scope: f.scope, eventId,
      expiresAtMs: f.request.expiresAtMs, ciphertext: Buffer.from([2, 7]),
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, verifyRecipientDevice: f.verifyRecipientDevice,
      verifySenderDevice: f.verifySenderDevice, checkpoint: f.checkpoint,
      requireCurrent: () => true, now: () => at + 5, newId: () => id('9'),
      signReceipt: frame => sign(null, frame, f.holder.privateKey).toString('base64url'),
      openAndSeal: async ({ plaintext }) => {
        await plaintext(Buffer.from(event));
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } };
    f.checkpointFault.failFinalize = true;
    await assert.rejects(commitPreacceptHandoffAckAndReceipt(input), /independent checkpoint write failed/);
    const after = await f.storage.transaction(tx => decision.readShadowDecisionRecordFromTransaction(tx,
      f.decisionScope));
    assert.equal((await f.checkpoint.observe({ request: f.request, record: after })).decision, 'commit-ambiguous');
    f.checkpointFault.failFinalize = false;
    const replay = await commitPreacceptHandoffAckAndReceipt({ ...input,
      openAndSeal: () => assert.fail('recovery reentered Signal') });
    assert.equal(replay.status, 'already-committed');
    assert.equal((await f.checkpoint.observe({ request: f.request, record: after })).decision, 'observed');
    assert.equal((await f.checkpoint.observe({ request: f.request,
      record: { ...after, pending: after.pending.intent } })).decision, 'rollback-or-fork');
  } finally { await f.storage.close(); }
});

test('protected receiver persists shorten and signed reverse receipt, exact retry does not reenter Signal', async () => {
  const f = await fixture();
  try {
    const eventId = id('e');
    const event = f.makeEvent(f.shorten, eventId);
    let opens = 0;
    const input = { storage: f.db, scope: f.scope, eventId, expiresAtMs: at + 60_000,
      ciphertext: Buffer.from([2, 7]), localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, requireCurrent: () => true,
      now: () => at + 2, newId: () => id('f'),
      signReceipt: frame => sign(null, frame, f.device.privateKey).toString('base64url'),
      openAndSeal: async ({ tx, plaintext }) => {
        opens++;
        await tx.putState('fixture-signal', 'session', Buffer.from([opens]));
        const reply = await plaintext(Buffer.from(event));
        assert.equal(reply.length, plaintextBytes);
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      } };
    const first = await commitPreacceptEventAndReceipt(input);
    assert.equal(first.status, 'committed');
    assert.equal(first.outcome, 'shortened');
    assert.equal(first.packet.requestId, eventId);
    const expected = { requesterProfileId: f.scope.peerProfileId,
      requesterDeviceId: f.scope.peerDeviceId, recipientProfileId: f.scope.localProfileId,
      recipientDeviceId: f.scope.localDeviceId, relayId: f.scope.relayId,
      generationId: f.scope.generationId, requestId: f.scope.requestId,
      eventId, receiptId: id('f'), requestDigest: f.original.requestDigest,
      eventDigest: createHash('sha256').update(input.ciphertext).digest('hex'),
      expiresAtMs: input.expiresAtMs };
    assert.equal(verifyPreacceptReceipt({ proof: first.proof, expected,
      deviceKey: f.localDeviceKey, nowMs: at + 2, eventKind: 'shorten' }).outcome, 'shortened');
    const retry = await commitPreacceptEventAndReceipt({ ...input,
      openAndSeal() { assert.fail('exact retry entered Signal'); } });
    assert.equal(retry.status, 'already-committed');
    assert.deepEqual(retry.packet, first.packet);
    assert.equal(opens, 1);
    await f.db.transaction(async tx => {
      const state = await readPreacceptDeadlineFromTransaction(tx, f.scope, f.original);
      assert.equal(state.expiresAtMs, at + 30_000);
      assert.equal((await tx.getState('fixture-signal', 'session'))[0], 1);
    });
  } finally { await f.db.close(); }
});

test('stock device signer commits a verified receipt through the real protected writer', async () => {
  const f = await fixture();
  try {
    const raw = f.device.privateKey.export({ format: 'der', type: 'pkcs8' });
    const saved = encodeFriendsDeviceCredential(f.scope.localProfileId, raw.toString('base64url'));
    raw.fill(0);
    let loads = 0;
    const credentials = { async load(slot) {
      assert.equal(slot, friendsDeviceCredentialSlot(f.scope.localProfileId));
      loads++;
      return saved;
    } };
    const identity = new FriendsDeviceIdentity({ credentials, friendsIdentity: {
      async get() { return { profileId: f.scope.localProfileId,
        deviceId: f.scope.localDeviceId, deviceKey: f.localDeviceKey }; },
    } });
    const eventId = id('8');
    const event = f.makeEvent(f.shorten, eventId);
    const result = await identity.usePreacceptReceiptSigner({ profileId: f.scope.localProfileId,
      deviceId: f.scope.localDeviceId, requireCurrent: () => true,
      work: ({ localDeviceKey, signReceipt }) => commitPreacceptEventAndReceipt({
        storage: f.db, scope: f.scope, eventId, expiresAtMs: at + 60_000,
        ciphertext: Buffer.from([2, 8]), localRoot: f.localRoot, senderRoot: f.senderRoot,
        localDeviceKey, signReceipt, requireCurrent: () => true, now: () => at + 2,
        newId: () => id('9'), openAndSeal: async ({ tx, plaintext }) => {
          assert.equal(loads, 1);
          await tx.putState('fixture-signal', 'session', Buffer.from([1]));
          await plaintext(Buffer.from(event));
          return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 3)]);
        },
      }) });
    assert.equal(result.status, 'committed');
    assert.equal(result.proof.outcome, 'shortened');
    assert.equal(loads, 1);
    assert.equal(await f.db.transaction(tx => tx.getState('fixture-signal', 'session')).then(bytes => bytes[0]), 1);
  } finally { f.db.close(); }
});

test('pinned preaccept worker republishes exact protected receipt after a lost response before ACK', async () => {
  const f = await fixture();
  try {
    const eventId = id('8');
    const pending = { senderId: f.scope.peerProfileId, senderDeviceId: f.scope.peerDeviceId,
      requestId: f.scope.requestId, eventId, expiresAtMs: at + 60_000 };
    const event = f.makeEvent(f.shorten, eventId);
    const submitted = [];
    let opens = 0;
    let acknowledgements = 0;
    let loseResponse = true;
    const handoff = async guard => {
      let started = false;
      await guard.withSend(() => { started = true; });
      assert.equal(started, true);
    };
    const mailbox = { supportsPreacceptEvents: true,
      async fetchOpaqueFriendEvent(input, guard) {
        assert.deepEqual(input, { senderId: pending.senderId, envelopeId: eventId });
        await handoff(guard);
        return { ciphertext: Buffer.from([2, 7]), expiresAtMs: pending.expiresAtMs };
      },
      async submitOpaqueFriendReceipt(packet, guard) {
        await handoff(guard);
        submitted.push({ ...packet, ciphertext: Buffer.from(packet.ciphertext) });
        if (loseResponse) { loseResponse = false; throw new Error('lost response'); }
        return '1';
      },
      async ackOpaqueFriendEvent(input, guard) {
        await handoff(guard);
        assert.equal(input.envelopeId, eventId);
        acknowledgements++;
      },
    };
    const input = { mailbox, pending, storage: f.db, scope: f.scope,
      localRoot: f.localRoot, senderRoot: f.senderRoot,
      devices: { async usePreacceptReceiptSigner({ work }) { return work({ localDeviceKey: f.localDeviceKey,
        signReceipt: frame => sign(null, frame, f.device.privateKey).toString('base64url') }); } },
      requireCurrent: () => true, withCurrent: work => work(() => true),
      now: () => at + 2, openAndSeal: async ({ tx, plaintext }) => {
        opens++;
        await tx.putState('fixture-signal', 'session', Buffer.from([opens]));
        await plaintext(Buffer.from(event));
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
      },
    };
    await assert.rejects(receiveExactPreacceptEvent(input), /lost response/);
    assert.equal(acknowledgements, 0);
    const retry = await receiveExactPreacceptEvent(input);
    assert.equal(retry.status, 'already-committed');
    assert.equal(retry.receiptPublished, true);
    assert.equal(acknowledgements, 1);
    assert.equal(opens, 1);
    assert.deepEqual(submitted[0], submitted[1]);
  } finally { f.db.close(); }
});

test('preaccept worker rejects a different request binding before any Relay handoff', async () => {
  const f = await fixture();
  try {
    let calls = 0;
    const result = await receiveExactPreacceptEvent({
      mailbox: { supportsPreacceptEvents: true,
        fetchOpaqueFriendEvent() { calls++; }, submitOpaqueFriendReceipt() { calls++; },
        ackOpaqueFriendEvent() { calls++; } },
      pending: { senderId: f.scope.peerProfileId, senderDeviceId: f.scope.peerDeviceId,
        requestId: id('0'), eventId: id('8'), expiresAtMs: at + 60_000 },
      storage: f.db, scope: f.scope,
      devices: { usePreacceptReceiptSigner() { calls++; } },
      requireCurrent: () => true, withCurrent: work => work(() => true),
    });
    assert.deepEqual(result, { status: 'unavailable' });
    assert.equal(calls, 0);
  } finally { f.db.close(); }
});

test('preaccept worker never publishes or ACKs a forged event after protected rollback', async () => {
  const f = await fixture();
  try {
    const eventId = id('8');
    const forged = f.makeEvent({ ...f.shorten, signature: Buffer.alloc(64, 1).toString('base64url') }, eventId);
    let submit = 0;
    let ack = 0;
    const handoff = guard => guard.withSend(() => {});
    const result = receiveExactPreacceptEvent({
      mailbox: { supportsPreacceptEvents: true,
        async fetchOpaqueFriendEvent(_input, guard) {
          await handoff(guard);
          return { ciphertext: Buffer.from([2, 8]), expiresAtMs: at + 60_000 };
        },
        submitOpaqueFriendReceipt() { submit++; }, ackOpaqueFriendEvent() { ack++; } },
      pending: { senderId: f.scope.peerProfileId, senderDeviceId: f.scope.peerDeviceId,
        requestId: f.scope.requestId, eventId, expiresAtMs: at + 60_000 },
      storage: f.db, scope: f.scope, localRoot: f.localRoot, senderRoot: f.senderRoot,
      devices: { usePreacceptReceiptSigner({ work }) { return work({ localDeviceKey: f.localDeviceKey,
        signReceipt: frame => sign(null, frame, f.device.privateKey).toString('base64url') }); } },
      requireCurrent: () => true, withCurrent: work => work(() => true), now: () => at + 2,
      openAndSeal: async ({ tx, plaintext }) => {
        await tx.putState('fixture-signal', 'session', Buffer.from([1]));
        await plaintext(Buffer.from(forged));
        return Buffer.from([2, 9]);
      },
    });
    await assert.rejects(result, /Invalid preaccept deadline proof/);
    assert.equal(submit, 0);
    assert.equal(ack, 0);
    assert.equal(await f.db.transaction(tx => tx.getState('fixture-signal', 'session')), null);
  } finally { f.db.close(); }
});

test('invalid signed event rolls back Signal state and issues no receipt', async () => {
  const f = await fixture();
  try {
    const eventId = id('e');
    const damaged = { ...f.shorten, signature: 'A'.repeat(86) };
    const event = f.makeEvent(damaged, eventId);
    const input = { storage: f.db, scope: f.scope, eventId, expiresAtMs: at + 60_000,
      ciphertext: Buffer.from([2, 8]), localRoot: f.localRoot, senderRoot: f.senderRoot,
      localDeviceKey: f.localDeviceKey, requireCurrent: () => true, now: () => at + 2,
      newId: () => id('f'), signReceipt: frame => sign(null, frame, f.device.privateKey).toString('base64url'),
      openAndSeal: async ({ tx, plaintext }) => {
        await tx.putState('fixture-signal', 'session', Buffer.from([1]));
        await plaintext(Buffer.from(event));
        return Buffer.from([2, 8]);
      } };
    await assert.rejects(commitPreacceptEventAndReceipt(input), /Invalid preaccept deadline proof/);
    await f.db.transaction(async tx => {
      assert.equal(await tx.getState('fixture-signal', 'session'), null);
      const indexKey = createHash('sha256').update('pawtalk-friends-preaccept-receive-state-v1\x00')
        .update('index').update('\x00').update(JSON.stringify(Object.values(f.scope))).digest('hex');
      assert.equal(await tx.getState('friends-preaccept-recv-index-v1', indexKey), null);
    });
  } finally { await f.db.close(); }
});

test('valid withdrawal commits local closure and encrypted receipt in one writer', async () => {
  const f = await fixture();
  try {
    const eventId = id('e');
    const event = f.makeEvent(f.withdraw, eventId);
    const result = await commitPreacceptEventAndReceipt({ storage: f.db, scope: f.scope,
      eventId, expiresAtMs: at + 60_000, ciphertext: Buffer.from([2, 9]),
      localRoot: f.localRoot, senderRoot: f.senderRoot, localDeviceKey: f.localDeviceKey,
      requireCurrent: () => true, now: () => at + 2, newId: () => id('f'),
      policy: 'community-members', maximumRequests: 8,
      signReceipt: frame => sign(null, frame, f.device.privateKey).toString('base64url'),
      openAndSeal: async ({ tx, plaintext }) => {
        await tx.putState('fixture-signal', 'withdraw-session', Buffer.from([1]));
        const reply = await plaintext(Buffer.from(event));
        assert.equal(reply.length, plaintextBytes);
        return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 9)]);
      } });
    assert.equal(result.status, 'committed');
    assert.equal(result.outcome, 'closed');
    assert.equal((await f.store.readPair(f.scope.localProfileId, f.scope.peerProfileId))
      .pair.requests[0].status, 'withdrawn');
    await f.db.transaction(async tx => {
      assert.equal((await tx.getState('fixture-signal', 'withdraw-session'))[0], 1);
    });
  } finally { await f.db.close(); }
});

test('shorten and withdraw retain the same bounded forward/reverse transport continuation', async () => {
  const traces = [];
  for (const kind of ['shorten', 'withdraw']) {
    const f = await fixture();
    try {
      const eventId = id('8');
      const event = f.makeEvent(kind === 'shorten' ? f.shorten : f.withdraw, eventId);
      const pending = { senderId: f.scope.peerProfileId, senderDeviceId: f.scope.peerDeviceId,
        requestId: f.scope.requestId, eventId, expiresAtMs: at + 60_000 };
      const trace = [];
      let opens = 0;
      const handoff = guard => guard.withSend(() => {});
      const mailbox = { supportsPreacceptEvents: true,
        async fetchOpaqueFriendEvent(input, guard) {
          await handoff(guard);
          trace.push(['fetch', Object.keys(input).sort()]);
          return { ciphertext: Buffer.from([2, 8]), expiresAtMs: pending.expiresAtMs };
        },
        async submitOpaqueFriendReceipt(packet, guard) {
          await handoff(guard);
          trace.push(['submit-reverse', Object.keys(packet).sort(), packet.ciphertext.length]);
          return '1';
        },
        async ackOpaqueFriendEvent(input, guard) {
          await handoff(guard);
          trace.push(['ack-forward', Object.keys(input).sort()]);
        },
      };
      const input = { mailbox, pending, storage: f.db, scope: f.scope,
        localRoot: f.localRoot, senderRoot: f.senderRoot,
        devices: { usePreacceptReceiptSigner({ work }) { return work({ localDeviceKey: f.localDeviceKey,
          signReceipt: frame => sign(null, frame, f.device.privateKey).toString('base64url') }); } },
        requireCurrent: () => true, withCurrent: work => work(() => true),
        policy: 'community-members', maximumRequests: 8, now: () => at + 2,
        openAndSeal: async ({ tx, plaintext }) => {
          opens++;
          await tx.putState('fixture-signal', 'session', Buffer.from([opens]));
          await plaintext(Buffer.from(event));
          return Buffer.concat([Buffer.of(2), Buffer.alloc(2100, 7)]);
        },
      };
      assert.equal((await receiveExactPreacceptEvent(input)).status, 'committed');
      assert.equal((await receiveExactPreacceptEvent(input)).status, 'already-committed');
      assert.equal(opens, 1);
      traces.push(trace);
    } finally { f.db.close(); }
  }
  assert.deepEqual(traces[0], traces[1]);
});
