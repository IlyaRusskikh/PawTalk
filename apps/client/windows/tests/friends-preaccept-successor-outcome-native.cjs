'use strict';

// Test-only three-profile continuation after a Host-pinned F6 holder transfer.
// The existing recipient and successor each apply the same addressed event and
// return a signed E2EE receipt. This does not certify global terminal closure.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, randomBytes, sign } = require('node:crypto');
const path = require('node:path');

const key = encoded => createPrivateKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'pkcs8' });
const publicKey = privateKey => createPublicKey(privateKey).export({ format: 'jwk' }).x;

async function outcome(home, input, keyFor) {
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
  const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
  const { saveFriendsRelationshipRequestFromTransaction } = require('../electron/friends-relationship-proof.cjs');
  const { verifyVersionedRequest } = require('../electron/friends-request-versioned.cjs');
  const { prepareDeadlineRevision, prepareDeadlineDeviceFrame } =
    require('../electron/friends-preaccept-deadline-prototype.cjs');
  const { preparePreacceptWithdrawalDeviceV2, preparePreacceptWithdrawalV2 } =
    require('../electron/friends-preaccept-withdraw-v2.cjs');
  const { stagePreacceptEvent, createPreacceptSignalSealer } =
    require('../electron/friends-preaccept-event-outbox.cjs');
  const { createPreacceptSignalReceiver, commitPreacceptEventAndReceipt } =
    require('../electron/friends-preaccept-receive.cjs');
  const { createPreacceptReceiptSignalOpener, commitPreacceptApplicationReceipt } =
    require('../electron/friends-preaccept-outcome.cjs');
  const { inspectShadowDecisionChainForRequest } =
    require('../electron/friends-preaccept-decision-authority-prototype.cjs');
  const { observeFriendDecisionHostChain } = require('../electron/friends-decision-host-chain.cjs');
  const { FriendsPreacceptDecisionCheckpoint } =
    require('../electron/friends-preaccept-decision-checkpoint.cjs');
  const { CredentialStore } = require('../electron/credentials.cjs');
  const { fixtureProtector, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
  const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
  const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
  const api = require(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  const native = require(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE);
  const senderKey = key(input.sender.deviceKey);
  const senderRoot = key(input.sender.rootKey);
  const sender = { profileId: input.sender.profileId, deviceId: input.sender.deviceId, registrationId: 42 };
  const senderPublic = api.PublicKey.deserialize(Buffer.from(input.prepared.senderSignalPublicKey, 'base64url'));
  const parties = [input.recipient, input.successor].map((entry, index) => ({
    entry, role: index ? 'successor' : 'recipient', privateKey: key(entry.deviceKey),
    local: { profileId: entry.profileId, deviceId: entry.deviceId, registrationId: index ? 43 : 44 },
    signalPublic: api.PublicKey.deserialize(Buffer.from(index ? input.prepared.preKeyProof.signalPublicKey :
      input.prepared.recipientPreKeyProof.signalPublicKey, 'base64url')),
    bearer: index ? input.successorBearer : input.originalBearer,
  }));
  const open = (role, profile) => new DMTransactionalState(native.open(path.join(home, `${role}.db`),
    keyFor(input.seed, role), 'open'), profile);
  let senderDB = open('sender', sender.profileId);
  const receivers = parties.map(party => open(party.role, party.local.profileId));
  const boxes = [];
  let step = 'setup';
  try {
    const now = () => input.nowMs + 9;
    const requestProof = input.prepared.requestProof;
    const verified = await verifyVersionedRequest({ proof: requestProof,
      expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: parties[0].local.profileId,
      pinnedSenderRoot: publicKey(senderRoot), nowMs: now(),
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: publicKey(senderKey), rosterHead: input.sender.rosterHead }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: parties[0].local.deviceId,
        deviceKey: publicKey(parties[0].privateKey) }) });
    assert.equal(verified.status, 'verified');
    const request = verified.request;
    assert.equal(inspectShadowDecisionChainForRequest({ request, record: input.record }).phase, 'active');
    const hostDecision = { artifact: input.hostArtifact,
      pinnedPublicKey: Buffer.from(input.hostIssuerPublic, 'base64url'),
      expectedScope: input.hostArtifact.scope, expectedClientNonce: input.hostArtifact.clientNonce,
      expectedHostSchema: 2, request, record: input.record,
      checkpoint: new FriendsPreacceptDecisionCheckpoint(new CredentialStore(
        path.join(home, 'sender-host-pin'), fixtureProtector(keyFor(input.seed, 'host-pin')))) };
    const observed = await observeFriendDecisionHostChain({ ...hostDecision, nowMs: now() });
    assert.equal(observed?.matched, true);
    assert.equal(observed.phase, 'active');
    assert.deepEqual(observed.historicalHolderDeviceIds,
      parties.map(party => party.local.deviceId).sort());
    const scope = { localProfileId: sender.profileId, localDeviceId: sender.deviceId,
      peerProfileId: parties[0].local.profileId, requestId: request.requestId,
      relayId: input.relayId, generationId: input.generationId };
    const at = now();
    const prepared = input.kind === 'shorten' ? (() => {
      const deadline = { request, senderRoot: publicKey(senderRoot), issuedAtMs: at,
        revision: 1, expiresAtMs: request.expiresAtMs - 1000 };
      return prepareDeadlineRevision({ ...deadline, deviceSignature: sign(null,
        prepareDeadlineDeviceFrame(deadline), senderKey).toString('base64url') });
    })() : (() => {
      const deviceFrame = preparePreacceptWithdrawalDeviceV2({ request, issuedAtMs: at });
      return preparePreacceptWithdrawalV2({ request, issuedAtMs: at,
        deviceSignature: sign(null, deviceFrame, senderKey).toString('base64url') });
    })();
    const proof = { ...(prepared.event ?? prepared.proof),
      signature: sign(null, prepared.frame, senderRoot).toString('base64url') };
    const stageInput = { storage: senderDB, scope,
      logicalId: '5'.repeat(64), kind: input.kind, proof, requestProof,
      recipients: parties.map(party => ({ deviceId: party.local.deviceId,
        opaqueBearer: party.bearer })),
      sealPacket: async ({ tx, target, envelopeId, plaintext }) => {
        const party = parties.find(candidate => candidate.local.deviceId === target.deviceId);
        return createPreacceptSignalSealer({ api, local: sender,
          peer: { ...party.local, publicKey: party.signalPublic } })({ tx, scope, target,
            envelopeId, plaintext });
      },
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: publicKey(senderKey), rosterHead: input.sender.rosterHead }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: parties[0].local.deviceId,
        deviceKey: publicKey(parties[0].privateKey) }),
      hostDecision, requireCurrent: () => true, now,
      newId: () => randomBytes(32).toString('hex') };
    assert.equal((await stagePreacceptEvent({ ...stageInput,
      recipients: stageInput.recipients.slice(0, 1),
      newId: () => { throw new Error('OMITTED_HOLDER_ENTERED_SIGNAL'); } })).status, 'unavailable');
    const staged = await stagePreacceptEvent(stageInput);
    assert.equal(staged.status, 'staged');
    assert.equal(staged.packets.length, 2);
    await senderDB.close();
    senderDB = open('sender', sender.profileId);
    const retry = await stagePreacceptEvent({ ...stageInput, storage: senderDB,
      newId: () => { throw new Error('DUPLICATE_PREACCEPT_ENCRYPTION'); } });
    assert.equal(retry.status, 'already-staged');
    assert.deepEqual(retry.packets, staged.packets);
    const openTLS = fixtureTLS({ origin: input.dialOrigin, certPem: input.certPem },
      input.origin, input.fingerprint, { pinOnly: true });
    const boxFor = async (entry, local, privateKey, scopes) => {
      const box = await openRelayMailbox({ origin: input.origin,
        expected: { relayId: input.relayId, generationId: input.generationId,
          profileId: local.profileId, deviceId: local.deviceId,
          rosterHead: entry.rosterHead, fingerprint: input.fingerprint, scopes },
        openTLS, signChallenge: fields => signRelayDeviceChallenge({ ...fields,
          deviceKey: privateKey, clock: () => input.nowMs }) });
      boxes.push(box);
      return box;
    };
    step = 'sender-auth';
    const senderBox = await boxFor(input.sender, sender, senderKey, 1);
    step = 'receivers-auth';
    const receiverBoxes = await Promise.all(parties.map(party => boxFor(party.entry,
      party.local, party.privateKey, 2)));
    const results = [];
    for (const packet of retry.packets) {
      const index = parties.findIndex(party => party.local.deviceId === packet.recipientDeviceId);
      const party = parties[index];
      const submission = { recipientId: party.local.profileId, recipientDeviceId: party.local.deviceId,
        requestId: request.requestId, envelopeId: packet.envelopeId,
        opaqueBearer: party.bearer, expiresAtMs: packet.expiresAtMs,
        ciphertext: packet.ciphertext };
      step = `submit-event-${index}`;
      const sequence = await senderBox.submitOpaqueFriendEvent(submission);
      assert.equal(await senderBox.submitOpaqueFriendEvent(submission), sequence);
    }
    // Both ciphertexts are durably queued before either recipient comes online.
    for (const packet of retry.packets) {
      const index = parties.findIndex(party => party.local.deviceId === packet.recipientDeviceId);
      const party = parties[index];
      const receiverDB = receivers[index];
      const receiverBox = receiverBoxes[index];
      assert.ok((await receiverBox.pendingOpaqueFriendEvents()).items
        .some(item => item.eventId === packet.envelopeId));
      const fetched = await receiverBox.fetchOpaqueFriendEvent({ senderId: sender.profileId,
        envelopeId: packet.envelopeId });
      assert.deepEqual(fetched.ciphertext, packet.ciphertext);
      const receiverScope = { localProfileId: party.local.profileId, localDeviceId: party.local.deviceId,
        peerProfileId: sender.profileId, peerDeviceId: sender.deviceId,
        relayId: input.relayId, generationId: input.generationId, requestId: request.requestId };
      if (index === 1) {
        const source = await receivers[0].transaction(tx => tx.getState('friends-native-fixture-v1',
          request.requestId));
        assert.ok(source);
        source.fill(0);
        const pair = { localProfileId: party.local.profileId, peerProfileId: sender.profileId,
          blocked: false, closedThroughMs: 0, revision: 1,
          changedAtMs: request.issuedAtMs, friendSinceMs: null,
          requests: [{ requestId: request.requestId, requestDigest: request.requestDigest,
            senderProfileId: sender.profileId, recipientProfileId: party.local.profileId,
            issuedAtMs: request.issuedAtMs, expiresAtMs: request.expiresAtMs,
            status: 'pending', version: 2, decisionFloor: 'decision-epoch-v2',
            recipientDeviceId: parties[0].local.deviceId, senderDeviceId: sender.deviceId,
            senderRosterHead: input.sender.rosterHead }] };
        const pairStore = new FriendsPairStore({ storage: receiverDB,
          localProfileId: party.local.profileId });
        assert.equal(await pairStore.compareAndSetPair(party.local.profileId, sender.profileId,
          null, { peerRoot: publicKey(senderRoot), peerTrust: 'tofu', pair }), true);
        await receiverDB.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
          localProfileId: party.local.profileId, peerProfileId: sender.profileId,
          pair, proof: requestProof, nowMs: at }));
      }
      const receipt = await commitPreacceptEventAndReceipt({ storage: receiverDB,
        scope: receiverScope, eventId: packet.envelopeId, expiresAtMs: packet.expiresAtMs,
        ciphertext: fetched.ciphertext, localRoot: publicKey(key(input.recipient.rootKey)),
        senderRoot: publicKey(senderRoot), localDeviceKey: publicKey(party.privateKey),
        openAndSeal: createPreacceptSignalReceiver({ api, local: party.local,
          peer: { ...sender, publicKey: senderPublic } }),
        signReceipt: frame => sign(null, frame, party.privateKey).toString('base64url'),
        verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
          deviceKey: publicKey(senderKey), rosterHead: input.sender.rosterHead }),
        verifyRecipientDevice: () => ({ authoritative: true,
          deviceId: parties[0].local.deviceId, deviceKey: publicKey(parties[0].privateKey) }),
        requireCurrent: () => true, policy: 'community-members', maximumRequests: 8, now });
      assert.equal(receipt.status, 'committed');
      assert.equal(receipt.outcome, input.kind === 'withdraw' ? 'closed' : 'shortened');
      await receiverBox.ackOpaqueFriendEvent({ senderId: sender.profileId,
        envelopeId: packet.envelopeId,
        digest: createHash('sha256').update(packet.ciphertext).digest('hex') });
      const receiptPacket = receipt.packet;
      const receiptSubmission = { recipientId: sender.profileId, recipientDeviceId: sender.deviceId,
        requestId: packet.envelopeId, envelopeId: receiptPacket.envelopeId,
        expiresAtMs: packet.expiresAtMs, ciphertext: receiptPacket.ciphertext };
      step = `submit-receipt-${index}`;
      const receiptSequence = await receiverBox.submitOpaqueFriendReceipt(receiptSubmission);
      assert.equal(await receiverBox.submitOpaqueFriendReceipt(receiptSubmission), receiptSequence);
      assert.ok((await senderBox.pendingOpaqueFriendReceipts()).items
        .some(item => item.envelopeId === receiptPacket.envelopeId));
      const fetchedReceipt = await senderBox.fetchOpaqueFriendReceipt({ senderId: party.local.profileId,
        requestId: packet.envelopeId, envelopeId: receiptPacket.envelopeId });
      const applied = await commitPreacceptApplicationReceipt({ storage: senderDB, scope,
        logicalId: '5'.repeat(64), eventId: packet.envelopeId,
        receiptId: receiptPacket.envelopeId, senderDeviceId: party.local.deviceId,
        deviceKey: publicKey(party.privateKey), expiresAtMs: packet.expiresAtMs,
        ciphertext: fetchedReceipt.ciphertext,
        openPacket: createPreacceptReceiptSignalOpener({ api, local: sender,
          peer: { ...party.local, publicKey: party.signalPublic } }),
        requireCurrent: () => true, now });
      assert.equal(applied.status, 'committed');
      assert.equal(applied.addressed, results.length === 0 ? 'unconfirmed' :
        input.kind === 'withdraw' ? 'addressed-closed-unverified' :
          'addressed-shortened-unverified');
      await senderBox.ackOpaqueFriendReceipt({ senderId: party.local.profileId,
        requestId: packet.envelopeId, envelopeId: receiptPacket.envelopeId,
        digest: createHash('sha256').update(receiptPacket.ciphertext).digest('hex') });
      assert.deepEqual((await receiverBox.pendingOpaqueFriendEvents()).items, []);
      results.push({ deviceId: party.local.deviceId, outcome: receipt.outcome,
        addressed: applied.addressed });
      packet.ciphertext.fill(0);
      receiptPacket.ciphertext.fill(0);
    }
    for (const packet of staged.packets) packet.ciphertext.fill(0);
    assert.deepEqual((await senderBox.pendingOpaqueFriendReceipts()).items, []);
    return { kind: input.kind, receipts: results,
      addressed: results.at(-1).addressed, historicalHolders: observed.historicalHolderDeviceIds.length };
  } catch (error) {
    process.stderr.write(`DM10 outcome step ${step}: ${error?.message || error}\n`);
    throw error;
  } finally {
    await Promise.allSettled(boxes.map(box => box.release()));
    await Promise.allSettled(boxes.map(box => box.close()));
    await Promise.allSettled([senderDB.close(), ...receivers.map(db => db.close())]);
  }
}

module.exports = { outcome };
