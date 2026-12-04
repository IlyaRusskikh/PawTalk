'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes, sign } = require('node:crypto');
const { preparePermanentOwnDevicePairOperatorAction, readPermanentOwnDevicePairOperatorReceipt } =
  require('../electron/friends-permanent-own-device-pair.cjs');
const { applyReviewedOwnSharedUnpinApproval, readOwnSharedUnpinSourceApproval, readCurrentOwnSharedUnpinGrantFromTransaction } =
  require('../electron/friends-own-shared-unpin-approval.cjs');
const { enqueueOwnSharedUnpinJobFromTransaction, listOwnSharedUnpinJobsFromTransaction } = require('../electron/friends-own-shared-unpin-jobs.cjs');
const { listOwnSharedUnpinReceiptsFromTransaction } = require('../electron/dm-own-shared-unpin.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { verifyPrivateFriendRequest, preparePrivateFriendRequest, preparePrivateFriendResolution } = require('../electron/friends-request-proof.cjs');
const { saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction } = require('../electron/friends-relationship-proof.cjs');
const { newSharedPinChange } = require('../electron/dm-shared-pin.cjs');
const { readSharedPinWinner, settleSharedPin, stageOwnSharedPin } = require('../electron/dm-shared-pin-state.cjs');

const id = () => randomBytes(32).toString('hex');
const proof = (prepared, key) => ({ ...prepared.proof, signature: sign(null, prepared.frame, key).toString('base64url') });

async function exerciseNativeSharedUnpin({ manifest, owner, partyIdentity: friend, writer, replica, context, clock, signal, openWorker, openReceiver }) {
  const { terms, receipt, previous, confirmations } = manifest;
  const { profileId, route, rosterHead } = context;
  assert.equal(friendsProfileIdForRoot(owner.deviceKey), profileId);
  const profile = { profileId, profileKey: owner.deviceKey };
  const identity = { get: () => profile };
  const started = clock();
  const reviewedDigest = receipt.approvalDigest;
  // The Go fixture exercised the production transaction with both valid
  // device signatures. Its protected operator HTTP envelope has a separate
  // integration. This test supplies the receipt at the pinned reader seam.
  const access = { serverId: '4'.repeat(32), cutoverDigest: id(), relayId: route.relayId, generationId: route.generationId,
    originalProfileId: profileId, effectiveProfileId: profileId, deviceId: writer.local.deviceId, scopes: 7, head: previous,
    observedAtMs: started };
  const review = { kind: 'issue', openedAtMs: started, validUntilMs: Math.min(started + 10_000, terms.confirmUntilMs), terms,
    reviewedDigest, confirmations: terms.deviceIds.map((deviceId, index) => ({ deviceId, digest: reviewedDigest, signature: confirmations[index] })) };
  const prepared = preparePermanentOwnDevicePairOperatorAction(access, review, receipt.head.operation, started);
  assert.ok(prepared, 'the Go pair transaction and the desktop reviewed terms must bind the same digest and head');
  const pinned = readPermanentOwnDevicePairOperatorReceipt(receipt, prepared, { base: route.origin, fingerprint: route.tlsFingerprint });
  assert.ok(pinned);
  const current = () => !signal.aborted;
  for (const [party, other] of [[writer, replica], [replica, writer]]) {
    assert.equal(await applyReviewedOwnSharedUnpinApproval({ scope: { profileId, localDeviceId: party.local.deviceId,
      storage: party.storage, signal, requireCurrent: current }, peerDeviceId: other.local.deviceId,
      reviewedDigest, receipt: pinned, identity, devices: party.devices, rosters: party.rosters, clock }), true);
  }

  const peerId = friendsProfileIdForRoot(friend.deviceKey);
  const expiresAtMs = Math.min(clock() + 40_000, receipt.expiresAtMs);
  const issuedAtMs = clock() - 3_000;
  const friendSinceMs = issuedAtMs + 1_000;
  const request = proof(preparePrivateFriendRequest({ requestId: id(), senderProfileId: peerId, senderRoot: friend.deviceKey,
    recipientProfileId: profileId, issuedAtMs, expiresAtMs: receipt.expiresAtMs }), friend.privateKey);
  const verified = await verifyPrivateFriendRequest({ proof: request, expectedSenderProfileId: peerId, expectedRecipientProfileId: profileId,
    pinnedSenderRoot: friend.deviceKey, nowMs: issuedAtMs });
  assert.equal(verified.status, 'verified');
  const row = { ...verified.request, expiresAtMs: request.expiresAtMs, status: 'accepted' };
  const acceptance = proof(preparePrivateFriendResolution({ request: row, kind: 'accept', actorProfileId: profileId,
    actorRoot: owner.deviceKey, issuedAtMs: friendSinceMs }), owner.privateKey);
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs: friendSinceMs, friendSinceMs, requests: [row] };
  const reference = { authorProfileId: peerId, messageId: id() };
  const pin = newSharedPinChange({ ...reference, actorProfileId: peerId, actorDeviceId: friend.deviceId, pinned: true }, [profileId, peerId]);
  const room = party => ({ profileId, deviceId: party.local.deviceId, peerId, friendSinceMs });
  for (const party of [writer, replica]) {
    const pairs = new FriendsPairStore({ storage: party.storage, localProfileId: profileId });
    await party.storage.transaction(async tx => {
      const nowMs = clock();
      assert.equal(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerId, null, { peerRoot: friend.deviceKey, peerTrust: 'tofu', pair }), true);
      const evidence = { localProfileId: profileId, peerProfileId: peerId, pair, nowMs };
      assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { ...evidence, proof: request }), true);
      assert.equal(await saveFriendsRelationshipAcceptanceFromTransaction(tx, { ...evidence, proof: acceptance }), true);
      await tx.saveIncoming({ senderProfileId: peerId, senderDeviceId: friend.deviceId, recipientProfileId: profileId,
        recipientDeviceId: party.local.deviceId, envelopeId: id() }, { messageId: reference.messageId, text: 'Independently confirmed shared pin',
        digest: id(), receipt: Buffer.of(1) });
      await tx.allowSharedPinTextReference({ ...room(party), ...reference });
      assert.deepEqual(await settleSharedPin(tx, room(party), reference, { incoming: pin, referenceAvailable: true, authorization: id(),
        actorDeviceId: friend.deviceId, nowMs, expiresAtMs }), { changed: true });
    });
  }
  const senderDeviceId = writer.local.deviceId;
  const { approval, job, unpin } = await writer.storage.transaction(async tx => {
    const nowMs = clock();
    const approval = await readOwnSharedUnpinSourceApproval(tx, { profileId, senderDeviceId, rosterHead, nowMs });
    assert.ok(approval);
    const unpin = await stageOwnSharedPin(tx, room(writer), reference, false);
    const job = await enqueueOwnSharedUnpinJobFromTransaction(tx, { approval, profileId, senderDeviceId, rosterHead,
      peerId, pair, event: unpin, nowMs, deadline: expiresAtMs });
    return { approval, job, unpin };
  });
  const jobs = () => writer.storage.transaction(tx => listOwnSharedUnpinJobsFromTransaction(tx, { approval, nowMs: clock() }));
  const receipts = () => replica.storage.transaction(async tx => {
    const nowMs = clock();
    const grant = await readCurrentOwnSharedUnpinGrantFromTransaction(tx, { profileId, deviceId: replica.local.deviceId, rosterHead, nowMs });
    assert.ok(grant);
    return listOwnSharedUnpinReceiptsFromTransaction(tx, grant, nowMs);
  });
  const winner = () => replica.storage.transaction(tx => readSharedPinWinner(tx, room(replica), reference));
  const reconciled = new Set([writer]);
  let deferred = 0;
  let fault;
  let writerProofs = 0;
  async function poll(party) {
    const worker = await openWorker(party, undefined, { authorizeEpisode(_tx, scope) {
      assert.equal(scope.profileId, profileId);
      assert.equal(scope.peerId, peerId);
      assert.equal(scope.episodeId, job.episodeId);
      assert.deepEqual(scope.context.route, route);
      if (!reconciled.has(party)) deferred++;
      if (party === writer && fault && ++writerProofs === (fault === 'commit' ? 1 : 2)) {
        let checks = 0;
        return () => ++checks === 1 && current();
      }
      return reconciled.has(party) ? () => reconciled.has(party) && current() : null;
    } });
    assert.ok(worker);
    try { assert.deepEqual(await worker.poll(), { status: 'ready' }); }
    finally { await worker.close(); }
  }

  let submitted;
  const observe = await openReceiver();
  try {
    fault = 'commit';
    await poll(writer);
    assert.deepEqual(await jobs(), [job], 'retiring the reconciliation proof rolls back the joined outbox and ratchet writer');
    assert.deepEqual((await observe.pending()).items, []);
    fault = 'handoff';
    writerProofs = 0;
    await poll(writer);
    [submitted] = await jobs();
    assert.ok(submitted.expectedReceipt, 'staging succeeded before the separate final handoff was fenced');
    assert.equal(submitted.operationId, job.operationId);
    assert.deepEqual((await observe.pending()).items, [], 'a retired reconciliation proof never reaches Relay submit');
    fault = undefined;
    await poll(writer);
    assert.deepEqual(await jobs(), [submitted], 'the handoff retries the exact stored ciphertext');
    const { items } = await observe.pending();
    assert.equal(items.length, 1);
    const exact = items[0];
    assert.equal(exact.address.envelopeId, submitted.expectedReceipt.envelopeId);
    const packet = await observe.fetch(exact, { signal, withSend: start => start() });
    assert.equal(createHash('sha256').update(packet.ciphertext).digest('hex'), submitted.expectedReceipt.ciphertextDigest);
    assert.equal(packet.ciphertext.includes(Buffer.from(peerId)), false);
    assert.equal(packet.ciphertext.includes(Buffer.from(job.episodeId)), false);
    await poll(replica);
    assert.ok(deferred >= 1, 'a matching local signed episode did not bypass the offline freshness fence');
    assert.deepEqual(await winner(), pin);
    assert.deepEqual(await receipts(), []);
    assert.deepEqual((await observe.pending()).items, [exact]);
  } finally { observe.close(); }

  await replica.storage.close();
  replica.storage = replica.open('open');
  await writer.storage.close();
  writer.storage = writer.open('open');
  assert.deepEqual(await jobs(), [submitted]);
  reconciled.add(replica); // Isolated fixture witness. No product closure tracker is asserted.
  await poll(replica);
  const [applied] = await receipts();
  assert.deepEqual(applied.receipt, { operationId: submitted.operationId, eventId: unpin.eventId, ...submitted.expectedReceipt });
  assert.deepEqual(await winner(), unpin);
  assert.deepEqual(await jobs(), [submitted], 'source still awaits the authenticated application receipt');
  await poll(replica);
  await poll(writer);
  assert.deepEqual(await jobs(), []);
  assert.deepEqual(await winner(), unpin);
  console.log('PASS qualified permanent shared unpin and applied receipt over pinned Go HTTPS');
}

module.exports = { exerciseNativeSharedUnpin };
