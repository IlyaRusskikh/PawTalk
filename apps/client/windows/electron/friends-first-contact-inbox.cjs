'use strict';

const { createHash } = require('node:crypto');
const { DMSignalPacketRejected } = require('./dm-signal-binding.cjs');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { firstContactReturnBinding, saveFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { saveFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');
const { readReceivedFriendWithdrawalFromTransaction } = require('./friends-request-withdraw-pending.cjs');
const { readCrossedRequestDeadline } = require('./friends-crossed-request-authority.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { snapshotVersionedRequestProof } = require('./friends-request-versioned.cjs');
const { verifyFriendRequestCommitment } = require('./friends-request-commitment.cjs');
const { stageDecisionGenesisFromTransaction } = require('./friends-first-contact-decision-genesis.cjs');

const namespace = 'friends-first-contact-inbox';
const maxCiphertextBytes = 256 * 1024;
const maxPlaintextBytes = 2048;
const cardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
const temporaryRoomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

class RejectedFirstContactPacket extends Error {
  constructor(result) {
    super('First-contact packet rejected');
    this.result = result;
  }
}

function exactSnapshot(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== fields.length ||
      !fields.every(field => Object.hasOwn(value, field))) return null;
  return Object.fromEntries(fields.map(field => [field, value[field]]));
}

function readTemporaryIncomingRoom(input) {
  const room = exactSnapshot(input, temporaryRoomFields);
  if (!room || typeof room.serverId !== 'string' || room.serverId.length !== 32 || /[^a-f0-9]/.test(room.serverId) ||
      ![room.authorityId, room.relayId, room.generationId].every(isId)) return null;
  return Object.freeze(room);
}

function readPacket(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length === 0 || plaintext.length > maxPlaintextBytes) return null;
  try {
    const packet = JSON.parse(utf8.decode(plaintext));
    if (!exactSnapshot(packet, ['version', 'kind', 'proof', 'senderCard']) ||
        ![1, 2].includes(packet.version) || packet.kind !== 'friend-request') return null;
    const proof = snapshotVersionedRequestProof(packet.proof);
    const senderCard = exactSnapshot(packet.senderCard, cardFields);
    if (!proof || (proof.version === 2 ? packet.version !== 2 : packet.version !== 1) ||
        !senderCard || senderCard.purpose !== 'identity-only' ||
        !Array.isArray(senderCard.routes) || senderCard.routes.length !== 0) return null;
    const canonical = Buffer.from(JSON.stringify({ version: packet.version, kind: 'friend-request', proof, senderCard }));
    try {
      return plaintext.equals(canonical) ? { proof, senderCard } : null;
    } finally {
      canonical.fill(0);
    }
  } catch {
    return null;
  }
}

function encodeReceipt({ localDeviceId, senderDeviceId, digest, temporaryScope }) {
  return Buffer.from(JSON.stringify({ version: temporaryScope ? 2 : 1, localDeviceId, senderDeviceId, digest,
    ...(temporaryScope && { temporaryScope }) }));
}

function readReceipt(raw) {
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 384) throw new Error('Invalid first-contact receipt');
  let receipt;
  try {
    receipt = JSON.parse(utf8.decode(raw));
  } catch {
    throw new Error('Invalid first-contact receipt');
  }
  if (![receipt?.localDeviceId, receipt?.senderDeviceId, receipt?.digest].every(isId) ||
      (receipt.version === 2 ? !isId(receipt.temporaryScope) : receipt.version !== 1 || receipt.temporaryScope !== undefined) ||
      !raw.equals(encodeReceipt(receipt))) throw new Error('Invalid first-contact receipt');
  return receipt;
}

// The caller holds the verified sender roster and local receive authority
// through storage completion. openPacket and authorizePending receive the
// same transaction. They may read local state, but must not open a nested
// writer or await network I/O. The receipt is a replay guard in protected storage.
async function commitFirstContactPacket({
  storage, localProfileId, localRoot, localDeviceId, localDeviceKey, senderProfileId, senderDeviceId,
  senderDeviceKey, senderRosterHead, senderRoot,
  requestId, expiresAtMs, ciphertext, openPacket, requireCurrent, now = Date.now, policy, maximumRequests, authorizePending,
  returnRoute, temporaryRoom: requestedRoom, peerSignalPublicKey, establishedPacket = false,
  deferOnOpaqueStage = false,
  pairedPreaccept,
  recordLifecycleOrigin,
  requestCommitment, requireDecisionHead = false,
  decisionGenesisSigner, decisionGenesisRosterHead, decisionGenesisExpiresAtMs,
}) {
  const temporaryRoom = readTemporaryIncomingRoom(requestedRoom);
  const temporaryScope = temporaryRoom ? firstContactReturnBinding(temporaryRoom) : undefined;
  const routeBinding = temporaryRoom ? { temporaryRoom } : returnRoute === undefined ? null : { route: returnRoute };
  if (![localProfileId, localDeviceId, senderProfileId, senderDeviceId, requestId].every(isId) ||
      localProfileId === senderProfileId || friendsProfileIdForRoot(localRoot) !== localProfileId ||
      friendsProfileIdForRoot(senderRoot) !== senderProfileId || !isTime(expiresAtMs) ||
      !Buffer.isBuffer(ciphertext) || ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes ||
      (requestedRoom !== undefined && (!temporaryRoom || returnRoute !== undefined)) ||
      ((routeBinding === null) !== (peerSignalPublicKey === undefined)) ||
      typeof openPacket !== 'function' || typeof requireCurrent !== 'function' || typeof now !== 'function') {
    return { status: 'invalid-packet' };
  }

  let observedAt = 0;
  let commitDeadline = expiresAtMs;
  function requireLive() {
    const time = now();
    if (requireCurrent() !== true || !isTime(time) || time < observedAt || time >= commitDeadline) {
      throw new RejectedFirstContactPacket({ status: 'authority-expired' });
    }
    observedAt = time;
    return time;
  }

  const bytes = Buffer.from(ciphertext);
  const digest = createHash('sha256').update(bytes).digest('hex');
  const key = [localProfileId, senderProfileId, requestId].join('.');
  const address = Object.freeze({ senderProfileId, senderDeviceId, recipientProfileId: localProfileId,
    recipientDeviceId: localDeviceId, envelopeId: requestId });
  const pairs = new FriendsPairStore({ storage, localProfileId });
  try {
    requireLive();
    return await storage.transaction(async tx => {
      let hasOpaqueStage = false;
      const prior = readReceipt(await tx.getState(namespace, key));
      requireLive();
      if (prior) {
        return { status: prior.localDeviceId === localDeviceId && prior.senderDeviceId === senderDeviceId &&
          prior.digest === digest && prior.temporaryScope === temporaryScope ? 'duplicate' : 'packet-conflict' };
      }
      // The v2 caller must not publish the request while an unopened control
      // packet is already staged for this local device. Both writers serialize
      // on the protected store; whichever commits first defines the order.
      if (deferOnOpaqueStage) {
        const { readStage, pruneStages } = require('./friends-first-contact-v2-inbox.cjs');
        await pruneStages(tx, { localProfileId, localDeviceId }, requireLive());
        const staged = await tx.getState('friends-first-contact-v2-stage',
          [localProfileId, localDeviceId, senderProfileId].join('.'));
        if (staged !== null) {
          const event = readStage(staged);
          try {
            const currentMs = requireLive();
            if (currentMs < event.observedAtMs) return { status: 'clock-rollback' };
            if (currentMs < event.expiresAtMs && typeof pairedPreaccept === 'function') {
              hasOpaqueStage = true;
            } else return { status: 'opaque-stage-pending' };
          } finally { event.ciphertext.fill(0); }
        }
      }
      const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, senderProfileId);
      requireLive();
      if (snapshot && (snapshot.peerRoot !== senderRoot || snapshot.pair.blocked)) {
        return { status: 'request-rejected', decision: snapshot.pair.blocked ? 'blocked' : 'pin-mismatch' };
      }
      if (establishedPacket && (!returnRoute || snapshot?.pair.friendSinceMs !== null ||
          !snapshot.pair.requests.some(row => row.status === 'pending' && row.senderProfileId === localProfileId &&
            row.expiresAtMs > observedAt))) return { status: 'invalid-packet' };

      let packet;
      const plaintext = await openPacket({ tx, address, ciphertext: bytes });
      try {
        requireLive();
        packet = readPacket(plaintext);
      } finally {
        if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
      }
      if (!packet || packet.proof.requestId !== requestId || packet.proof.senderRoot !== senderRoot ||
          packet.senderCard.profileRoot !== senderRoot) {
        throw new RejectedFirstContactPacket({ status: 'invalid-packet' });
      }
      if (packet.proof.version === 2 && (packet.proof.recipientDeviceId !== localDeviceId ||
          packet.proof.recipientDeviceKey !== localDeviceKey)) {
        throw new RejectedFirstContactPacket({ status: 'wrong-recipient-device' });
      }
      if (requireDecisionHead && (!returnRoute || !requestCommitment || packet.proof.version !== 2 ||
          requestCommitment.relayId !== returnRoute.relayId ||
          requestCommitment.generationId !== returnRoute.generationId ||
          requestCommitment.expiresAtMs < expiresAtMs ||
          !verifyFriendRequestCommitment(requestCommitment, packet.proof))) {
        throw new RejectedFirstContactPacket({ status: 'decision-head-unverified' });
      }
      const paired = hasOpaqueStage && await pairedPreaccept({ tx, packet,
        requestDigest: digest, nowMs: requireLive(), requireCurrent: () => Boolean(requireLive()) });
      if (hasOpaqueStage && !paired) throw new RejectedFirstContactPacket({ status: 'opaque-stage-pending' });
      if (paired?.decision === 'withdrawn' || paired?.decision === 'expired') {
        await tx.insertState(namespace, key, encodeReceipt({ localDeviceId, senderDeviceId, digest, temporaryScope }));
        requireLive();
        return { status: 'committed', decision: paired.decision, receiptPacket: paired.packet };
      }
      if (packet.proof.version === 2 && await require('./friends-first-contact-v2-inbox.cjs')
        .readV2TombstoneFromTransaction(tx, { localProfileId, localDeviceId,
          senderProfileId, senderDeviceId }, packet.proof, requireLive())) {
        await tx.insertState(namespace, key, encodeReceipt({ localDeviceId, senderDeviceId, digest, temporaryScope }));
        requireLive();
        return { status: 'committed', decision: 'withdrawn' };
      }
      const withdrawal = await readReceivedFriendWithdrawalFromTransaction(tx, { localProfileId,
        senderProfileId, senderRoot, requestProof: packet.proof, nowMs: requireLive() });
      if (withdrawal) {
        // The signed cancellation was checked before this first request could
        // become visible. Retain the exact delivery receipt without creating a
        // pending row or affecting an independently accepted friendship.
        await tx.insertState(namespace, key, encodeReceipt({ localDeviceId, senderDeviceId, digest, temporaryScope }));
        requireLive();
        return { status: 'committed', decision: 'withdrawn' };
      }
      async function authorizeCrossing(pending) {
        if (temporaryRoom) return false;
        if (typeof authorizePending === 'function') return authorizePending(pending, tx);
        if (!returnRoute) return false;
        const deadline = await readCrossedRequestDeadline(tx, {
          localProfileId, localDeviceId, peerProfileId: senderProfileId, peerDeviceId: senderDeviceId,
          peerRoot: senderRoot, peerSignalPublicKey, direction: 'outgoing', pending, readTime: requireLive,
        });
        if (deadline === null) return false;
        commitDeadline = Math.min(commitDeadline, deadline);
        return true;
      }
      const { status, transition } = await planPrivateFriendProof({
        store: { readPair: () => snapshot }, localProfileId, localRoot, peerProfileId: senderProfileId,
        peerCard: packet.senderCard, maxCardLifetimeMs: contactCardLifetimeMs, actorProfileId: senderProfileId,
        nowMs: observedAt, policy, maximumRequests,
        authorizePending: authorizeCrossing,
        type: 'request', proof: packet.proof,
        verifyRecipientDevice: packet.proof.version === 2 ? () => ({ authoritative: true,
          deviceId: localDeviceId, deviceKey: localDeviceKey }) : undefined,
        verifySenderDevice: packet.proof.version === 2 ? () => ({ authoritative: true,
          deviceId: senderDeviceId, deviceKey: senderDeviceKey,
          rosterHead: senderRosterHead }) : undefined,
        historicalIdentityCard: true, admission: { proofKind: 'targeted-friend-code', senderProfileId,
          recipientProfileId: localProfileId, issuedNotBeforeMs: 1, expiresAtMs },
      });
      requireLive();
      if (!transition || (status !== 'friends' && (status !== 'pending' || establishedPacket))) {
        throw new RejectedFirstContactPacket({ status: 'request-rejected', decision: status });
      }
      const request = transition.next.pair.requests.find(row => row.requestId === requestId);
      const priorConsent = status === 'friends' ? transition.previous?.pair.requests.find(row => row.status === 'pending') : null;
      if (!request || (status === 'friends' && !priorConsent)) throw new Error('Invalid first-contact transition');
      commitDeadline = Math.min(commitDeadline, request.expiresAtMs, priorConsent?.expiresAtMs ?? expiresAtMs);
      requireLive();
      if (requireDecisionHead) {
        if (!decisionGenesisSigner || !isId(decisionGenesisRosterHead) ||
            !isTime(decisionGenesisExpiresAtMs) || request.requestDigest !== requestCommitment.requestDigest ||
            decisionGenesisSigner.localDeviceKey !== localDeviceKey) {
          throw new RejectedFirstContactPacket({ status: 'decision-head-unverified' });
        }
        await stageDecisionGenesisFromTransaction(tx, {
          address: { localProfileId, localDeviceId, peerProfileId: senderProfileId, requestId },
          requestDigest: request.requestDigest, holderDeviceKey: localDeviceKey,
          rosterHead: decisionGenesisRosterHead, issuedAtMs: requireLive(),
          expiresAtMs: Math.min(decisionGenesisExpiresAtMs, requestCommitment.expiresAtMs,
            request.expiresAtMs), signFrame: decisionGenesisSigner.signReceipt,
        });
        requireLive();
      }
      if (!await pairs.compareAndSetPairFromTransaction(tx, localProfileId, senderProfileId,
        transition.previous, transition.next)) {
        throw new RejectedFirstContactPacket({ status: 'storage-conflict' });
      }
      if (status === 'friends' && typeof recordLifecycleOrigin === 'function') {
        try { await recordLifecycleOrigin(tx, { localProfileId, peerProfileId: senderProfileId,
          pair: transition.next.pair, nowMs: requireLive(), requireCurrent: () => Boolean(requireLive()) }); }
        catch { /* Missing optional origin leaves freshness pending. */ }
      }
      if (!await saveFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId: senderProfileId,
        pair: transition.next.pair, proof: packet.proof, nowMs: requireLive() })) {
        throw new RejectedFirstContactPacket({ status: 'storage-conflict' });
      }
      if (routeBinding && !await saveFirstContactReturnFromTransaction(tx, {
        direction: 'incoming', localProfileId, localDeviceId, peerProfileId: senderProfileId, peerDeviceId: senderDeviceId,
        requestId, requestDigest: request.requestDigest, expiresAtMs: commitDeadline, peerRoot: senderRoot,
        peerSignalPublicKey, ...routeBinding,
      })) throw new RejectedFirstContactPacket({ status: 'storage-conflict' });
      await tx.insertState(namespace, key, encodeReceipt({ localDeviceId, senderDeviceId, digest, temporaryScope }));
      requireLive();
      return { status: 'committed', decision: status, ...(paired && { receiptPacket: paired.packet }) };
    }, requireLive);
  } catch (error) {
    if (error instanceof RejectedFirstContactPacket) return error.result;
    if (error instanceof DMSignalPacketRejected) {
      return { status: error.retryable ? 'signal-session-unavailable' : 'invalid-packet' };
    }
    throw error;
  }
}

function receiptScope({ localProfileId, localDeviceId, senderProfileId, requestId, temporaryRoom }) {
  if (![localProfileId, localDeviceId, senderProfileId, requestId].every(isId) || localProfileId === senderProfileId) {
    return null;
  }
  const room = readTemporaryIncomingRoom(temporaryRoom);
  if (temporaryRoom !== undefined && !room) return null;
  return { localDeviceId, key: [localProfileId, senderProfileId, requestId].join('.'),
    temporaryScope: room ? firstContactReturnBinding(room) : undefined };
}

async function readReceiptFromScope(tx, { key, localDeviceId, temporaryScope }) {
  const receipt = readReceipt(await tx.getState(namespace, key));
  return receipt?.localDeviceId === localDeviceId && receipt.temporaryScope === temporaryScope ? { digest: receipt.digest } : null;
}

// A durable local receipt suffices to retry the Relay ACK. It grants no
// actor trust or sender delivery status. No ciphertext or keys are loaded.
async function readFirstContactReceiptFromTransaction(tx, input) {
  const scope = receiptScope(input);
  return scope ? readReceiptFromScope(tx, scope) : null;
}

async function loadFirstContactReceipt({ storage, ...input }) {
  const scope = receiptScope(input);
  return scope ? storage.transaction(tx => readReceiptFromScope(tx, scope)) : null;
}

module.exports = { commitFirstContactPacket, loadFirstContactReceipt, readFirstContactReceiptFromTransaction,
  readTemporaryIncomingRoom, readPacket };
