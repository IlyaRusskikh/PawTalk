'use strict';

const { createHash } = require('node:crypto');
const { createDMSignalBinding, DMSignalPacketRejected } = require('./dm-signal-binding.cjs');
const { readDirectConsentRoute, stageAcceptedConsentFromTransaction } = require('./friends-accepted-consent.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-resolution-inbox';
const maxCiphertextBytes = 256 * 1024;
const maxPlaintextBytes = 1024;
const proofFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

class RejectedResolutionPacket extends Error {
  constructor(result) {
    super('First-contact resolution packet rejected');
    this.result = result;
  }
}

function encodeFirstContactResolutionPacket(proof) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) || Object.keys(proof).length !== proofFields.length ||
      !proofFields.every(field => Object.hasOwn(proof, field)) || !['accept', 'decline'].includes(proof.kind) ||
      ![proof.actorProfileId, proof.requestId, proof.requestDigest].every(isId) ||
      friendsProfileIdForRoot(proof.actorRoot) !== proof.actorProfileId || !isTime(proof.issuedAtMs) ||
      typeof proof.signature !== 'string' || proof.signature.length !== 86) return null;
  const snapshot = Object.fromEntries(proofFields.map(field => [field, proof[field]]));
  return Buffer.from(JSON.stringify({ version: 1, kind: 'friend-resolution', proof: snapshot }));
}

function readPacket(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length === 0 || plaintext.length > maxPlaintextBytes) return null;
  try {
    const packet = JSON.parse(utf8.decode(plaintext));
    const canonical = encodeFirstContactResolutionPacket(packet?.proof);
    if (!canonical) return null;
    try {
      return plaintext.equals(canonical) ? packet.proof : null;
    } finally {
      canonical.fill(0);
    }
  } catch {
    return null;
  }
}

function validScope({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId, envelopeId }) {
  // There is one reverse envelope per original request in this namespace.
  return [localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId].every(isId) &&
    envelopeId === requestId && localProfileId !== peerProfileId;
}

function receiptKey({ localProfileId, peerProfileId, requestId }) {
  return [localProfileId, peerProfileId, requestId].join('.');
}

function exactRouteDigest(route) {
  const exact = readPrivateContactCardRoutes([route])?.[0];
  return exact && isId(exact.generationId) ? createHash('sha256').update(JSON.stringify(exact)).digest('hex') : null;
}

function encodeReceipt({ localDeviceId, peerDeviceId, envelopeId, expiresAtMs, routeDigest, digest }) {
  return Buffer.from(JSON.stringify({ version: 1, localDeviceId, peerDeviceId, envelopeId, expiresAtMs, routeDigest, digest }));
}

function readReceipt(raw) {
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 512) throw new Error('Invalid first-contact resolution receipt');
  let receipt;
  try {
    receipt = JSON.parse(utf8.decode(raw));
  } catch {
    throw new Error('Invalid first-contact resolution receipt');
  }
  if (receipt?.version !== 1 || ![receipt.localDeviceId, receipt.peerDeviceId, receipt.envelopeId, receipt.routeDigest, receipt.digest].every(isId) ||
      !isTime(receipt.expiresAtMs) || !raw.equals(encodeReceipt(receipt))) throw new Error('Invalid first-contact resolution receipt');
  return receipt;
}

function sameReceiptScope(receipt, input) {
  return receipt?.localDeviceId === input.localDeviceId && receipt.peerDeviceId === input.peerDeviceId &&
    receipt.envelopeId === input.envelopeId && receipt.expiresAtMs === input.expiresAtMs && receipt.routeDigest === input.routeDigest;
}

// The return locator contains the Signal identity verified during the original
// request. The caller holds the fresh roster and matching transport lease.
function createFirstContactResolutionOpener({ api, local }) {
  const identity = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId });
  return ({ tx, address, ciphertext, peerSignalPublicKey }) => {
    if (ciphertext[0] !== api.CiphertextMessageType.Whisper || address.recipientProfileId !== identity.profileId ||
        address.recipientDeviceId !== identity.deviceId) return null;
    const encoded = Buffer.from(peerSignalPublicKey, 'base64url');
    const key = api.PublicKey.deserialize(encoded);
    if (!Buffer.from(key.serialize()).equals(encoded)) return null;
    return createDMSignalBinding({ api, local: identity, peer: {
      profileId: address.senderProfileId, deviceId: address.senderDeviceId, publicKey: key,
    } })(tx).decryptMessage(address, ciphertext);
  };
}

async function commitFirstContactResolutionPacket({
  storage, localProfileId, localRoot, localDeviceId, peerProfileId, peerDeviceId, requestId, envelopeId,
  expiresAtMs, route, ciphertext, openPacket, requireCurrent, now = Date.now, policy, maximumRequests, authorizePending, directConsentRoute,
}) {
  const routeDigest = exactRouteDigest(route);
  const selectedConsentRoute = readDirectConsentRoute(directConsentRoute);
  const scope = { localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId, envelopeId, expiresAtMs, routeDigest };
  if (!routeDigest || !validScope(scope) || !isTime(expiresAtMs) || friendsProfileIdForRoot(localRoot) !== localProfileId || !Buffer.isBuffer(ciphertext) ||
      ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes || typeof openPacket !== 'function' ||
      typeof requireCurrent !== 'function' || typeof now !== 'function') return { status: 'invalid-packet' };

  let observedAt = 0;
  function requireLive() {
    const time = now();
    if (requireCurrent() !== true || !isTime(time) || time < observedAt || time >= expiresAtMs) {
      throw new RejectedResolutionPacket({ status: 'authority-expired' });
    }
    observedAt = time;
    return time;
  }

  const bytes = Buffer.from(ciphertext);
  const digest = createHash('sha256').update(bytes).digest('hex');
  const key = receiptKey(scope);
  const pairs = new FriendsPairStore({ storage, localProfileId });
  try {
    requireLive();
    return await storage.transaction(async tx => {
      const receipt = readReceipt(await tx.getState(namespace, key));
      requireLive();
      if (receipt) return { status: sameReceiptScope(receipt, scope) && receipt.digest === digest ? 'duplicate' : 'packet-conflict' };

      const locator = await readFirstContactReturnFromTransaction(tx, { direction: 'outgoing',
        localProfileId, localDeviceId, peerProfileId, requestId }, observedAt);
      requireLive();
      if (!locator || locator.peerDeviceId !== peerDeviceId || expiresAtMs > locator.expiresAtMs ||
          exactRouteDigest(locator.route) !== routeDigest) {
        return { status: 'resolution-unavailable' };
      }
      const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
      requireLive();
      const request = snapshot?.pair.requests.find(row => row.requestId === requestId);
      if (!request || snapshot.pair.blocked || snapshot.peerRoot !== locator.peerRoot ||
          request.senderProfileId !== localProfileId || request.recipientProfileId !== peerProfileId ||
          request.status !== 'pending' || request.requestDigest !== locator.requestDigest || expiresAtMs > request.expiresAtMs) {
        return { status: 'resolution-unavailable' };
      }
      const address = Object.freeze({ senderProfileId: peerProfileId, senderDeviceId: peerDeviceId,
        recipientProfileId: localProfileId, recipientDeviceId: localDeviceId, envelopeId });
      let proof;
      const plaintext = await openPacket({ tx, address, ciphertext: bytes, peerSignalPublicKey: locator.peerSignalPublicKey });
      try {
        requireLive();
        proof = readPacket(plaintext);
      } finally {
        if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
      }
      if (!proof || proof.requestId !== requestId || proof.requestDigest !== request.requestDigest ||
          proof.actorProfileId !== peerProfileId || proof.actorRoot !== locator.peerRoot) {
        throw new RejectedResolutionPacket({ status: 'invalid-packet' });
      }
      const { status, transition } = await planPrivateFriendProof({
        store: { readPair: () => snapshot }, localProfileId, localRoot, peerProfileId, actorProfileId: peerProfileId,
        nowMs: observedAt, policy, maximumRequests, authorizePending, type: 'resolution', proof,
      });
      requireLive();
      if (!transition || (status !== 'friends' && status !== 'declined')) {
        throw new RejectedResolutionPacket({ status: 'resolution-rejected', decision: status });
      }
      if (!await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, transition.previous, transition.next)) {
        throw new RejectedResolutionPacket({ status: 'storage-conflict' });
      }
      await tx.insertState(namespace, key, encodeReceipt({ ...scope, digest }));
      if (status === 'friends' && selectedConsentRoute) {
        await stageAcceptedConsentFromTransaction(tx, { selectedRoute: selectedConsentRoute, locator, proof,
          pair: transition.next.pair, nowMs: requireLive(), expiresAtMs });
      }
      requireLive();
      return { status: 'committed', decision: status };
    });
  } catch (error) {
    if (error instanceof RejectedResolutionPacket) return error.result;
    if (error instanceof DMSignalPacketRejected) {
      return { status: error.retryable ? 'signal-session-unavailable' : 'invalid-packet' };
    }
    throw error;
  }
}

// A durable receipt supports a retry, with live authorization required again
// at the transport handoff.
async function loadFirstContactResolutionReceipt({ storage, route, now = Date.now, ...input }) {
  const routeDigest = exactRouteDigest(route);
  const scope = { ...input, routeDigest };
  const { expiresAtMs } = scope;
  if (!routeDigest || !validScope(scope) || (expiresAtMs !== undefined && !isTime(expiresAtMs))) return null;
  return storage.transaction(async tx => {
    const at = now();
    if (!isTime(at)) return null;
    const receipt = readReceipt(await tx.getState(namespace, receiptKey(scope)));
    if (!receipt || at >= receipt.expiresAtMs ||
        !sameReceiptScope(receipt, { ...scope, expiresAtMs: expiresAtMs ?? receipt.expiresAtMs })) return null;
    // If the relay has already settled the response, fetch can no longer
    // recover its accepted expiry. Only the protected exact receipt can.
    return expiresAtMs === undefined ? { digest: receipt.digest, expiresAtMs: receipt.expiresAtMs } : { digest: receipt.digest };
  });
}

module.exports = { commitFirstContactResolutionPacket, createFirstContactResolutionOpener,
  encodeFirstContactResolutionPacket, loadFirstContactResolutionReceipt };
