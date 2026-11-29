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
const acknowledgedNamespace = 'friends-resolution-inbox-ack';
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

class StaleResolutionSettlement extends Error {}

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

async function readFirstContactResolutionPair(tx, pairs, locator, now) {
  const { localProfileId, peerProfileId, peerRoot, requestId, requestDigest } = locator;
  const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
  const at = now();
  if (!snapshot || snapshot.pair.blocked || snapshot.peerRoot !== peerRoot || !isTime(at)) return null;
  const request = snapshot.pair.requests.find(row => row.requestId === requestId && row.requestDigest === requestDigest &&
    row.senderProfileId === localProfileId && row.recipientProfileId === peerProfileId && row.expiresAtMs > at);
  return request ? { snapshot, request } : null;
}

async function readStoredReceipt(tx, key) {
  const raw = await tx.getState(namespace, key);
  try { return readReceipt(raw); }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function readAcknowledged(tx, key, receipt) {
  const marker = await tx.getState(acknowledgedNamespace, key);
  if (marker === null) return false;
  const exact = encodeReceipt(receipt);
  try {
    if (!Buffer.isBuffer(marker) || !marker.equals(exact)) throw new Error('Invalid first-contact resolution acknowledgement');
    return true;
  } finally {
    if (Buffer.isBuffer(marker)) marker.fill(0);
    exact.fill(0);
  }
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
  requireSelectedConsentRoute = false,
}) {
  const routeDigest = exactRouteDigest(route);
  if (typeof requireSelectedConsentRoute !== 'boolean') throw new TypeError('Invalid Friends consent selection policy');
  const selectedConsentRoute = requireSelectedConsentRoute ? null : readDirectConsentRoute(directConsentRoute);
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
      const receipt = await readStoredReceipt(tx, key);
      requireLive();
      if (receipt) return { status: sameReceiptScope(receipt, scope) && receipt.digest === digest ? 'duplicate' : 'packet-conflict' };

      const locator = await readFirstContactReturnFromTransaction(tx, { direction: 'outgoing',
        localProfileId, localDeviceId, peerProfileId, requestId }, observedAt);
      requireLive();
      if (!locator || locator.peerDeviceId !== peerDeviceId || expiresAtMs > locator.expiresAtMs ||
          exactRouteDigest(locator.route) !== routeDigest) {
        return { status: 'resolution-unavailable' };
      }
      const current = await readFirstContactResolutionPair(tx, pairs, locator, requireLive);
      if (!current || current.request.status !== 'pending' || expiresAtMs > current.request.expiresAtMs) {
        return { status: 'resolution-unavailable' };
      }
      const { snapshot, request } = current;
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
      if (status === 'friends' && (requireSelectedConsentRoute || selectedConsentRoute)) {
        await stageAcceptedConsentFromTransaction(tx, { selectedRoute: selectedConsentRoute, requireSelectedConsentRoute, locator, proof,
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

function readScope({ route, ...input }) {
  const scope = { ...input, routeDigest: exactRouteDigest(route) };
  return scope.routeDigest && validScope(scope) && (scope.expiresAtMs === undefined || isTime(scope.expiresAtMs)) ? scope : null;
}

async function readResolutionState(tx, scope, nowMs) {
  if (!scope || !isTime(nowMs)) return null;
  const { expiresAtMs } = scope;
  const key = receiptKey(scope);
  const receipt = await readStoredReceipt(tx, key);
  if (!receipt || nowMs >= receipt.expiresAtMs ||
      !sameReceiptScope(receipt, { ...scope, expiresAtMs: expiresAtMs ?? receipt.expiresAtMs })) return null;
  return { digest: receipt.digest, expiresAtMs: receipt.expiresAtMs, acknowledged: await readAcknowledged(tx, key, receipt) };
}

async function readFirstContactResolutionStateFromTransaction(tx, { nowMs, ...input }) {
  return readResolutionState(tx, readScope(input), nowMs);
}

async function loadFirstContactResolutionState({ storage, now = Date.now, ...input }) {
  const scope = readScope(input);
  return scope ? storage.transaction(tx => readResolutionState(tx, scope, now())) : null;
}

// Keep the receipt available to its existing callers even after settling it.
async function loadFirstContactResolutionReceipt(input) {
  const state = await loadFirstContactResolutionState(input);
  if (!state) return null;
  return input.expiresAtMs === undefined ? { digest: state.digest, expiresAtMs: state.expiresAtMs } : { digest: state.digest };
}

// The caller has received the authenticated Relay ACK for this exact local
// receipt. This is a historical fact and does not require a fresh fetch.
async function markFirstContactResolutionAcknowledged({ storage, route, requireCurrent, ...input }) {
  const scope = { ...input, routeDigest: exactRouteDigest(route) };
  if (!scope.routeDigest || !validScope(scope) || !isTime(scope.expiresAtMs) || !isId(scope.digest) ||
      typeof requireCurrent !== 'function') return false;
  function fence() {
    if (requireCurrent() !== true) throw new StaleResolutionSettlement();
  }
  try {
    fence();
    return await storage.transaction(async tx => {
      fence();
      const key = receiptKey(scope);
      const receipt = await readStoredReceipt(tx, key);
      if (!sameReceiptScope(receipt, scope) || receipt.digest !== scope.digest) return false;
      if (!await readAcknowledged(tx, key, receipt)) {
        const marker = encodeReceipt(receipt);
        try { await tx.insertState(acknowledgedNamespace, key, marker); }
        finally { marker.fill(0); }
      }
      fence();
      return true;
    }, fence);
  } catch (error) {
    if (error instanceof StaleResolutionSettlement) return false;
    throw error;
  }
}

module.exports = { commitFirstContactResolutionPacket, createFirstContactResolutionOpener,
  encodeFirstContactResolutionPacket, loadFirstContactResolutionReceipt, loadFirstContactResolutionState,
  readFirstContactResolutionStateFromTransaction, readFirstContactResolutionPair, markFirstContactResolutionAcknowledged };
