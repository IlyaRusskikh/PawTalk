'use strict';

const { createHash } = require('node:crypto');
const { createDMSignalBinding, DMSignalPacketRejected } = require('./dm-signal-binding.cjs');
const { readDirectConsentRoute, stageAcceptedConsentFromTransaction } = require('./friends-accepted-consent.cjs');
const { stageTemporaryAcceptedConsentFromTransaction } = require('./friends-temporary-consent.cjs');
const { readCrossedConsent } = require('./friends-crossed-consent.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');
const { saveFriendsRelationshipAcceptanceFromTransaction } = require('./friends-relationship-proof.cjs');
const { verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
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

function encodeFirstContactResolutionPacket(proof, episodeId) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) || Object.keys(proof).length !== proofFields.length ||
      !proofFields.every(field => Object.hasOwn(proof, field)) || !['accept', 'decline'].includes(proof.kind) ||
      ![proof.actorProfileId, proof.requestId, proof.requestDigest].every(isId) ||
      friendsProfileIdForRoot(proof.actorRoot) !== proof.actorProfileId || !isTime(proof.issuedAtMs) ||
      typeof proof.signature !== 'string' || proof.signature.length !== 86 ||
      (episodeId !== undefined && (proof.kind !== 'accept' || !isId(episodeId)))) return null;
  const snapshot = Object.fromEntries(proofFields.map(field => [field, proof[field]]));
  return Buffer.from(JSON.stringify({ version: episodeId === undefined ? 1 : 2, kind: 'friend-resolution', proof: snapshot,
    ...(episodeId !== undefined && { episodeId }) }));
}

function readPacket(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length === 0 || plaintext.length > maxPlaintextBytes) return null;
  try {
    const packet = JSON.parse(utf8.decode(plaintext));
    const canonical = encodeFirstContactResolutionPacket(packet?.proof, packet?.episodeId);
    if (!canonical) return null;
    try {
      return plaintext.equals(canonical) ? packet : null;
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

function encodeReceipt({ localDeviceId, peerDeviceId, envelopeId, expiresAtMs, routeDigest, temporaryScope, digest, episodeId, selectionRevision }) {
  const version = temporaryScope !== undefined ? 3 : episodeId === undefined ? 1 : 2;
  return Buffer.from(JSON.stringify({ version, localDeviceId, peerDeviceId, envelopeId, expiresAtMs,
    ...(version === 3 ? { temporaryScope } : { routeDigest }), digest, ...(version === 2 && { episodeId, selectionRevision }) }));
}

function readReceipt(raw) {
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 640) throw new Error('Invalid first-contact resolution receipt');
  let receipt;
  try {
    receipt = JSON.parse(utf8.decode(raw));
  } catch {
    throw new Error('Invalid first-contact resolution receipt');
  }
  if (![1, 2, 3].includes(receipt?.version) ||
      (receipt.version === 2 && (!isId(receipt.episodeId) || !isTime(receipt.selectionRevision))) ||
      ![receipt.localDeviceId, receipt.peerDeviceId, receipt.envelopeId, receipt.digest,
        receipt.version === 3 ? receipt.temporaryScope : receipt.routeDigest].every(isId) ||
      !isTime(receipt.expiresAtMs) || !raw.equals(encodeReceipt(receipt))) throw new Error('Invalid first-contact resolution receipt');
  return receipt;
}

function sameReceiptScope(receipt, input) {
  return receipt?.localDeviceId === input.localDeviceId && receipt.peerDeviceId === input.peerDeviceId &&
    receipt.envelopeId === input.envelopeId && receipt.expiresAtMs === input.expiresAtMs && receipt.routeDigest === input.routeDigest &&
    receipt.temporaryScope === input.temporaryScope;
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

async function readCrossedResolution(tx, { pair, locator, nowMs, episodeId, selectionRevision }) {
  const crossing = await readCrossedConsent(tx, { pair, locator, nowMs });
  return crossing?.request?.requestId === locator.requestId && crossing.request.requestDigest === locator.requestDigest &&
    isId(crossing.episodeId) && isTime(crossing.selectionRevision) && isTime(crossing.expiresAtMs) && nowMs < crossing.expiresAtMs &&
    (episodeId === undefined || crossing.episodeId === episodeId) &&
    (selectionRevision === undefined || crossing.selectionRevision === selectionRevision) ? crossing : null;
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
  return ({ tx, address, ciphertext, peerSignalPublicKey, crossed = false }) => {
    const continuation = crossed && ciphertext[0] === api.CiphertextMessageType.PreKey;
    if ((!continuation && ciphertext[0] !== api.CiphertextMessageType.Whisper) || address.recipientProfileId !== identity.profileId ||
        address.recipientDeviceId !== identity.deviceId) return null;
    const encoded = Buffer.from(peerSignalPublicKey, 'base64url');
    const key = api.PublicKey.deserialize(encoded);
    if (!Buffer.from(key.serialize()).equals(encoded)) return null;
    return createDMSignalBinding({ api, local: identity, peer: {
      profileId: address.senderProfileId, deviceId: address.senderDeviceId, publicKey: key,
    } })(tx).decryptMessage(address, ciphertext, { requireExistingSession: continuation });
  };
}

async function commitFirstContactResolutionPacket({
  storage, localProfileId, localRoot, localDeviceId, peerProfileId, peerDeviceId, requestId, envelopeId,
  expiresAtMs, route, temporaryRoom: requestedRoom, ciphertext, openPacket, requireCurrent, now = Date.now,
  policy, maximumRequests, authorizePending, directConsentRoute,
  requireSelectedConsentRoute = false,
  recordLifecycleOrigin,
}) {
  const temporaryRoom = readTemporaryIncomingRoom(requestedRoom);
  const scope = readScope({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId, envelopeId,
    expiresAtMs, route, temporaryRoom: requestedRoom });
  if (typeof requireSelectedConsentRoute !== 'boolean') throw new TypeError('Invalid Friends consent selection policy');
  const selectedConsentRoute = temporaryRoom || requireSelectedConsentRoute ? null : readDirectConsentRoute(directConsentRoute);
  if (!scope || !isTime(expiresAtMs) || friendsProfileIdForRoot(localRoot) !== localProfileId || !Buffer.isBuffer(ciphertext) ||
      ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes || typeof openPacket !== 'function' ||
      typeof requireCurrent !== 'function' || typeof now !== 'function') return { status: 'invalid-packet' };

  let observedAt = 0;
  let commitDeadline = expiresAtMs;
  let crossedCommit = false;
  let retainedAcceptance = false;
  function requireLive() {
    const time = now();
    if (requireCurrent() !== true || !isTime(time) || time < observedAt || time >= commitDeadline) {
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
        localProfileId, localDeviceId, peerProfileId, requestId, ...(temporaryRoom && { temporaryRoom }) }, observedAt);
      requireLive();
      if (!locator || locator.peerDeviceId !== peerDeviceId || expiresAtMs > locator.expiresAtMs ||
          (!temporaryRoom && exactRouteDigest(locator.route) !== scope.routeDigest)) {
        return { status: 'resolution-unavailable' };
      }
      const current = await readFirstContactResolutionPair(tx, pairs, locator, requireLive);
      if (!current || !['pending', 'accepted'].includes(current.request.status) || expiresAtMs > current.request.expiresAtMs) {
        return { status: 'resolution-unavailable' };
      }
      const { snapshot, request } = current;
      if (request.status === 'accepted' &&
          (temporaryRoom || !await readCrossedResolution(tx, { pair: snapshot.pair, locator, nowMs: requireLive() }))) {
        return { status: 'resolution-unavailable' };
      }
      const address = Object.freeze({ senderProfileId: peerProfileId, senderDeviceId: peerDeviceId,
        recipientProfileId: localProfileId, recipientDeviceId: localDeviceId, envelopeId });
      let packet;
      const plaintext = await openPacket({ tx, address, ciphertext: bytes, peerSignalPublicKey: locator.peerSignalPublicKey,
        ...(request.status === 'accepted' && { crossed: true }) });
      try {
        requireLive();
        packet = readPacket(plaintext);
      } finally {
        if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
      }
      const { proof, episodeId } = packet ?? {};
      if (!proof || proof.requestId !== requestId || proof.requestDigest !== request.requestDigest ||
          proof.actorProfileId !== peerProfileId || proof.actorRoot !== locator.peerRoot) {
        throw new RejectedResolutionPacket({ status: 'invalid-packet' });
      }
      if (episodeId !== undefined) {
        if (temporaryRoom) throw new RejectedResolutionPacket({ status: 'invalid-packet' });
        const verified = await verifyPrivateFriendResolution({ request, proof, pinnedActorRoot: locator.peerRoot, nowMs: requireLive() });
        if (verified.status !== 'verified') throw new RejectedResolutionPacket({ status: 'invalid-packet' });
        if (request.status === 'pending') throw new RejectedResolutionPacket({ status: 'crossed-consent-deferred' });
        const crossing = await readCrossedResolution(tx, { pair: snapshot.pair, locator, nowMs: requireLive(), episodeId });
        if (!crossing) throw new RejectedResolutionPacket({ status: 'resolution-unavailable' });
        crossedCommit = true;
        commitDeadline = Math.min(commitDeadline, crossing.expiresAtMs);
        const staged = await stageAcceptedConsentFromTransaction(tx, { requireSelectedConsentRoute: true, locator, proof,
          pair: snapshot.pair, nowMs: requireLive(), expiresAtMs: commitDeadline, episodeId });
        if (staged !== true) throw new RejectedResolutionPacket({ status: 'resolution-unavailable' });
        if (await saveFriendsRelationshipAcceptanceFromTransaction(tx, { localProfileId, peerProfileId, pair: snapshot.pair,
          proof, nowMs: requireLive() }) === false) throw new RejectedResolutionPacket({ status: 'resolution-unavailable' });
        if (typeof recordLifecycleOrigin === 'function') {
          try { await recordLifecycleOrigin(tx, { localProfileId, peerProfileId, pair: snapshot.pair,
            nowMs: requireLive(), requireCurrent: () => Boolean(requireLive()) }); }
          catch { /* Missing optional origin leaves freshness pending. */ }
        }
        await tx.insertState(namespace, key, encodeReceipt({ ...scope, digest, episodeId, selectionRevision: crossing.selectionRevision }));
        requireLive();
        return { status: 'committed', decision: 'crossed-consent' };
      }
      if (request.status !== 'pending') throw new RejectedResolutionPacket({ status: 'resolution-unavailable' });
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
      if (status === 'friends') {
        const saved = await saveFriendsRelationshipAcceptanceFromTransaction(tx, { localProfileId, peerProfileId,
          pair: transition.next.pair, proof, nowMs: requireLive() });
        if (saved === false) throw new RejectedResolutionPacket({ status: 'resolution-unavailable' });
        retainedAcceptance = saved === true;
        if (typeof recordLifecycleOrigin === 'function') {
          try { await recordLifecycleOrigin(tx, { localProfileId, peerProfileId, pair: transition.next.pair,
            nowMs: requireLive(), requireCurrent: () => Boolean(requireLive()) }); }
          catch { /* Missing optional origin leaves freshness pending. */ }
        }
      }
      if (status === 'friends' && (temporaryRoom || requireSelectedConsentRoute || selectedConsentRoute)) {
        const consent = { locator, proof, pair: transition.next.pair, nowMs: requireLive(), expiresAtMs };
        if (temporaryRoom) {
          if (!await stageTemporaryAcceptedConsentFromTransaction(tx, consent)) {
            throw new RejectedResolutionPacket({ status: 'resolution-unavailable' });
          }
        } else await stageAcceptedConsentFromTransaction(tx, { ...consent, selectedRoute: selectedConsentRoute, requireSelectedConsentRoute });
      }
      requireLive();
      return { status: 'committed', decision: status };
    }, () => { if (temporaryRoom || crossedCommit || retainedAcceptance) requireLive(); });
  } catch (error) {
    if (error instanceof RejectedResolutionPacket) return error.result;
    if (error instanceof DMSignalPacketRejected) {
      return { status: error.retryable ? 'signal-session-unavailable' : 'invalid-packet' };
    }
    throw error;
  }
}

function readScope({ route, temporaryRoom, ...input }) {
  if (!validScope(input) || (input.expiresAtMs !== undefined && !isTime(input.expiresAtMs))) return null;
  if (temporaryRoom !== undefined) {
    const room = readTemporaryIncomingRoom(temporaryRoom);
    return room && route === undefined ? { ...input, temporaryScope: firstContactReturnBinding(room) } : null;
  }
  const routeDigest = exactRouteDigest(route);
  return routeDigest ? { ...input, routeDigest } : null;
}

async function readResolutionState(tx, scope, nowMs) {
  if (!scope || !isTime(nowMs)) return null;
  const { expiresAtMs } = scope;
  const key = receiptKey(scope);
  const receipt = await readStoredReceipt(tx, key);
  if (!receipt || nowMs >= receipt.expiresAtMs ||
      !sameReceiptScope(receipt, { ...scope, expiresAtMs: expiresAtMs ?? receipt.expiresAtMs })) return null;
  return { digest: receipt.digest, expiresAtMs: receipt.expiresAtMs, acknowledged: await readAcknowledged(tx, key, receipt),
    ...(receipt.episodeId !== undefined && { episodeId: receipt.episodeId, selectionRevision: receipt.selectionRevision }) };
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
async function markFirstContactResolutionAcknowledged({ storage, requireCurrent, ...input }) {
  const scope = readScope(input);
  if (!scope || !isTime(scope.expiresAtMs) || !isId(scope.digest) ||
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
  readFirstContactResolutionStateFromTransaction, readFirstContactResolutionPair, readCrossedResolution,
  markFirstContactResolutionAcknowledged };
