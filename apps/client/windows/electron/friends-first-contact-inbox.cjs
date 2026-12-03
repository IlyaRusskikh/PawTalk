'use strict';

const { createHash } = require('node:crypto');
const { DMSignalPacketRejected } = require('./dm-signal-binding.cjs');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFirstContactReturnFromTransaction, saveFirstContactReturnFromTransaction } =
  require('./friends-first-contact-return.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');
const { readCurrentFriendsRelayAdmissionFromTransaction } = require('./friends-relay-admissions.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-first-contact-inbox';
const maxCiphertextBytes = 256 * 1024;
const maxPlaintextBytes = 2048;
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId',
  'issuedAtMs', 'expiresAtMs', 'signature'];
const cardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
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

function readPacket(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length === 0 || plaintext.length > maxPlaintextBytes) return null;
  try {
    const packet = JSON.parse(utf8.decode(plaintext));
    if (!exactSnapshot(packet, ['version', 'kind', 'proof', 'senderCard']) ||
        packet.version !== 1 || packet.kind !== 'friend-request') return null;
    const proof = exactSnapshot(packet.proof, requestFields);
    const senderCard = exactSnapshot(packet.senderCard, cardFields);
    if (!proof || !senderCard || senderCard.purpose !== 'identity-only' ||
        !Array.isArray(senderCard.routes) || senderCard.routes.length !== 0) return null;
    const canonical = Buffer.from(JSON.stringify({ version: 1, kind: 'friend-request', proof, senderCard }));
    try {
      return plaintext.equals(canonical) ? { proof, senderCard } : null;
    } finally {
      canonical.fill(0);
    }
  } catch {
    return null;
  }
}

function encodeReceipt({ localDeviceId, senderDeviceId, digest }) {
  return Buffer.from(JSON.stringify({ version: 1, localDeviceId, senderDeviceId, digest }));
}

function readReceipt(raw) {
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 256) throw new Error('Invalid first-contact receipt');
  let receipt;
  try {
    receipt = JSON.parse(utf8.decode(raw));
  } catch {
    throw new Error('Invalid first-contact receipt');
  }
  if (receipt?.version !== 1 || ![receipt.localDeviceId, receipt.senderDeviceId, receipt.digest].every(isId) ||
      !raw.equals(encodeReceipt(receipt))) throw new Error('Invalid first-contact receipt');
  return receipt;
}

// The caller holds the verified sender roster and local receive authority
// through storage completion. openPacket and authorizePending receive the
// same transaction. They may read local state, but must not open a nested
// writer or await network I/O. The receipt is a replay guard in protected storage.
async function commitFirstContactPacket({
  storage, localProfileId, localRoot, localDeviceId, senderProfileId, senderDeviceId, senderRoot,
  requestId, expiresAtMs, ciphertext, openPacket, requireCurrent, now = Date.now, policy, maximumRequests, authorizePending,
  returnRoute, peerSignalPublicKey,
}) {
  if (![localProfileId, localDeviceId, senderProfileId, senderDeviceId, requestId].every(isId) ||
      localProfileId === senderProfileId || friendsProfileIdForRoot(localRoot) !== localProfileId ||
      friendsProfileIdForRoot(senderRoot) !== senderProfileId || !isTime(expiresAtMs) ||
      !Buffer.isBuffer(ciphertext) || ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes ||
      ((returnRoute === undefined) !== (peerSignalPublicKey === undefined)) ||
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
      const prior = readReceipt(await tx.getState(namespace, key));
      requireLive();
      if (prior) {
        return { status: prior.localDeviceId === localDeviceId && prior.senderDeviceId === senderDeviceId &&
          prior.digest === digest ? 'duplicate' : 'packet-conflict' };
      }
      const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, senderProfileId);
      requireLive();
      if (snapshot && (snapshot.peerRoot !== senderRoot || snapshot.pair.blocked)) {
        return { status: 'request-rejected', decision: snapshot.pair.blocked ? 'blocked' : 'pin-mismatch' };
      }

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
      async function authorizeCrossing(pending) {
        if (typeof authorizePending === 'function') return authorizePending(pending, tx);
        if (!returnRoute || pending.senderProfileId !== localProfileId || pending.recipientProfileId !== senderProfileId) {
          return false;
        }
        const scope = { localProfileId, localDeviceId, peerProfileId: senderProfileId,
          requestId: pending.requestId, direction: 'outgoing' };
        const locator = await readFirstContactReturnFromTransaction(tx, scope, requireLive());
        if (!locator || locator.requestDigest !== pending.requestDigest || locator.peerRoot !== senderRoot ||
            locator.peerDeviceId !== senderDeviceId || locator.peerSignalPublicKey !== peerSignalPublicKey) return false;
        // The saved request records local consent. Verify the current selection
        // and admission independently of the Relay that carried this packet.
        const route = locator.route;
        const selected = (await readFriendsRelaySelectionFromTransaction(tx, scope)).route;
        if (!selected || selected.relayId !== route.relayId || selected.generationId !== route.generationId ||
            selected.origin !== route.origin || selected.tlsFingerprint !== route.tlsFingerprint ||
            await friendsRelayDeniedFromTransaction(tx, localProfileId, route.relayId)) return false;
        const grant = await readCurrentFriendsRelayAdmissionFromTransaction(tx, {
          profileId: localProfileId, deviceId: localDeviceId, route, nowMs: requireLive(),
        });
        if (!grant) return false;
        commitDeadline = Math.min(commitDeadline, locator.expiresAtMs, grant.expiresAtMs);
        return true;
      }
      const { status, transition } = await planPrivateFriendProof({
        store: { readPair: () => snapshot }, localProfileId, localRoot, peerProfileId: senderProfileId,
        peerCard: packet.senderCard, maxCardLifetimeMs: contactCardLifetimeMs, actorProfileId: senderProfileId,
        nowMs: observedAt, policy, maximumRequests,
        authorizePending: authorizeCrossing,
        type: 'request', proof: packet.proof,
        historicalIdentityCard: true, admission: { proofKind: 'targeted-friend-code', senderProfileId,
          recipientProfileId: localProfileId, issuedNotBeforeMs: 1, expiresAtMs },
      });
      requireLive();
      if (!transition || (status !== 'pending' && status !== 'friends')) {
        throw new RejectedFirstContactPacket({ status: 'request-rejected', decision: status });
      }
      const request = transition.next.pair.requests.find(row => row.requestId === requestId);
      const priorConsent = status === 'friends' ? transition.previous?.pair.requests.find(row => row.status === 'pending') : null;
      if (!request || (status === 'friends' && !priorConsent)) throw new Error('Invalid first-contact transition');
      commitDeadline = Math.min(commitDeadline, request.expiresAtMs, priorConsent?.expiresAtMs ?? expiresAtMs);
      requireLive();
      if (!await pairs.compareAndSetPairFromTransaction(tx, localProfileId, senderProfileId,
        transition.previous, transition.next)) {
        throw new RejectedFirstContactPacket({ status: 'storage-conflict' });
      }
      if (returnRoute !== undefined && !await saveFirstContactReturnFromTransaction(tx, {
        direction: 'incoming', localProfileId, localDeviceId, peerProfileId: senderProfileId, peerDeviceId: senderDeviceId,
        requestId, requestDigest: request.requestDigest, expiresAtMs: commitDeadline, peerRoot: senderRoot,
        peerSignalPublicKey, route: returnRoute,
      })) throw new RejectedFirstContactPacket({ status: 'storage-conflict' });
      await tx.insertState(namespace, key, encodeReceipt({ localDeviceId, senderDeviceId, digest }));
      requireLive();
      return { status: 'committed', decision: status };
    }, requireLive);
  } catch (error) {
    if (error instanceof RejectedFirstContactPacket) return error.result;
    if (error instanceof DMSignalPacketRejected) {
      return { status: error.retryable ? 'signal-session-unavailable' : 'invalid-packet' };
    }
    throw error;
  }
}

function receiptScope({ localProfileId, localDeviceId, senderProfileId, requestId }) {
  if (![localProfileId, localDeviceId, senderProfileId, requestId].every(isId) || localProfileId === senderProfileId) {
    return null;
  }
  return { localDeviceId, key: [localProfileId, senderProfileId, requestId].join('.') };
}

async function readReceiptFromScope(tx, { key, localDeviceId }) {
  const receipt = readReceipt(await tx.getState(namespace, key));
  return receipt?.localDeviceId === localDeviceId ? { digest: receipt.digest } : null;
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

module.exports = { commitFirstContactPacket, loadFirstContactReceipt, readFirstContactReceiptFromTransaction };
