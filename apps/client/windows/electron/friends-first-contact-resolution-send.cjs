'use strict';

const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { firstContactReturnBinding, loadFirstContactReturn, readFirstContactReturnFromTransaction } =
  require('./friends-first-contact-return.cjs');
const { encodeFirstContactResolutionPacket } = require('./friends-first-contact-resolution-inbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { markFriendResolutionRelayAccepted, readOutgoingFriendPacketFromTransaction, stageOutgoingFriendProof } =
  require('./friends-proof-outbox.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function locatorScope(local, peerProfileId, requestId) {
  return { direction: 'incoming', localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId, requestId };
}

function outboxScope(locator) {
  const { localProfileId, peerProfileId, requestId } = locator;
  return { scope: { localProfileId, peerProfileId, type: 'resolution', requestId }, envelopeId: requestId,
    routeBinding: firstContactReturnBinding(locator) };
}

// Main calls with a fresh route and peer-device authorization held for the
// entire write. Signing and other preflight work runs before the writer opens.
async function stageFirstContactResolution({ storage, api, local, localRoot, peerProfileId, requestId, kind,
  expectedPairRevision, issueResolution, authorizePending, authorityExpiresAtMs, requireCurrent, policy,
  maximumRequests, directConsentRoute, requireSelectedConsentRoute, allowInitialReturnSelection,
  now = Date.now, bindSignal = createDMSignalBinding }) {
  if (![local?.profileId, local?.deviceId, peerProfileId, requestId].every(isId) || local.profileId === peerProfileId ||
      friendsProfileIdForRoot(localRoot) !== local.profileId ||
      !['accept', 'decline'].includes(kind) || !Number.isSafeInteger(expectedPairRevision) || expectedPairRevision < 1 ||
      !isTime(authorityExpiresAtMs) || typeof issueResolution !== 'function' || typeof requireCurrent !== 'function') {
    return { status: 'invalid-resolution' };
  }
  const receiver = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId });
  const slot = locatorScope(receiver, peerProfileId, requestId);
  const started = now();
  if (!isTime(started) || started >= authorityExpiresAtMs) return { status: 'authority-expired' };
  const locator = await loadFirstContactReturn({ storage, ...slot, nowMs: started });
  if (!locator) return { status: 'route-unavailable' };
  const deadline = Math.min(locator.expiresAtMs, authorityExpiresAtMs);
  let observedAt = started;
  function readTime() {
    const at = now();
    if (!isTime(at) || at < observedAt) return 0;
    observedAt = at;
    return at;
  }
  const live = () => {
    const at = readTime();
    return at > 0 && at < deadline && requireCurrent(locator) === true;
  };
  if (!live()) return { status: 'authority-expired' };

  const pairs = new FriendsPairStore({ storage, localProfileId: receiver.profileId });
  const snapshot = await pairs.readPair(receiver.profileId, peerProfileId);
  if (snapshot?.pair.revision !== expectedPairRevision) return { status: 'storage-conflict' };
  const request = snapshot.pair.requests.find(row => row.requestId === requestId && row.requestDigest === locator.requestDigest &&
    row.senderProfileId === peerProfileId && row.recipientProfileId === receiver.profileId && row.status === 'pending' &&
    row.expiresAtMs > observedAt);
  if (snapshot.peerRoot !== locator.peerRoot || snapshot.pair.blocked || !request) return { status: 'request-unavailable' };

  if (!live()) return { status: 'authority-expired' };
  const signed = await issueResolution({ expectedProfileId: receiver.profileId, request, kind, issuedAtMs: observedAt });
  if (signed?.status !== 'issued-resolution') return { status: signed?.status ?? 'invalid-resolution' };
  const { proof } = signed;
  if (!live()) return { status: 'authority-expired' };
  if (proof?.kind !== kind || proof.requestId !== requestId || proof.requestDigest !== locator.requestDigest) {
    return { status: 'invalid-resolution' };
  }
  const rawPeer = Buffer.from(locator.peerSignalPublicKey, 'base64url');
  const publicKey = api.PublicKey.deserialize(rawPeer);
  if (!Buffer.from(publicKey.serialize()).equals(rawPeer)) return { status: 'invalid-resolution' };
  const bind = bindSignal({ api, local: receiver, peer: { profileId: peerProfileId, deviceId: locator.peerDeviceId, publicKey } });
  const packet = outboxScope(locator);
  return stageOutgoingFriendProof({ storage, ...packet, expectedPairRevision, authorityExpiresAtMs: deadline, now: readTime,
    directConsentRoute, requireSelectedConsentRoute, allowInitialReturnSelection, localDeviceId: receiver.deviceId,
    input: { ...packet.scope, localRoot, proof, policy, maximumRequests, authorizePending }, requireCurrent: live,
    async sealPacket({ tx, envelopeId, proof }) {
      if (!live()) throw new Error('First-contact response route expired');
      const current = await readFirstContactReturnFromTransaction(tx, slot, observedAt);
      if (!current || outboxScope(current).routeBinding !== packet.routeBinding || !live()) {
        throw new Error('First-contact response route changed');
      }
      const plaintext = encodeFirstContactResolutionPacket(proof);
      if (!Buffer.isBuffer(plaintext)) throw new Error('Invalid first-contact response');
      try {
        const ciphertext = await bind(tx).encryptMessage({ senderProfileId: receiver.profileId, senderDeviceId: receiver.deviceId,
          recipientProfileId: peerProfileId, recipientDeviceId: locator.peerDeviceId, envelopeId }, plaintext);
        if (ciphertext[0] !== api.CiphertextMessageType.Whisper) throw new Error('First-contact response requires an established Signal session');
        return ciphertext;
      } finally {
        plaintext.fill(0);
      }
    },
  });
}

// A restarted sender can recover exactly the sealed reply without signing or
// touching the ratchet. A transport must reauthorize this locator at handoff.
async function readStagedFirstContactResolution({ storage, local, peerProfileId, requestId, now = Date.now }) {
  return storage.transaction(tx => readStagedFirstContactResolutionFromTransaction(tx, {
    storage, local, peerProfileId, requestId, now,
  }));
}

async function readStagedFirstContactResolutionFromTransaction(tx, { storage, local, peerProfileId, requestId, now }) {
  const at = now();
  if (!isTime(at)) return null;
  const locator = await readFirstContactReturnFromTransaction(tx, locatorScope(local, peerProfileId, requestId), at);
  if (!locator) return null;
  const packet = await readOutgoingFriendPacketFromTransaction(tx, { storage, ...outboxScope(locator), now: () => at });
  return packet ? Object.freeze({ ...packet, locator }) : null;
}

function markStagedFirstContactResolutionRelayAccepted({ storage, locator }) {
  const { scope, routeBinding } = outboxScope(locator);
  return markFriendResolutionRelayAccepted({ storage, ...scope, routeBinding });
}

module.exports = { stageFirstContactResolution, readStagedFirstContactResolution,
  readStagedFirstContactResolutionFromTransaction, markStagedFirstContactResolutionRelayAccepted };
