'use strict';

const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readCrossedConsent } = require('./friends-crossed-consent.cjs');
const { firstContactReturnBinding, loadFirstContactReturn, readFirstContactReturnFromTransaction } =
  require('./friends-first-contact-return.cjs');
const { encodeFirstContactResolutionPacket } = require('./friends-first-contact-resolution-inbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { markFriendResolutionRelayAccepted, readOutgoingFriendPacketFromTransaction, stageCrossedFriendResolution, stageOutgoingFriendProof } =
  require('./friends-proof-outbox.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { readPreacceptDeadlineFromTransaction } = require('./friends-preaccept-receive.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function locatorScope(local, peerProfileId, requestId, temporaryRoom) {
  return { direction: 'incoming', localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId, requestId,
    ...(temporaryRoom !== undefined && { temporaryRoom }) };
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
  maximumRequests, directConsentRoute, requireSelectedConsentRoute, allowInitialReturnSelection, crossed = false,
  temporaryRoom, recordLifecycleOrigin, now = Date.now, bindSignal = createDMSignalBinding }) {
  if (![local?.profileId, local?.deviceId, peerProfileId, requestId].every(isId) || local.profileId === peerProfileId ||
      friendsProfileIdForRoot(localRoot) !== local.profileId ||
      !['accept', 'decline'].includes(kind) ||
      (crossed ? kind !== 'accept' || requireSelectedConsentRoute !== true
        : !Number.isSafeInteger(expectedPairRevision) || expectedPairRevision < 1) ||
      (temporaryRoom !== undefined && (crossed || directConsentRoute !== undefined || requireSelectedConsentRoute || allowInitialReturnSelection)) ||
      !isTime(authorityExpiresAtMs) || typeof issueResolution !== 'function' || typeof requireCurrent !== 'function') {
    return { status: 'invalid-resolution' };
  }
  const receiver = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId });
  const slot = locatorScope(receiver, peerProfileId, requestId, temporaryRoom);
  const started = now();
  if (!isTime(started) || started >= authorityExpiresAtMs) return { status: 'authority-expired' };
  const locator = await loadFirstContactReturn({ storage, ...slot, nowMs: started });
  if (!locator) return { status: 'route-unavailable' };
  const currentSlot = locatorScope(receiver, peerProfileId, requestId, locator.temporaryRoom);
  let deadline = Math.min(locator.expiresAtMs, authorityExpiresAtMs);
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
  const { snapshot, automatic, shortenedDeadline } = await storage.transaction(async tx => {
    const snapshot = await pairs.readPairFromTransaction(tx, receiver.profileId, peerProfileId);
    const automatic = crossed && await readCrossedConsent(tx, { pair: snapshot?.pair, locator, nowMs: readTime() });
    const row = !crossed && snapshot?.pair.requests.find(item => item.requestId === requestId &&
      item.requestDigest === locator.requestDigest && item.senderProfileId === peerProfileId &&
      item.recipientProfileId === receiver.profileId);
    const route = locator.temporaryRoom ?? locator.route;
    const shortenedDeadline = row && await readPreacceptDeadlineFromTransaction(tx, {
      localProfileId: receiver.profileId, localDeviceId: receiver.deviceId, peerProfileId,
      peerDeviceId: locator.peerDeviceId, relayId: route.relayId,
      generationId: route.generationId, requestId,
    }, row);
    return { snapshot, automatic, shortenedDeadline };
  });
  if (shortenedDeadline) deadline = Math.min(deadline, shortenedDeadline.expiresAtMs);
  if (crossed ? !automatic : snapshot?.pair.revision !== expectedPairRevision) return { status: 'storage-conflict' };
  const request = snapshot.pair.requests.find(row => row.requestId === requestId && row.requestDigest === locator.requestDigest &&
    row.senderProfileId === peerProfileId && row.recipientProfileId === receiver.profileId &&
    row.status === (crossed ? 'accepted' : 'pending') &&
    row.expiresAtMs > observedAt);
  if (snapshot.peerRoot !== locator.peerRoot || snapshot.pair.blocked || !request) return { status: 'request-unavailable' };

  async function readPendingDeadline(tx, pending) {
    if (pending?.requestId !== requestId || pending.requestDigest !== locator.requestDigest ||
        pending.senderProfileId !== peerProfileId || pending.recipientProfileId !== receiver.profileId ||
        !await authorizePending(pending, tx)) return null;
    const route = locator.temporaryRoom ?? locator.route;
    const observed = await readPreacceptDeadlineFromTransaction(tx, {
      localProfileId: receiver.profileId, localDeviceId: receiver.deviceId, peerProfileId,
      peerDeviceId: locator.peerDeviceId, relayId: route.relayId,
      generationId: route.generationId, requestId,
    }, pending);
    const until = Math.min(pending.expiresAtMs, observed?.expiresAtMs ?? pending.expiresAtMs);
    return readTime() < until ? until : null;
  }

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
  async function sealPacket({ tx, envelopeId, proof, episodeId }) {
    if (!live()) throw new Error('First-contact response route expired');
    const current = await readFirstContactReturnFromTransaction(tx, currentSlot, observedAt);
    if (!current || outboxScope(current).routeBinding !== packet.routeBinding || !live()) {
      throw new Error('First-contact response route changed');
    }
    const plaintext = encodeFirstContactResolutionPacket(proof, episodeId);
    if (!Buffer.isBuffer(plaintext)) throw new Error('Invalid first-contact response');
    try {
      const ciphertext = await bind(tx).encryptMessage({ senderProfileId: receiver.profileId, senderDeviceId: receiver.deviceId,
        recipientProfileId: peerProfileId, recipientDeviceId: locator.peerDeviceId, envelopeId }, plaintext);
      const continuation = episodeId !== undefined && ciphertext[0] === api.CiphertextMessageType.PreKey;
      if (!continuation && ciphertext[0] !== api.CiphertextMessageType.Whisper) {
        throw new Error('First-contact response requires an established Signal session');
      }
      return ciphertext;
    } finally {
      plaintext.fill(0);
    }
  }
  if (automatic) return stageCrossedFriendResolution({ storage, locator, localRoot, proof, requireCurrent: live,
    expectedPairRevision: snapshot.pair.revision, episodeId: automatic.episodeId, authorityExpiresAtMs: deadline,
    sealPacket, now: readTime, recordLifecycleOrigin });
  return stageOutgoingFriendProof({ storage, ...packet, expectedPairRevision, authorityExpiresAtMs: deadline, now: readTime,
    directConsentRoute, requireSelectedConsentRoute, allowInitialReturnSelection, localDeviceId: receiver.deviceId, temporaryRoom: locator.temporaryRoom,
    input: { ...packet.scope, localRoot, proof, policy, maximumRequests, authorizePending }, requireCurrent: live,
    ...(kind === 'accept' && { readPendingDeadline }),
    sealPacket, recordLifecycleOrigin });
}

// A restarted sender can recover exactly the sealed reply without signing or
// touching the ratchet. A transport must reauthorize this locator at handoff.
async function readStagedFirstContactResolution({ storage, local, peerProfileId, requestId, temporaryRoom, now = Date.now }) {
  return storage.transaction(tx => readStagedFirstContactResolutionFromTransaction(tx, {
    storage, local, peerProfileId, requestId, temporaryRoom, now,
  }));
}

async function readStagedFirstContactResolutionFromTransaction(tx, { storage, local, peerProfileId, requestId, temporaryRoom, now }) {
  const at = now();
  if (!isTime(at)) return null;
  const locator = await readFirstContactReturnFromTransaction(tx, locatorScope(local, peerProfileId, requestId, temporaryRoom), at);
  if (!locator) return null;
  const packet = await readOutgoingFriendPacketFromTransaction(tx, { storage, ...outboxScope(locator), now: () => at });
  if (packet?.episodeId !== undefined) {
    if (temporaryRoom !== undefined) return null;
    const pairs = new FriendsPairStore({ storage, localProfileId: local.profileId });
    const snapshot = await pairs.readPairFromTransaction(tx, local.profileId, peerProfileId);
    const crossed = await readCrossedConsent(tx, { pair: snapshot?.pair, locator, nowMs: now() });
    if (!crossed || crossed.episodeId !== packet.episodeId || crossed.selectionRevision !== packet.selectionRevision ||
        now() >= Math.min(crossed.expiresAtMs, packet.expiresAtMs)) return null;
  }
  return packet ? Object.freeze({ ...packet, locator }) : null;
}

function markStagedFirstContactResolutionRelayAccepted({ storage, locator }) {
  const { scope, routeBinding } = outboxScope(locator);
  return markFriendResolutionRelayAccepted({ storage, ...scope, routeBinding });
}

module.exports = { stageFirstContactResolution, readStagedFirstContactResolution,
  readStagedFirstContactResolutionFromTransaction, markStagedFirstContactResolutionRelayAccepted };
