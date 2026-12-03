'use strict';

const { createHash } = require('node:crypto');
const path = require('node:path');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { verifyFriendsFileGalleryCapability } = require('./friends-read-receipt-capability.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function supportsFiles(mailbox) {
  return mailbox?.supportsAttachmentReferences === true && mailbox.supportsAttachmentResume === true;
}

function fileOriginAuthorization(originProfileId, originDeviceId, recipientProfileId) {
  return createHash('sha256').update(signatureFrame('pawtalk-friends-file-origin-v1',
    originProfileId, originDeviceId, recipientProfileId)).digest('hex');
}

function authorizationFor({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, consentDigest }, revision, sending) {
  const address = sending ? [localProfileId, localDeviceId, peerProfileId, peerDeviceId]
    : [peerProfileId, peerDeviceId, localProfileId, localDeviceId];
  const [originProfileId, originDeviceId, recipientProfileId] = address;
  return {
    // The encrypted file is reusable on another verified route for the same
    // sender device and peer. Only its addressed transport authorization changes.
    originAuthorization: fileOriginAuthorization(originProfileId, originDeviceId, recipientProfileId),
    recipientAuthorization: createHash('sha256').update(signatureFrame('pawtalk-friends-file-recipient-v1',
      consentDigest, ...address, String(revision))).digest('hex'),
  };
}

function peerSignalKey(api, encoded) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{44}$/.test(encoded)) return null;
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 5 || bytes.toString('base64url') !== encoded) return null;
  try {
    const key = api.PublicKey.deserialize(bytes);
    return Buffer.from(key.serialize()).equals(bytes) ? key : null;
  } catch {
    return null;
  }
}

// The file policy is supplied only by trusted main. A Relay capability
// attests its own transport, so it cannot substitute for exact peer support.
function createNativeFriendsDirectFiles({ api, devices, acquireRoute, attachments, clock = Date.now }) {
  const { fileTTL, directory, supportsPeer, readGalleryCapability, shouldDownload,
    deferOriginals = false, acceptRecoveryRequests = false } = attachments ?? {};
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || !isTime(fileTTL) || typeof directory !== 'function' ||
      typeof supportsPeer !== 'function' || typeof deferOriginals !== 'boolean' || typeof acceptRecoveryRequests !== 'boolean' ||
      (readGalleryCapability !== undefined && typeof readGalleryCapability !== 'function') ||
      (shouldDownload !== undefined && (typeof shouldDownload !== 'function' || deferOriginals)) ||
      typeof clock !== 'function') {
    throw new TypeError('Trusted Friends file support is required');
  }

  function scopeFor(lease, { profileId, peerId, deviceId, peerDeviceId: expectedPeerDevice, pairRevision, friendSinceMs,
    signal, requireCurrent }, sending) {
    const { context, routeBinding, expiresAtMs } = lease;
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = context ?? {};
    const revision = sending ? routeBinding?.sendRevision : routeBinding?.receiveRevision;
    if (![localProfileId, localDeviceId, peerProfileId, peerDeviceId, routeBinding?.digest].every(isId) ||
        localProfileId !== profileId || peerProfileId !== peerId || profileId === peerId || !route ||
        (deviceId !== undefined && localDeviceId !== deviceId) ||
        (expectedPeerDevice !== undefined && peerDeviceId !== expectedPeerDevice) ||
        (pairRevision !== undefined && context.pairRevision !== pairRevision) ||
        (friendSinceMs !== undefined && context.friendSinceMs !== friendSinceMs) ||
        !isTime(revision) || !isTime(expiresAtMs) || typeof requireCurrent !== 'function' ||
        typeof lease.requireCurrent !== 'function' || typeof lease.withCurrent !== 'function') return null;
    const capability = Object.freeze({ localProfileId, localDeviceId, peerProfileId, peerDeviceId,
      route, consentDigest: routeBinding.digest });
    let observedAt = 0;
    let released = false;
    function current() {
      if (released || signal?.aborted || requireCurrent() !== true || lease.requireCurrent() !== true || supportsPeer(capability) !== true) {
        return false;
      }
      const now = clock();
      if (!isTime(now) || now < observedAt || now >= expiresAtMs) return false;
      observedAt = now;
      return true;
    }
    if (!current()) return null;
    return { localDeviceId, peerDeviceId, routeRevision: revision, ...authorizationFor(capability, revision, sending),
      requireCurrent: current, withCurrent: work => lease.withCurrent(() => current() ? work() : null),
      release() {
        if (released) return;
        released = true;
        return lease.release?.();
      } };
  }

  async function authorizeLocal({ profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent }) {
    if (![profileId, peerId].every(isId) || profileId === peerId || !isTime(expectedPairRevision) || !isTime(friendSinceMs) ||
        typeof requireCurrent !== 'function' || !signal || signal.aborted || requireCurrent() !== true) return null;
    const lease = await acquireRoute({ profileId, peerId, signal, requireCurrent, localOnly: true });
    if (!lease) return null;
    let handedOff = false;
    try {
      const scope = scopeFor(lease, { profileId, peerId, pairRevision: expectedPairRevision, friendSinceMs, signal, requireCurrent }, true);
      if (!scope) return null;
      handedOff = true;
      return Object.freeze({ deviceId: scope.localDeviceId, originAuthorization: scope.originAuthorization,
        requireCurrent: scope.requireCurrent, withCurrent: scope.withCurrent, release: scope.release });
    } finally {
      if (!handedOff) await lease.release?.();
    }
  }

  async function resolveTargets({ storage, profileId, peerId, deviceId, peerDeviceId, originAuthorization, pairRevision,
    gallery = false, signal, requireCurrent }) {
    if (![profileId, peerId, deviceId, originAuthorization].every(isId) || profileId === peerId || !isTime(pairRevision) ||
        (peerDeviceId !== undefined && !isId(peerDeviceId)) ||
        typeof gallery !== 'boolean' || (gallery && !readGalleryCapability) ||
        typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' || !signal || signal.aborted ||
        requireCurrent() !== true) return null;
    const lease = await acquireRoute({ profileId, peerId, peerDeviceId, signal, requireCurrent });
    if (!lease) return null;
    let handedOff = false;
    try {
      const scope = scopeFor(lease, { profileId, peerId, deviceId, peerDeviceId, pairRevision, signal, requireCurrent }, true);
      const { transferOptions: relay, mailbox, context, peerDevice, pin } = lease;
      if (!scope || scope.originAuthorization !== originAuthorization || !supportsFiles(mailbox) ||
          relay?.origin !== context.route.origin || relay.expected?.profileId !== profileId || relay.expected.deviceId !== deviceId ||
          relay.expected.relayId !== context.route.relayId || relay.expected.generationId !== context.route.generationId ||
          relay.expected.fingerprint !== context.route.tlsFingerprint || typeof relay.signChallenge !== 'function' ||
          typeof relay.withHandshakeSend !== 'function') return null;
      const publicKey = peerSignalKey(api, pin);
      if (!publicKey) return null;
      let supportsGallery;
      if (gallery) {
        // This resolver obtains one route. Only a verified singleton roster
        // makes that selection the complete recipient set for grouped files.
        if (lease.peerDeviceCount !== 1 || peerDevice?.peerProfileId !== peerId ||
            peerDevice.deviceId !== scope.peerDeviceId || !isId(peerDevice.rosterHead) ||
            !scope.requireCurrent()) return null;
        const selected = Object.freeze({ localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId,
          peerDeviceId: scope.peerDeviceId, peerRosterHead: peerDevice.rosterHead, signalPublicKey: pin,
          route: context.route, consentDigest: lease.routeBinding.digest, routeRevision: scope.routeRevision,
          expiresAtMs: lease.expiresAtMs, signal, requireCurrent: scope.requireCurrent });
        const read = await readGalleryCapability(selected);
        if (!scope.requireCurrent() || !read || typeof read !== 'object' || Array.isArray(read)) return null;
        const proof = Object.freeze({ ...read });
        const verify = () => {
          if (!scope.requireCurrent()) return null;
          const verified = verifyFriendsFileGalleryCapability({ proof, device: peerDevice, peerProfileId: peerId,
            signalPublicKey: pin, relayId: selected.route.relayId, generationId: selected.route.generationId, nowMs: clock() });
          return verified && scope.requireCurrent() && clock() < verified.expiresAtMs ? verified : null;
        };
        if (!verify()) return null;
        supportsGallery = () => !!verify();
      }
      const registrationId = await scope.withCurrent(() => storage.transaction(tx => readDMLocalSignalRegistration(tx, { profileId, deviceId })));
      if (!Number.isSafeInteger(registrationId) || registrationId < 0 || registrationId > 0x3fff || !scope.requireCurrent() ||
          (supportsGallery && !supportsGallery())) return null;
      // The proof gates each handoff. Renewing it on the same route must
      // still allow the worker to resume the original addressed packet.
      const expiresAtMs = Math.min(lease.expiresAtMs, clock() + fileTTL);
      if (!isTime(expiresAtMs) || expiresAtMs <= clock()) return null;
      const bindCrypto = createDMSignalBinding({ api, local: { profileId, deviceId, registrationId },
        peer: { profileId: peerId, deviceId: scope.peerDeviceId, publicKey } });
      handedOff = true;
      return [Object.freeze({ deviceId: scope.peerDeviceId, recipientAuthorization: scope.recipientAuthorization,
        routeRevision: scope.routeRevision, expiresAtMs, relay, bindCrypto, withCurrent: scope.withCurrent,
        requireCurrent: scope.requireCurrent, supportsRecipient: scope.requireCurrent, release: scope.release,
        ...(supportsGallery && { supportsGallery }) })];
    } finally {
      if (!handedOff) await lease.release?.();
    }
  }

  function incoming({ lease, ...input }) {
    const scope = scopeFor(lease, input, false);
    if (!scope || !supportsFiles(lease.mailbox)) return null;
    const media = directory(input.profileId);
    if (typeof media !== 'string' || !path.isAbsolute(media) || !scope.requireCurrent()) return null;
    return Object.freeze({ directory: media, originAuthorization: scope.originAuthorization,
      recipientAuthorization: scope.recipientAuthorization, routeRevision: scope.routeRevision, mayReceive: scope.requireCurrent,
      ...(acceptRecoveryRequests && isTime(lease.routeBinding?.sendRevision) && {
        recoveryOriginAuthorization: fileOriginAuthorization(input.profileId, scope.localDeviceId, input.peerId),
      }),
      ...(shouldDownload && { shouldDownload }), ...(deferOriginals && { deferOriginals }) });
  }

  const fileOutbox = Object.freeze({ authorizeLocal, resolveTargets, async getDeviceId({ profileId, signal }) {
    if (!isId(profileId) || signal?.aborted) return null;
    const device = await devices.get(profileId);
    return !signal?.aborted && device?.profileId === profileId && isId(device.deviceId) ? device.deviceId : null;
  } });
  return Object.freeze({ fileOutbox, incoming });
}

module.exports = { createNativeFriendsDirectFiles };
