'use strict';

const { createHash } = require('node:crypto');
const path = require('node:path');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { verifyFriendsFileGalleryCapability, verifyFriendsFilePreviewCapability } = require('./friends-read-receipt-capability.cjs');
const { readLocalFriendsFilePreviewAdvertisement, supportsPersistentFilePreview } = require('./friends-file-preview-publication.cjs');
const { encodeFriendsOutgoingFilePreview } = require('./friends-file-preview-media.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const routeFields = ['origin', 'relayId', 'generationId', 'tlsFingerprint'];
const revisionFields = ['digest', 'sendRevision', 'receiveRevision'];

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
function createNativeFriendsDirectFiles({ api, devices, acquireRoute, withGalleryRecipients, attachments, clock = Date.now }) {
  const { fileTTL, directory, supportsPeer, readGalleryCapability, previewQualification, shouldDownload,
    relayGalleryCapability = false, deferOriginals = false, acceptRecoveryRequests = false } = attachments ?? {};
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || !isTime(fileTTL) || typeof directory !== 'function' ||
      (withGalleryRecipients !== undefined && typeof withGalleryRecipients !== 'function') ||
      typeof supportsPeer !== 'function' || typeof deferOriginals !== 'boolean' || typeof acceptRecoveryRequests !== 'boolean' ||
      typeof relayGalleryCapability !== 'boolean' ||
      (previewQualification !== undefined && (typeof previewQualification?.nativeImage?.createFromBuffer !== 'function' ||
        typeof previewQualification?.BrowserWindow !== 'function' ||
        (previewQualification?.allowsIncoming !== undefined && typeof previewQualification.allowsIncoming !== 'function'))) ||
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
      capability,
      requireCurrent: current, withCurrent: work => lease.withCurrent(() => current() ? work() : null),
      release() {
        if (released) return;
        released = true;
        return lease.release?.();
      } };
  }

  async function resolvePreviewSupport({ lease, scope, storage, signal }) {
    const { mailbox, peerDevice, pin } = lease;
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, consentDigest } = scope.capability;
    if (!previewQualification || !supportsPersistentFilePreview(lease, 'send') ||
        typeof lease.verifyPair !== 'function' || peerDevice?.deviceId !== peerDeviceId || !scope.requireCurrent()) return null;
    let proof;
    try {
      proof = await mailbox.getFilePreviewCapability({ digest: consentDigest, routeRevision: scope.routeRevision,
        peerProfileId, peerDeviceId, peerRosterHead: peerDevice.rosterHead }, {
        signal,
        withSend: start => scope.withCurrent(() => storage.transaction(async tx => {
          if (scope.requireCurrent() && await lease.verifyPair(tx) === true && scope.requireCurrent()) start();
        })),
      });
    } catch (error) {
      if (signal.aborted) throw error;
    }
    // Withdrawal prevents producing a new v5 copy. An existing immutable
    // copy can still resume under the same currently authorized route.
    const allowPreviewReplay = ({ address, reference, recipientAuthorization }) =>
      address.senderProfileId === localProfileId && address.senderDeviceId === localDeviceId &&
      address.recipientProfileId === peerProfileId && address.recipientDeviceId === peerDeviceId &&
      recipientAuthorization === scope.recipientAuthorization && reference.relayId === route.relayId &&
      reference.generationId === route.generationId && reference.routeRevision === scope.routeRevision && scope.requireCurrent();
    return Object.freeze({
      readJPEG: input => encodeFriendsOutgoingFilePreview({ nativeImage: previewQualification.nativeImage,
        BrowserWindow: previewQualification.BrowserWindow, ...input }),
      allowPreviewReplay,
      supportsPreview: input => allowPreviewReplay(input) && !!verifyFriendsFilePreviewCapability({ proof, device: peerDevice,
        peerProfileId, signalPublicKey: pin, relayId: route.relayId, generationId: route.generationId, nowMs: clock(),
        consentDigest, routeRevision: scope.routeRevision }),
    });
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

  async function resolveTarget({ storage, profileId, peerId, deviceId, peerDeviceId, originAuthorization, pairRevision,
    signal, requireCurrent, diagnose }, roster, expected) {
    const lease = await acquireRoute({ profileId, peerId, peerDeviceId, signal, requireCurrent, ...(roster && { route: roster.route }) });
    if (!lease) return null;
    let handedOff = false;
    try {
      const scope = scopeFor(lease, { profileId, peerId, deviceId, peerDeviceId, pairRevision,
        friendSinceMs: roster?.friendSinceMs, signal, requireCurrent }, true);
      const { transferOptions: relay, mailbox, context, peerDevice, pin } = lease;
      if (!scope || scope.originAuthorization !== originAuthorization || !supportsFiles(mailbox) ||
          relay?.origin !== context.route.origin || relay.expected?.profileId !== profileId || relay.expected.deviceId !== deviceId ||
          relay.expected.relayId !== context.route.relayId || relay.expected.generationId !== context.route.generationId ||
          relay.expected.fingerprint !== context.route.tlsFingerprint || typeof relay.signChallenge !== 'function' ||
          typeof relay.withHandshakeSend !== 'function') return null;
      const publicKey = peerSignalKey(api, pin);
      if (!publicKey) return null;
      let supportsGallery;
      if (roster) {
        const matchesRoster = () => lease.peerDeviceCount === roster.targets.length &&
          lease.localRosterHead === roster.localRosterHead && peerDevice?.peerProfileId === peerId &&
          peerDevice.deviceId === scope.peerDeviceId && peerDevice.rosterHead === roster.rosterHead &&
          context.selectionRevision === roster.selectionRevision && pin === expected.pin &&
          revisionFields.every(field => lease.routeBinding[field] === expected.routeBinding[field]) &&
          routeFields.every(field => context.route[field] === roster.route[field]);
        if (!matchesRoster() || !scope.requireCurrent()) return null;
        const selected = Object.freeze({ localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId,
          peerDeviceId: scope.peerDeviceId, peerRosterHead: peerDevice.rosterHead, signalPublicKey: pin,
          route: context.route, consentDigest: lease.routeBinding.digest, routeRevision: scope.routeRevision,
          expiresAtMs: lease.expiresAtMs, signal, requireCurrent: scope.requireCurrent });
        const live = () => matchesRoster() && scope.requireCurrent();
        let read;
        if (relayGalleryCapability) {
          if (mailbox.supportsFileGalleryCapability !== true || typeof mailbox.getFileGalleryCapability !== 'function' ||
              typeof lease.verifyPair !== 'function') return null;
          try {
            read = await mailbox.getFileGalleryCapability({ digest: selected.consentDigest, peerProfileId: peerId,
              peerDeviceId: selected.peerDeviceId, peerRosterHead: selected.peerRosterHead }, {
              signal,
              withSend: start => scope.withCurrent(() => storage.transaction(async tx => {
                if (live() && await lease.verifyPair(tx) === true && live()) start();
              })),
            });
          } catch (error) {
            try { diagnose?.('gallery-capability', error?.code ?? error?.name ?? 'unknown'); } catch {}
            throw error;
          }
        } else {
          read = await readGalleryCapability(selected);
        }
        if (!scope.requireCurrent() || !read || typeof read !== 'object' || Array.isArray(read)) return null;
        const proof = Object.freeze({ ...read });
        const verify = () => {
          if (!matchesRoster() || !scope.requireCurrent()) return null;
          const verified = verifyFriendsFileGalleryCapability({ proof, device: peerDevice, peerProfileId: peerId,
            signalPublicKey: pin, relayId: selected.route.relayId, generationId: selected.route.generationId, nowMs: clock() });
          return verified && scope.requireCurrent() && clock() < verified.expiresAtMs ? verified : null;
        };
        if (!verify()) return null;
        supportsGallery = () => !!verify();
      }
      const registrationId = await scope.withCurrent(() => storage.transaction(tx => readDMLocalSignalRegistration(tx, { profileId, deviceId })));
      const preview = await resolvePreviewSupport({ lease, scope, storage, signal });
      if (!Number.isSafeInteger(registrationId) || registrationId < 0 || registrationId > 0x3fff || !scope.requireCurrent() ||
          (supportsGallery && !supportsGallery())) return null;
      // The proof gates each handoff. Renewing it on the same route must
      // still allow the worker to resume the original addressed packet.
      const expiresAtMs = Math.min(lease.expiresAtMs, lease.attachmentDeadlineMs ?? 0,
        expected?.expiresAtMs ?? Infinity, clock() + fileTTL);
      if (!isTime(expiresAtMs) || expiresAtMs <= clock()) return null;
      const bindCrypto = createDMSignalBinding({ api, local: { profileId, deviceId, registrationId },
        peer: { profileId: peerId, deviceId: scope.peerDeviceId, publicKey },
        continueExistingSession: lease.continueExistingSession === true && context.kind === undefined && context.direction === 'incoming' });
      handedOff = true;
      return Object.freeze({ deviceId: scope.peerDeviceId, recipientAuthorization: scope.recipientAuthorization,
        routeRevision: scope.routeRevision, expiresAtMs, relay, bindCrypto, withCurrent: scope.withCurrent,
        requireCurrent: scope.requireCurrent, supportsRecipient: scope.requireCurrent, release: scope.release,
        ...(supportsGallery && { supportsGallery }), ...(preview && { preview }) });
    } finally {
      if (!handedOff) await lease.release?.();
    }
  }

  async function resolveTargets(input) {
    const { storage, profileId, peerId, deviceId, peerDeviceId, originAuthorization, pairRevision,
      gallery = false, signal, requireCurrent } = input;
    if (![profileId, peerId, deviceId, originAuthorization].every(isId) || profileId === peerId || !isTime(pairRevision) ||
        (peerDeviceId !== undefined && !isId(peerDeviceId)) || typeof gallery !== 'boolean' ||
        typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' || !signal || signal.aborted ||
        requireCurrent() !== true) return null;
    if (!gallery) {
      const target = await resolveTarget(input);
      return target ? [target] : null;
    }
    if ((!relayGalleryCapability && !readGalleryCapability) || !withGalleryRecipients) return null;
    const live = () => !signal.aborted && requireCurrent() === true;
    // Take the complete signed selection under its writer and release it
    // before acquiring a route, which can enter the same authority locks.
    const roster = await withGalleryRecipients({ storage, profileId, peerId, expectedPairRevision: pairRevision,
      signal, requireCurrent: live }, selected => storage.transaction(async tx => {
      const { localDeviceId, localRosterHead, rosterHead, route, selectionRevision, friendSinceMs, targets } = selected;
      if (localDeviceId !== deviceId || !isId(localRosterHead) || !isId(rosterHead) || !isTime(selectionRevision) ||
          !isTime(friendSinceMs) || !route || !Array.isArray(targets) || !targets.length || targets.length > 10 ||
          targets.some(target => !isId(target?.peerDeviceId) || !isId(target?.routeBinding?.digest) ||
            ![target.routeBinding.sendRevision, target.routeBinding.receiveRevision, target.expiresAtMs].every(isTime)) ||
          new Set(targets.map(target => target.peerDeviceId)).size !== targets.length ||
          (peerDeviceId !== undefined && !targets.some(target => target.peerDeviceId === peerDeviceId)) ||
          !live() || !selected.requireCurrent() || await selected.verifyTargets(tx) !== true || !selected.requireCurrent() || !live()) return null;
      return { localRosterHead, rosterHead, route: { ...route }, selectionRevision, friendSinceMs,
        targets: targets.map(({ peerDeviceId, pin, routeBinding, expiresAtMs }) =>
          ({ peerDeviceId, pin, routeBinding: { ...routeBinding }, expiresAtMs })) };
    }));
    if (!roster || !live()) return null;
    const targets = [];
    let handedOff = false;
    try {
      for (const expected of roster.targets) {
        const target = await resolveTarget({ ...input, peerDeviceId: expected.peerDeviceId, requireCurrent: live }, roster, expected);
        if (!target) return null;
        targets.push(target);
      }
      if (!live() || !targets.every(target => target.requireCurrent() && target.supportsGallery())) return null;
      handedOff = true;
      return targets;
    } finally {
      if (!handedOff) await Promise.allSettled(targets.map(async target => target.release()));
    }
  }

  function incoming({ lease, ...input }) {
    const scope = scopeFor(lease, input, false);
    if (!scope || !supportsFiles(lease.mailbox)) return null;
    const media = directory(input.profileId);
    if (typeof media !== 'string' || !path.isAbsolute(media) || !scope.requireCurrent()) return null;
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = scope.capability;
    const qualified = previewQualification && supportsPersistentFilePreview(lease, 'receive');
    const mayShowPreview = () => scope.requireCurrent() &&
      (previewQualification.allowsIncoming === undefined || previewQualification.allowsIncoming() === true);
    return Object.freeze({ directory: media, originAuthorization: scope.originAuthorization,
      recipientAuthorization: scope.recipientAuthorization, routeRevision: scope.routeRevision, mayReceive: scope.requireCurrent,
      ...(qualified && { async supportsPreview(address, reference, tx) {
        return mayShowPreview() && address.recipientProfileId === localProfileId && address.recipientDeviceId === localDeviceId &&
          address.senderProfileId === peerProfileId && address.senderDeviceId === peerDeviceId &&
          reference.relayId === route.relayId && reference.generationId === route.generationId &&
          reference.routeRevision === scope.routeRevision && reference.recipientAuthorization === scope.recipientAuthorization &&
          (await readLocalFriendsFilePreviewAdvertisement(tx, { api, lease, nowMs: clock() }))?.supported === true && mayShowPreview();
      } }),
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
