'use strict';

const { readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { createNativeTemporaryFriendsConsent } = require('./friends-native-temporary-consent.cjs');
const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const roomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];
const bindingFields = ['digest', 'sendRevision', 'receiveRevision'];
const routeFields = ['origin', 'tlsFingerprint', 'relayId', 'generationId'];
const matches = (left, right, fields) => left && right && fields.every(field => left[field] === right[field]);

function consentBinding({ offer, active }) {
  return { digest: offer.digest, sendRevision: active.sendRevision, receiveRevision: active.receiveRevision };
}

function createNativeTemporaryDirectRoute({ identity, devices, rosters, membership, clock = Date.now, openTLS,
  acquireRoom, openMailbox }) {
  const consent = createNativeTemporaryFriendsConsent({ identity, devices, rosters, membership, clock, openTLS, acquireRoom, openMailbox });

  async function acquireRoute({ storage, profileId, peerId, peerDeviceId, temporaryRoom: requestedRoom, route: requestedRoute,
    expectedRouteBinding: requestedBinding, signal, requireCurrent, localOnly = false } = {}) {
    if (!membership || typeof storage?.transaction !== 'function' || !(signal instanceof AbortSignal) ||
        typeof requireCurrent !== 'function' || typeof localOnly !== 'boolean' ||
        ![profileId, peerId].every(isId) || profileId === peerId || (peerDeviceId !== undefined && !isId(peerDeviceId))) return null;
    const temporaryRoom = readTemporaryIncomingRoom(requestedRoom);
    if (requestedRoom !== undefined && !temporaryRoom) return null;
    if (requestedBinding !== undefined && (!isId(requestedBinding?.digest) || !isTime(requestedBinding.sendRevision) ||
        !isTime(requestedBinding.receiveRevision))) return null;
    const expectedBinding = requestedBinding && { ...requestedBinding };
    const expectedRoute = requestedRoute && { ...requestedRoute };

    let observedAt = 0;
    function readTime() {
      if (signal.aborted || requireCurrent() !== true) return null;
      const nowMs = clock();
      if (!isTime(nowMs) || nowMs < observedAt) return null;
      observedAt = nowMs;
      return nowMs;
    }
    if (readTime() === null) return null;
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || !isId(local.deviceId) || readTime() === null) return null;

    const selected = await storage.transaction(async tx => {
      const nowMs = readTime();
      if (nowMs === null) return null;
      const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs });
      const eligible = entries.filter(entry => entry.active && !entry.revoked && entry.active.expiresAtMs > nowMs &&
        entry.job.localDeviceId === local.deviceId && entry.job.peerProfileId === peerId &&
        (peerDeviceId === undefined || entry.job.peerDeviceId === peerDeviceId) &&
        (!temporaryRoom || matches(entry.binding, temporaryRoom, roomFields)) &&
        (!expectedBinding || matches(consentBinding(entry), expectedBinding, bindingFields)));
      if (eligible.length !== 1) return null;
      const entry = eligible[0];
      const locator = await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId: profileId, entry, nowMs });
      return locator && { entry, locator };
    });
    if (!selected || readTime() === null) return null;
    const { entry, locator } = selected;
    if (requestedRoute !== undefined) {
      const { serverId, relayId, generationId } = entry.binding;
      const community = await membership.findJoinedFriendsLocalRelayCommunity(serverId);
      if (!matches(expectedRoute, community && { origin: community.origin, tlsFingerprint: community.tlsFingerprint, relayId, generationId }, routeFields)) return null;
    }

    async function verifyEntry(tx) {
      const nowMs = readTime();
      return nowMs !== null && Boolean(await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId: profileId, entry, nowMs }));
    }
    const lease = await consent.acquire({ storage, entry, locator, signal, requireCurrent: () => readTime() !== null,
      operation: 'lookup', verifyEntry, localOnly });
    if (!lease) return null;
    let transferred = false;
    try {
      if (!Number.isSafeInteger(lease.peerDeviceCount) || lease.peerDeviceCount < 1) return null;
      if (expectedRoute && !matches(lease.route, expectedRoute, routeFields)) return null;
      const routeBinding = Object.freeze(consentBinding(entry));
      if (!localOnly) {
        const { mailbox } = lease;
        if (readAuthenticatedDirectMailboxStorage(mailbox, profileId, local.deviceId) !== 'volatile') return null;
        const observed = await mailbox.lookupDirectConsent({ digest: routeBinding.digest }, { signal: lease.signal,
          withSend: start => lease.withCurrent(current => {
            if (current()) start();
          }),
        });
        if (observed.active !== true || observed.sendRevision !== routeBinding.sendRevision || observed.receiveRevision !== routeBinding.receiveRevision ||
            observed.expiresAtMs !== entry.active.expiresAtMs || await lease.withCurrent(() => true) !== true) return null;
      }
      const { direction, localProfileId, localDeviceId, peerProfileId, peerDeviceId, pairRevision, friendSinceMs, requestId, requestDigest } = entry.job;
      const context = Object.freeze({ direction, localProfileId, localDeviceId, peerProfileId, peerDeviceId, pairRevision, friendSinceMs,
        requestId, requestDigest, route: lease.route, temporaryRoom: entry.binding });
      transferred = true;
      return Object.freeze({ ...lease, context, temporaryRoom: entry.binding, routeBinding, pin: locator.peerSignalPublicKey });
    } finally {
      if (!transferred) lease.release();
    }
  }

  return Object.freeze({ acquireRoute });
}

module.exports = { createNativeTemporaryDirectRoute };
