'use strict';

const { readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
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
  acquireRoom = acquireTemporaryRoomRoute, openMailbox }) {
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
      operation: 'lookup', verifyEntry, localOnly, requireRecordedRosterHeads: true });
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

  async function withTextRecipients({ storage, profileId, peerId, expectedPairRevision, friendSinceMs,
    temporaryRoom: requestedRoom, signal, requireCurrent: callerCurrent } = {}, work) {
    const temporaryRoom = readTemporaryIncomingRoom(requestedRoom);
    if (!membership || !temporaryRoom || typeof storage?.transaction !== 'function' || !(signal instanceof AbortSignal) ||
        typeof callerCurrent !== 'function' || typeof work !== 'function' || ![profileId, peerId].every(isId) || profileId === peerId ||
        !isTime(expectedPairRevision) || !isTime(friendSinceMs)) return null;

    let observedAt = 0;
    function readTime() {
      if (signal.aborted || callerCurrent() !== true) return null;
      const nowMs = clock();
      if (!isTime(nowMs) || nowMs < observedAt) return null;
      observedAt = nowMs;
      return nowMs;
    }
    if (readTime() === null) return null;
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || !isId(local.deviceId)) return null;
    const localDeviceId = local.deviceId;

    async function readCandidates(tx, nowMs, peerDevices) {
      const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs });
      const candidates = [];
      for (const entry of entries) {
        const { job, active } = entry;
        if (!active || entry.revoked || active.expiresAtMs <= nowMs || job.localDeviceId !== localDeviceId ||
            job.peerProfileId !== peerId || job.pairRevision !== expectedPairRevision || job.friendSinceMs !== friendSinceMs ||
            !matches(entry.binding, temporaryRoom, roomFields) || (peerDevices && !peerDevices.has(job.peerDeviceId))) continue;
        const locator = await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId: profileId, entry, nowMs });
        if (locator) candidates.push({ entry, locator });
      }
      return candidates;
    }

    const anchor = await storage.transaction(async tx => {
      const nowMs = readTime();
      if (nowMs === null) return null;
      const [candidate] = await readCandidates(tx, nowMs);
      return candidate ?? null;
    });
    if (!anchor || readTime() === null) return null;
    const pinnedRoot = anchor.locator.peerRoot;
    const proof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot, nowMs: observedAt });
    const deviceIds = proof?.record?.devices?.map(device => device.deviceId);
    if (!deviceIds?.length || deviceIds.length > 10 || !deviceIds.every(isId) || new Set(deviceIds).size !== deviceIds.length) return null;
    const peerDeviceIds = Object.freeze([...deviceIds].sort());
    const peerDevices = new Set(peerDeviceIds);
    const { serverId, authorityId, relayId, generationId } = temporaryRoom;
    const lease = await acquireRoom({ serverId, expected: { authorityId, relayId, generationId }, profileId, deviceId: localDeviceId,
      identity, devices, rosters, membership, storage, clock, signal, localOnly: true, requireCurrent: () => readTime() !== null });
    if (!lease) return null;
    try {
      if (lease.authorityId !== authorityId || lease.route?.relayId !== relayId || lease.route.generationId !== generationId ||
          lease.scope?.profileId !== profileId || lease.scope.deviceId !== localDeviceId || !isId(lease.rosterHead) ||
          !isTime(lease.expiresAtMs)) return null;
      return await lease.withAuthority(localCurrent => {
        const nowMs = readTime();
        if (nowMs === null || !localCurrent()) return null;
        // An exact checkpoint match for one device authenticates the whole signed roster.
        return rosters.useCurrentDevice({ localProfileId: profileId, pinnedRoot, proof, deviceId: peerDeviceIds[0], nowMs }, async peer => {
          if (!isId(peer.rosterHead) || !isTime(peer.expiresAtMs)) return null;
          let open = true;
          let deadline = Math.min(lease.expiresAtMs, peer.expiresAtMs);
          const requireCurrent = () => {
            const at = readTime();
            return open && at !== null && at < deadline && localCurrent() === true;
          };
          const readExactCohort = async tx => {
            if (!requireCurrent()) return null;
            const candidates = await readCandidates(tx, observedAt, peerDevices);
            if (!candidates.length || !requireCurrent()) return null;
            const byDevice = new Map(candidates.map(candidate => [candidate.entry.job.peerDeviceId, candidate]));
            if (byDevice.size !== candidates.length || candidates.some(candidate => candidate.locator.peerRoot !== pinnedRoot)) return null;
            for (const [deviceId, { entry }] of byDevice) {
              if (entry.rosterHeads?.localRosterHead !== lease.rosterHead || entry.rosterHeads?.peerRosterHead !== peer.rosterHead) {
                byDevice.delete(deviceId);
              }
            }
            return byDevice;
          };
          try {
            const cohort = await storage.transaction(readExactCohort);
            if (!cohort || !requireCurrent()) return null;
            if (cohort.size !== peerDeviceIds.length) return { status: 'temporary-devices-unavailable' };
            const targets = Object.freeze(peerDeviceIds.map(peerDeviceId => {
              const { entry, locator } = cohort.get(peerDeviceId);
              return Object.freeze({ peerDeviceId, temporaryRoom, pin: locator.peerSignalPublicKey,
                routeBinding: Object.freeze(consentBinding(entry)), expiresAtMs: Math.min(deadline, entry.active.expiresAtMs) });
            }));
            deadline = Math.min(...targets.map(target => target.expiresAtMs));
            async function verifyTargets(tx) {
              const current = await readExactCohort(tx);
              return current?.size === cohort.size && peerDeviceIds.every(deviceId =>
                JSON.stringify(current.get(deviceId)) === JSON.stringify(cohort.get(deviceId))) && requireCurrent();
            }
            if (!requireCurrent()) return null;
            const result = await work(Object.freeze({ localDeviceId, rosterHead: peer.rosterHead, localRosterHead: lease.rosterHead,
              temporaryRoom, friendSinceMs, peerDeviceIds, targets, requireCurrent, verifyTargets }));
            return requireCurrent() ? result : null;
          } finally {
            open = false;
          }
        });
      });
    } finally {
      lease.release();
    }
  }

  return Object.freeze({ acquireRoute, withTextRecipients });
}

module.exports = { createNativeTemporaryDirectRoute };
