'use strict';

const { createHash } = require('node:crypto');
const { probeTemporaryRoomEnrollment, readTemporaryRoomEnrollmentProof } = require('./friends-relay-capabilities.cjs');
const { createLocalRelayEnrollmentAdmissions, temporaryRelayAuthorityId } = require('./friends-local-relay-admissions.cjs');
const { createTemporaryRelayDial } = require('./friends-local-relay-transport.cjs');
const { captureFriendsRelayPolicy } = require('./friends-relay-policy.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

const hex = (value, size) => typeof value === 'string' && value.length === size && !/[^a-f0-9]/.test(value);

// Main callers supply the explicitly selected joined Community and retain
// their own current profile/device and action fence throughout the lease.
async function acquireTemporaryRoomRoute({ serverId, profileId, deviceId, identity, devices, rosters, membership, storage,
  requireCurrent: current, signal, expected, expectedRosterHead, ownDevicePeerId, localOnly = false, clock = Date.now,
  probeTemporaryRoom = probeTemporaryRoomEnrollment, openTLS } = {}) {
  if (!hex(serverId, 32) || !hex(profileId, 64) || !hex(deviceId, 64) || !(signal instanceof AbortSignal) ||
      typeof current !== 'function' || typeof clock !== 'function' || typeof localOnly !== 'boolean' || (localOnly && !expected)) return null;
  if (expected !== undefined && (!['authorityId', 'relayId', 'generationId'].every(field => hex(expected?.[field], 64)) ||
      (expected.endpointId !== undefined && !hex(expected.endpointId, 64)))) return null;
  if (expectedRosterHead !== undefined && !hex(expectedRosterHead, 64)) return null;
  if (ownDevicePeerId !== undefined && (!hex(ownDevicePeerId, 64) || ownDevicePeerId === deviceId ||
      !expected || !expectedRosterHead || localOnly || typeof devices?.signRelayOwnDeviceChallenge !== 'function')) return null;
  const binding = expected && { ...expected };

  const policy = captureFriendsRelayPolicy(profileId);
  const release = new AbortController();
  const operation = AbortSignal.any([signal, policy.signal, release.signal]);
  let observedAt = 0;
  function readTime() {
    if (operation.aborted || !policy.current() || current() !== true) return null;
    const now = clock();
    if (!Number.isSafeInteger(now) || now <= 0 || now < observedAt) return null;
    observedAt = now;
    return now;
  }
  try {
    if (readTime() === null) return null;
    const community = await membership.findJoinedFriendsLocalRelayCommunity(serverId);
    if (community?.serverId !== serverId || readTime() === null) return null;
    const { origin, tlsFingerprint, cutoverDigest, anchorDigest } = community;
    const endpointId = createHash('sha256').update('pawtalk-private-temporary-relay-endpoint-v1\0').update(JSON.stringify([
      serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest,
    ])).digest('hex');
    if (binding?.endpointId !== undefined && binding.endpointId !== endpointId) return null;
    const root = await identity.get();
    const device = await devices.get(profileId);
    const at = readTime();
    if (root?.profileId !== profileId || device?.profileId !== profileId || device.deviceId !== deviceId || at === null) return null;
    const rosterScope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId };
    const proof = await rosters.readStoredProof({ ...rosterScope, nowMs: at });
    if (!proof) return null;
    const signed = await rosters.readCurrentDevice({ ...rosterScope, proof, nowMs: at });
    if (!signed || signed.deviceKey !== device.deviceKey || (expectedRosterHead && signed.rosterHead !== expectedRosterHead) || readTime() === null) return null;
    const ownDevicePeer = ownDevicePeerId && readSignedRosterDevice({ ...rosterScope, proof, deviceId: ownDevicePeerId, nowMs: at });
    if (ownDevicePeerId && ownDevicePeer?.rosterHead !== signed.rosterHead) return null;

    const rosterLive = () => {
      const now = readTime();
      return now !== null && now < signed.expiresAtMs;
    };
    const withCurrentCommunity = work => membership.withCurrentFriendsLocalRelayCommunity(community,
      () => rosterLive() ? work() : null);
    if (binding && !localOnly) {
      const { relayId, generationId, authorityId } = binding;
      const known = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId, community,
        route: { origin, tlsFingerprint, relayId, generationId }, clock, withCurrentCommunity });
      if (!await known.matchesAuthority({ endpointId, authorityId })) return null;
    }
    const withRoster = work => {
      if (!rosterLive()) return null;
      return rosters.useCurrentDevice({ ...rosterScope, proof, nowMs: observedAt }, checked => withCurrentCommunity(() =>
        checked.rosterHead === signed.rosterHead && checked.deviceKey === device.deviceKey ? work() : null));
    };
    let route;
    if (localOnly) {
      route = Object.freeze({ origin, tlsFingerprint, relayId: binding.relayId, generationId: binding.generationId });
    } else {
      const probeDial = createTemporaryRelayDial({ route: community, requireCurrent: rosterLive, withCurrent: withRoster, openTLS });
      route = await probeTemporaryRoom({ origin, tlsFingerprint, signal: operation, requireCurrent: rosterLive,
        withSend: withRoster, openTLS: probeDial });
      if (!route || readTemporaryRoomEnrollmentProof(route, origin, tlsFingerprint) !== route) return null;
    }

    const { relayId, generationId } = route;
    if (binding && (binding.relayId !== relayId || binding.generationId !== generationId)) return null;
    const admissions = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId, community, route, clock, withCurrentCommunity });
    let lease;
    if (localOnly) {
      lease = await admissions.acquireLocalAuthority({ endpointId, authorityId: binding.authorityId, requireCurrent: rosterLive, signal: operation });
    } else {
      const { result } = await admissions.read({ deviceId, relayId });
      if (!result) return null;
      const { expiresAtMs: _expiry, ...scope } = result;
      lease = await admissions.acquire({ scope, requireCurrent: rosterLive, signal: operation });
    }
    if (!lease) return null;
    const { expiresAtMs: grantExpiry, ...grant } = lease.admission.result;
    const scope = Object.freeze(grant);
    const expiresAtMs = Math.min(grantExpiry, signed.expiresAtMs);
    const requireCurrent = () => rosterLive() && observedAt < expiresAtMs && lease.policyCurrent();
    const authorityId = temporaryRelayAuthorityId(endpointId, scope, lease.admission.revision);
    if (binding && binding.authorityId !== authorityId) return null;

    function withGrantAuthority(expected, work) {
      if (typeof work !== 'function') return Promise.resolve(null);
      return lease.withCurrentGrant(expected, guard => withRoster(async () => {
        let open = true;
        const check = () => open && guard();
        try {
          if (!check()) return null;
          const output = await work(check);
          return check() ? output : null;
        }
        finally { open = false; }
      }));
    }
    function withCurrentGrant(expected, work) {
      if (typeof work !== 'function') return Promise.resolve(null);
      return withGrantAuthority(expected, guard => {
        work(guard);
        return true;
      });
    }
    // Local protected transactions may await; network starts use only the
    // synchronous handoff and release the gates before waiting on replies.
    const withAuthority = work => withGrantAuthority(scope, work);
    const withCurrent = work => withCurrentGrant(scope, work);
    if (await withCurrent(() => {}) !== true || !requireCurrent()) return null;
    const checked = { route, scope, admission: lease.admission, rosterHead: signed.rosterHead, expiresAtMs, endpointId, authorityId,
      signal: operation, requireCurrent, withCurrent, withCurrentGrant, withAuthority, release: () => release.abort() };
    if (localOnly) return Object.freeze(checked);

    const dial = createTemporaryRelayDial({ route, requireCurrent, withCurrent, openTLS });
    const sockets = new WeakSet();
    async function openRouteTLS(requestedOrigin, requestedPin, { signal: dialSignal } = {}) {
      const opened = await dial(requestedOrigin, requestedPin,
        { signal: dialSignal ? AbortSignal.any([operation, dialSignal]) : operation });
      sockets.add(opened.socket);
      return opened;
    }
    const claims = { fingerprint: tlsFingerprint, relayId, generationId, profileId, deviceId, rosterHead: signed.rosterHead };
    async function signChallengeWith(signer, { socket, expected, challenge } = {}, withChoice = work => work()) {
      if (!requireCurrent() || !sockets.has(socket) || !expected ||
          !Object.entries(claims).every(([field, value]) => expected[field] === value)) return null;
      return signer.call(devices, { socket, expected: { ...claims, scopes: expected.scopes }, challenge, clock,
        withCurrent: sign => withChoice(() =>
          withAuthority(guard => guard() && sockets.has(socket) && !socket.destroyed ? sign() : null)) });
    }
    const signChallenge = input => signChallengeWith(devices.signRelayChallenge, input);
    const ownDevice = ownDevicePeer && { ownDevicePeer, signOwnDeviceChallenge(input, withChoice) {
      const { scopes } = input?.expected ?? {};
      if (scopes !== 16 && scopes !== 32) return null;
      return signChallengeWith(devices.signRelayOwnDeviceChallenge, input, withChoice);
    } };
    return Object.freeze({ ...checked, openTLS: openRouteTLS, signChallenge, ...ownDevice });
  } catch {
    return null;
  }
}

module.exports = { acquireTemporaryRoomRoute };
