'use strict';

const { readProposedRelayRoute, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const id = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

// B's local-only lease is acquired before this call. The signed A roster and
// admission gate remains held through the packet writer, even if A transport
// consent has expired. B's exact bilateral consent is checked separately.
async function stageExactStandbyAudience(input, lease, withSignedAudience, stagePacket) {
  const { storage, profileId, peerId, messageId, text, friendSinceMs, expectedPairRevision, signal, requireCurrent } = input ?? {};
  const verifyLocal = input?.verifyLocal;
  const onStandbyStaged = input?.onStandbyStaged;
  if (![profileId, peerId, messageId].every(id) || profileId === peerId || typeof text !== 'string' || !text.length ||
      !Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0 || !Number.isSafeInteger(expectedPairRevision) ||
      expectedPairRevision <= 0 || typeof storage?.transaction !== 'function' || typeof storage?.delivery !== 'function' ||
      !(signal instanceof AbortSignal) || signal.aborted || typeof requireCurrent !== 'function' ||
      (verifyLocal !== undefined && typeof verifyLocal !== 'function') ||
      (onStandbyStaged !== undefined && typeof onStandbyStaged !== 'function') ||
      typeof withSignedAudience !== 'function' || typeof stagePacket !== 'function' ||
      typeof lease?.verify !== 'function' || typeof lease.requireCurrent !== 'function' ||
      lease.carrier?.peerDeviceCount !== 1 || !id(lease.carrier?.localRosterHead)) return unavailable;
  const carrier = lease.carrier;
  const { context, peerDevice } = carrier;
  if (context?.localProfileId !== profileId || context.peerProfileId !== peerId || context.friendSinceMs !== friendSinceMs ||
      context.pairRevision !== expectedPairRevision || !id(context.localDeviceId) || !id(context.peerDeviceId) ||
      peerDevice?.deviceId !== context.peerDeviceId || !id(peerDevice.rosterHead) ||
      !readProposedRelayRoute(context.route) || !readProposedRelayRoute(lease.route) ||
      sameProposalRoute(context.route, lease.route) || !id(lease.routeBinding?.digest)) return unavailable;
  const live = () => !signal.aborted && requireCurrent() === true && lease.requireCurrent() === true;
  if (!live()) return unavailable;
  try {
    return await withSignedAudience({ storage, profileId, peerId, expectedPairRevision, friendSinceMs, signal,
      requireCurrent: live }, async roster => {
      if (!live() || roster?.requireCurrent?.() !== true || roster.localDeviceId !== context.localDeviceId ||
          roster.rosterHead !== peerDevice.rosterHead || roster.authority?.localRosterHead !== carrier.localRosterHead ||
          roster.authority?.peerRosterHead !== peerDevice.rosterHead ||
          roster.selectionRevision !== context.selectionRevision || roster.friendSinceMs !== friendSinceMs ||
          roster.pairRevision !== expectedPairRevision || !sameProposalRoute(roster.route, context.route) ||
          !Array.isArray(roster.deviceIds) || roster.deviceIds.length !== 1 ||
          roster.deviceIds[0] !== context.peerDeviceId || typeof roster.verifyPair !== 'function') return unavailable;
      const current = () => live() && roster.requireCurrent() === true;
      const verifyTargets = async tx => current() && (!verifyLocal || await verifyLocal(tx) === true) &&
        await roster.verifyPair(tx) === true &&
        await lease.verify(tx) === true && current();
      if (!await storage.transaction(verifyTargets) || !current()) return unavailable;
      const audience = { localDeviceId: roster.localDeviceId, rosterHead: roster.rosterHead,
        localRosterHead: roster.authority.localRosterHead, route: roster.route,
        selectionRevision: roster.selectionRevision, friendSinceMs: roster.friendSinceMs,
        pairRevision: roster.pairRevision, targets: [{ peerDeviceId: context.peerDeviceId, pin: lease.pin }] };
      // The writer rechecks A and B in its own protected transaction. Its
      // existing intent/recipient-set guards prevent a second route for this ID.
      const staged = await stagePacket({ store: storage, profileId, peerId, friendSinceMs, messageId, text,
        ...(onStandbyStaged && { onStandbyStaged: tx => onStandbyStaged(tx, { audience, lease }) }) }, {
        localDeviceId: context.localDeviceId, rosterHead: audience.rosterHead, route: lease.route,
        targets: [{ peerDeviceId: context.peerDeviceId, pin: lease.pin, routeBinding: lease.routeBinding,
          expiresAtMs: lease.expiresAtMs }], requireCurrent: current, verifyTargets,
      });
      return current() && ['staged', 'already-staged'].includes(staged?.status) ? staged : unavailable;
    }) ?? unavailable;
  } catch { return unavailable; }
}

module.exports = { stageExactStandbyAudience };
