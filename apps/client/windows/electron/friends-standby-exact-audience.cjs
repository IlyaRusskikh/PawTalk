'use strict';

const { readProposedRelayRoute, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const id = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

// B's local-only lease is acquired before this call. The ordinary roster gate
// remains held through the packet writer. In particular, stagePacket must use
// the supplied verifier and must not reenter B's roster authority or do I/O.
async function stageExactStandbyAudience(input, lease, withTextRecipients, stagePacket) {
  const { storage, profileId, peerId, messageId, text, friendSinceMs, expectedPairRevision, signal, requireCurrent } = input ?? {};
  const verifyLocal = input?.verifyLocal;
  if (![profileId, peerId, messageId].every(id) || profileId === peerId || typeof text !== 'string' || !text.length ||
      !Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0 || !Number.isSafeInteger(expectedPairRevision) ||
      expectedPairRevision <= 0 || typeof storage?.transaction !== 'function' || typeof storage?.delivery !== 'function' ||
      !(signal instanceof AbortSignal) || signal.aborted || typeof requireCurrent !== 'function' ||
      (verifyLocal !== undefined && typeof verifyLocal !== 'function') ||
      typeof withTextRecipients !== 'function' || typeof stagePacket !== 'function' ||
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
    return await withTextRecipients({ storage, profileId, peerId, expectedPairRevision, friendSinceMs, signal,
      requireCurrent: live, reconcileMissing: false }, async audience => {
      if (!live() || audience?.requireCurrent?.() !== true || audience.localDeviceId !== context.localDeviceId ||
          audience.rosterHead !== peerDevice.rosterHead || audience.localRosterHead !== carrier.localRosterHead ||
          audience.selectionRevision !== context.selectionRevision || audience.friendSinceMs !== friendSinceMs ||
          audience.pairRevision !== expectedPairRevision || !sameProposalRoute(audience.route, context.route) ||
          !Array.isArray(audience.targets) || audience.targets.length !== 1 ||
          audience.targets[0].peerDeviceId !== context.peerDeviceId || audience.targets[0].pin !== lease.pin ||
          typeof audience.verifyTargets !== 'function') return unavailable;
      const current = () => live() && audience.requireCurrent() === true;
      const verifyTargets = async tx => current() && (!verifyLocal || await verifyLocal(tx) === true) &&
        await audience.verifyTargets(tx) === true &&
        await lease.verify(tx) === true && current();
      if (!await storage.transaction(verifyTargets) || !current()) return unavailable;
      // The writer rechecks A and B in its own protected transaction. Its
      // existing intent/recipient-set guards prevent a second route for this ID.
      const staged = await stagePacket({ store: storage, profileId, peerId, friendSinceMs, messageId, text }, {
        localDeviceId: context.localDeviceId, rosterHead: audience.rosterHead, route: lease.route,
        targets: [{ peerDeviceId: context.peerDeviceId, pin: lease.pin, routeBinding: lease.routeBinding,
          expiresAtMs: lease.expiresAtMs }], requireCurrent: current, verifyTargets,
      });
      return current() && ['staged', 'already-staged'].includes(staged?.status) ? staged : unavailable;
    }) ?? unavailable;
  } catch { return unavailable; }
}

module.exports = { stageExactStandbyAudience };
