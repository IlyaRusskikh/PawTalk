'use strict';

const { readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { readCurrentFriendsRelayAdmissionFromTransaction } = require('./friends-relay-admissions.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');

// The caller holds both device authorities and the protected writer. The
// prior request may have used a different Relay from the current request.
async function readCrossedRequestDeadline(tx, { localProfileId, localDeviceId, peerProfileId, peerDeviceId,
  peerRoot, peerSignalPublicKey, direction, pending, readTime }) {
  const outgoing = direction === 'outgoing';
  if (pending.senderProfileId !== (outgoing ? localProfileId : peerProfileId) ||
      pending.recipientProfileId !== (outgoing ? peerProfileId : localProfileId)) return null;

  const scope = { localProfileId, localDeviceId, peerProfileId, requestId: pending.requestId, direction };
  const locator = await readFirstContactReturnFromTransaction(tx, scope, readTime());
  if (!locator || locator.requestDigest !== pending.requestDigest || locator.peerRoot !== peerRoot ||
      locator.peerDeviceId !== peerDeviceId || locator.peerSignalPublicKey !== peerSignalPublicKey) return null;

  const route = locator.route;
  if (outgoing) {
    const selected = (await readFriendsRelaySelectionFromTransaction(tx, scope)).route;
    if (!selected || selected.relayId !== route.relayId || selected.generationId !== route.generationId ||
        selected.origin !== route.origin || selected.tlsFingerprint !== route.tlsFingerprint) return null;
  }
  if (await friendsRelayDeniedFromTransaction(tx, localProfileId, route.relayId)) return null;
  const grant = await readCurrentFriendsRelayAdmissionFromTransaction(tx, {
    profileId: localProfileId, deviceId: localDeviceId, route, nowMs: readTime(),
  });
  return grant ? Math.min(locator.expiresAtMs, grant.expiresAtMs, pending.expiresAtMs) : null;
}

module.exports = { readCrossedRequestDeadline };
