'use strict';

const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { readCurrentFriendsRelayAdmissionFromTransaction } = require('./friends-relay-admissions.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');

function crossedConsentAnchor(pair, nowMs) {
  if (!Number.isSafeInteger(nowMs) || !pair || nowMs < pair.changedAtMs) return null;
  const { localProfileId, peerProfileId } = pair;
  const episodeId = acceptedFriendsEpisode(pair, localProfileId, peerProfileId);
  if (!episodeId) return null;
  const accepted = pair.requests.filter(row => row.status === 'accepted');
  if (accepted.length !== 2 || accepted[0].senderProfileId === accepted[1].senderProfileId) return null;
  const [request, opposite] = accepted[0].senderProfileId < accepted[1].senderProfileId ? accepted : accepted.toReversed();
  const expiresAtMs = Math.min(request.expiresAtMs, opposite.expiresAtMs);
  return nowMs < expiresAtMs ? { request, opposite, episodeId, expiresAtMs } : null;
}

function sameRoute(left, right) {
  return left && left.relayId === right.relayId && left.generationId === right.generationId &&
    left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint;
}

// Scope the automatic response to the selected return route of the canonical
// request. Read both originally verified device locators inside the writer.
async function readCrossedConsent(tx, { pair, locator, nowMs }) {
  const anchor = crossedConsentAnchor(pair, nowMs);
  if (!anchor || !locator) return null;
  const { localProfileId, localDeviceId, peerProfileId, route } = locator;
  const direction = anchor.request.senderProfileId === pair.localProfileId ? 'outgoing' : 'incoming';
  if (pair.localProfileId !== localProfileId || pair.peerProfileId !== peerProfileId || locator.direction !== direction ||
      locator.requestId !== anchor.request.requestId || locator.requestDigest !== anchor.request.requestDigest) return null;

  const stored = await readFirstContactReturnFromTransaction(tx, locator, nowMs);
  if (!stored || firstContactReturnBinding(stored) !== firstContactReturnBinding(locator)) return null;
  const opposite = await readFirstContactReturnFromTransaction(tx, {
    localProfileId, localDeviceId, peerProfileId, requestId: anchor.opposite.requestId,
    direction: direction === 'outgoing' ? 'incoming' : 'outgoing',
  }, nowMs);
  if (!opposite || opposite.requestDigest !== anchor.opposite.requestDigest || opposite.peerRoot !== stored.peerRoot ||
      opposite.peerDeviceId !== stored.peerDeviceId || opposite.peerSignalPublicKey !== stored.peerSignalPublicKey) return null;

  const selection = await readFriendsRelaySelectionFromTransaction(tx, locator);
  if (!sameRoute(selection.route, route)) return null;
  let expiresAtMs = Math.min(anchor.expiresAtMs, stored.expiresAtMs, opposite.expiresAtMs);
  const routes = sameRoute(route, opposite.route) ? [route] : [route, opposite.route];
  for (const route of routes) {
    if (await friendsRelayDeniedFromTransaction(tx, localProfileId, route.relayId)) return null;
    const grant = await readCurrentFriendsRelayAdmissionFromTransaction(tx, {
      profileId: localProfileId, deviceId: localDeviceId, route, nowMs,
    });
    if (!grant) return null;
    expiresAtMs = Math.min(expiresAtMs, grant.expiresAtMs);
  }
  return { ...anchor, expiresAtMs, selectionRevision: selection.revision };
}

module.exports = { crossedConsentAnchor, readCrossedConsent };
