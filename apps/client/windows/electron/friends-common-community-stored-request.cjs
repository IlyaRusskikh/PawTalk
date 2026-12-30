'use strict';

const { validScope } = require('./friends-common-community-host-proof.cjs');
const { validSharedCommunityConsentAction } = require('./friends-common-community-action.cjs');
const { storedRequestDigest } = require('./friends-common-community-stored-proof.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = () => new Error('Shared Community proof unavailable');

// Actions are signed by each exact device and have already been recorded at
// the Relay. The peer action arrived only through the accepted Signal pair;
// its protected candidate is not proof of current membership or consent.
function prepareSharedCommunityStoredRequest({ scope, localAction, peerAction,
  localProfileId, peerProfileId, localDeviceId, peerDeviceId,
  policyRevision, policyDigest, nonce, nowMs, expiresAtMs }) {
  if (!validScope(scope) || ![localAction, peerAction].every(validSharedCommunityConsentAction) ||
      ![localProfileId, peerProfileId, localDeviceId, peerDeviceId, policyDigest, nonce].every(id) ||
      localProfileId === peerProfileId || localDeviceId === peerDeviceId ||
      !positive(policyRevision) || !positive(nowMs) || !positive(expiresAtMs) ||
      expiresAtMs <= nowMs || expiresAtMs > nowMs + 60_000 ||
      localAction.ownerFriendsProfileId !== localProfileId ||
      localAction.peerFriendsProfileId !== peerProfileId ||
      localAction.friendsDeviceId !== localDeviceId ||
      peerAction.ownerFriendsProfileId !== peerProfileId ||
      peerAction.peerFriendsProfileId !== localProfileId ||
      peerAction.friendsDeviceId !== peerDeviceId ||
      localAction.communityProfileId === peerAction.communityProfileId ||
      localAction.communityDeviceId === peerAction.communityDeviceId ||
      [localAction, peerAction].some(action => action.state !== 'active' ||
        action.serverId !== scope.serverId || action.cutoverDigest !== scope.cutoverDigest ||
        action.relayId !== scope.relayId || action.generationId !== scope.generationId ||
        action.expiresAtMs <= expiresAtMs)) throw unavailable();
  const party = action => ({ friendsProfileId: action.ownerFriendsProfileId,
    friendsDeviceId: action.friendsDeviceId, friendsRosterHead: action.friendsRosterHead,
    grantId: action.grantId, communityProfileId: action.communityProfileId,
    communityDeviceId: action.communityDeviceId, signature: '' });
  const sides = [localAction, peerAction].sort((a, b) =>
    a.ownerFriendsProfileId.localeCompare(b.ownerFriendsProfileId));
  const stored = { version: 3, request: {
    serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    relayId: scope.relayId, generationId: scope.generationId,
    policyRevision, policyDigest, nonce, expiresAtMs,
    first: party(sides[0]), second: party(sides[1]),
  }, firstRevision: sides[0].revision, secondRevision: sides[1].revision };
  if (!storedRequestDigest(stored)) throw unavailable();
  return stored;
}

module.exports = { prepareSharedCommunityStoredRequest };
