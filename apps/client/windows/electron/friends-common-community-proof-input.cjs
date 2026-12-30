'use strict';

const { consentScope } = require('./friends-common-community-consent.cjs');
const { readAcceptedLocalSharedCommunityAction } = require('./friends-common-community-local-action.cjs');
const { readSharedCommunityPeerCandidate } = require('./friends-common-community-peer-event.cjs');
const { prepareSharedCommunityStoredRequest } = require('./friends-common-community-stored-request.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = () => new Error('Shared Community proof unavailable');

// Read both directional actions from one protected snapshot. The peer action
// is still only a candidate; a fresh Host-attested v3 reply must be verified
// before any shared-Community card can be shown.
async function readSharedCommunityProofInput(tx, { consent: scopeInput, scope,
  localDeviceId, peerDeviceId, policyRevision, policyDigest, nonce,
  nowMs, expiresAtMs, currentEpisode }) {
  if (typeof tx?.getState !== 'function' || typeof currentEpisode !== 'function' ||
      ![localDeviceId, peerDeviceId].every(id)) throw unavailable();
  const consent = consentScope(scopeInput);
  const own = await readAcceptedLocalSharedCommunityAction(tx,
    { consent, relayId: scope?.relayId, generationId: scope?.generationId,
      friendsDeviceId: localDeviceId, currentEpisode });
  const peer = await readSharedCommunityPeerCandidate(tx,
    { localProfileId: consent.localProfileId, peerProfileId: consent.peerProfileId,
      peerDeviceId, relayId: scope?.relayId, generationId: scope?.generationId });
  const episode = await currentEpisode(tx, consent);
  if (!own || !peer || !id(episode) || own.episodeId !== episode ||
      peer.episodeId !== episode || peer.action.state !== 'active') throw unavailable();
  const storedRequest = prepareSharedCommunityStoredRequest({ scope,
    localAction: own.action, peerAction: peer.action,
    localProfileId: consent.localProfileId, peerProfileId: consent.peerProfileId,
    localDeviceId, peerDeviceId, policyRevision, policyDigest, nonce, nowMs, expiresAtMs });
  return { storedRequest, episodeId: episode, ownRevision: own.action.revision,
    peerRevision: peer.action.revision, peerPacketDigest: peer.packetDigest };
}

function sameSharedCommunityProofInput(left, right) {
  return Boolean(left && right && left.episodeId === right.episodeId &&
    left.ownRevision === right.ownRevision && left.peerRevision === right.peerRevision &&
    left.peerPacketDigest === right.peerPacketDigest &&
    JSON.stringify(left.storedRequest) === JSON.stringify(right.storedRequest));
}

module.exports = { readSharedCommunityProofInput, sameSharedCommunityProofInput };
