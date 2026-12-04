'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = (input, fields) => input !== null && typeof input === 'object' && !Array.isArray(input) &&
  Reflect.ownKeys(input).length === fields.length && fields.every(field => Object.hasOwn(input, field));

function readTemporarySiblingReactivationOffer(input, expected, nowMs) {
  if (!exact(input, ['digest', 'peerProfileId', 'peerDeviceId', 'challengeExpiresAtMs', 'routeExpiresAtMs',
    'localRosterHead', 'peerRosterHead']) || !expected || !time(nowMs)) return null;
  const { digest, peerProfileId, peerDeviceId, challengeExpiresAtMs, routeExpiresAtMs, localRosterHead, peerRosterHead } = input;
  if (![digest, expected.digest, peerProfileId, peerDeviceId, localRosterHead, peerRosterHead].every(id) ||
      digest === expected.digest || peerProfileId !== expected.peerProfileId || peerDeviceId !== expected.peerDeviceId ||
      localRosterHead !== expected.rosterHeads?.localRosterHead || peerRosterHead !== expected.rosterHeads?.peerRosterHead ||
      !time(challengeExpiresAtMs) || !time(routeExpiresAtMs) || nowMs >= challengeExpiresAtMs ||
      challengeExpiresAtMs >= routeExpiresAtMs) return null;
  return Object.freeze({ digest, peerProfileId, peerDeviceId, challengeExpiresAtMs, routeExpiresAtMs, localRosterHead, peerRosterHead });
}

function temporarySiblingReactivationVoteFrame({ room, predecessor, digest, profileId, deviceId } = {}) {
  if (![room?.relayId, room?.generationId, predecessor, digest, profileId, deviceId].every(id) || predecessor === digest) return null;
  return signatureFrame('pawtalk-temporary-sibling-reactivation-vote-v1', room.relayId, room.generationId,
    predecessor, digest, profileId, deviceId);
}

function readTemporarySiblingReactivationVote(input) {
  if (!exact(input, ['anchorDigest', 'digest', 'signature'])) return null;
  const { anchorDigest, digest, signature } = input;
  if (!id(anchorDigest) || !id(digest) || digest === anchorDigest || typeof signature !== 'string' ||
      signature.length !== 86 || /[^A-Za-z0-9_-]/.test(signature)) return null;
  const raw = Buffer.from(signature, 'base64url');
  return raw.length === 64 && raw.toString('base64url') === signature ? Object.freeze({ anchorDigest, digest, signature }) : null;
}

module.exports = { readTemporarySiblingReactivationOffer, temporarySiblingReactivationVoteFrame, readTemporarySiblingReactivationVote };
