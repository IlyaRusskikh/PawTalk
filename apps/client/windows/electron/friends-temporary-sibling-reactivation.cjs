'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const temporarySiblingApprovalNamespace = 'friends-temp-renewal-approval';
const temporarySiblingApprovalKey = row => [row.localProfileId, row.localDeviceId, row.digest].join('.');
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

async function readTemporarySiblingApproval(tx, row, nowMs) {
  const raw = await tx.getState(temporarySiblingApprovalNamespace, temporarySiblingApprovalKey(row));
  if (raw === null) return null;
  let encoded;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 4096) throw new Error('Invalid temporary renewal approval');
    const saved = JSON.parse(raw.toString('utf8'));
    const offer = readTemporarySiblingReactivationOffer(saved?.offer, row, saved?.approvedAtMs);
    const vote = readTemporarySiblingReactivationVote(saved?.vote);
    if (!offer || !vote || vote.anchorDigest !== row.digest || vote.digest !== offer.digest ||
        !time(nowMs) || saved.approvedAtMs > nowMs) throw new Error('Invalid temporary renewal approval');
    const approval = { predecessor: row, offer, vote, approvedAtMs: saved.approvedAtMs };
    encoded = Buffer.from(JSON.stringify(approval));
    if (!encoded.equals(raw)) throw new Error('Invalid temporary renewal approval');
    return approval;
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    encoded?.fill(0);
  }
}

module.exports = { readTemporarySiblingReactivationOffer, temporarySiblingReactivationVoteFrame, readTemporarySiblingReactivationVote,
  readTemporarySiblingApproval, temporarySiblingApprovalKey, temporarySiblingApprovalNamespace };
