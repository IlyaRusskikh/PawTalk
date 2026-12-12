'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const fields = [
  'version', 'relayId', 'generationId', 'operationId',
  'firstProfileId', 'firstDeviceId', 'secondProfileId', 'secondDeviceId',
  'predecessorDigest', 'predecessorFence', 'firstRevision', 'secondRevision',
  'firstGrantId', 'secondGrantId', 'firstRosterHead', 'secondRosterHead',
  'scope', 'policyDigest', 'challenge', 'challengeExpiresAtMs', 'leaseExpiresAtMs',
  'digest',
];
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isSafeNonnegative = value => Number.isSafeInteger(value) && value >= 0;

// Canonicality and digest do not authenticate the Relay. The caller must
// authenticate the pinned Relay response and current authority separately.
function canonicalRelayReauthOffer(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).sort().join(',') !== fields.slice().sort().join(',') || input.version !== 1 ||
      ![input.relayId, input.generationId, input.operationId, input.firstProfileId,
        input.firstDeviceId, input.secondProfileId, input.secondDeviceId,
        input.predecessorDigest, input.firstGrantId, input.secondGrantId,
        input.firstRosterHead, input.secondRosterHead, input.policyDigest,
        input.challenge, input.digest].every(isId) ||
      input.firstProfileId >= input.secondProfileId ||
      ![input.predecessorFence, input.firstRevision, input.secondRevision,
        input.challengeExpiresAtMs, input.leaseExpiresAtMs].every(isSafeNonnegative) ||
      input.challengeExpiresAtMs === 0 || input.leaseExpiresAtMs <= input.challengeExpiresAtMs ||
      input.scope !== 'direct-text') return null;
  const frame = signatureFrame('pawtalk-relay-direct-pair-reauthorization-v1', '1',
    input.relayId, input.generationId, input.operationId,
    input.firstProfileId, input.firstDeviceId, input.secondProfileId, input.secondDeviceId,
    input.predecessorDigest, String(input.predecessorFence),
    String(input.firstRevision), String(input.secondRevision),
    input.firstGrantId, input.secondGrantId, input.firstRosterHead, input.secondRosterHead,
    input.scope, input.policyDigest, input.challenge,
    String(input.challengeExpiresAtMs), String(input.leaseExpiresAtMs));
  const digest = createHash('sha256').update(frame).digest('hex');
  return digest === input.digest ? Object.freeze({ ...input }) : null;
}

function relayReauthOfferMatchesLocalTerms(offer, terms) {
  const canonical = canonicalRelayReauthOffer(offer);
  if (!canonical || !terms) return false;
  const first = terms.localProfileId === canonical.firstProfileId;
  const local = first ? [canonical.firstProfileId, canonical.firstDeviceId,
    canonical.firstGrantId, canonical.firstRosterHead, canonical.firstRevision,
    canonical.secondRevision] : [canonical.secondProfileId, canonical.secondDeviceId,
    canonical.secondGrantId, canonical.secondRosterHead, canonical.secondRevision,
    canonical.firstRevision];
  const peer = first ? [canonical.secondProfileId, canonical.secondDeviceId,
    canonical.secondGrantId, canonical.secondRosterHead] :
    [canonical.firstProfileId, canonical.firstDeviceId,
      canonical.firstGrantId, canonical.firstRosterHead];
  return terms.offerDigest === canonical.digest && terms.operationId === canonical.operationId &&
    terms.predecessorDigest === canonical.predecessorDigest &&
    terms.predecessorFence === canonical.predecessorFence &&
    terms.route?.relayId === canonical.relayId && terms.route?.generationId === canonical.generationId &&
    terms.scope === canonical.scope && terms.challengeExpiresAtMs === canonical.challengeExpiresAtMs &&
    terms.leaseExpiresAtMs === canonical.leaseExpiresAtMs &&
    [terms.localProfileId, terms.localDeviceId, terms.localGrantId,
      terms.localRosterHead, terms.sendRevision, terms.receiveRevision].every((value, i) => value === local[i]) &&
    [terms.peerProfileId, terms.peerDeviceId, terms.peerGrantId,
      terms.peerRosterHead].every((value, i) => value === peer[i]);
}

module.exports = { canonicalRelayReauthOffer, relayReauthOfferMatchesLocalTerms };
