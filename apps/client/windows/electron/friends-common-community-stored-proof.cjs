'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { commonCommunityConsentFrame, validScope, verifyCommonCommunityHostProof } =
  require('./friends-common-community-host-proof.cjs');

const hex64 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...fields].sort().join(',');
const partyFields = ['friendsProfileId', 'friendsDeviceId', 'friendsRosterHead', 'grantId',
  'communityProfileId', 'communityDeviceId', 'signature'];
const baseFields = ['serverId', 'cutoverDigest', 'relayId', 'generationId', 'policyRevision',
  'policyDigest', 'nonce', 'expiresAtMs', 'first', 'second'];
const storedFields = ['version', 'request', 'firstRevision', 'secondRevision'];
const proofFields = ['version', 'requestDigest', 'nonce', 'first', 'second', 'firstRevision',
  'secondRevision', 'expiresAtMs', 'authorityHead'];
const sameFields = (left, right, fields) => fields.every(key => left[key] === right[key]);

function validParty(party) {
  return exact(party, partyFields) && ['friendsProfileId', 'friendsDeviceId', 'friendsRosterHead',
    'communityProfileId', 'communityDeviceId'].every(key => hex64(party[key])) &&
    typeof party.grantId === 'string' && party.grantId.length > 0 && party.grantId.length <= 128 &&
    party.signature === '';
}

function storedRequestDigest(stored) {
  const base = stored?.request;
  if (!exact(stored, storedFields) || stored.version !== 3 || !positive(stored.firstRevision) ||
      !positive(stored.secondRevision) || !exact(base, baseFields) ||
      !/^[a-f0-9]{32}$/.test(base.serverId) ||
      !['cutoverDigest', 'relayId', 'generationId', 'policyDigest', 'nonce'].every(key => hex64(base[key])) ||
      !positive(base.policyRevision) || !positive(base.expiresAtMs) ||
      !validParty(base.first) || !validParty(base.second) ||
      base.first.friendsProfileId >= base.second.friendsProfileId ||
      base.first.communityProfileId === base.second.communityProfileId ||
      base.first.communityDeviceId === base.second.communityDeviceId) return null;
  const frame = commonCommunityConsentFrame(base);
  const bound = signatureFrame('pawtalk-common-community-stored-request-v3', '3',
    Buffer.from(frame).toString('utf8'), String(stored.firstRevision), String(stored.secondRevision));
  return createHash('sha256').update(bound).digest('hex');
}

// The Relay's v3 answer is a momentary Host-attested view of two durable,
// directional consents. It is never a grant and does not replace local
// friendship, closure, consent or current-route checks at the call site.
function verifyCommonCommunityStoredReply({ storedRequest, proof, hostAttestation,
  pinnedHostKey, expectedScope, nowMs }) {
  const digest = storedRequestDigest(storedRequest);
  const base = storedRequest?.request;
  if (!digest || !validScope(expectedScope) || !exact(proof, proofFields) || proof.version !== 3 ||
      !positive(nowMs) || base.serverId !== expectedScope.serverId ||
      base.cutoverDigest !== expectedScope.cutoverDigest || base.relayId !== expectedScope.relayId ||
      base.generationId !== expectedScope.generationId ||
      base.expiresAtMs <= nowMs || base.expiresAtMs > nowMs + 60_000 ||
      proof.requestDigest !== digest || proof.nonce !== base.nonce ||
      proof.firstRevision !== storedRequest.firstRevision ||
      proof.secondRevision !== storedRequest.secondRevision ||
      !positive(proof.expiresAtMs) || proof.expiresAtMs <= nowMs || proof.expiresAtMs > base.expiresAtMs ||
      !validParty(proof.first) || !validParty(proof.second) ||
      !sameFields(proof.first, base.first, partyFields) ||
      !sameFields(proof.second, base.second, partyFields) ||
      !exact(proof.authorityHead, ['sequence', 'operationId', 'authorityDigest']) ||
      !hostAttestation || !hostAttestation.head ||
      !sameFields(proof.authorityHead, hostAttestation.head,
        ['sequence', 'operationId', 'authorityDigest'])) return false;
  return verifyCommonCommunityHostProof({ artifact: hostAttestation,
    pinnedPublicKey: pinnedHostKey, expectedScope, expectedRequestDigest: digest,
    expectedProofNonce: base.nonce, proofExpiresAtMs: proof.expiresAtMs, nowMs });
}

module.exports = { storedRequestDigest, verifyCommonCommunityStoredReply };
