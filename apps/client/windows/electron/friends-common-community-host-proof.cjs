'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const domain = 'pawtalk-community-disclosure-client-attestation-v1';
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const hex32 = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const hex64 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...fields].sort().join(',');
const scopeFields = ['project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'];
const headFields = ['sequence', 'operationId', 'authorityDigest'];
const artifactFields = ['schema', 'scope', 'head', 'requestDigest', 'proofNonce',
  'expiresAtMs', 'issuerKeyId', 'signature'];
const requestFields = ['serverId', 'cutoverDigest', 'relayId', 'generationId', 'policyRevision',
  'policyDigest', 'nonce', 'expiresAtMs', 'first', 'second'];
const proofFields = ['serverId', 'cutoverDigest', 'policyRevision', 'policyDigest',
  'requestDigest', 'nonce', 'first', 'second', 'expiresAtMs'];
const partyFields = ['friendsProfileId', 'friendsDeviceId', 'friendsRosterHead', 'grantId',
  'communityProfileId', 'communityDeviceId', 'signature'];

function validScope(scope) {
  return exact(scope, scopeFields) && /^pawtalk-[a-f0-9]{12}$/.test(scope.project) &&
    hex32(scope.serverId) && ['cutoverDigest', 'relayId', 'generationId'].every(key => hex64(scope[key]));
}

function validHead(head) {
  return exact(head, headFields) && Number.isSafeInteger(head.sequence) && head.sequence > 0 &&
    hex64(head.operationId) && hex64(head.authorityDigest);
}

function equalFields(left, right, fields) {
  return fields.every(key => left[key] === right[key]);
}

function validParty(party, signed) {
  return exact(party, partyFields) && ['friendsProfileId', 'friendsDeviceId',
    'friendsRosterHead', 'communityProfileId', 'communityDeviceId'].every(key => hex64(party[key])) &&
    typeof party.grantId === 'string' && party.grantId.length > 0 && party.grantId.length <= 128 &&
    (signed ? typeof party.signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(party.signature) :
      party.signature === '');
}

function commonCommunityConsentFrame(request) {
  return signatureFrame('pawtalk-common-community-disclosure-v2',
    request.serverId, request.cutoverDigest, request.relayId, request.generationId,
    String(request.policyRevision), request.policyDigest, request.nonce, String(request.expiresAtMs),
    ...['first', 'second'].flatMap(side => partyFields.filter(field => field !== 'signature')
      .map(field => request[side][field])));
}

// This verifies only the independent Host signature and its exact response
// binding. The caller still verifies both Community consents, the signed
// friendship episode, current local closures, and its own pinned Host key.
function verifyCommonCommunityHostProof({ artifact, pinnedPublicKey, expectedScope,
  expectedRequestDigest, expectedProofNonce, proofExpiresAtMs, nowMs }) {
  if (!exact(artifact, artifactFields) || artifact.schema !== 1 ||
      !validScope(artifact.scope) || !validScope(expectedScope) ||
      !equalFields(artifact.scope, expectedScope, scopeFields) || !validHead(artifact.head) ||
      !hex64(expectedRequestDigest) || !hex64(expectedProofNonce) ||
      artifact.requestDigest !== expectedRequestDigest || artifact.proofNonce !== expectedProofNonce ||
      !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(proofExpiresAtMs) ||
      !Number.isSafeInteger(artifact.expiresAtMs) || artifact.expiresAtMs <= nowMs ||
      artifact.expiresAtMs > nowMs + 5000 || artifact.expiresAtMs > proofExpiresAtMs ||
      !Buffer.isBuffer(pinnedPublicKey) || pinnedPublicKey.length !== 32 ||
      artifact.issuerKeyId !== createHash('sha256').update(pinnedPublicKey).digest('hex') ||
      typeof artifact.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(artifact.signature)) return false;
  const signature = Buffer.from(artifact.signature, 'base64url');
  if (signature.length !== 64 || signature.toString('base64url') !== artifact.signature) return false;
  const frame = signatureFrame(domain, ...scopeFields.map(key => artifact.scope[key]),
    String(artifact.head.sequence), artifact.head.operationId, artifact.head.authorityDigest,
    artifact.requestDigest, artifact.proofNonce, String(artifact.expiresAtMs), artifact.issuerKeyId);
  try {
    const key = createPublicKey({ key: Buffer.concat([spkiPrefix, pinnedPublicKey]), format: 'der', type: 'spki' });
    return verify(null, frame, key, signature);
  } catch { return false; }
}

// Binding is necessary but does not authorize disclosure: Community-device
// signatures, current membership and the friendship episode are separate gates.
function verifyCommonCommunityReplyBinding({ request, proof, hostAttestation,
  pinnedHostKey, expectedScope, nowMs }) {
  if (!exact(request, requestFields) || !exact(proof, proofFields) ||
      !validScope(expectedScope) || !hex64(request.policyDigest) || !hex64(request.nonce) ||
      !Number.isSafeInteger(request.policyRevision) || request.policyRevision < 1 ||
      !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(request.expiresAtMs) ||
      request.expiresAtMs <= nowMs || request.expiresAtMs > nowMs + 60_000 ||
      !Number.isSafeInteger(proof.expiresAtMs) || proof.expiresAtMs <= nowMs ||
      proof.expiresAtMs > request.expiresAtMs ||
      request.serverId !== expectedScope.serverId || request.cutoverDigest !== expectedScope.cutoverDigest ||
      request.relayId !== expectedScope.relayId || request.generationId !== expectedScope.generationId ||
      request.first?.friendsProfileId >= request.second?.friendsProfileId ||
      !validParty(request.first, true) || !validParty(request.second, true) ||
      !validParty(proof.first, false) || !validParty(proof.second, false) ||
      !equalFields(proof, request, ['serverId', 'cutoverDigest', 'policyRevision', 'policyDigest', 'nonce']) ||
      !equalFields(proof.first, request.first, partyFields.filter(field => field !== 'signature')) ||
      !equalFields(proof.second, request.second, partyFields.filter(field => field !== 'signature'))) return false;
  const consentFrame = commonCommunityConsentFrame(request);
  const boundFrame = signatureFrame('pawtalk-common-community-proof-request-v2',
    Buffer.from(consentFrame).toString('utf8'), request.first.signature, request.second.signature);
  const digest = createHash('sha256').update(boundFrame).digest('hex');
  return proof.requestDigest === digest && verifyCommonCommunityHostProof({ artifact: hostAttestation,
    pinnedPublicKey: pinnedHostKey, expectedScope, expectedRequestDigest: digest,
    expectedProofNonce: proof.nonce, proofExpiresAtMs: proof.expiresAtMs, nowMs });
}


// The trusted resolver reads current Community device evidence from the
// protected Client state. The friendship callback checks original accepted
// proofs and local closure records. Neither callback may be supplied by IPC or
// by the Relay. The result is a momentary display decision, not a durable grant.
async function verifyCommonCommunityClientDisclosure({ request, proof, hostAttestation,
  pinnedHostKey, expectedScope, resolveCurrentCommunityDevice, verifyAcceptedFriendship,
  requireCurrent, clock = Date.now }) {
  try {
    if (typeof resolveCurrentCommunityDevice !== 'function' ||
        typeof verifyAcceptedFriendship !== 'function' || typeof requireCurrent !== 'function' ||
        typeof clock !== 'function' || requireCurrent() !== true) return false;
    const started = clock();
    if (!verifyCommonCommunityReplyBinding({ request, proof, hostAttestation,
      pinnedHostKey, expectedScope, nowMs: started })) return false;
    const frame = commonCommunityConsentFrame(request);
    for (const party of [request.first, request.second]) {
      const current = await resolveCurrentCommunityDevice({ serverId: request.serverId,
        cutoverDigest: request.cutoverDigest, communityProfileId: party.communityProfileId,
        communityDeviceId: party.communityDeviceId });
      const key = current?.publicKey;
      if (current?.communityProfileId !== party.communityProfileId ||
          current?.communityDeviceId !== party.communityDeviceId || current?.current !== true ||
          !Buffer.isBuffer(key) || key.length !== 32 ||
          createHash('sha256').update(key).digest('hex') !== party.communityDeviceId) return false;
      const signature = Buffer.from(party.signature, 'base64url');
      if (signature.length !== 64 || signature.toString('base64url') !== party.signature ||
          !verify(null, frame, createPublicKey({ key: Buffer.concat([spkiPrefix, key]),
            format: 'der', type: 'spki' }), signature)) return false;
    }
    if (await verifyAcceptedFriendship({ first: request.first, second: request.second,
      relayId: request.relayId, generationId: request.generationId }) !== true) return false;
    const finished = clock();
    return requireCurrent() === true && finished >= started &&
      verifyCommonCommunityReplyBinding({ request, proof, hostAttestation,
        pinnedHostKey, expectedScope, nowMs: finished });
  } catch { return false; }
}

module.exports = { validScope, verifyCommonCommunityHostProof, verifyCommonCommunityReplyBinding,
  verifyCommonCommunityClientDisclosure, commonCommunityConsentFrame };
