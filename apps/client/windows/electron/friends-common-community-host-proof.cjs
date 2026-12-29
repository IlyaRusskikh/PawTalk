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

module.exports = { verifyCommonCommunityHostProof };
