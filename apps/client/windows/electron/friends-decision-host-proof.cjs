'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const domain = schema => `pawtalk-friend-decision-host-attestation-v${schema}`;
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const hex32 = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const hex64 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...fields].sort().join(',');
const scopeFields = ['project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'];
const headFields = ['revision', 'operation', 'digest'];
const decisionFields = ['requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
  'currentDeviceId', 'epoch', 'headDigest', 'phase', 'pendingDigest', 'ackDigest', 'closedAtMs'];
const artifactFields = ['schema', 'scope', 'head', 'decision', 'clientNonce',
  'expiresAtMs', 'issuerKeyId', 'signature'];
const lineageFields = ['predecessorHead', 'transitionHead', 'approvalDigest'];

function validScope(scope) {
  return exact(scope, scopeFields) && /^pawtalk-[a-f0-9]{12}$/.test(scope.project) &&
    hex32(scope.serverId) && ['cutoverDigest', 'relayId', 'generationId'].every(key => hex64(scope[key]));
}
function validHead(head) {
  return exact(head, headFields) && Number.isSafeInteger(head.revision) && head.revision > 0 &&
    hex64(head.operation) && hex64(head.digest);
}
function validLineage(lineage, current) {
  return exact(lineage, lineageFields) && validHead(lineage.predecessorHead) &&
    validHead(lineage.transitionHead) && hex64(lineage.approvalDigest) &&
    lineage.transitionHead.revision === lineage.predecessorHead.revision + 1 &&
    current.revision >= lineage.transitionHead.revision;
}
const lineageValues = lineage => [lineage.predecessorHead, lineage.transitionHead]
  .flatMap(head => [String(head.revision), head.operation, head.digest])
  .concat(lineage.approvalDigest);
const sameLineage = (left, right) => left.approvalDigest === right.approvalDigest &&
  ['predecessorHead', 'transitionHead'].every(part => headFields.every(field =>
    left[part][field] === right[part][field]));
function validDecision(decision) {
  if (!exact(decision, decisionFields) || !['requesterId', 'requestId', 'friendRequestDigest',
    'recipientId', 'currentDeviceId', 'headDigest'].every(key => hex64(decision[key])) ||
    decision.requesterId === decision.recipientId || !Number.isSafeInteger(decision.epoch) ||
    decision.epoch < 0 || decision.epoch > 17 || !Number.isSafeInteger(decision.closedAtMs) ||
    decision.closedAtMs < 0) return false;
  switch (decision.phase) {
    case 'PENDING': return decision.epoch === 0 && decision.pendingDigest === '' &&
      decision.ackDigest === '' && decision.closedAtMs === 0;
    case 'ACTIVE': return decision.epoch > 0 && decision.pendingDigest === '' &&
      decision.ackDigest === '' && decision.closedAtMs === 0;
    case 'TRANSFERRING': return decision.epoch > 0 && hex64(decision.pendingDigest) &&
      (decision.ackDigest === '' || hex64(decision.ackDigest)) && decision.closedAtMs === 0;
    case 'CLOSED': return decision.epoch > 0 && decision.pendingDigest === '' &&
      decision.ackDigest === '' && decision.closedAtMs > 0;
    default: return false;
  }
}

// Host freshness is one input to authorization. The caller must separately
// verify the signed Client chain, independent monotone pin, exact current
// roster and all historical holders before an accept or withdraw outcome.
function verifyFriendDecisionHostProof({ artifact, pinnedPublicKey, expectedScope,
  expectedRequesterId, expectedRequestId, expectedRequestDigest, expectedClientNonce, nowMs,
  expectedSchema = 1, expectedLineage }) {
  const lineageRequired = expectedSchema >= 3;
  const expectedFields = lineageRequired ? [...artifactFields, 'lineage'] : artifactFields;
  if (![1, 2, 3, 4].includes(expectedSchema) || !exact(artifact, expectedFields) || artifact.schema !== expectedSchema ||
    !validScope(artifact.scope) || !validScope(expectedScope) ||
    !scopeFields.every(field => artifact.scope[field] === expectedScope[field]) ||
    !validHead(artifact.head) || !validDecision(artifact.decision) ||
    (lineageRequired && (!validLineage(artifact.lineage, artifact.head) ||
      !validLineage(expectedLineage, artifact.head) ||
      !sameLineage(artifact.lineage, expectedLineage))) ||
    (!lineageRequired && expectedLineage !== undefined) ||
    !hex64(expectedRequesterId) || !hex64(expectedRequestId) || !hex64(expectedRequestDigest) ||
    artifact.decision.requesterId !== expectedRequesterId ||
    artifact.decision.requestId !== expectedRequestId ||
    artifact.decision.friendRequestDigest !== expectedRequestDigest ||
    !hex64(expectedClientNonce) || artifact.clientNonce !== expectedClientNonce ||
    !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(artifact.expiresAtMs) ||
    artifact.expiresAtMs <= nowMs || artifact.expiresAtMs > nowMs + 5000 ||
    !Buffer.isBuffer(pinnedPublicKey) || pinnedPublicKey.length !== 32 ||
    artifact.issuerKeyId !== createHash('sha256').update(pinnedPublicKey).digest('hex') ||
    typeof artifact.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(artifact.signature)) return false;
  const signature = Buffer.from(artifact.signature, 'base64url');
  if (signature.length !== 64 || signature.toString('base64url') !== artifact.signature) return false;
  const decision = artifact.decision;
  const frame = signatureFrame(domain(artifact.schema), ...scopeFields.map(key => artifact.scope[key]),
    String(artifact.head.revision), artifact.head.operation, artifact.head.digest,
    ...(lineageRequired ? lineageValues(artifact.lineage) : []),
    ...decisionFields.map(key => ['epoch', 'closedAtMs'].includes(key) ? String(decision[key]) : decision[key]),
    artifact.clientNonce, String(artifact.expiresAtMs), artifact.issuerKeyId);
  try {
    const key = createPublicKey({ key: Buffer.concat([spkiPrefix, pinnedPublicKey]), format: 'der', type: 'spki' });
    return verify(null, frame, key, signature);
  } catch { return false; }
}

module.exports = { verifyFriendDecisionHostProof };
