'use strict';

const { createHash } = require('node:crypto');

// Representation only. Signature, Host ancestry and pinned roster verification
// belong to the separate qualified verifier; this never grants a route.
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const canonical = value => {
  try { return JSON.stringify(value); } catch { return null; }
};
const edgeProof = (proof, originProtocol) => proof && typeof proof === 'object' &&
  proof.version === (originProtocol === 6 ? 1 : 2) &&
  (originProtocol === 6 ? !Object.hasOwn(proof, 'originProtocol') : proof.originProtocol === 7);

function wrapHistoricalF6Decision(record) {
  if (!exact(record, ['version', 'scope', 'genesis', 'transfers', 'pending', 'closure']) ||
      record.version !== 1 || !Array.isArray(record.transfers) ||
      record.transfers.length > 16 || !edgeProof(record.genesis, 6)) return null;
  const transfers = [];
  for (const entry of record.transfers) {
    if (!exact(entry, ['intent', 'requesterAck', 'confirmation']) ||
        !edgeProof(entry.intent, 6) || !edgeProof(entry.requesterAck, 6) ||
        !edgeProof(entry.confirmation, 6)) return null;
    transfers.push({ originProtocol: 6, intent: entry.intent,
      requesterAck: entry.requesterAck, confirmation: entry.confirmation });
  }
  let pending = null;
  if (record.pending !== null) {
    const acknowledged = exact(record.pending, ['intent', 'requesterAck']);
    const intent = acknowledged ? record.pending.intent : record.pending;
    const requesterAck = acknowledged ? record.pending.requesterAck : null;
    if (!edgeProof(intent, 6) || (requesterAck !== null && !edgeProof(requesterAck, 6))) return null;
    pending = { originProtocol: 6, intent, requesterAck };
  }
  const closure = record.closure === null ? null :
    { originProtocol: 6, proof: record.closure };
  if (closure !== null && !edgeProof(closure.proof, 6)) return null;
  return { version: 2, scope: record.scope,
    genesis: { originProtocol: 6, proof: record.genesis }, transfers, pending, closure };
}

function canonicalMixedDecisionChain(record) {
  if (!exact(record, ['version', 'scope', 'genesis', 'transfers', 'pending', 'closure']) ||
      record.version !== 2 || !exact(record.scope,
        ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest']) ||
      !exact(record.genesis, ['originProtocol', 'proof']) ||
      ![6, 7].includes(record.genesis.originProtocol) ||
      !edgeProof(record.genesis.proof, record.genesis.originProtocol) ||
      !Array.isArray(record.transfers) || record.transfers.length > 16 ||
      (record.pending !== null && record.closure !== null)) return null;
  let priorProtocol = record.genesis.originProtocol;
  for (const edge of record.transfers) {
    if (!exact(edge, ['originProtocol', 'intent', 'requesterAck', 'confirmation']) ||
        ![6, 7].includes(edge.originProtocol) ||
        (priorProtocol === 7 && edge.originProtocol !== 7) ||
        ![edge.intent, edge.requesterAck, edge.confirmation].every(proof =>
          edgeProof(proof, edge.originProtocol)) ||
        (edge.originProtocol === 7 && [edge.intent, edge.requesterAck,
          edge.confirmation].some(proof => proof.predecessorProtocol !== priorProtocol))) return null;
    priorProtocol = edge.originProtocol;
  }
  if (record.pending !== null && (!exact(record.pending,
    ['originProtocol', 'intent', 'requesterAck']) ||
    ![6, 7].includes(record.pending.originProtocol) ||
    (priorProtocol === 7 && record.pending.originProtocol !== 7) ||
    !edgeProof(record.pending.intent, record.pending.originProtocol) ||
    (record.pending.requesterAck !== null &&
      !edgeProof(record.pending.requesterAck, record.pending.originProtocol)) ||
    (record.pending.originProtocol === 7 &&
      (record.pending.intent.predecessorProtocol !== priorProtocol ||
       (record.pending.requesterAck !== null &&
        record.pending.requesterAck.predecessorProtocol !== priorProtocol))))) return null;
  if (record.closure !== null && (!exact(record.closure, ['originProtocol', 'proof']) ||
    ![6, 7].includes(record.closure.originProtocol) ||
    (priorProtocol === 7 && record.closure.originProtocol !== 7) ||
    !edgeProof(record.closure.proof, record.closure.originProtocol) ||
    (record.closure.originProtocol === 7 &&
      record.closure.proof.predecessorProtocol !== priorProtocol))) return null;
  const wire = canonical(record);
  const ordered = { version: 2, scope: Object.fromEntries(
    ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'].map(name =>
      [name, record.scope[name]])),
    genesis: { originProtocol: record.genesis.originProtocol, proof: record.genesis.proof },
    transfers: record.transfers.map(edge => ({ originProtocol: edge.originProtocol,
      intent: edge.intent, requesterAck: edge.requesterAck,
      confirmation: edge.confirmation })),
    pending: record.pending === null ? null : { originProtocol: record.pending.originProtocol,
      intent: record.pending.intent, requesterAck: record.pending.requesterAck },
    closure: record.closure === null ? null : { originProtocol: record.closure.originProtocol,
      proof: record.closure.proof } };
  return typeof wire === 'string' && wire === canonical(ordered) &&
    Buffer.byteLength(wire) <= 32768 ? wire : null;
}

function mixedDecisionChainDigest(record) {
  const wire = canonicalMixedDecisionChain(record);
  return wire === null ? null : createHash('sha256').update(wire).digest('hex');
}

module.exports = { wrapHistoricalF6Decision, canonicalMixedDecisionChain,
  mixedDecisionChainDigest };
