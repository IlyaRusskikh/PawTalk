'use strict';

const { createHash } = require('node:crypto');

// Structural carry commitment only. Signature, roster and Host authority
// checks must precede persistence and are not supplied by this codec.
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const scopeFields = ['relayId', 'generationId', 'requesterId', 'recipientId', 'requestId', 'requestDigest'];

function prepareDecisionLineageEdge({ scope, predecessorProtocol, originProtocol,
  intent, requesterAck, confirmation }) {
  if (!exact(scope, scopeFields) || scopeFields.some(field => !hex(scope[field])) ||
      scope.requesterId === scope.recipientId || ![6, 7].includes(predecessorProtocol) ||
      ![6, 7].includes(originProtocol) || (predecessorProtocol === 7 && originProtocol !== 7) ||
      !intent || !requesterAck || !confirmation ||
      [intent, requesterAck, confirmation].some(proof => proof.version !==
        (originProtocol === 6 ? 1 : 2) ||
        (originProtocol === 7 && (proof.originProtocol !== 7 ||
          proof.predecessorProtocol !== predecessorProtocol))) ||
      !Number.isInteger(intent.fromEpoch) || intent.fromEpoch < 1 ||
      intent.fromEpoch >= 17 || intent.toEpoch !== intent.fromEpoch + 1 ||
      requesterAck.fromEpoch !== intent.fromEpoch || requesterAck.toEpoch !== intent.toEpoch ||
      requesterAck.predecessor !== intent.predecessor ||
      requesterAck.intentDigest !== digest(intent) ||
      confirmation.transferDigest !== digest(intent) ||
      confirmation.requesterAckDigest !== digest(requesterAck) ||
      !hex(intent.predecessor) || !hex(intent.rosterHead) ||
      !hex(confirmation.transferDigest) || !hex(confirmation.requesterAckDigest)) return null;
  const edge = { version: 1, scope, predecessorProtocol, originProtocol,
    fromEpoch: intent.fromEpoch, toEpoch: intent.toEpoch,
    predecessorHead: intent.predecessor, successorHead: digest(confirmation),
    rosterHead: intent.rosterHead, intent, requesterAck, confirmation };
  const wire = JSON.stringify(edge);
  return Buffer.byteLength(wire) <= 8192 ? { edge, wire, digest: digest(edge) } : null;
}

module.exports = { prepareDecisionLineageEdge };
