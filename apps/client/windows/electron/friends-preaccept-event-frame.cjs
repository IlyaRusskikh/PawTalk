'use strict';

const { createHash } = require('node:crypto');

const eventPlaintextBytes = 1200;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// The authenticated Signal address and this digest bind the compact plaintext
// to the exact route, original request, audience and immutable event ID. The
// receiver reconstructs the same direction from its own verified route.
function eventBinding({ relayId, generationId, senderId, senderDeviceId,
  recipientId, recipientDeviceId, requestId, eventId }) {
  const fields = [relayId, generationId, senderId, senderDeviceId,
    recipientId, recipientDeviceId, requestId, eventId];
  if (!fields.every(hex) || senderId === recipientId) throw new Error('Invalid preaccept event binding');
  return createHash('sha256').update('pawtalk-preaccept-event-binding-v2\0')
    .update(JSON.stringify(fields)).digest('hex');
}

function encodeEvent({ scope, targetDeviceId, eventId, proof }) {
  const binding = eventBinding({ relayId: scope.relayId, generationId: scope.generationId,
    senderId: scope.localProfileId, senderDeviceId: scope.localDeviceId,
    recipientId: scope.peerProfileId, recipientDeviceId: targetDeviceId,
    requestId: scope.requestId, eventId });
  const raw = Buffer.from(JSON.stringify({ version: 2, type: 'preaccept-event', binding, proof }));
  try {
    if (raw.length > eventPlaintextBytes) throw new Error('Preaccept event exceeds fixed plaintext size');
    const padded = Buffer.alloc(eventPlaintextBytes, 0x20);
    raw.copy(padded);
    return padded;
  } finally { raw.fill(0); }
}

module.exports = { eventPlaintextBytes, eventBinding, encodeEvent };
