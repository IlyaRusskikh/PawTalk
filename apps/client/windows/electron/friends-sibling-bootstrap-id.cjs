'use strict';

const { createHash } = require('node:crypto');

function siblingBootstrapEnvelopeId({ digest, generationId, senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId }) {
  const fields = [digest, generationId, senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId];
  if (!fields.every(value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)) || senderProfileId === recipientProfileId) {
    throw new TypeError('Invalid Friends Signal bootstrap address');
  }
  return createHash('sha256').update('pawtalk-friends-sibling-bootstrap-envelope-v1\0')
    .update(fields.join(''), 'hex').digest('hex');
}

module.exports = { siblingBootstrapEnvelopeId };
