'use strict';

const { createHash } = require('node:crypto');

const namespace = 'dm-temp-incoming-text';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const revision = value => Number.isSafeInteger(value) && value > 0;
const addressFields = ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId'];

function keyFor(address) {
  const fields = addressFields.map(field => address[field]);
  if (!fields.every(id)) throw new Error('Invalid temporary text address');
  return fields.join('.');
}

function temporaryTextScopeDigest({ temporaryRoom, routeBinding } = {}) {
  const { serverId, authorityId, relayId, generationId } = temporaryRoom ?? {};
  const { digest, sendRevision, receiveRevision } = routeBinding ?? {};
  if (typeof serverId !== 'string' || !/^[a-f0-9]{32}$/.test(serverId) || ![authorityId, relayId, generationId, digest].every(id) ||
      ![sendRevision, receiveRevision].every(revision)) throw new Error('Invalid temporary text scope');
  return createHash('sha256').update('pawtalk-private-temporary-text-v1\0').update(JSON.stringify([
    serverId, authorityId, relayId, generationId, digest, sendRevision, receiveRevision,
  ])).digest('hex');
}

// The two devices share Relay identity, generation and issuer digest. Local
// grant hashes remain private and only fence the local protected records.
function temporaryTextWireDigest({ temporaryRoom, routeBinding }) {
  const { relayId, generationId } = temporaryRoom ?? {};
  const { digest } = routeBinding ?? {};
  if (![relayId, generationId, digest].every(id)) throw new Error('Invalid temporary text authorization');
  return createHash('sha256').update('pawtalk-temporary-text-wire-v1\0').update(JSON.stringify([
    relayId, generationId, digest,
  ])).digest('hex');
}

async function readIncomingTemporaryTextScope(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(namespace, keyFor(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length !== 32) throw new Error('Invalid temporary text marker');
    return raw.toString('hex');
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function bindIncomingTemporaryText(tx, address, digest) {
  if (!id(digest)) throw new Error('Invalid temporary text marker');
  const bytes = Buffer.from(digest, 'hex');
  try { await tx.insertState(namespace, keyFor(address), bytes); }
  finally { bytes.fill(0); }
}

module.exports = { temporaryTextScopeDigest, temporaryTextWireDigest, readIncomingTemporaryTextScope, bindIncomingTemporaryText };
