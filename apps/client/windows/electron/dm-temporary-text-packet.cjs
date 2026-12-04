'use strict';

const { createHash } = require('node:crypto');

const namespace = 'dm-temp-incoming-text';
const outgoingTextBindingNamespace = 'dm-native-text-consent';
const retiredOutgoingScopeNamespace = 'dm-temp-retired-outgoing';
const temporaryBindingType = 5;
const directRouteBindingBytes = 113;
const temporaryBindingBytes = directRouteBindingBytes + 16 + 3 * 32;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const revision = value => Number.isSafeInteger(value) && value > 0;
const addressFields = ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId'];

function keyFor(address) {
  const fields = addressFields.map(field => address[field]);
  if (!fields.every(id)) throw new Error('Invalid temporary text address');
  return fields.join('.');
}

function outgoingTextBindingKey({ senderProfileId, recipientProfileId, envelopeId }) {
  return [senderProfileId, recipientProfileId, envelopeId].join('.');
}

function decodeOutgoingTemporaryTextBinding(address, raw) {
  if (!Buffer.isBuffer(raw) || raw[0] !== temporaryBindingType) return null;
  if (raw.length !== temporaryBindingBytes || raw.toString('hex', 1, 65) !== address.senderDeviceId + address.recipientDeviceId) {
    throw new Error('Invalid outgoing temporary text binding');
  }
  const sendRevision = Number(raw.readBigUInt64BE(97));
  const receiveRevision = Number(raw.readBigUInt64BE(105));
  if (![sendRevision, receiveRevision].every(revision)) throw new Error('Invalid outgoing temporary text revision');
  const routeBinding = Object.freeze({ digest: raw.toString('hex', 65, 97), sendRevision, receiveRevision });
  const temporaryRoom = Object.freeze({ serverId: raw.toString('hex', directRouteBindingBytes, 129),
    authorityId: raw.toString('hex', 129, 161), relayId: raw.toString('hex', 161, 193), generationId: raw.toString('hex', 193) });
  return Object.freeze({ temporaryRoom, routeBinding });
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

function retiredOutgoingScopeKey({ senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId }, scope) {
  const devices = [senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId];
  if (!devices.every(id)) throw new Error('Invalid retiring temporary text pair');
  return [...devices, temporaryTextScopeDigest(scope)].join('.');
}

// Store only the exact old scope. Acceptance and device receipts remain in
// their existing independent records.
async function retireOutgoingTemporaryTextScope(tx, route) {
  const address = { senderProfileId: route.localProfileId, senderDeviceId: route.localDeviceId,
    recipientProfileId: route.peerProfileId, recipientDeviceId: route.peerDeviceId };
  const key = retiredOutgoingScopeKey(address, { temporaryRoom: route.temporaryRoom, routeBinding: route });
  const prior = await tx.getState(retiredOutgoingScopeNamespace, key);
  if (prior === null) await tx.insertState(retiredOutgoingScopeNamespace, key, Buffer.of(1));
  else if (!Buffer.isBuffer(prior) || prior.length !== 1 || prior[0] !== 1) throw new Error('Invalid retired temporary text scope');
}

async function isOutgoingTemporaryTextRetired(tx, address) {
  const raw = await tx.getState(outgoingTextBindingNamespace, outgoingTextBindingKey(address));
  const scope = decodeOutgoingTemporaryTextBinding(address, raw);
  if (!scope) return false;
  const marker = await tx.getState(retiredOutgoingScopeNamespace, retiredOutgoingScopeKey(address, scope));
  if (marker === null) return false;
  if (!Buffer.isBuffer(marker) || marker.length !== 1 || marker[0] !== 1) throw new Error('Invalid retired temporary text scope');
  return true;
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

module.exports = { temporaryTextScopeDigest, temporaryTextWireDigest, readIncomingTemporaryTextScope, bindIncomingTemporaryText,
  outgoingTextBindingNamespace, outgoingTextBindingKey, temporaryBindingType, directRouteBindingBytes,
  decodeOutgoingTemporaryTextBinding, retireOutgoingTemporaryTextScope, isOutgoingTemporaryTextRetired };
