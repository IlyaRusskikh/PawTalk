'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const domain = 'pawtalk-friends-preaccept-event-receipt-v1';
const fields = ['version', 'requesterProfileId', 'requesterDeviceId', 'recipientProfileId',
  'recipientDeviceId', 'relayId', 'generationId', 'requestId', 'eventId', 'receiptId',
  'requestDigest', 'eventDigest', 'outcome', 'issuedAtMs', 'expiresAtMs'];
const outcomes = new Set(['closed', 'accepted', 'shortened', 'acknowledged', 'ignored']);
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

function receiptFrame(value) {
  return signatureFrame(domain, ...fields.map(field => String(value[field])));
}

function deviceIdForKey(deviceKey) {
  if (typeof deviceKey !== 'string') return null;
  const raw = Buffer.from(deviceKey, 'base64url');
  return raw.length === 32 && raw.toString('base64url') === deviceKey ?
    createHash('sha256').update(raw).digest('hex') : null;
}

function preparePreacceptReceipt(value) {
  if (!exact(value, fields) || value.version !== 1 ||
      ![value.requesterProfileId, value.requesterDeviceId, value.recipientProfileId,
        value.recipientDeviceId, value.relayId, value.generationId, value.requestId,
        value.eventId, value.receiptId, value.requestDigest, value.eventDigest].every(hex) ||
      value.requesterProfileId === value.recipientProfileId || !outcomes.has(value.outcome) ||
      !tick(value.issuedAtMs) || !tick(value.expiresAtMs) || value.issuedAtMs >= value.expiresAtMs) return null;
  return Object.freeze({ proof: Object.freeze({ ...value }), frame: receiptFrame(value) });
}

// Current signed roster and Signal pin selection belong to the caller. The
// proof is never interpreted from a Relay ACK or from an archived device key.
function verifyPreacceptReceipt({ proof, expected, deviceKey, nowMs, eventKind }) {
  if (!exact(proof, [...fields, 'signature']) || !exact(expected, fields.filter(field =>
    !['version', 'outcome', 'issuedAtMs'].includes(field))) ||
      !tick(nowMs) || !['shorten', 'withdraw', 'handoff-ack'].includes(eventKind)) return null;
  const value = Object.fromEntries(fields.map(field => [field, proof[field]]));
  const prepared = preparePreacceptReceipt(value);
  const signature = typeof proof.signature === 'string' ? Buffer.from(proof.signature, 'base64url') : null;
  if (!prepared || !signature || signature.length !== 64 ||
      signature.toString('base64url') !== proof.signature ||
      deviceIdForKey(deviceKey) !== proof.recipientDeviceId ||
      Object.entries(expected).some(([field, expectedValue]) => proof[field] !== expectedValue) ||
      proof.issuedAtMs > nowMs || nowMs >= proof.expiresAtMs ||
      (eventKind === 'withdraw' && proof.outcome === 'shortened') ||
      (eventKind === 'shorten' && proof.outcome === 'closed') ||
      (eventKind === 'handoff-ack' && proof.outcome !== 'acknowledged') ||
      (eventKind !== 'handoff-ack' && proof.outcome === 'acknowledged') ||
      !verifyFriendsRootSignature(deviceKey, prepared.frame, signature)) return null;
  return Object.freeze(value);
}

module.exports = { preparePreacceptReceipt, verifyPreacceptReceipt, receiptFrame };
