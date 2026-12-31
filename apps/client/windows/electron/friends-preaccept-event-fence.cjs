'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const scopeDomain = 'pawtalk-friends-preaccept-event-fence-scope-v1\0';
const audienceDomain = 'pawtalk-friends-preaccept-event-fence-audience-v1\0';
const eventDomain = 'pawtalk-friends-preaccept-event-fence-event-v1\0';
const receiptsDomain = 'pawtalk-friends-preaccept-event-fence-receipts-v1\0';
const receiptDomain = 'pawtalk-friends-preaccept-event-fence-receipt-v1';
const scopeFields = ['relayId', 'generationId', 'requesterProfileId', 'requesterDeviceId',
  'recipientProfileId', 'requestId', 'requestDigest', 'decisionEpoch', 'decisionHeadDigest',
  'eventDigest', 'audienceDigest'];
const receiptFields = ['version', 'scopeDigest', 'recipientDeviceId', 'eventId', 'receiptId',
  'issuedAtMs', 'expiresAtMs'];
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const hash = (domain, value) => createHash('sha256').update(domain).update(JSON.stringify(value)).digest('hex');

function opaqueEventDigest(kind, signedProof) {
  if (!['shorten', 'withdraw'].includes(kind) || !signedProof || typeof signedProof !== 'object' ||
      Array.isArray(signedProof) || typeof signedProof.signature !== 'string') return null;
  return hash(eventDomain, [kind, signedProof]);
}

function opaqueAudienceDigest(deviceIds) {
  if (!Array.isArray(deviceIds) || deviceIds.length < 1 || deviceIds.length > 17 ||
      deviceIds.some(id => !hex(id)) || new Set(deviceIds).size !== deviceIds.length) return null;
  return hash(audienceDomain, [...deviceIds].sort());
}

function opaqueFenceScopeDigest(scope) {
  if (!exact(scope, scopeFields) || scopeFields.some(field => field !== 'decisionEpoch' && !hex(scope[field])) ||
      !Number.isInteger(scope.decisionEpoch) || scope.decisionEpoch < 1 || scope.decisionEpoch > 17 ||
      scope.requesterProfileId === scope.recipientProfileId) return null;
  return hash(scopeDomain, scopeFields.map(field => scope[field]));
}

function prepareOpaqueFenceReceipt(value) {
  if (!exact(value, receiptFields) || value.version !== 1 ||
      ![value.scopeDigest, value.recipientDeviceId, value.eventId, value.receiptId].every(hex) ||
      value.eventId === value.receiptId ||
      !tick(value.issuedAtMs) || !tick(value.expiresAtMs) || value.issuedAtMs >= value.expiresAtMs) return null;
  const frame = signatureFrame(receiptDomain, value.scopeDigest, value.recipientDeviceId,
    value.eventId, value.receiptId, String(value.issuedAtMs), String(value.expiresAtMs));
  return Object.freeze({ proof: Object.freeze({ ...value }), frame });
}

function deviceIdForKey(deviceKey) {
  if (typeof deviceKey !== 'string') return null;
  const bytes = Buffer.from(deviceKey, 'base64url');
  return bytes.length === 32 && bytes.toString('base64url') === deviceKey ?
    createHash('sha256').update(bytes).digest('hex') : null;
}

function verifyOpaqueFenceReceiptSignature({ receipt, scopeDigest, recipientDeviceId, deviceKey,
  eventId, receiptId, nowMs }, historicalClosed) {
  if (!exact(receipt, [...receiptFields, 'signature']) || !hex(scopeDigest) ||
      !hex(recipientDeviceId) || !hex(eventId) || !hex(receiptId) || !tick(nowMs) ||
      receipt.scopeDigest !== scopeDigest || receipt.recipientDeviceId !== recipientDeviceId ||
      receipt.eventId !== eventId || receipt.receiptId !== receiptId ||
      deviceIdForKey(deviceKey) !== recipientDeviceId || receipt.issuedAtMs > nowMs ||
      (!historicalClosed && nowMs >= receipt.expiresAtMs)) return false;
  const prepared = prepareOpaqueFenceReceipt(Object.fromEntries(receiptFields.map(field =>
    [field, receipt[field]])));
  const signature = typeof receipt.signature === 'string' ? Buffer.from(receipt.signature, 'base64url') : null;
  return Boolean(prepared && signature?.length === 64 &&
    signature.toString('base64url') === receipt.signature &&
    verifyFriendsRootSignature(deviceKey, prepared.frame, signature));
}

function verifyOpaqueFenceReceipt(args) {
  return verifyOpaqueFenceReceiptSignature(args, false);
}

function verifyOpaqueFenceHistoricalClosedReceipt(args) {
  return verifyOpaqueFenceReceiptSignature(args, true);
}

function opaqueFenceReceiptsRoot(receipts, audience, check) {
  if (!Array.isArray(receipts) || !Array.isArray(audience) || receipts.length !== audience.length ||
      receipts.length < 1 || receipts.length > 17 || audience.some(id => !hex(id)) ||
      new Set(audience).size !== audience.length || typeof check !== 'function') return null;
  const sorted = [...receipts].sort((a, b) => a.recipientDeviceId.localeCompare(b.recipientDeviceId));
  const holderIds = [...audience].sort();
  const eventIds = new Set();
  const receiptIds = new Set();
  for (let index = 0; index < sorted.length; index++) {
    const receipt = sorted[index];
    if (receipt?.recipientDeviceId !== holderIds[index] || !hex(receipt.eventId) ||
        !hex(receipt.receiptId) || eventIds.has(receipt.eventId) ||
        receiptIds.has(receipt.receiptId) || !check(receipt)) return null;
    eventIds.add(receipt.eventId);
    receiptIds.add(receipt.receiptId);
  }
  return hash(receiptsDomain, sorted);
}

module.exports = { opaqueEventDigest, opaqueAudienceDigest, opaqueFenceScopeDigest,
  prepareOpaqueFenceReceipt, verifyOpaqueFenceReceipt,
  verifyOpaqueFenceHistoricalClosedReceipt, opaqueFenceReceiptsRoot };
