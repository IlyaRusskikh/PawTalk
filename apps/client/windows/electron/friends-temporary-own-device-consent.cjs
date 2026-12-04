'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const termFields = ['relayId', 'generationId', 'profileId', 'deviceIds', 'rosterHead', 'witnessRevisions',
  'permissionRevisions', 'nonce', 'challengeExpiresAtMs', 'permissionExpiresAtMs'];
const offerFields = [...termFields, 'digest'];

const hex = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;
const permissionRevision = value => Number.isSafeInteger(value) && value >= 0 && value < Number.MAX_SAFE_INTEGER;

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function pair(value, valid) {
  if (!Array.isArray(value) || value.length !== 2 || !Object.hasOwn(value, 0) || !Object.hasOwn(value, 1)) return null;
  const first = value[0];
  const second = value[1];
  return valid(first) && valid(second) ? Object.freeze([first, second]) : null;
}

function readTerms(input) {
  const { relayId, generationId, profileId, rosterHead, nonce, challengeExpiresAtMs, permissionExpiresAtMs } = input;
  const deviceIds = pair(input.deviceIds, hex);
  const witnessRevisions = pair(input.witnessRevisions, timestamp);
  const permissionRevisions = pair(input.permissionRevisions, permissionRevision);
  if (![relayId, generationId, profileId, rosterHead, nonce].every(hex) || !deviceIds || deviceIds[0] >= deviceIds[1] ||
      !witnessRevisions || !permissionRevisions || !timestamp(challengeExpiresAtMs) || !timestamp(permissionExpiresAtMs) ||
      challengeExpiresAtMs > permissionExpiresAtMs) return null;
  return { relayId, generationId, profileId, deviceIds, rosterHead, witnessRevisions, permissionRevisions,
    nonce, challengeExpiresAtMs, permissionExpiresAtMs };
}

function digestTerms(terms) {
  return createHash('sha256').update(signatureFrame('pawtalk-temporary-own-device-consent-v1',
    terms.relayId, terms.generationId, terms.profileId, ...terms.deviceIds, terms.rosterHead,
    ...terms.witnessRevisions.map(String), ...terms.permissionRevisions.map(String), terms.nonce,
    String(terms.challengeExpiresAtMs), String(terms.permissionExpiresAtMs))).digest('hex');
}

function temporaryOwnDeviceConsentOfferDigest(input) {
  const terms = exact(input, termFields) ? readTerms(input) : null;
  return terms ? digestTerms(terms) : null;
}

function readTemporaryOwnDeviceConsentOffer(input, { expected, nowMs } = {}) {
  if (!exact(input, offerFields) || !timestamp(nowMs)) return null;
  const terms = readTerms(input);
  const digest = input.digest;
  if (!terms || !hex(digest) || !expected || terms.relayId !== expected.relayId ||
      terms.generationId !== expected.generationId || terms.profileId !== expected.profileId ||
      terms.rosterHead !== expected.rosterHead || expected.deviceId === expected.peerDeviceId ||
      !terms.deviceIds.includes(expected.deviceId) || !terms.deviceIds.includes(expected.peerDeviceId) ||
      nowMs >= terms.challengeExpiresAtMs || digest !== digestTerms(terms)) return null;
  return Object.freeze({ ...terms, digest });
}

function temporaryOwnDeviceConsentConfirmFrame(digest, actorDeviceId) {
  return hex(digest) && hex(actorDeviceId)
    ? signatureFrame('pawtalk-temporary-own-device-confirm-v1', digest, actorDeviceId) : null;
}

function readTemporaryOwnDeviceConsentPrepare(input) {
  if (!exact(input, ['peerDeviceId'])) return null;
  const { peerDeviceId } = input;
  return hex(peerDeviceId) ? Object.freeze({ peerDeviceId }) : null;
}

function readTemporaryOwnDeviceConsentConfirm(input) {
  if (!exact(input, ['peerDeviceId', 'digest', 'signature'])) return null;
  const { peerDeviceId, digest, signature } = input;
  if (!hex(peerDeviceId) || !hex(digest) || typeof signature !== 'string' || signature.length !== 86 ||
      /[^A-Za-z0-9_-]/.test(signature)) return null;
  const bytes = Buffer.from(signature, 'base64url');
  return bytes.length === 64 && bytes.toString('base64url') === signature
    ? Object.freeze({ peerDeviceId, digest, signature }) : null;
}

function readTemporaryOwnDeviceConsentRevoke(input) {
  if (!exact(input, ['peerDeviceId', 'digest', 'requestId'])) return null;
  const { peerDeviceId, digest, requestId } = input;
  return hex(peerDeviceId) && hex(digest) && hex(requestId) ? Object.freeze({ peerDeviceId, digest, requestId }) : null;
}

function readTemporaryOwnDeviceConsentConfirmation(input) {
  if (!exact(input, ['status'])) return null;
  const { status } = input;
  return status === 'waiting' || status === 'active' ? Object.freeze({ status }) : null;
}

function readTemporaryOwnDeviceConsentRevocation(input) {
  if (!exact(input, ['status']) || input.status !== 'revoked') return null;
  return Object.freeze({ status: 'revoked' });
}

module.exports = {
  readTemporaryOwnDeviceConsentOffer,
  temporaryOwnDeviceConsentOfferDigest,
  temporaryOwnDeviceConsentConfirmFrame,
  readTemporaryOwnDeviceConsentPrepare,
  readTemporaryOwnDeviceConsentConfirm,
  readTemporaryOwnDeviceConsentRevoke,
  readTemporaryOwnDeviceConsentConfirmation,
  readTemporaryOwnDeviceConsentRevocation,
};
