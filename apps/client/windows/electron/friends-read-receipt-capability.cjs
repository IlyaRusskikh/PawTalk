'use strict';

const { createHash, createPublicKey, sign } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const domain = 'pawtalk-friends-device-capability-v1';
const version = 1;
const friendsReadReceiptCapability = 'friends-read-receipt-v1';
const maxFriendsReadReceiptCapabilityLifetimeMs = 5 * 60_000;
const claimFields = ['profileId', 'deviceId', 'rosterHead', 'signalPublicKey', 'relayId', 'generationId', 'issuedAtMs', 'expiresAtMs'];
const payloadFields = ['version', 'feature', ...claimFields];
const proofFields = [...payloadFields, 'signature'];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function exactShape(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) && Reflect.ownKeys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field));
}

function canonicalBytes(value, size) {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3)) return null;
  const decoded = Buffer.from(value, 'base64url');
  return decoded.length === size && decoded.toString('base64url') === value ? decoded : null;
}

function deviceIdForKey(value) {
  const key = canonicalBytes(value, 32);
  return key && createHash('sha256').update(key).digest('hex');
}

function validPayload({ version: wireVersion, feature, profileId, deviceId, rosterHead, signalPublicKey,
  relayId, generationId, issuedAtMs, expiresAtMs }) {
  return wireVersion === version && feature === friendsReadReceiptCapability &&
    [profileId, deviceId, rosterHead, relayId, generationId].every(isId) &&
    canonicalBytes(signalPublicKey, 33)?.[0] === 0x05 &&
    isTime(issuedAtMs) && isTime(expiresAtMs) && expiresAtMs > issuedAtMs &&
    expiresAtMs - issuedAtMs <= maxFriendsReadReceiptCapabilityLifetimeMs;
}

function frame(payload) {
  return signatureFrame(domain, ...payloadFields.map(field => String(payload[field])));
}

// This application signature advertises a receiver implementation capability.
// The isolated lifetime bound does not select an installed rollout policy.
function signFriendsReadReceiptCapability({ devicePrivateKey, ...claim } = {}) {
  const payload = { version, feature: friendsReadReceiptCapability, ...claim };
  if (!exactShape(claim, claimFields) || !validPayload(payload) || devicePrivateKey?.type !== 'private' ||
      devicePrivateKey.asymmetricKeyType !== 'ed25519' ||
      deviceIdForKey(createPublicKey(devicePrivateKey).export({ format: 'jwk' }).x) !== payload.deviceId) {
    throw new Error('Invalid local Friends read receipt capability');
  }
  const signature = sign(null, frame(payload), devicePrivateKey).toString('base64url');
  return Object.freeze({ ...payload, signature });
}

// The caller supplies the exact device from the current pinned roster and its
// verified Signal pin, and fences changes to that authority around use.
function verifyFriendsReadReceiptCapability({ proof, device, peerProfileId, signalPublicKey, relayId, generationId, nowMs } = {}) {
  if (!exactShape(proof, proofFields) || !device || !isTime(nowMs)) return null;
  const payload = Object.fromEntries(payloadFields.map(field => [field, proof[field]]));
  const signature = canonicalBytes(proof.signature, 64);
  if (!signature || !validPayload(payload) || payload.profileId !== peerProfileId || device.peerProfileId !== peerProfileId ||
      payload.deviceId !== device.deviceId || payload.rosterHead !== device.rosterHead ||
      payload.signalPublicKey !== signalPublicKey || payload.relayId !== relayId || payload.generationId !== generationId ||
      !isTime(device.expiresAtMs) || payload.issuedAtMs > nowMs || payload.expiresAtMs <= nowMs ||
      payload.expiresAtMs > device.expiresAtMs || deviceIdForKey(device.deviceKey) !== device.deviceId ||
      !verifyFriendsRootSignature(device.deviceKey, frame(payload), signature)) return null;
  return Object.freeze(payload);
}

module.exports = {
  friendsReadReceiptCapability,
  maxFriendsReadReceiptCapabilityLifetimeMs,
  signFriendsReadReceiptCapability,
  verifyFriendsReadReceiptCapability,
};
