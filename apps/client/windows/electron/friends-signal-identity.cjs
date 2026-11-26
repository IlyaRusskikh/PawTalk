'use strict';

const { createHash, sign } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const domain = 'pawtalk-friends-signal-identity-proof-v1';
const shape = ['version', 'profileId', 'deviceId', 'rosterHead', 'signalPublicKey', 'signature'];
const isID = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function canonicalBytes(value, length) {
  if (typeof value !== 'string' || value.length !== Math.ceil(length * 4 / 3)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}

function payloadFields(profileId, deviceId, rosterHead, signalPublicKey) {
  if (![profileId, deviceId, rosterHead].every(isID) || !canonicalBytes(signalPublicKey, 33)) return null;
  return { version: 1, profileId, deviceId, rosterHead, signalPublicKey };
}

function frame({ profileId, deviceId, rosterHead, signalPublicKey }) {
  return signatureFrame(domain, '1', profileId, deviceId, rosterHead, signalPublicKey);
}

// PawTalk application signature only. The Signal library owns all ratchet,
// prekey and key agreement operations.
function signFriendsSignalIdentityProof({ profileId, deviceId, rosterHead, signalPublicKey, devicePrivateKey }) {
  const payload = payloadFields(profileId, deviceId, rosterHead, signalPublicKey);
  if (!payload || devicePrivateKey?.asymmetricKeyType !== 'ed25519') throw new Error('Invalid local Signal identity proof');
  const signature = sign(null, frame(payload), devicePrivateKey).toString('base64url');
  return Object.freeze({ ...payload, signature });
}

// device comes from the trusted reader for a pinned friend's current roster.
// Proof fields, including the Signal key, can come from an untrusted Relay.
function verifyFriendsSignalIdentityProof({ api, proof, device, peerProfileId, nowMs }) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) || Object.keys(proof).length !== shape.length ||
      !shape.every(key => Object.hasOwn(proof, key)) || proof.version !== 1 ||
      !device || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
      !Number.isSafeInteger(device.expiresAtMs) || device.expiresAtMs <= nowMs ||
      device.peerProfileId !== peerProfileId || proof.profileId !== peerProfileId || proof.deviceId !== device.deviceId || proof.rosterHead !== device.rosterHead) return null;
  const key = canonicalBytes(device.deviceKey, 32);
  if (!key || createHash('sha256').update(key).digest('hex') !== device.deviceId) return null;
  const payload = payloadFields(proof.profileId, proof.deviceId, proof.rosterHead, proof.signalPublicKey);
  const signature = canonicalBytes(proof.signature, 64);
  if (!payload || !signature || !verifyFriendsRootSignature(device.deviceKey, frame(payload), signature)) return null;

  const raw = canonicalBytes(payload.signalPublicKey, 33);
  try {
    const publicKey = api.PublicKey.deserialize(raw);
    if (!Buffer.from(publicKey.serialize()).equals(raw)) return null;
    return Object.freeze({ profileId: payload.profileId, deviceId: payload.deviceId, publicKey });
  } catch {
    return null;
  }
}

module.exports = { signFriendsSignalIdentityProof, verifyFriendsSignalIdentityProof };
