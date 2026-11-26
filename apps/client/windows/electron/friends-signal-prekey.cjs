'use strict';

const { createHash, createPublicKey, sign } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const domain = 'pawtalk-friends-signal-prekey-v1';
const fields = [
  'version', 'relayId', 'generationId', 'profileId', 'deviceId', 'rosterHead', 'expiresAtMs',
  'registrationId', 'signalPublicKey', 'signedPreKeyId', 'signedPreKeyPublic', 'signedPreKeySignature',
  'ecPreKeyId', 'ecPreKeyPublic', 'pqPreKeyId', 'pqPreKeyPublic', 'pqPreKeySignature', 'classification',
];
const publicFields = [
  ['signalPublicKey', 33, 0x05], ['signedPreKeyPublic', 33, 0x05],
  ['ecPreKeyPublic', 33, 0x05], ['pqPreKeyPublic', 1569, 0x08],
];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const isUnsigned = (value, max) => Number.isInteger(value) && value >= 0 && value <= max;

function canonicalBytes(value, length) {
  if (typeof value !== 'string' || value.length !== Math.ceil(length * 4 / 3)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}

function validPayload(payload) {
  const { version, relayId, generationId, profileId, deviceId, rosterHead, expiresAtMs,
    registrationId, signedPreKeyId, signedPreKeySignature, ecPreKeyId, pqPreKeyId, pqPreKeySignature,
    classification } = payload;
  return version === 1 && classification === 'ordinary' && isTime(expiresAtMs)
    && [relayId, generationId, profileId, deviceId, rosterHead].every(isId)
    && isUnsigned(registrationId, 0x3fff)
    && [signedPreKeyId, ecPreKeyId, pqPreKeyId].every(id => isUnsigned(id, 0xffffffff))
    && publicFields.every(([name, size, prefix]) => canonicalBytes(payload[name], size)?.[0] === prefix)
    && [signedPreKeySignature, pqPreKeySignature].every(signature => canonicalBytes(signature, 64));
}

function deviceIdForKey(encoded) {
  const key = canonicalBytes(encoded, 32);
  return key && createHash('sha256').update(key).digest('hex');
}

function proofFrame(payload) {
  return signatureFrame(domain, ...fields.map(name => String(payload[name])));
}

// This signature authenticates publication metadata. The Signal library owns
// the prekeys, their protocol signatures, and the key agreement.
function signFriendsSignalPreKeyProof({ devicePrivateKey, version = 1, ...input }) {
  const payload = { version, ...input };
  if (devicePrivateKey?.type !== 'private' || devicePrivateKey.asymmetricKeyType !== 'ed25519'
    || Object.keys(payload).length !== fields.length || !fields.every(name => Object.hasOwn(payload, name))
    || !validPayload(payload)
    || deviceIdForKey(createPublicKey(devicePrivateKey).export({ format: 'jwk' }).x) !== payload.deviceId) {
    throw new Error('Invalid local Signal prekey proof');
  }
  const signature = sign(null, proofFrame(payload), devicePrivateKey).toString('base64url');
  return Object.freeze({ ...payload, signature });
}

function parseFriendsSignalPreKeyProof(proof) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) || Object.keys(proof).length !== fields.length + 1
    || !fields.every(name => Object.hasOwn(proof, name)) || !Object.hasOwn(proof, 'signature')) return null;
  const payload = Object.fromEntries(fields.map(name => [name, proof[name]]));
  const { signature } = proof;
  return validPayload(payload) && canonicalBytes(signature, 64) ? Object.freeze({ ...payload, signature }) : null;
}

// The caller selects the authorized route and supplies a currently trusted
// device from its persisted roster. A successful result contains only wire
// fields and remains subject to libsignal validation before session creation.
function verifyFriendsSignalPreKeyProof({ proof, route, device, nowMs }) {
  const payload = parseFriendsSignalPreKeyProof(proof);
  if (!payload || !route || !device || !isTime(nowMs)
    || payload.relayId !== route.relayId || payload.generationId !== route.generationId
    || payload.profileId !== device.peerProfileId || payload.deviceId !== device.deviceId
    || payload.rosterHead !== device.rosterHead || !isTime(device.expiresAtMs)
    || payload.expiresAtMs <= nowMs || payload.expiresAtMs > device.expiresAtMs
    || deviceIdForKey(device.deviceKey) !== device.deviceId) return null;
  const signature = Buffer.from(payload.signature, 'base64url');
  return verifyFriendsRootSignature(device.deviceKey, proofFrame(payload), signature) ? payload : null;
}

module.exports = { parseFriendsSignalPreKeyProof, signFriendsSignalPreKeyProof, verifyFriendsSignalPreKeyProof };
