'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const floor = 'decision-epoch-v2';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const fields = ['version', 'requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId',
  'senderDeviceId', 'senderDeviceKey', 'senderRosterHead',
  'recipientDeviceId', 'recipientDeviceKey', 'decisionFloor', 'issuedAtMs', 'expiresAtMs',
  'deviceSignature', 'signature'];
function canonical(value, length) {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}
function validBase(proof) {
  return proof && typeof proof === 'object' && !Array.isArray(proof) &&
    proof.version === 2 && proof.decisionFloor === floor && id(proof.requestId) &&
    id(proof.senderProfileId) && id(proof.recipientProfileId) &&
    proof.senderProfileId !== proof.recipientProfileId &&
    id(proof.senderDeviceId) && id(proof.senderRosterHead) && id(proof.recipientDeviceId) &&
    friendsProfileIdForRoot(proof.senderRoot) === proof.senderProfileId &&
    Boolean(canonical(proof.senderRoot, 32)) &&
    Boolean(canonical(proof.senderDeviceKey, 32)) &&
    createHash('sha256').update(canonical(proof.senderDeviceKey, 32)).digest('hex') === proof.senderDeviceId &&
    Boolean(canonical(proof.recipientDeviceKey, 32)) &&
    createHash('sha256').update(canonical(proof.recipientDeviceKey, 32)).digest('hex') === proof.recipientDeviceId &&
    time(proof.issuedAtMs) && time(proof.expiresAtMs) &&
    proof.expiresAtMs > proof.issuedAtMs &&
    proof.expiresAtMs - proof.issuedAtMs <= 30 * 24 * 60 * 60 * 1000;
}
function valid(proof) {
  return validBase(proof) && Reflect.ownKeys(proof).length === fields.length &&
    fields.every(field => Object.hasOwn(proof, field)) && Boolean(canonical(proof.deviceSignature, 64));
}
function deviceFrame(proof) {
  return signatureFrame('pawtalk-friends-private-request-device-v2', proof.requestId,
    proof.senderProfileId, proof.senderRoot, proof.senderDeviceId,
    proof.senderDeviceKey, proof.senderRosterHead, proof.recipientProfileId,
    proof.recipientDeviceId, proof.recipientDeviceKey, proof.decisionFloor,
    String(proof.issuedAtMs), String(proof.expiresAtMs));
}
function frame(proof) {
  return signatureFrame('pawtalk-friends-private-request-v2', proof.requestId,
    proof.senderProfileId, proof.senderRoot, proof.senderDeviceId,
    proof.senderDeviceKey, proof.senderRosterHead, proof.recipientProfileId,
    proof.recipientDeviceId, proof.recipientDeviceKey, proof.decisionFloor,
    String(proof.issuedAtMs), String(proof.expiresAtMs), proof.deviceSignature);
}
function preparePrivateFriendRequestDeviceV2(input) {
  const proof = { version: 2, requestId: input?.requestId,
    senderProfileId: input?.senderProfileId, senderRoot: input?.senderRoot,
    senderDeviceId: input?.senderDeviceId, senderDeviceKey: input?.senderDeviceKey,
    senderRosterHead: input?.senderRosterHead, recipientProfileId: input?.recipientProfileId,
    recipientDeviceId: input?.recipientDeviceId, recipientDeviceKey: input?.recipientDeviceKey,
    decisionFloor: floor, issuedAtMs: input?.issuedAtMs, expiresAtMs: input?.expiresAtMs };
  return validBase(proof) ? deviceFrame(proof) : null;
}
function preparePrivateFriendRequestV2(input) {
  const proof = { version: 2, requestId: input?.requestId, senderProfileId: input?.senderProfileId,
    senderRoot: input?.senderRoot, recipientProfileId: input?.recipientProfileId,
    senderDeviceId: input?.senderDeviceId, senderDeviceKey: input?.senderDeviceKey,
    senderRosterHead: input?.senderRosterHead,
    recipientDeviceId: input?.recipientDeviceId, recipientDeviceKey: input?.recipientDeviceKey,
    decisionFloor: floor, issuedAtMs: input?.issuedAtMs, expiresAtMs: input?.expiresAtMs,
    deviceSignature: input?.deviceSignature, signature: '' };
  if (!valid(proof)) return null;
  const { signature, ...unsigned } = proof;
  return { proof: Object.freeze(unsigned), frame: frame(proof) };
}
async function verifyPrivateFriendRequestV2({ proof, expectedSenderProfileId,
  expectedRecipientProfileId, pinnedSenderRoot, nowMs, verifyRecipientDevice,
  verifySenderDevice }) {
  if (!valid(proof) || !canonical(proof.signature, 64) || !time(nowMs) ||
      typeof verifyRecipientDevice !== 'function' || typeof verifySenderDevice !== 'function') {
    return { status: 'malformed' };
  }
  if (proof.senderProfileId !== expectedSenderProfileId ||
      proof.recipientProfileId !== expectedRecipientProfileId) return { status: 'identity-mismatch' };
  if (pinnedSenderRoot !== null && proof.senderRoot !== pinnedSenderRoot) return { status: 'pin-mismatch' };
  const bytes = frame(proof);
  if (!verifyFriendsRootSignature(proof.senderRoot, bytes, canonical(proof.signature, 64))) {
    return { status: 'invalid-signature' };
  }
  if (nowMs < proof.issuedAtMs || nowMs >= proof.expiresAtMs) return { status: 'expired' };
  const sender = await verifySenderDevice({ proof });
  if (sender?.authoritative !== true || sender.deviceId !== proof.senderDeviceId ||
      sender.deviceKey !== proof.senderDeviceKey || sender.rosterHead !== proof.senderRosterHead) {
    return { status: 'sender-unverified' };
  }
  try {
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: sender.deviceKey } });
    if (!verify(null, deviceFrame(proof), key, canonical(proof.deviceSignature, 64))) {
      return { status: 'invalid-device-signature' };
    }
  } catch { return { status: 'invalid-device-signature' }; }
  const recipient = await verifyRecipientDevice({ proof });
  if (recipient?.authoritative !== true || recipient.deviceId !== proof.recipientDeviceId ||
      recipient.deviceKey !== proof.recipientDeviceKey) return { status: 'recipient-unverified' };
  return { status: 'verified', request: Object.freeze({ version: 2, decisionFloor: floor,
    requestId: proof.requestId, requestDigest: createHash('sha256').update(bytes).digest('hex'),
    senderProfileId: proof.senderProfileId, senderRoot: proof.senderRoot,
    senderDeviceId: proof.senderDeviceId, senderDeviceKey: proof.senderDeviceKey,
    senderRosterHead: proof.senderRosterHead,
    recipientProfileId: proof.recipientProfileId, recipientDeviceId: proof.recipientDeviceId,
    recipientDeviceKey: proof.recipientDeviceKey, issuedAtMs: proof.issuedAtMs,
    expiresAtMs: proof.expiresAtMs }) };
}
module.exports = { preparePrivateFriendRequestDeviceV2,
  preparePrivateFriendRequestV2, verifyPrivateFriendRequestV2 };
