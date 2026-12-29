'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const floor = 'decision-epoch-v2';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const fields = ['version', 'requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId',
  'recipientDeviceId', 'recipientDeviceKey', 'decisionFloor', 'issuedAtMs', 'expiresAtMs', 'signature'];
function canonical(value, length) {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}
function valid(proof) {
  return proof && typeof proof === 'object' && !Array.isArray(proof) &&
    Reflect.ownKeys(proof).length === fields.length && fields.every(field => Object.hasOwn(proof, field)) &&
    proof.version === 2 && proof.decisionFloor === floor && id(proof.requestId) &&
    id(proof.senderProfileId) && id(proof.recipientProfileId) &&
    proof.senderProfileId !== proof.recipientProfileId && id(proof.recipientDeviceId) &&
    friendsProfileIdForRoot(proof.senderRoot) === proof.senderProfileId &&
    Boolean(canonical(proof.senderRoot, 32)) && Boolean(canonical(proof.recipientDeviceKey, 32)) &&
    createHash('sha256').update(canonical(proof.recipientDeviceKey, 32)).digest('hex') === proof.recipientDeviceId &&
    time(proof.issuedAtMs) && time(proof.expiresAtMs) &&
    proof.expiresAtMs > proof.issuedAtMs &&
    proof.expiresAtMs - proof.issuedAtMs <= 30 * 24 * 60 * 60 * 1000;
}
function frame(proof) {
  return signatureFrame('pawtalk-friends-private-request-v2', proof.requestId,
    proof.senderProfileId, proof.senderRoot, proof.recipientProfileId,
    proof.recipientDeviceId, proof.recipientDeviceKey, proof.decisionFloor,
    String(proof.issuedAtMs), String(proof.expiresAtMs));
}
function preparePrivateFriendRequestV2(input) {
  const proof = { version: 2, requestId: input?.requestId, senderProfileId: input?.senderProfileId,
    senderRoot: input?.senderRoot, recipientProfileId: input?.recipientProfileId,
    recipientDeviceId: input?.recipientDeviceId, recipientDeviceKey: input?.recipientDeviceKey,
    decisionFloor: floor, issuedAtMs: input?.issuedAtMs, expiresAtMs: input?.expiresAtMs,
    signature: '' };
  if (!valid(proof)) return null;
  const { signature, ...unsigned } = proof;
  return { proof: Object.freeze(unsigned), frame: frame(proof) };
}
async function verifyPrivateFriendRequestV2({ proof, expectedSenderProfileId,
  expectedRecipientProfileId, pinnedSenderRoot, nowMs, verifyRecipientDevice }) {
  if (!valid(proof) || !canonical(proof.signature, 64) || !time(nowMs) ||
      typeof verifyRecipientDevice !== 'function') return { status: 'malformed' };
  if (proof.senderProfileId !== expectedSenderProfileId ||
      proof.recipientProfileId !== expectedRecipientProfileId) return { status: 'identity-mismatch' };
  if (pinnedSenderRoot !== null && proof.senderRoot !== pinnedSenderRoot) return { status: 'pin-mismatch' };
  const bytes = frame(proof);
  if (!verifyFriendsRootSignature(proof.senderRoot, bytes, canonical(proof.signature, 64))) {
    return { status: 'invalid-signature' };
  }
  if (nowMs < proof.issuedAtMs || nowMs >= proof.expiresAtMs) return { status: 'expired' };
  const recipient = await verifyRecipientDevice({ proof });
  if (recipient?.authoritative !== true || recipient.deviceId !== proof.recipientDeviceId ||
      recipient.deviceKey !== proof.recipientDeviceKey) return { status: 'recipient-unverified' };
  return { status: 'verified', request: Object.freeze({ version: 2, decisionFloor: floor,
    requestId: proof.requestId, requestDigest: createHash('sha256').update(bytes).digest('hex'),
    senderProfileId: proof.senderProfileId, senderRoot: proof.senderRoot,
    recipientProfileId: proof.recipientProfileId, recipientDeviceId: proof.recipientDeviceId,
    recipientDeviceKey: proof.recipientDeviceKey, issuedAtMs: proof.issuedAtMs,
    expiresAtMs: proof.expiresAtMs }) };
}
module.exports = { preparePrivateFriendRequestV2, verifyPrivateFriendRequestV2 };
