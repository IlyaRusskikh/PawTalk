'use strict';

const { createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const fields = ['version', 'kind', 'requestId', 'requestDigest', 'senderProfileId',
  'recipientProfileId', 'senderDeviceId', 'senderRosterHead', 'issuedAtMs',
  'deviceSignature', 'signature'];
function canonical(value) {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === 64 && bytes.toString('base64url') === value ? bytes : null;
}
function validRequest(request, issuedAtMs) {
  return request?.version === 2 && request.decisionFloor === 'decision-epoch-v2' &&
    [request.requestId, request.requestDigest, request.senderProfileId,
      request.recipientProfileId, request.senderDeviceId,
      request.senderRosterHead].every(hex) &&
    typeof request.senderDeviceKey === 'string' && typeof request.senderRoot === 'string' &&
    tick(issuedAtMs) && issuedAtMs >= request.issuedAtMs && issuedAtMs < request.expiresAtMs;
}
function deviceFrame(value) {
  return signatureFrame('pawtalk-friends-preaccept-withdraw-device-v2', value.requestId,
    value.requestDigest, value.senderProfileId, value.recipientProfileId,
    value.senderDeviceId, value.senderRosterHead, String(value.issuedAtMs));
}
function rootFrame(value) {
  return signatureFrame('pawtalk-friends-preaccept-withdraw-v2', value.requestId,
    value.requestDigest, value.senderProfileId, value.recipientProfileId,
    value.senderDeviceId, value.senderRosterHead, String(value.issuedAtMs),
    value.deviceSignature);
}
function preparePreacceptWithdrawalDeviceV2({ request, issuedAtMs }) {
  if (!validRequest(request, issuedAtMs)) return null;
  return deviceFrame({ ...request, issuedAtMs });
}
function preparePreacceptWithdrawalV2({ request, issuedAtMs, deviceSignature }) {
  if (!validRequest(request, issuedAtMs) || !canonical(deviceSignature)) return null;
  const proof = Object.freeze({ version: 2, kind: 'withdraw', requestId: request.requestId,
    requestDigest: request.requestDigest, senderProfileId: request.senderProfileId,
    recipientProfileId: request.recipientProfileId, senderDeviceId: request.senderDeviceId,
    senderRosterHead: request.senderRosterHead, issuedAtMs, deviceSignature });
  return { proof, frame: rootFrame(proof) };
}
async function verifyPreacceptWithdrawalV2({ request, proof, pinnedSenderRoot,
  nowMs, verifySenderDevice }) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) ||
      Reflect.ownKeys(proof).length !== fields.length ||
      !fields.every(field => Object.hasOwn(proof, field)) ||
      proof.version !== 2 || proof.kind !== 'withdraw' ||
      !validRequest(request, proof.issuedAtMs) || !tick(nowMs) ||
      proof.issuedAtMs > nowMs || nowMs >= request.expiresAtMs ||
      request.senderRoot !== pinnedSenderRoot ||
      proof.requestId !== request.requestId || proof.requestDigest !== request.requestDigest ||
      proof.senderProfileId !== request.senderProfileId ||
      proof.recipientProfileId !== request.recipientProfileId ||
      proof.senderDeviceId !== request.senderDeviceId ||
      proof.senderRosterHead !== request.senderRosterHead ||
      !canonical(proof.deviceSignature) || !canonical(proof.signature) ||
      typeof verifySenderDevice !== 'function') return { status: 'invalid' };
  const current = await verifySenderDevice({ request, proof });
  if (current?.authoritative !== true || current.deviceId !== request.senderDeviceId ||
      current.deviceKey !== request.senderDeviceKey ||
      current.rosterHead !== request.senderRosterHead) return { status: 'sender-unverified' };
  try {
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519',
      x: current.deviceKey } });
    if (!verify(null, deviceFrame(proof), key, canonical(proof.deviceSignature))) {
      return { status: 'invalid-device-signature' };
    }
  } catch { return { status: 'invalid-device-signature' }; }
  if (!verifyFriendsRootSignature(pinnedSenderRoot, rootFrame(proof), canonical(proof.signature))) {
    return { status: 'invalid-root-signature' };
  }
  return { status: 'verified', event: Object.freeze({ kind: 'withdraw-v2',
    requestId: request.requestId, requestDigest: request.requestDigest,
    actorProfileId: request.senderProfileId,
    senderDeviceId: request.senderDeviceId,
    senderRosterHead: request.senderRosterHead }) };
}
module.exports = { preparePreacceptWithdrawalDeviceV2, preparePreacceptWithdrawalV2,
  verifyPreacceptWithdrawalV2 };
