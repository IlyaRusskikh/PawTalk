'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');
const { inspectShadowDecisionChainForRequest } = require('./friends-preaccept-decision-authority-prototype.cjs');

// New acceptance proof is opt-in and cannot be accepted without an independently
// verified decision chain. The callback is a trusted internal verifier, never IPC
// or a Relay claim. The v1 resolution frame cannot validate this signature.
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const fields = ['version', 'kind', 'requestId', 'requestDigest', 'actorProfileId',
  'actorRoot', 'decisionEpoch', 'decisionDeviceId', 'decisionHead', 'issuedAtMs',
  'deviceSignature', 'signature'];
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
function canonical(value, length) {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}
function validBase(request, proof) {
  return request && request.version === 2 && request.decisionFloor === 'decision-epoch-v2' &&
    proof?.version === 2 && proof.kind === 'accept' &&
    id(request.requestId) && id(request.requestDigest) && id(request.senderProfileId) &&
    id(request.recipientProfileId) && request.senderProfileId !== request.recipientProfileId &&
    friendsProfileIdForRoot(request.senderRoot) === request.senderProfileId &&
    id(request.recipientDeviceId) && Boolean(canonical(request.recipientDeviceKey, 32)) &&
    createHash('sha256').update(canonical(request.recipientDeviceKey, 32)).digest('hex') ===
      request.recipientDeviceId &&
    time(request.issuedAtMs) && time(request.expiresAtMs) &&
    request.expiresAtMs > request.issuedAtMs &&
    request.expiresAtMs - request.issuedAtMs <= 30 * 24 * 60 * 60 * 1000 &&
    proof.requestId === request.requestId && proof.requestDigest === request.requestDigest &&
    proof.actorProfileId === request.recipientProfileId &&
    friendsProfileIdForRoot(proof.actorRoot) === proof.actorProfileId &&
    Number.isSafeInteger(proof.decisionEpoch) && proof.decisionEpoch > 0 &&
    id(proof.decisionDeviceId) && id(proof.decisionHead) && time(proof.issuedAtMs) &&
    proof.issuedAtMs >= request.issuedAtMs && proof.issuedAtMs < request.expiresAtMs &&
    Boolean(canonical(proof.actorRoot, 32));
}
function valid(request, proof) {
  return exact(proof, fields) && validBase(request, proof) &&
    Boolean(canonical(proof.deviceSignature, 64));
}
function deviceFrame(request, proof) {
  return signatureFrame('pawtalk-friends-private-resolution-device-v2',
    proof.kind, proof.requestId, proof.requestDigest, request.senderProfileId,
    request.recipientProfileId, proof.actorProfileId, proof.actorRoot,
    String(proof.decisionEpoch), proof.decisionDeviceId, proof.decisionHead,
    String(proof.issuedAtMs));
}
function frame(request, proof) {
  return signatureFrame('pawtalk-friends-private-resolution-v2',
    proof.kind, proof.requestId, proof.requestDigest, request.senderProfileId,
    request.recipientProfileId, proof.actorProfileId, proof.actorRoot,
    String(proof.decisionEpoch), proof.decisionDeviceId, proof.decisionHead,
    String(proof.issuedAtMs), proof.deviceSignature);
}
function preparePrivateFriendAcceptanceDeviceV2({ request, actorProfileId, actorRoot,
  decisionEpoch, decisionDeviceId, decisionHead, issuedAtMs }) {
  const proof = { version: 2, kind: 'accept', requestId: request?.requestId,
    requestDigest: request?.requestDigest, actorProfileId, actorRoot, decisionEpoch,
    decisionDeviceId, decisionHead, issuedAtMs };
  return validBase(request, proof) ? deviceFrame(request, proof) : null;
}
function preparePrivateFriendAcceptanceV2({ request, actorProfileId, actorRoot,
  decisionEpoch, decisionDeviceId, decisionHead, issuedAtMs, deviceSignature }) {
  const proof = { version: 2, kind: 'accept', requestId: request?.requestId,
    requestDigest: request?.requestDigest, actorProfileId, actorRoot, decisionEpoch,
    decisionDeviceId, decisionHead, issuedAtMs, deviceSignature, signature: '' };
  if (!valid(request, proof)) return null;
  const { signature, ...unsigned } = proof;
  return { proof: Object.freeze(unsigned), frame: frame(request, proof) };
}
async function verifyPrivateFriendAcceptanceV2({ request, proof, pinnedActorRoot,
  nowMs, verifyDecisionAuthority }) {
  if (!valid(request, proof) || !time(nowMs) || typeof verifyDecisionAuthority !== 'function' ||
      !canonical(proof.signature, 64)) return { status: 'malformed' };
  if (pinnedActorRoot !== null && proof.actorRoot !== pinnedActorRoot) return { status: 'pin-mismatch' };
  if (proof.issuedAtMs > nowMs || nowMs >= request.expiresAtMs) return { status: 'expired' };
  const bytes = frame(request, proof);
  if (!verifyFriendsRootSignature(proof.actorRoot, bytes, canonical(proof.signature, 64))) {
    return { status: 'invalid-signature' };
  }
  const resolutionDigest = createHash('sha256').update(bytes).update(canonical(proof.signature, 64)).digest('hex');
  const authority = await verifyDecisionAuthority({ request, proof, resolutionDigest });
  const chain = inspectShadowDecisionChainForRequest({ request, record: authority?.record });
  if (authority?.authoritative !== true || authority?.bound !== true ||
      authority.current !== true || authority.epoch !== proof.decisionEpoch ||
      authority.head !== proof.decisionHead || authority.deviceId !== proof.decisionDeviceId ||
      chain?.phase !== 'active' || chain.epoch !== proof.decisionEpoch ||
      chain.head !== proof.decisionHead || chain.holderDeviceId !== proof.decisionDeviceId ||
      chain.holderDeviceKey !== authority.deviceKey ||
      !canonical(authority.deviceKey, 32) ||
      createHash('sha256').update(canonical(authority.deviceKey, 32)).digest('hex') !== proof.decisionDeviceId) {
    return { status: 'decision-authority-unverified' };
  }
  try {
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: authority.deviceKey } });
    if (!verify(null, deviceFrame(request, proof), key, canonical(proof.deviceSignature, 64))) {
      return { status: 'invalid-device-signature' };
    }
  } catch { return { status: 'invalid-device-signature' }; }
  const { sealVerifiedV2FriendAcceptance } = await import('../../../../shared/dm-friendship.mjs');
  return { status: 'verified', event: sealVerifiedV2FriendAcceptance({ kind: 'accept',
    requestId: proof.requestId, requestDigest: proof.requestDigest,
    actorProfileId: proof.actorProfileId, decisionEpoch: proof.decisionEpoch,
    decisionDeviceId: proof.decisionDeviceId, decisionHead: proof.decisionHead }) };
}
module.exports = { preparePrivateFriendAcceptanceDeviceV2,
  preparePrivateFriendAcceptanceV2, verifyPrivateFriendAcceptanceV2 };
