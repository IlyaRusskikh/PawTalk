'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');
const { preparePrivateFriendRequestV2 } = require('./friends-request-v2.cjs');

const domain = 'pawtalk-friends-preaccept-request-commitment-v1';
const fields = ['version', 'relayId', 'generationId', 'requestId', 'requestDigest',
  'requesterId', 'requesterRoot', 'recipientId', 'recipientDeviceId', 'expiresAtMs', 'signature'];
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = value => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function frame(proof) {
  return signatureFrame(domain, proof.relayId, proof.generationId, proof.requestId,
    proof.requestDigest, proof.requesterId, proof.requesterRoot,
    proof.recipientId, proof.recipientDeviceId, String(proof.expiresAtMs));
}
function validBase(proof) {
  return proof?.version === 1 && [proof.relayId, proof.generationId,
    proof.requestId, proof.requestDigest, proof.requesterId, proof.recipientId,
    proof.recipientDeviceId].every(hex) &&
    proof.requesterId !== proof.recipientId &&
    friendsProfileIdForRoot(proof.requesterRoot) === proof.requesterId && time(proof.expiresAtMs);
}
function digestVersionedRequest(request) {
  const prepared = preparePrivateFriendRequestV2(request);
  return prepared ? createHash('sha256').update(prepared.frame).digest('hex') : null;
}
function prepareFriendRequestCommitment({ request, relayId, generationId, recipientDeviceId, expiresAtMs }) {
  const requestDigest = digestVersionedRequest(request);
  const proof = { version: 1, relayId, generationId, requestId: request?.requestId,
    requestDigest, requesterId: request?.senderProfileId, requesterRoot: request?.senderRoot,
    recipientId: request?.recipientProfileId, recipientDeviceId, expiresAtMs, signature: '' };
  if (!validBase(proof) || request?.recipientDeviceId !== recipientDeviceId ||
      request?.expiresAtMs < expiresAtMs) return null;
  const { signature, ...unsigned } = proof;
  return { proof: Object.freeze(unsigned), frame: frame(proof) };
}
function verifyFriendRequestCommitment(proof, request) {
  if (!exact(proof) || !validBase(proof) || typeof proof.signature !== 'string' ||
      proof.requestId !== request?.requestId || proof.requestDigest !== digestVersionedRequest(request) ||
      proof.requesterId !== request.senderProfileId || proof.requesterRoot !== request.senderRoot ||
      proof.recipientId !== request.recipientProfileId || proof.recipientDeviceId !== request.recipientDeviceId ||
      proof.expiresAtMs > request.expiresAtMs) return false;
  const signature = Buffer.from(proof.signature, 'base64url');
  return signature.length === 64 && signature.toString('base64url') === proof.signature &&
    verifyFriendsRootSignature(proof.requesterRoot, frame(proof), signature);
}
module.exports = { prepareFriendRequestCommitment, verifyFriendRequestCommitment,
  digestVersionedRequest };
