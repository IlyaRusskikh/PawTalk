'use strict';

// Disabled DM-10 application contract. Only a protected receiver may call
// applyDeadlineEvent after decrypting an opaque event and verifying authority.
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { createHash } = require('node:crypto');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const fields = ['version', 'kind', 'requestId', 'requestDigest', 'senderProfileId', 'senderRoot',
  'recipientProfileId', 'issuedAtMs', 'revision', 'expiresAtMs', 'signature'];

function frame(event) {
  return signatureFrame('pawtalk-friends-preaccept-deadline-prototype-v1',
    String(event.version), event.kind, event.requestId, event.requestDigest,
    event.senderProfileId, event.senderRoot, event.recipientProfileId,
    String(event.issuedAtMs), String(event.revision), String(event.expiresAtMs));
}

// The root signer may issue a v2 deadline only after the original request
// device signs this separate authorization frame. The device signature is a
// local issuance gate; the existing recipient-visible event format is unchanged.
function prepareDeadlineDeviceFrame({ request, issuedAtMs, revision, expiresAtMs }) {
  if (request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
      !hex(request.senderDeviceId) || !hex(request.senderRosterHead) ||
      typeof request.senderDeviceKey !== 'string') return null;
  const keyBytes = Buffer.from(request.senderDeviceKey, 'base64url');
  if (keyBytes.length !== 32 || keyBytes.toString('base64url') !== request.senderDeviceKey ||
      createHash('sha256').update(keyBytes).digest('hex') !== request.senderDeviceId) return null;
  const prepared = prepareDeadlineRevision({ request, senderRoot: request.senderRoot,
    issuedAtMs, revision, expiresAtMs });
  if (!prepared) return null;
  return signatureFrame('pawtalk-friends-preaccept-deadline-device-v1',
    request.senderDeviceId, request.senderRosterHead, request.senderDeviceKey,
    prepared.event.requestId, prepared.event.requestDigest,
    prepared.event.senderProfileId, prepared.event.recipientProfileId,
    String(issuedAtMs), String(revision), String(expiresAtMs));
}

function prepareDeadlineRevision({ request, senderRoot, issuedAtMs, revision, expiresAtMs }) {
  if (!request || !hex(request.requestId) || !hex(request.requestDigest) || !hex(request.senderProfileId) ||
      !hex(request.recipientProfileId) || senderRoot !== request.senderRoot ||
      friendsProfileIdForRoot(senderRoot) !== request.senderProfileId ||
      !tick(request.issuedAtMs) || !tick(request.expiresAtMs) ||
      request.expiresAtMs <= request.issuedAtMs ||
      !tick(issuedAtMs) || !tick(revision) || !tick(expiresAtMs) ||
      issuedAtMs < request.issuedAtMs || issuedAtMs >= request.expiresAtMs ||
      expiresAtMs <= issuedAtMs || expiresAtMs >= request.expiresAtMs) return null;
  const event = { version: 1, kind: 'shorten', requestId: request.requestId,
    requestDigest: request.requestDigest, senderProfileId: request.senderProfileId, senderRoot,
    recipientProfileId: request.recipientProfileId, issuedAtMs, revision, expiresAtMs };
  return { event, frame: frame(event) };
}

function verifyDeadlineRevision({ request, proof, pinnedSenderRoot, nowMs }) {
  if (!exact(proof, fields) || !request || !tick(nowMs) || !hex(request.requestId) ||
      !hex(request.requestDigest) || !hex(request.senderProfileId) || !hex(request.recipientProfileId) ||
      !tick(request.issuedAtMs) || !tick(request.expiresAtMs) ||
      proof.version !== 1 || proof.kind !== 'shorten' ||
      proof.requestId !== request.requestId || proof.requestDigest !== request.requestDigest ||
      proof.senderProfileId !== request.senderProfileId || proof.recipientProfileId !== request.recipientProfileId ||
      proof.senderRoot !== request.senderRoot || proof.senderRoot !== pinnedSenderRoot ||
      friendsProfileIdForRoot(proof.senderRoot) !== proof.senderProfileId ||
      !tick(proof.issuedAtMs) || !tick(proof.revision) || !tick(proof.expiresAtMs) ||
      request.expiresAtMs <= request.issuedAtMs ||
      proof.issuedAtMs < request.issuedAtMs || proof.issuedAtMs > nowMs ||
      proof.issuedAtMs >= request.expiresAtMs || nowMs >= request.expiresAtMs ||
      proof.expiresAtMs <= proof.issuedAtMs || proof.expiresAtMs >= request.expiresAtMs ||
      typeof proof.signature !== 'string') return null;
  const signature = Buffer.from(proof.signature, 'base64url');
  if (signature.length !== 64 || signature.toString('base64url') !== proof.signature ||
      !verifyFriendsRootSignature(proof.senderRoot, frame(proof), signature)) return null;
  return Object.freeze({ revision: proof.revision, expiresAtMs: proof.expiresAtMs });
}

function applyDeadlineEvent({ request, state, verified, nowMs }) {
  if (!request || !verified || !tick(nowMs) || nowMs >= request.expiresAtMs ||
      !tick(verified.revision) || !tick(verified.expiresAtMs) ||
      verified.expiresAtMs >= request.expiresAtMs ||
      state?.accepted === true || state?.blocked === true || state?.withdrawn === true) return null;
  const oldExpiry = state?.expiresAtMs ?? request.expiresAtMs;
  const oldRevision = state?.revision ?? 0;
  if (!tick(oldExpiry) || !Number.isSafeInteger(oldRevision) || oldRevision < 0) return null;
  if (verified.revision <= oldRevision) return verified.revision === oldRevision &&
    verified.expiresAtMs === oldExpiry ? Object.freeze({ ...state }) : null;
  if (verified.expiresAtMs >= oldExpiry) return null;
  // Do not change the Relay TTL. A delayed delivery can shorten to a time
  // already passed; the application considers it expired on this device.
  return Object.freeze({ ...state, revision: verified.revision, expiresAtMs: verified.expiresAtMs,
    expired: nowMs >= verified.expiresAtMs });
}

module.exports = { prepareDeadlineRevision, prepareDeadlineDeviceFrame,
  verifyDeadlineRevision, applyDeadlineEvent };
