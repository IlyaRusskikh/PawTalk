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
const deviceFields = ['senderDeviceId', 'senderRosterHead', 'deviceSignature'];
const v2Fields = [...fields.slice(0, -1), ...deviceFields, 'signature'];
const canonicalSignature = value => {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === 64 && bytes.toString('base64url') === value ? bytes : null;
};

function frame(event) {
  return signatureFrame(event.version === 2 ?
    'pawtalk-friends-preaccept-deadline-prototype-v2' :
    'pawtalk-friends-preaccept-deadline-prototype-v1',
    String(event.version), event.kind, event.requestId, event.requestDigest,
    event.senderProfileId, event.senderRoot, event.recipientProfileId,
    String(event.issuedAtMs), String(event.revision), String(event.expiresAtMs),
    ...(event.version === 2 ? [event.senderDeviceId, event.senderRosterHead,
      event.deviceSignature] : []));
}

// For a v2 request the recipient verifies this original-device signature
// before applying the deadline. The root signature below binds its exact bytes.
function prepareDeadlineDeviceFrame({ request, issuedAtMs, revision, expiresAtMs }) {
  if (request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
      !hex(request.senderDeviceId) || !hex(request.senderRosterHead) ||
      typeof request.senderDeviceKey !== 'string') return null;
  const keyBytes = Buffer.from(request.senderDeviceKey, 'base64url');
  if (keyBytes.length !== 32 || keyBytes.toString('base64url') !== request.senderDeviceKey ||
      createHash('sha256').update(keyBytes).digest('hex') !== request.senderDeviceId) return null;
  if (!validDeadline({ request, senderRoot: request.senderRoot,
    issuedAtMs, revision, expiresAtMs })) return null;
  return signatureFrame('pawtalk-friends-preaccept-deadline-device-v1',
    request.senderDeviceId, request.senderRosterHead, request.senderDeviceKey,
    request.requestId, request.requestDigest,
    request.senderProfileId, request.recipientProfileId,
    String(issuedAtMs), String(revision), String(expiresAtMs));
}

function validDeadline({ request, senderRoot, issuedAtMs, revision, expiresAtMs }) {
  return Boolean(request && hex(request.requestId) && hex(request.requestDigest) &&
    hex(request.senderProfileId) && hex(request.recipientProfileId) &&
    senderRoot === request.senderRoot &&
    friendsProfileIdForRoot(senderRoot) === request.senderProfileId &&
    tick(request.issuedAtMs) && tick(request.expiresAtMs) &&
    request.expiresAtMs > request.issuedAtMs && tick(issuedAtMs) &&
    tick(revision) && tick(expiresAtMs) &&
    issuedAtMs >= request.issuedAtMs && issuedAtMs < request.expiresAtMs &&
    expiresAtMs > issuedAtMs && expiresAtMs < request.expiresAtMs);
}

function prepareDeadlineRevision({ request, senderRoot, issuedAtMs, revision, expiresAtMs,
  deviceSignature }) {
  if (!validDeadline({ request, senderRoot, issuedAtMs, revision, expiresAtMs })) return null;
  const v2 = request.version === 2;
  if (v2 && (!prepareDeadlineDeviceFrame({ request, issuedAtMs, revision, expiresAtMs }) ||
      !canonicalSignature(deviceSignature))) return null;
  const event = { version: v2 ? 2 : 1, kind: 'shorten', requestId: request.requestId,
    requestDigest: request.requestDigest, senderProfileId: request.senderProfileId, senderRoot,
    recipientProfileId: request.recipientProfileId, issuedAtMs, revision, expiresAtMs,
    ...(v2 && { senderDeviceId: request.senderDeviceId,
      senderRosterHead: request.senderRosterHead, deviceSignature }) };
  return { event, frame: frame(event) };
}

function verifyDeadlineRevision({ request, proof, pinnedSenderRoot, nowMs }) {
  const v2 = request?.version === 2;
  if (!exact(proof, v2 ? v2Fields : fields) || !request || !tick(nowMs) || !hex(request.requestId) ||
      !hex(request.requestDigest) || !hex(request.senderProfileId) || !hex(request.recipientProfileId) ||
      !tick(request.issuedAtMs) || !tick(request.expiresAtMs) ||
      proof.version !== (v2 ? 2 : 1) || proof.kind !== 'shorten' ||
      proof.requestId !== request.requestId || proof.requestDigest !== request.requestDigest ||
      proof.senderProfileId !== request.senderProfileId || proof.recipientProfileId !== request.recipientProfileId ||
      proof.senderRoot !== request.senderRoot || proof.senderRoot !== pinnedSenderRoot ||
      friendsProfileIdForRoot(proof.senderRoot) !== proof.senderProfileId ||
      !tick(proof.issuedAtMs) || !tick(proof.revision) || !tick(proof.expiresAtMs) ||
      request.expiresAtMs <= request.issuedAtMs ||
      proof.issuedAtMs < request.issuedAtMs || proof.issuedAtMs > nowMs ||
      proof.issuedAtMs >= request.expiresAtMs || nowMs >= request.expiresAtMs ||
      proof.expiresAtMs <= proof.issuedAtMs || proof.expiresAtMs >= request.expiresAtMs ||
      !canonicalSignature(proof.signature)) return null;
  if (v2) {
    if (proof.senderDeviceId !== request.senderDeviceId ||
        proof.senderRosterHead !== request.senderRosterHead ||
        !canonicalSignature(proof.deviceSignature)) return null;
    const deviceFrame = prepareDeadlineDeviceFrame({ request, issuedAtMs: proof.issuedAtMs,
      revision: proof.revision, expiresAtMs: proof.expiresAtMs });
    if (!deviceFrame || !verifyFriendsRootSignature(request.senderDeviceKey,
      deviceFrame, canonicalSignature(proof.deviceSignature))) return null;
  }
  if (!verifyFriendsRootSignature(proof.senderRoot, frame(proof),
      canonicalSignature(proof.signature))) return null;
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
