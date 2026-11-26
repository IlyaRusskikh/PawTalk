const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const maxRequestLifetimeMs = 30 * 24 * 60 * 60 * 1000;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function decodeCanonical(value, length) {
  if (typeof value !== 'string' || value.length !== Math.ceil(length * 4 / 3)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}

function verifies(root, bytes, signature) {
  try {
    const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: root } });
    return verify(null, bytes, publicKey, signature);
  } catch {
    return false;
  }
}

// Private prototype transcript for main-process callers. Times are signed
// sender claims. Admission, effective expiry and durable replay checks belong
// to the caller. An explicit null pin permits an unconfirmed first contact.
async function verifyPrivateFriendRequest(input) {
  const { proof, expectedSenderProfileId, expectedRecipientProfileId, pinnedSenderRoot, nowMs } = input ?? {};
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)
    || !isId(expectedSenderProfileId) || !isId(expectedRecipientProfileId) || !isTime(nowMs)
    || (pinnedSenderRoot !== null && !decodeCanonical(pinnedSenderRoot, 32))) {
    return { status: 'malformed' };
  }

  const { requestId, senderProfileId, senderRoot, recipientProfileId, issuedAtMs, expiresAtMs,
    signature: encodedSignature } = proof;
  const signature = decodeCanonical(encodedSignature, 64);
  if (!isId(requestId) || !isId(senderProfileId) || !isId(recipientProfileId)
    || !decodeCanonical(senderRoot, 32) || !signature || !isTime(issuedAtMs) || !isTime(expiresAtMs)
    || expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > maxRequestLifetimeMs) {
    return { status: 'malformed' };
  }

  const derivedSender = profileIdForRoot(senderRoot);
  if (senderProfileId !== derivedSender || senderProfileId !== expectedSenderProfileId
    || recipientProfileId !== expectedRecipientProfileId || senderProfileId === recipientProfileId) {
    return { status: 'identity-mismatch' };
  }
  if (pinnedSenderRoot !== null && senderRoot !== pinnedSenderRoot) return { status: 'pin-mismatch' };

  const bytes = signatureFrame(
    'pawtalk-friends-private-request-proof-prototype-v1',
    requestId, senderProfileId, senderRoot, recipientProfileId, String(issuedAtMs), String(expiresAtMs),
  );
  if (!verifies(senderRoot, bytes, signature)) return { status: 'invalid-signature' };
  if (nowMs < issuedAtMs) return { status: 'not-yet-valid' };
  if (nowMs >= expiresAtMs) return { status: 'expired' };

  return {
    status: 'verified',
    request: Object.freeze({
      requestId,
      requestDigest: createHash('sha256').update(bytes).digest('hex'),
      senderProfileId,
      senderRoot,
      recipientProfileId,
      issuedAtMs,
      expiresAtMs,
      trust: pinnedSenderRoot === null ? 'unconfirmed' : 'pinned',
    }),
  };
}

function profileIdForRoot(root) {
  return createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
}

// Verify a signed response against an authenticated request already selected by
// the caller. The effective expiry comes from that request's durable state.
async function verifyPrivateFriendResolution(input) {
  const { request, proof, pinnedActorRoot, nowMs } = input ?? {};
  if (!request || !proof || !isId(request.requestId) || !isId(request.requestDigest)
    || !isId(request.senderProfileId) || !isId(request.recipientProfileId)
    || request.senderProfileId === request.recipientProfileId
    || !isTime(request.issuedAtMs) || !isTime(request.expiresAtMs)
    || request.expiresAtMs <= request.issuedAtMs || request.expiresAtMs - request.issuedAtMs > maxRequestLifetimeMs
    || !isTime(nowMs) || (pinnedActorRoot !== null && !decodeCanonical(pinnedActorRoot, 32))) {
    return { status: 'malformed' };
  }

  const { kind, actorProfileId, actorRoot, requestId, requestDigest, issuedAtMs,
    signature: encodedSignature } = proof;
  const signature = decodeCanonical(encodedSignature, 64);
  if (!['accept', 'decline', 'withdraw'].includes(kind) || !isId(actorProfileId)
    || !decodeCanonical(actorRoot, 32) || !signature || !isId(requestId)
    || !isId(requestDigest) || !isTime(issuedAtMs)) return { status: 'malformed' };

  if (requestId !== request.requestId || requestDigest !== request.requestDigest) return { status: 'request-mismatch' };
  const expectedActor = kind === 'withdraw' ? request.senderProfileId : request.recipientProfileId;
  if (actorProfileId !== expectedActor || actorProfileId !== profileIdForRoot(actorRoot)) {
    return { status: 'identity-mismatch' };
  }
  if (pinnedActorRoot !== null && actorRoot !== pinnedActorRoot) return { status: 'pin-mismatch' };

  const bytes = signatureFrame('pawtalk-friends-private-resolution-proof-prototype-v1',
    kind, requestId, requestDigest, request.senderProfileId, request.recipientProfileId,
    actorProfileId, actorRoot, String(issuedAtMs));
  if (!verifies(actorRoot, bytes, signature)) return { status: 'invalid-signature' };
  if (issuedAtMs < request.issuedAtMs) return { status: 'stale-resolution' };
  if (issuedAtMs > nowMs) return { status: 'not-yet-valid' };
  if (nowMs >= request.expiresAtMs) return { status: 'expired' };

  return {
    status: 'verified',
    event: Object.freeze({ kind, actorProfileId, requestId, requestDigest }),
    actorRoot,
    trust: pinnedActorRoot === null ? 'unconfirmed' : 'pinned',
  };
}

module.exports = { verifyPrivateFriendRequest, verifyPrivateFriendResolution };
