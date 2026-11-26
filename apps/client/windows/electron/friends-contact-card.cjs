'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');
const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-identity.cjs');

const cardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
const routeFields = ['relayId', 'generationId', 'origin', 'tlsFingerprint'];
const maxRoutes = 8;
const time = value => Number.isSafeInteger(value) && value > 0;
const digest = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function hasShape(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readRoutes(routes) {
  if (!Array.isArray(routes) || routes.length > maxRoutes) return null;
  const relayIds = new Set();
  const origins = new Set();
  const parsed = [];
  for (const route of routes) {
    if (!hasShape(route, routeFields)) return null;
    // The TLS fingerprint is lowercase SHA-256 of the leaf certificate DER.
    const { relayId, generationId, origin, tlsFingerprint } = route;
    if (!digest(relayId) || !digest(tlsFingerprint) || typeof generationId !== 'string'
      || generationId.length === 0 || generationId.length > 128 || /[^A-Za-z0-9_-]/.test(generationId)
      || relayIds.has(relayId) || origins.has(origin)) return null;

    try {
      if (parseAutomaticRelayOrigin(origin).origin !== origin) return null;
    } catch {
      return null;
    }
    relayIds.add(relayId);
    origins.add(origin);
    parsed.push(Object.freeze({ relayId, generationId, origin, tlsFingerprint }));
  }
  return Object.freeze(parsed);
}

// The signed public card is evidence of key possession and the profile's
// route declarations. Live relay identity, use permission, quotas, code
// revocation and delivery authority require independent transport checks.
function verifyPrivateContactCard(input) {
  const { card, expectedProfileId, pinnedRoot, nowMs, maxLifetimeMs } = input ?? {};
  if (!hasShape(card, cardFields) || !digest(expectedProfileId) || !time(nowMs) || !time(maxLifetimeMs)
    || (pinnedRoot !== null && friendsProfileIdForRoot(pinnedRoot) !== expectedProfileId)) {
    return { status: 'malformed-card' };
  }

  const { version, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, signature } = card;
  if (version !== 1 || !digest(profileId) || !time(issuedAtMs) || !time(expiresAtMs)
    || expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > maxLifetimeMs
    || !['identity-only', 'friend-request'].includes(purpose)
    || typeof signature !== 'string' || signature.length !== 86) return { status: 'malformed-card' };

  if (profileId !== expectedProfileId || friendsProfileIdForRoot(profileRoot) !== profileId) {
    return { status: 'card-identity-mismatch' };
  }
  if (pinnedRoot !== null && pinnedRoot !== profileRoot) return { status: 'pin-mismatch' };
  const routes = readRoutes(card.routes);
  if (routes === null) return { status: 'invalid-card-routes' };

  const signatureBytes = Buffer.from(signature, 'base64url');
  if (signatureBytes.toString('base64url') !== signature) return { status: 'malformed-card' };
  const frame = signatureFrame('pawtalk-friends-contact-card-prototype-v1', String(version), profileId, profileRoot,
    String(issuedAtMs), String(expiresAtMs), purpose, String(routes.length),
    ...routes.flatMap(route => [route.relayId, route.generationId, route.origin, route.tlsFingerprint]));
  if (!verifyFriendsRootSignature(profileRoot, frame, signatureBytes)) return { status: 'invalid-card-signature' };
  if (nowMs < issuedAtMs) return { status: 'card-not-yet-valid' };
  if (nowMs >= expiresAtMs) return { status: 'card-expired' };

  return {
    status: 'verified-card',
    identity: Object.freeze({ profileId, profileRoot, purpose, routes, trust: pinnedRoot === null ? 'first-use' : 'pinned' }),
  };
}

module.exports = { verifyPrivateContactCard };
