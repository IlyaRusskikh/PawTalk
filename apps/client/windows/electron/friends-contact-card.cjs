'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');
const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const cardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
const routeFields = ['relayId', 'generationId', 'origin', 'tlsFingerprint'];
const maxRoutes = 8;
const time = value => Number.isSafeInteger(value) && value > 0;
const digest = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function hasShape(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readPrivateContactCardRoutes(routes) {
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

function cardFrame({ version, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, routes }) {
  return signatureFrame('pawtalk-friends-contact-card-prototype-v1', String(version), profileId, profileRoot,
    String(issuedAtMs), String(expiresAtMs), purpose, String(routes.length),
    ...routes.flatMap(route => [route.relayId, route.generationId, route.origin, route.tlsFingerprint]));
}

// Issuer-only. The adapter returns an already verified current local snapshot
// synchronously. The calling operation serializes local disclosure changes
// through signing. Route use still requires fresh remote authorization.
function preparePrivateContactCard({
  profileId, profileRoot, purpose, routes, expiresAtMs, maxLifetimeMs, clock, readRouteDisclosure,
}) {
  if (!['identity-only', 'friend-request'].includes(purpose)
    || !time(maxLifetimeMs) || !time(expiresAtMs) || typeof clock !== 'function') {
    return { status: 'malformed-card' };
  }
  const snapshot = routes.length > 0 && typeof readRouteDisclosure === 'function'
    ? readRouteDisclosure(profileId, Object.freeze(routes.map(route => route.relayId))) : null;
  const issuedAtMs = clock();
  if (!time(issuedAtMs) || expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > maxLifetimeMs) {
    return { status: 'malformed-card' };
  }
  if (routes.length > 0) {
    if (snapshot?.profileId !== profileId || !time(snapshot.observedAtMs) || snapshot.observedAtMs > issuedAtMs
      || !Array.isArray(snapshot.routes) || snapshot.routes.length !== routes.length) {
      return { status: 'route-disclosure-denied' };
    }
    const byRelayId = new Map(snapshot.routes.map(entry => [entry?.route?.relayId, entry]));
    for (const route of routes) {
      const record = byRelayId.get(route.relayId);
      if (record?.disclose !== true || record.use !== true || !time(record.validUntilMs)
        || expiresAtMs > record.validUntilMs
        || !routeFields.every(field => record.route[field] === route[field])) {
        return { status: 'route-disclosure-denied' };
      }
    }
  }

  const card = Object.freeze({ version: 1, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, routes });
  return { status: 'prepared-card', card, frame: cardFrame(card) };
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
  const routes = readPrivateContactCardRoutes(card.routes);
  if (routes === null) return { status: 'invalid-card-routes' };

  const signatureBytes = Buffer.from(signature, 'base64url');
  if (signatureBytes.toString('base64url') !== signature) return { status: 'malformed-card' };
  const frame = cardFrame({ version, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, routes });
  if (!verifyFriendsRootSignature(profileRoot, frame, signatureBytes)) return { status: 'invalid-card-signature' };
  if (nowMs < issuedAtMs) return { status: 'card-not-yet-valid' };
  if (nowMs >= expiresAtMs) return { status: 'card-expired' };

  return {
    status: 'verified-card',
    identity: Object.freeze({ profileId, profileRoot, purpose, routes, trust: pinnedRoot === null ? 'first-use' : 'pinned' }),
  };
}

module.exports = { preparePrivateContactCard, readPrivateContactCardRoutes, verifyPrivateContactCard };
