'use strict';

const { verifyPrivateContactCard } = require('./friends-contact-card.cjs');

const prefix = 'pawtalk-friends:v1:';
const maxPayloadBytes = 8 * 1024;
const maxTextLength = prefix.length + Math.ceil(maxPayloadBytes * 4 / 3);
const contactCardLifetimeMs = 24 * 60 * 60 * 1000;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function serializeContactCard(card) {
  const { version, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, signature } = card;
  const routes = card.routes.map(({ relayId, generationId, origin, tlsFingerprint }) =>
    ({ relayId, generationId, origin, tlsFingerprint }));
  const bytes = Buffer.from(JSON.stringify({
    version, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, routes, signature,
  }), 'utf8');
  if (bytes.length > maxPayloadBytes) throw new Error('Contact card exceeds size limit');
  return prefix + bytes.toString('base64url');
}

function readContactCard(text, nowMs, ownProfileId, includeSignedCard) {
  const invalid = { status: 'invalid-card' };
  if (typeof text !== 'string' || text.length > maxTextLength + 32) return invalid;
  const value = text.trim();
  if (text.length - value.length > 32 || !value.startsWith(prefix) || value.length > maxTextLength) return invalid;
  const encoded = value.slice(prefix.length);
  if (encoded.length === 0 || /[^A-Za-z0-9_-]/.test(encoded)) return invalid;

  try {
    const bytes = Buffer.from(encoded, 'base64url');
    if (bytes.length > maxPayloadBytes || bytes.toString('base64url') !== encoded) return invalid;
    const card = JSON.parse(decoder.decode(bytes));
    const result = verifyPrivateContactCard({
      card, expectedProfileId: ownProfileId ?? card?.profileId, pinnedRoot: null, nowMs, maxLifetimeMs: contactCardLifetimeMs,
    });
    if (result.status !== 'verified-card' && result.status !== 'card-expired') return invalid;
    // A stable ordered encoding also rejects duplicate keys and ambiguous
    // representations that JSON.parse would otherwise normalize silently.
    if (serializeContactCard(card) !== value) return invalid;
    if (ownProfileId !== undefined && (card.purpose !== 'identity-only' || card.routes.length !== 0 || text !== value)) return invalid;
    return result.status === 'verified-card'
      ? { status: 'verified-card', identity: result.identity, expiresAtMs: card.expiresAtMs, ...(includeSignedCard && { card }) }
      : { status: 'card-expired' };
  } catch {
    return invalid;
  }
}

function readVerifiedContactCard(text, nowMs, ownProfileId) {
  return readContactCard(text, nowMs, ownProfileId, false);
}

function readVerifiedSignedContactCard(text, nowMs) {
  return readContactCard(text, nowMs, undefined, true);
}

// This introduces no local contact pin, fetches no relay, and returns just
// the public ID for comparison. Route choice uses a separate trusted action.
function inspectContactCard(text, nowMs, ownProfileId) {
  const result = readVerifiedContactCard(text, nowMs, ownProfileId);
  return result.status === 'verified-card' ? { status: result.status, profileId: result.identity.profileId } : result;
}

module.exports = { contactCardLifetimeMs, inspectContactCard, readVerifiedContactCard, readVerifiedSignedContactCard, serializeContactCard };
