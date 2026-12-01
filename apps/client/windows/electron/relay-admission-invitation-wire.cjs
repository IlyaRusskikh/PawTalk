'use strict';

const { signatureFrame } = require('../../../../shared/membership.cjs');
const { parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');
const { validHead } = require('./protected-relay-operator.cjs');

const invitationScopes = 1 | 8;
const prefix = 'pawtalk-relay-invitation-v1.';
const carrierFields = ['origin', 'relayId', 'generationId', 'tlsFingerprint', 'inviteId', 'profileId', 'expiresAtMs', 'grantExpiresAtMs', 'token'];
const hexId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positiveTime = value => Number.isSafeInteger(value) && value > 0;
const validAfter = value => value === '' || hexId(value);
const exact = (object, fields) => object && typeof object === 'object' && !Array.isArray(object) &&
  Reflect.ownKeys(object).length === fields.length && fields.every(field => Object.hasOwn(object, field));

function decodeToken(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) return null;
  const buffer = Buffer.from(value, 'base64url');
  if (buffer.length === 32 && buffer.toString('base64url') === value) return buffer;
  buffer.fill(0);
  return null;
}

function readCarrier(value) {
  if (!exact(value, carrierFields) || ![value.relayId, value.generationId, value.tlsFingerprint, value.inviteId, value.profileId].every(hexId) ||
      !positiveTime(value.expiresAtMs) || !positiveTime(value.grantExpiresAtMs) || value.grantExpiresAtMs <= value.expiresAtMs) return null;
  try {
    if (parseAutomaticRelayOrigin(value.origin).origin !== value.origin) return null;
  } catch {
    return null;
  }
  const token = decodeToken(value.token);
  if (!token) return null;
  token.fill(0);
  return Object.freeze(Object.fromEntries(carrierFields.map(field => [field, value[field]])));
}

function encodeRelayInvitation(value) {
  const carrier = readCarrier(value);
  return carrier ? prefix + Buffer.from(JSON.stringify(carrier)).toString('base64url') : null;
}

function decodeRelayInvitation(code) {
  if (typeof code !== 'string' || code.length > 1500 || !code.startsWith(prefix)) return null;
  const encoded = code.slice(prefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  const bytes = Buffer.from(encoded, 'base64url');
  try {
    const result = readCarrier(JSON.parse(bytes.toString('utf8')));
    return result && encodeRelayInvitation(result) === code ? result : null;
  } catch {
    return null;
  } finally {
    bytes.fill(0);
  }
}

function readRelayInvitationPage(value, after) {
  if (!validAfter(after) || !exact(value, ['head', 'assignmentRevision', 'invitations', 'nextAfter']) ||
      !validHead(value.head) || !positiveTime(value.assignmentRevision) || !Array.isArray(value.invitations) ||
      value.invitations.length > 32 || !validAfter(value.nextAfter)) return null;
  let prior = after;
  for (const entry of value.invitations) {
    if (!exact(entry, ['inviteId', 'profileId', 'expiresAtMs', 'grantExpiresAtMs', 'state']) || !hexId(entry.inviteId) ||
        entry.inviteId <= prior || !hexId(entry.profileId) || !positiveTime(entry.expiresAtMs) ||
        !positiveTime(entry.grantExpiresAtMs) || entry.grantExpiresAtMs <= entry.expiresAtMs || ![0, 1, 2].includes(entry.state)) return null;
    prior = entry.inviteId;
  }
  if (value.nextAfter && (value.invitations.length !== 32 || value.nextAfter !== prior)) return null;
  return value;
}

function prepareRelayInvitationAction(access, review, operationId, digest) {
  const { assignmentRevision, kind, inviteId, profileId, expiresAtMs, grantExpiresAtMs, validUntilMs } = review;
  if (!hexId(inviteId) || !hexId(profileId) || !hexId(operationId) ||
      !positiveTime(assignmentRevision) || !positiveTime(validUntilMs) || !['create', 'revoke'].includes(kind)) return null;
  const { serverId, cutoverDigest, relayId, generationId, originalProfileId, effectiveProfileId, deviceId, head } = access;
  const body = { serverId, cutoverDigest, relayId, generationId, originalProfileId, effectiveProfileId, deviceId,
    assignmentRevision, headOperation: head.operation, headDigest: head.digest, headRevision: head.revision,
    operationId, inviteId, profileId, validUntilMs };
  const fields = [`pawtalk-protected-relay-invitation-${kind}-v1`, serverId, cutoverDigest, relayId, generationId,
    originalProfileId, effectiveProfileId, deviceId, String(assignmentRevision), head.operation, head.digest,
    String(head.revision), operationId, inviteId, profileId];
  if (kind === 'create') {
    if (!hexId(digest) || !positiveTime(expiresAtMs) || !positiveTime(grantExpiresAtMs) || grantExpiresAtMs <= expiresAtMs) return null;
    Object.assign(body, { tokenDigest: digest, expiresAtMs, grantExpiresAtMs });
    fields.push(digest, String(expiresAtMs), String(grantExpiresAtMs));
  }
  return { body, frame: signatureFrame(...fields, String(validUntilMs)) };
}

module.exports = { invitationScopes, decodeToken, hexId, positiveTime, exact, validAfter,
  encodeRelayInvitation, decodeRelayInvitation, readRelayInvitationPage, prepareRelayInvitationAction };
