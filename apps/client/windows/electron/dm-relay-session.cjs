'use strict';

const { createHash, createPublicKey, KeyObject, sign } = require('node:crypto');
const { TLSSocket } = require('node:tls');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { assertRelayTLSPin } = require('./dm-relay-connection.cjs');

const exporterLabel = 'EXPORTER-PawTalk-Relay-Session-v1';
const challengeDomain = 'pawtalk-relay-device-session-prototype-v1';
const rosterPublicationDomain = 'pawtalk-relay-roster-publication-v1';
const claimFields = ['relayId', 'generationId', 'profileId', 'deviceId', 'rosterHead'];
const maxKnownScope = 15; // Friend request submit/receive and direct message send/receive.

function hexId(value, size = 64) {
  return typeof value === 'string' && value.length === size && /^[0-9a-f]+$/.test(value);
}

function denied() {
  return Object.assign(new Error('Relay session challenge denied'), { code: 'DM_RELAY_CHALLENGE_DENIED' });
}

// Only trusted main-process code may supply expected. It selects the pinned
// relay generation, its local Friends device, its verified roster head and
// the operations it intends to perform on this connection.
function signDeviceChallenge({
  socket, expected, challenge, deviceKey, clock = Date.now,
  maxChallengeMs = 10_000, maxClockSkewMs = 5_000,
}, scopeAllowed) {
  if (!expected || !challenge || !claimFields.every(field =>
    hexId(expected[field]) && challenge[field] === expected[field]) ||
    !scopeAllowed(expected.scopes) ||
    challenge.scopes !== expected.scopes || !hexId(challenge.runtimeId, 32) || !hexId(challenge.nonce)) {
    throw denied();
  }
  const { issuedMs, expiresMs } = challenge;
  const now = clock();
  if (!Number.isSafeInteger(maxChallengeMs) || maxChallengeMs <= 0 ||
    !Number.isSafeInteger(maxClockSkewMs) || maxClockSkewMs < 0 ||
    ![issuedMs, expiresMs, now].every(value => Number.isSafeInteger(value) && value > 0) ||
    issuedMs - now > maxClockSkewMs || expiresMs <= now ||
    expiresMs <= issuedMs || expiresMs - issuedMs > maxChallengeMs) {
    throw denied();
  }

  if (!(socket instanceof TLSSocket) || socket.getProtocol() !== 'TLSv1.3') throw denied();
  assertRelayTLSPin(socket, expected.fingerprint);
  if (!(deviceKey instanceof KeyObject) ||
    deviceKey.type !== 'private' || deviceKey.asymmetricKeyType !== 'ed25519') {
    throw denied();
  }
  const publicBytes = Buffer.from(createPublicKey(deviceKey).export({ format: 'jwk' }).x, 'base64url');
  if (createHash('sha256').update(publicBytes).digest('hex') !== expected.deviceId) throw denied();

  // This value comes only from the TLS socket. The peer cannot provide it as a
  // challenge field. The same bytes must be derived independently by Go.
  const binding = socket.exportKeyingMaterial(32, exporterLabel);
  const frame = Buffer.from(signatureFrame(challengeDomain, expected.relayId, expected.generationId,
    challenge.runtimeId, expected.profileId, expected.deviceId, expected.rosterHead, String(expected.scopes),
    challenge.nonce, String(issuedMs), String(expiresMs), binding.toString('hex')));
  try {
    if (binding.length !== 32 || !binding.some(byte => byte !== 0)) throw denied();
    return { nonce: challenge.nonce, signature: sign(null, frame, deviceKey).toString('base64url') };
  } finally {
    binding.fill(0);
    frame.fill(0);
  }
}

function signRelayDeviceChallenge(input) {
  return signDeviceChallenge(input, scope => Number.isInteger(scope) && scope >= 1 && scope <= maxKnownScope);
}

function signRelayOwnDeviceChallenge(input) {
  return signDeviceChallenge(input, scope => scope === 16 || scope === 32);
}

function signRelayOwnDeviceContentChallenge(input) {
  return signDeviceChallenge(input, scope => scope === 64 || scope === 128);
}

function validRelayPublicationGrant(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && !/[^A-Za-z0-9_-]/.test(value);
}

function signRelayRosterPublication({ socket, relayId, generationId, fingerprint, grantId, rosterHead, deviceKey }) {
  if (![relayId, generationId, rosterHead].every(value => hexId(value)) || !validRelayPublicationGrant(grantId) ||
      !(socket instanceof TLSSocket) || socket.getProtocol() !== 'TLSv1.3' ||
      !(deviceKey instanceof KeyObject) || deviceKey.type !== 'private' || deviceKey.asymmetricKeyType !== 'ed25519') {
    throw denied();
  }
  assertRelayTLSPin(socket, fingerprint);
  const binding = socket.exportKeyingMaterial(32, exporterLabel);
  try {
    if (binding.length !== 32 || !binding.some(byte => byte !== 0)) throw denied();
    const frame = signatureFrame(rosterPublicationDomain, relayId, generationId, grantId, rosterHead, binding.toString('hex'));
    return sign(null, frame, deviceKey).toString('base64url');
  } finally {
    binding.fill(0);
  }
}

function signRelayOwnRosterRead({ socket, expected, deviceKey }) {
  const { relayId, generationId, fingerprint, grantId, profileId, deviceId, knownRevision, knownHead } = expected;
  if (![relayId, generationId, profileId, deviceId, knownHead].every(value => hexId(value)) ||
      !validRelayPublicationGrant(grantId) || !Number.isSafeInteger(knownRevision) || knownRevision < 1 ||
      !(socket instanceof TLSSocket) || socket.getProtocol() !== 'TLSv1.3' ||
      !(deviceKey instanceof KeyObject) || deviceKey.type !== 'private' || deviceKey.asymmetricKeyType !== 'ed25519') {
    throw denied();
  }
  assertRelayTLSPin(socket, fingerprint);
  const publicBytes = Buffer.from(createPublicKey(deviceKey).export({ format: 'jwk' }).x, 'base64url');
  if (createHash('sha256').update(publicBytes).digest('hex') !== deviceId) throw denied();
  const binding = socket.exportKeyingMaterial(32, exporterLabel);
  try {
    if (binding.length !== 32 || !binding.some(byte => byte !== 0)) throw denied();
    const frame = signatureFrame('pawtalk-relay-own-roster-read-v1', relayId, generationId, grantId, profileId,
      deviceId, String(knownRevision), knownHead, binding.toString('hex'));
    return sign(null, frame, deviceKey).toString('base64url');
  } finally {
    binding.fill(0);
  }
}

function signRelayInvitationRedemption({ socket, expected, deviceKey }) {
  const { relayId, generationId, fingerprint, inviteId, profileId, deviceId, rosterHead, tokenDigest, validUntilMs } = expected;
  if (![relayId, generationId, inviteId, profileId, deviceId, rosterHead, tokenDigest].every(value => hexId(value)) ||
      !Number.isSafeInteger(validUntilMs) || validUntilMs <= 0 ||
      !(socket instanceof TLSSocket) || socket.getProtocol() !== 'TLSv1.3' ||
      !(deviceKey instanceof KeyObject) || deviceKey.type !== 'private' || deviceKey.asymmetricKeyType !== 'ed25519') throw denied();
  assertRelayTLSPin(socket, fingerprint);
  const publicBytes = Buffer.from(createPublicKey(deviceKey).export({ format: 'jwk' }).x, 'base64url');
  if (createHash('sha256').update(publicBytes).digest('hex') !== deviceId) throw denied();
  const binding = socket.exportKeyingMaterial(32, exporterLabel);
  try {
    if (binding.length !== 32 || !binding.some(byte => byte !== 0)) throw denied();
    const frame = signatureFrame('pawtalk-relay-admission-invitation-redeem-v1', relayId, generationId, inviteId, tokenDigest,
      profileId, deviceId, rosterHead, String(validUntilMs), binding.toString('hex'));
    return sign(null, frame, deviceKey).toString('base64url');
  } finally {
    binding.fill(0);
  }
}

module.exports = { signRelayDeviceChallenge, signRelayOwnDeviceChallenge, signRelayOwnDeviceContentChallenge, signRelayRosterPublication,
  signRelayOwnRosterRead, signRelayInvitationRedemption, validRelayPublicationGrant };
