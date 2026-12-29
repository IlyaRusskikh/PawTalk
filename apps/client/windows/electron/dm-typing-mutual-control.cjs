'use strict';

const { createHash } = require('node:crypto');
const { buildVerifiedOrdinaryPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');

// These controls are plaintext only inside an already authenticated ordinary
// Friends E2EE packet. They do not create an alternate transport or let a
// Relay, receipt, or local active session attest mutual establishment.
const hex = /^[a-f0-9]{64}$/;
const scopeFields = ['sessionId', 'conversationId', 'relayId', 'generationId',
  'senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId'];
const baseFields = scopeFields.filter(field => field !== 'sessionId');
const maxControlBytes = 8192;
const maxWireBytes = 4096;
const controlKind = 'friends-typing-control';
const prekeyFields = ['registrationId', 'signalPublicKey', 'signedPreKeyId', 'signedPreKeyPublic',
  'signedPreKeySignature', 'ecPreKeyId', 'ecPreKeyPublic', 'pqPreKeyId', 'pqPreKeyPublic',
  'pqPreKeySignature', 'expiresAtMs'];

function canonicalBytes(value, length, prefix) {
  if (typeof value !== 'string' || value.length > Math.ceil(length * 4 / 3) + 1) return false;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value &&
    (prefix === undefined || bytes[0] === prefix);
}

function exactPreKey(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).length !== prekeyFields.length ||
      !prekeyFields.every(key => Object.hasOwn(value, key)) ||
      !Number.isInteger(value.registrationId) || value.registrationId < 0 || value.registrationId > 0x3fff ||
      !['signedPreKeyId', 'ecPreKeyId', 'pqPreKeyId'].every(key =>
        Number.isInteger(value[key]) && value[key] >= 0 && value[key] <= 0xffffffff) ||
      !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs <= 0 ||
      !canonicalBytes(value.signalPublicKey, 33, 5) ||
      !canonicalBytes(value.signedPreKeyPublic, 33, 5) ||
      !canonicalBytes(value.ecPreKeyPublic, 33, 5) ||
      !canonicalBytes(value.pqPreKeyPublic, 1569, 8) ||
      !canonicalBytes(value.signedPreKeySignature, 64) ||
      !canonicalBytes(value.pqPreKeySignature, 64)) throw new Error('Invalid isolated typing prekey offer');
  return Object.fromEntries(prekeyFields.map(key => [key, value[key]]));
}

function exactScope(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== scopeFields.length ||
      !scopeFields.every(key => typeof input[key] === 'string' && hex.test(input[key])) ||
      input.senderProfileId === input.recipientProfileId && input.senderDeviceId === input.recipientDeviceId) {
    throw new Error('Invalid typing control scope');
  }
  return Object.fromEntries(scopeFields.map(key => [key, input[key]]));
}

function exactBaseScope(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== baseFields.length ||
      !baseFields.every(key => typeof input[key] === 'string' && hex.test(input[key])) ||
      input.senderProfileId === input.recipientProfileId && input.senderDeviceId === input.recipientDeviceId) {
    throw new Error('Invalid typing initiation scope');
  }
  return Object.fromEntries(baseFields.map(key => [key, input[key]]));
}

function encodeInitiation(scope, expiresAtMs) {
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0) throw new Error('Invalid typing initiation expiry');
  return encode({ kind: controlKind, version: 1, type: 'initiation', scope: exactScope(scope), expiresAtMs });
}

function decodeInitiation(bytes, expectedBase) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > maxControlBytes) {
    throw new Error('Invalid typing initiation');
  }
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); }
  catch { throw new Error('Invalid typing initiation'); }
  const scope = exactScope(value?.scope);
  const base = Object.fromEntries(baseFields.map(key => [key, scope[key]]));
  if (!value || Object.keys(value).length !== 5 || value.kind !== controlKind ||
      value.version !== 1 || value.type !== 'initiation' ||
      JSON.stringify(base) !== JSON.stringify(exactBaseScope(expectedBase)) ||
      !bytes.equals(encodeInitiation(scope, value.expiresAtMs))) {
    throw new Error('Typing initiation scope or encoding changed');
  }
  return { scope, expiresAtMs: value.expiresAtMs };
}

function wireBytes(value) {
  if (!Buffer.isBuffer(value) || value.length < 2 || value.length > maxWireBytes) {
    throw new Error('Invalid typing control Signal packet');
  }
  return value;
}

function encodedWire(value) {
  if (typeof value !== 'string' || value.length > Math.ceil(maxWireBytes * 4 / 3) + 1) {
    throw new Error('Invalid typing control Signal packet');
  }
  const raw = Buffer.from(value, 'base64url');
  if (raw.toString('base64url') !== value) throw new Error('Noncanonical typing control packet');
  return Buffer.from(wireBytes(raw));
}

function digest(label, ...parts) {
  const hash = createHash('sha256').update('pawtalk-typing-mutual-' + label + '-v1\n');
  for (const part of parts) {
    const bytes = Buffer.isBuffer(part) ? part : Buffer.from(part);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    hash.update(length).update(bytes);
  }
  return hash.digest('hex');
}

function transcriptDigest(scope, setup, response) {
  return digest('transcript', JSON.stringify(exactScope(scope)), wireBytes(setup), wireBytes(response));
}

function qualificationDigest(scope, setup, response) {
  return digest('qualification', transcriptDigest(scope, setup, response));
}

function encode(value) {
  const bytes = Buffer.from(JSON.stringify(value));
  if (bytes.length > maxControlBytes) throw new Error('Oversized typing control');
  return bytes;
}

function decode(expectedScope, type, bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > maxControlBytes) {
    throw new Error('Invalid typing control');
  }
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); }
  catch { throw new Error('Invalid typing control'); }
  const scope = exactScope(expectedScope);
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      value.version !== 1 || value.kind !== controlKind || value.type !== type ||
      JSON.stringify(value.scope) !== JSON.stringify(scope) ||
      !bytes.equals(encode(value))) throw new Error('Typing control scope or encoding changed');
  return { scope, value };
}

function encodeSetup(scope, setup) {
  return encode({ kind: controlKind, version: 1, type: 'setup', scope: exactScope(scope),
    packet: wireBytes(setup).toString('base64url') });
}

function encodeOffer(scope, prekey) {
  return encode({ kind: controlKind, version: 1, type: 'offer', scope: exactScope(scope),
    prekey: exactPreKey(prekey) });
}

function decodeOffer(scope, bytes) {
  const { value } = decode(scope, 'offer', bytes);
  if (Object.keys(value).length !== 5) throw new Error('Invalid isolated typing prekey offer');
  const prekey = exactPreKey(value.prekey);
  if (!bytes.equals(encodeOffer(scope, prekey))) throw new Error('Changed isolated typing prekey offer');
  return prekey;
}

function buildVerifiedTypingBundle(api, prekey, pinnedIdentity, nowMs) {
  if (!api?.PublicKey || !(pinnedIdentity instanceof api.PublicKey) ||
      !Number.isSafeInteger(nowMs) || nowMs <= 0 || exactPreKey(prekey).expiresAtMs <= nowMs) {
    throw new Error('Expired isolated typing prekey offer');
  }
  return buildVerifiedOrdinaryPreKeyBundle(api, prekey, pinnedIdentity).bundle;
}

function decodeSetup(scope, bytes) {
  const { value } = decode(scope, 'setup', bytes);
  if (Object.keys(value).length !== 5) throw new Error('Invalid typing setup');
  const packet = encodedWire(value.packet);
  if (!bytes.equals(encode({ kind: controlKind, version: 1, type: 'setup', scope: exactScope(scope),
    packet: value.packet }))) {
    throw new Error('Invalid typing setup');
  }
  return packet;
}

function encodeResponse(scope, setup, response) {
  return encode({ kind: controlKind, version: 1, type: 'response', scope: exactScope(scope),
    setupDigest: digest('setup', wireBytes(setup)), packet: wireBytes(response).toString('base64url') });
}

function decodeResponse(scope, setup, bytes) {
  const { value } = decode(scope, 'response', bytes);
  if (Object.keys(value).length !== 6 || value.setupDigest !== digest('setup', wireBytes(setup))) {
    throw new Error('Typing response does not acknowledge the exact setup');
  }
  const response = encodedWire(value.packet);
  if (!bytes.equals(encodeResponse(scope, setup, response))) throw new Error('Invalid typing response');
  return response;
}

function encodeConfirmation(scope, setup, response) {
  return encode({ kind: controlKind, version: 1, type: 'confirm', scope: exactScope(scope),
    transcriptDigest: transcriptDigest(scope, setup, response) });
}

function decodeConfirmation(scope, setup, response, bytes) {
  const { value } = decode(scope, 'confirm', bytes);
  if (Object.keys(value).length !== 5 || !bytes.equals(encodeConfirmation(scope, setup, response))) {
    throw new Error('Typing confirmation does not match the session transcript');
  }
  return qualificationDigest(scope, setup, response);
}

module.exports = { exactScope, exactBaseScope, encodeInitiation, decodeInitiation,
  encodeOffer, decodeOffer, buildVerifiedTypingBundle,
  encodeSetup, decodeSetup, encodeResponse, decodeResponse,
  encodeConfirmation, decodeConfirmation, qualificationDigest };
