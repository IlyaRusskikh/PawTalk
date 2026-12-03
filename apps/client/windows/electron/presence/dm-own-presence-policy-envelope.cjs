'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../../shared/framing.mjs');
const { readOwnDeviceSyncContext } = require('../friends-own-device-sync-authority.cjs');
const { readDMPresenceBody } = require('./dm-presence-observation.cjs');

const kind = 'own-presence-policy';
const requestKind = 'own-presence-request';
const confirmationKind = 'own-presence-confirmation';
const activityKind = 'own-presence-activity';
const ceiling = 1024;
const modes = new Set(['available', 'away', 'dnd', 'invisible']);
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid private Friends presence policy'), { code: 'DM_OWN_PRESENCE_POLICY_INVALID' });

function exact(input, fields) {
  return input !== null && typeof input === 'object' && !Array.isArray(input) &&
    Reflect.ownKeys(input).length === fields.length && fields.every(field => Object.hasOwn(input, field));
}

// Internal verified assignment supplied by the caller. It must come from
// separate policy authorization. Neither a roster writer nor a Relay grant
// automatically appoints a private policy writer.
function readOwnPresenceAuthorization(input) {
  if (!exact(input, ['profileId', 'writerDeviceId', 'rosterHead', 'authorizationId', 'authorizationRevision', 'minimumRevision', 'validUntilMs'])) {
    return null;
  }
  const { profileId, writerDeviceId, rosterHead, authorizationId, authorizationRevision, minimumRevision, validUntilMs } = input;
  if (![profileId, writerDeviceId, rosterHead, authorizationId].every(isId) || !positive(authorizationRevision) ||
      !Number.isSafeInteger(minimumRevision) || minimumRevision < 0 || !positive(validUntilMs)) return null;
  return Object.freeze({ profileId, writerDeviceId, rosterHead, authorizationId, authorizationRevision, minimumRevision, validUntilMs });
}

function ownPresenceAuthorizationDigest(auth) {
  return createHash('sha256').update(signatureFrame('pawtalk-friends-own-presence-policy-authority-v1',
    auth.profileId, auth.writerDeviceId, auth.rosterHead, auth.authorizationId, String(auth.authorizationRevision),
    String(auth.minimumRevision), String(auth.validUntilMs))).digest('hex');
}

function readOwnPresencePolicy(input) {
  if (!exact(input, ['revision', 'mode', 'shareLastActivity']) || !positive(input.revision) ||
      !modes.has(input.mode) || typeof input.shareLastActivity !== 'boolean') throw invalid();
  return Object.freeze({ revision: input.revision, mode: input.mode, shareLastActivity: input.shareLastActivity });
}

function packetFrame(contextInput, authInput, reference, purpose = kind) {
  const context = readOwnDeviceSyncContext(contextInput);
  const auth = readOwnPresenceAuthorization(authInput);
  if (!context || !auth || context.profileId !== auth.profileId || context.rosterHead !== auth.rosterHead ||
      ([requestKind, activityKind].includes(purpose) ? context.recipientDeviceId : context.senderDeviceId) !== auth.writerDeviceId ||
      !exact(reference, ['address', 'expiresAtMs', 'routeRevision'])) throw invalid();
  const { address, expiresAtMs, routeRevision } = reference;
  const fields = ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId'];
  if (!exact(address, fields) || address.senderProfileId !== context.profileId || address.recipientProfileId !== context.profileId ||
      address.senderDeviceId !== context.senderDeviceId || address.recipientDeviceId !== context.recipientDeviceId ||
      !isId(address.envelopeId) || routeRevision !== context.routeRevision || !positive(expiresAtMs) ||
      expiresAtMs > Math.min(context.expiresAtMs, auth.validUntilMs)) throw invalid();
  const { route } = context;
  const binding = createHash('sha256').update(signatureFrame(`pawtalk-friends-${purpose}-envelope-v1`,
    ownPresenceAuthorizationDigest(auth), context.senderDeviceId, context.recipientDeviceId, route.origin,
    route.relayId, route.generationId, route.tlsFingerprint, String(routeRevision), String(context.expiresAtMs))).digest('hex');
  return { version: 1, kind: purpose, binding, envelopeId: address.envelopeId, expiresAtMs };
}

function encodeOwnPresencePolicyEnvelope(context, auth, reference, policy) {
  const body = readOwnPresencePolicy(policy);
  if (body.revision < auth?.minimumRevision) throw invalid();
  return Buffer.from(JSON.stringify({ ...packetFrame(context, auth, reference), ...body }));
}

function decodeOwnPresencePolicyEnvelope(context, auth, reference, bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > ceiling) throw invalid();
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const policy = readOwnPresencePolicy({ revision: value?.revision, mode: value?.mode, shareLastActivity: value?.shareLastActivity });
  const canonical = encodeOwnPresencePolicyEnvelope(context, auth, reference, policy);
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return policy;
  } finally { canonical.fill(0); }
}

function readOwnPresenceRequest(input) {
  if (!exact(input, ['requestId', 'expectedRevision', 'mode', 'shareLastActivity']) ||
      typeof input.requestId !== 'string' || input.requestId.length !== 32 || /[^a-f0-9]/.test(input.requestId) ||
      !Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 0 || !positive(input.expectedRevision + 1) ||
      !modes.has(input.mode) || typeof input.shareLastActivity !== 'boolean') throw invalid();
  return Object.freeze({ requestId: input.requestId, expectedRevision: input.expectedRevision,
    mode: input.mode, shareLastActivity: input.shareLastActivity });
}

function encodeOwnPresenceRequestEnvelope(context, auth, reference, request) {
  const body = readOwnPresenceRequest(request);
  if (body.expectedRevision < auth?.minimumRevision) throw invalid();
  return Buffer.from(JSON.stringify({ ...packetFrame(context, auth, reference, requestKind), ...body }));
}

function decodeOwnPresenceRequestEnvelope(context, auth, reference, bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > ceiling) throw invalid();
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const request = readOwnPresenceRequest({ requestId: value?.requestId, expectedRevision: value?.expectedRevision,
    mode: value?.mode, shareLastActivity: value?.shareLastActivity });
  const canonical = encodeOwnPresenceRequestEnvelope(context, auth, reference, request);
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return request;
  } finally { canonical.fill(0); }
}

function encodeOwnPresenceConfirmation(context, auth, reference, request) {
  const body = readOwnPresenceRequest(request);
  if (body.expectedRevision < auth?.minimumRevision) throw invalid();
  return Buffer.from(JSON.stringify({ ...packetFrame(context, auth, reference, confirmationKind), ...body }));
}

function decodeOwnPresenceConfirmation(context, auth, reference, bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > ceiling) throw invalid();
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const request = readOwnPresenceRequest({ requestId: value?.requestId, expectedRevision: value?.expectedRevision,
    mode: value?.mode, shareLastActivity: value?.shareLastActivity });
  const canonical = encodeOwnPresenceConfirmation(context, auth, reference, request);
  try { if (!bytes.equals(canonical)) throw invalid(); return request; } finally { canonical.fill(0); }
}

// Private observations flow from a different device of the same profile to
// its designated publisher. Profile-wide DND/invisible are policy, not claims
// that another device can put into its observation.
function readOwnPresenceActivity(input) {
  const hasActivity = input != null && Object.hasOwn(input, 'lastActivityAtMs');
  const fields = ['policyRevision', 'sequence', 'observedAtMs', 'expiresAtMs', 'status'];
  if (!exact(input, hasActivity ? [...fields, 'lastActivityAtMs'] : fields) ||
      !positive(input.policyRevision) || !['available', 'away', 'offline'].includes(input.status)) throw invalid();
  const { policyRevision, ...observation } = input;
  try { return Object.freeze({ policyRevision, ...readDMPresenceBody(observation) }); }
  catch { throw invalid(); }
}

function encodeOwnPresenceActivityEnvelope(context, auth, reference, activity) {
  const body = readOwnPresenceActivity(activity);
  const frame = packetFrame(context, auth, reference, activityKind);
  if (body.policyRevision < auth.minimumRevision || body.expiresAtMs !== frame.expiresAtMs) throw invalid();
  const encoded = Buffer.from(JSON.stringify({ ...frame, ...body }));
  if (encoded.length <= ceiling) return encoded;
  encoded.fill(0);
  throw invalid();
}

function decodeOwnPresenceActivityEnvelope(context, auth, reference, bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > ceiling) throw invalid();
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const body = readOwnPresenceActivity({ policyRevision: value?.policyRevision, sequence: value?.sequence,
    observedAtMs: value?.observedAtMs, expiresAtMs: value?.expiresAtMs, status: value?.status,
    ...(value != null && Object.hasOwn(value, 'lastActivityAtMs') && { lastActivityAtMs: value.lastActivityAtMs }) });
  const canonical = encodeOwnPresenceActivityEnvelope(context, auth, reference, body);
  try { if (!bytes.equals(canonical)) throw invalid(); return body; } finally { canonical.fill(0); }
}

module.exports = { readOwnPresenceAuthorization, ownPresenceAuthorizationDigest, readOwnPresencePolicy,
  encodeOwnPresencePolicyEnvelope, decodeOwnPresencePolicyEnvelope, readOwnPresenceRequest,
  encodeOwnPresenceRequestEnvelope, decodeOwnPresenceRequestEnvelope, encodeOwnPresenceConfirmation, decodeOwnPresenceConfirmation,
  readOwnPresenceActivity, encodeOwnPresenceActivityEnvelope, decodeOwnPresenceActivityEnvelope };
