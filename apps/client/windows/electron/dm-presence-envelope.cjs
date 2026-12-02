'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');

const dmPresenceKind = 'friends-presence';
const dmPresencePayloadCeiling = 1024;
const publicStatuses = new Set(['available', 'away', 'dnd', 'offline']);
const localModes = new Set(['available', 'away', 'dnd', 'invisible']);
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && identifier.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const bodyFields = ['sequence', 'observedAtMs', 'expiresAtMs', 'status'];
const bindingFields = ['originAuthorization', 'recipientAuthorization'];
const invalid = () => Object.assign(new Error('Invalid Friends presence envelope'), { code: 'DM_PRESENCE_ENVELOPE_INVALID' });

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readBody(body) {
  const hasActivity = body != null && Object.hasOwn(body, 'lastActivityAtMs');
  if (!exact(body, hasActivity ? [...bodyFields, 'lastActivityAtMs'] : bodyFields)) throw invalid();
  const { sequence, observedAtMs, expiresAtMs, status, lastActivityAtMs } = body;
  if (![sequence, observedAtMs, expiresAtMs].every(positive) || expiresAtMs <= observedAtMs ||
      !publicStatuses.has(status) || (hasActivity && (!positive(lastActivityAtMs) || lastActivityAtMs > observedAtMs))) throw invalid();
  return { sequence, observedAtMs, expiresAtMs, status, ...(hasActivity && { lastActivityAtMs }) };
}

function encodeDMPresenceEnvelope(inputAddress, inputBody, binding) {
  let address;
  try { address = copyDMAddress(inputAddress); } catch { throw invalid(); }
  if (!Object.values(address).every(isId) || address.senderProfileId === address.recipientProfileId ||
      !exact(binding, bindingFields) || !bindingFields.every(field => isId(binding[field]))) throw invalid();
  const bytes = Buffer.from(JSON.stringify({ version: 1, kind: dmPresenceKind, ...address,
    originAuthorization: binding.originAuthorization, recipientAuthorization: binding.recipientAuthorization,
    ...readBody(inputBody) }), 'utf8');
  if (bytes.length <= dmPresencePayloadCeiling) return bytes;
  bytes.fill(0);
  throw invalid();
}

function decodeDMPresenceEnvelope(address, bytes, binding) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > dmPresencePayloadCeiling) throw invalid();
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const body = readBody(Object.fromEntries([...bodyFields, 'lastActivityAtMs']
    .filter(field => value && Object.hasOwn(value, field)).map(field => [field, value[field]])));
  const canonical = encodeDMPresenceEnvelope(address, body, binding);
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return body;
  } finally {
    canonical.fill(0);
  }
}

// This is a pure policy projection for a future trusted publisher. No sender
// should call it with a local mode unless invisible has been settled for the
// entire profile. Absence and suppression deliberately produce the same body.
function projectDMLocalPresence({ mode, activity, sequence, observedAtMs, expiresAtMs, shareLastActivity = false }) {
  if (!localModes.has(mode)) throw invalid();
  if (mode === 'invisible' || activity == null) return null;
  if (!['available', 'away', 'offline'].includes(activity.status) || typeof shareLastActivity !== 'boolean') throw invalid();
  const status = activity.status === 'offline' ? 'offline'
    : mode === 'dnd' ? 'dnd' : mode === 'away' ? 'away' : activity.status;
  return readBody({ sequence, observedAtMs, expiresAtMs, status,
    ...(shareLastActivity && activity.lastActivityVerified === true && { lastActivityAtMs: activity.lastActivityAtMs }) });
}

module.exports = { dmPresenceKind, dmPresencePayloadCeiling, encodeDMPresenceEnvelope, decodeDMPresenceEnvelope, projectDMLocalPresence,
  readDMPresenceBody: readBody };
