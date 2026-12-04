'use strict';

const { createHash } = require('node:crypto');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-first-contact-return';
const temporaryNamespace = 'friends-temp-contact-return';
const maxRecordBytes = 1536;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const fields = ['direction', 'localProfileId', 'localDeviceId', 'peerProfileId', 'peerDeviceId',
  'requestId', 'requestDigest', 'expiresAtMs', 'peerRoot', 'peerSignalPublicKey', 'route'];
const temporaryFields = [...fields.slice(0, -1), 'temporaryRoom'];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function invalidRecord() {
  return new Error('Invalid first-contact return context');
}

function contextKey(scope) {
  const { direction, localProfileId, localDeviceId, peerProfileId, requestId } = scope ?? {};
  if ((direction !== 'incoming' && direction !== 'outgoing') ||
      ![localProfileId, localDeviceId, peerProfileId, requestId].every(isId) || localProfileId === peerProfileId) {
    throw invalidRecord();
  }
  return [direction, localProfileId, peerProfileId, requestId].join('.');
}

function isSignalPublicKey(value) {
  if (typeof value !== 'string' || value.length !== 44) return false;
  const key = Buffer.from(value, 'base64url');
  return key.length === 33 && key[0] === 0x05 && key.toString('base64url') === value;
}

function exactFields(input, keys) {
  return input && typeof input === 'object' && !Array.isArray(input) && Object.keys(input).length === keys.length &&
    keys.every(field => Object.hasOwn(input, field));
}

function normalizeRecord(input, temporary) {
  if (!exactFields(input, temporary ? temporaryFields : fields)) throw invalidRecord();
  const { direction, localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId, requestDigest,
    expiresAtMs, peerRoot, peerSignalPublicKey, route } = input;
  const scope = { direction, localProfileId, localDeviceId, peerProfileId, requestId };
  contextKey(scope);
  if (![peerDeviceId, requestDigest].every(isId) || !isTime(expiresAtMs) ||
      friendsProfileIdForRoot(peerRoot) !== peerProfileId || !isSignalPublicKey(peerSignalPublicKey)) throw invalidRecord();
  const common = { ...scope, peerDeviceId, requestDigest, expiresAtMs, peerRoot, peerSignalPublicKey };
  if (temporary) {
    const binding = input.temporaryRoom;
    if (!exactFields(binding, ['serverId', 'authorityId', 'relayId', 'generationId'])) throw invalidRecord();
    const { serverId, authorityId, relayId, generationId } = binding;
    if (typeof serverId !== 'string' || serverId.length !== 32 || /[^a-f0-9]/.test(serverId) ||
        ![authorityId, relayId, generationId].every(isId)) throw invalidRecord();
    return Object.freeze({ ...common, temporaryRoom: Object.freeze({ serverId, authorityId, relayId, generationId }) });
  }
  const routes = readPrivateContactCardRoutes([route]);
  if (!routes || !isId(routes[0].generationId)) throw invalidRecord();
  return Object.freeze({ ...common, route: routes[0] });
}

function encode(record) {
  return JSON.stringify({ version: 1, ...record });
}

async function readStored(tx, key, temporary) {
  const raw = await tx.getState(temporary ? temporaryNamespace : namespace, key);
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw)) throw invalidRecord();
  try {
    if (raw.length > maxRecordBytes) throw invalidRecord();
    const text = utf8.decode(raw);
    const { version, ...input } = JSON.parse(text);
    const record = normalizeRecord(input, temporary);
    if (version !== 1 || contextKey(record) !== key || text !== encode(record)) throw invalidRecord();
    return record;
  } catch {
    throw invalidRecord();
  } finally {
    raw.fill(0);
  }
}

// Main-only metadata. Call inside the same transaction as the related request
// state. This records a verified route and public key, with current authorization
// checked separately by any caller using the locator.
async function saveFirstContactReturnFromTransaction(tx, input) {
  const temporary = Object.hasOwn(input ?? {}, 'temporaryRoom');
  const record = normalizeRecord(input, temporary);
  const key = contextKey(record);
  const serialized = encode(record);
  const stored = await readStored(tx, key, temporary);
  if (stored) return encode(stored) === serialized;
  if (await readStored(tx, key, !temporary)) return false;
  const data = Buffer.from(serialized, 'utf8');
  try {
    if (data.length > maxRecordBytes) throw invalidRecord();
    await tx.insertState(temporary ? temporaryNamespace : namespace, key, data);
    return true;
  } finally {
    data.fill(0);
  }
}

async function readFirstContactReturnFromTransaction(tx, scope, nowMs) {
  if (!isTime(nowMs)) throw invalidRecord();
  const key = contextKey(scope);
  const { localDeviceId } = scope;
  const binding = scope.temporaryRoom;
  const record = await readStored(tx, key, binding !== undefined);
  if (!record || record.localDeviceId !== localDeviceId || nowMs >= record.expiresAtMs) return null;
  if (binding !== undefined && (!exactFields(binding, Object.keys(record.temporaryRoom)) ||
      !Object.entries(record.temporaryRoom).every(([field, value]) => binding[field] === value))) return null;
  return record;
}

async function loadFirstContactReturn({ storage, nowMs, ...scope }) {
  return storage.transaction(tx => readFirstContactReturnFromTransaction(tx, scope, nowMs));
}

// Main discovers a return locator only for the exact local request. Any
// transport must later obtain and fence the matching current lease.
async function findFirstContactReturnFromTransaction(tx, scope, nowMs) {
  if (!isTime(nowMs)) throw invalidRecord();
  const key = contextKey(scope);
  const publicRecord = await readStored(tx, key, false);
  const roomRecord = await readStored(tx, key, true);
  if (publicRecord && roomRecord) throw invalidRecord();
  const record = publicRecord ?? roomRecord;
  return record && record.localDeviceId === scope.localDeviceId && nowMs < record.expiresAtMs ? record : null;
}

function firstContactReturnBinding(locator) {
  return createHash('sha256').update(JSON.stringify(locator)).digest('hex');
}

module.exports = { saveFirstContactReturnFromTransaction, readFirstContactReturnFromTransaction,
  findFirstContactReturnFromTransaction, loadFirstContactReturn, firstContactReturnBinding, isSignalPublicKey };
