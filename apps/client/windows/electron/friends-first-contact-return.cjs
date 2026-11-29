'use strict';

const { createHash } = require('node:crypto');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-first-contact-return';
const maxRecordBytes = 1536;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const fields = ['direction', 'localProfileId', 'localDeviceId', 'peerProfileId', 'peerDeviceId',
  'requestId', 'requestDigest', 'expiresAtMs', 'peerRoot', 'peerSignalPublicKey', 'route'];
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

function normalizeRecord(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== fields.length ||
      !fields.every(field => Object.hasOwn(input, field))) throw invalidRecord();
  const { direction, localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId, requestDigest,
    expiresAtMs, peerRoot, peerSignalPublicKey, route } = input;
  const scope = { direction, localProfileId, localDeviceId, peerProfileId, requestId };
  contextKey(scope);
  const routes = readPrivateContactCardRoutes([route]);
  if (![peerDeviceId, requestDigest].every(isId) || !isTime(expiresAtMs) ||
      friendsProfileIdForRoot(peerRoot) !== peerProfileId || !isSignalPublicKey(peerSignalPublicKey) ||
      !routes || !isId(routes[0].generationId)) throw invalidRecord();
  return Object.freeze({ ...scope, peerDeviceId, requestDigest, expiresAtMs, peerRoot, peerSignalPublicKey, route: routes[0] });
}

function encode(record) {
  return JSON.stringify({ version: 1, ...record });
}

async function readStored(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw)) throw invalidRecord();
  try {
    if (raw.length > maxRecordBytes) throw invalidRecord();
    const text = utf8.decode(raw);
    const { version, ...input } = JSON.parse(text);
    const record = normalizeRecord(input);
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
  const record = normalizeRecord(input);
  const key = contextKey(record);
  const serialized = encode(record);
  const stored = await readStored(tx, key);
  if (stored) return encode(stored) === serialized;
  const data = Buffer.from(serialized, 'utf8');
  try {
    if (data.length > maxRecordBytes) throw invalidRecord();
    await tx.insertState(namespace, key, data);
    return true;
  } finally {
    data.fill(0);
  }
}

async function readFirstContactReturnFromTransaction(tx, scope, nowMs) {
  if (!isTime(nowMs)) throw invalidRecord();
  const key = contextKey(scope);
  const { localDeviceId } = scope;
  const record = await readStored(tx, key);
  return record && record.localDeviceId === localDeviceId && nowMs < record.expiresAtMs ? record : null;
}

async function loadFirstContactReturn({ storage, nowMs, ...scope }) {
  return storage.transaction(tx => readFirstContactReturnFromTransaction(tx, scope, nowMs));
}

function firstContactReturnBinding(locator) {
  return createHash('sha256').update(JSON.stringify(locator)).digest('hex');
}

module.exports = { saveFirstContactReturnFromTransaction, readFirstContactReturnFromTransaction,
  loadFirstContactReturn, firstContactReturnBinding };
