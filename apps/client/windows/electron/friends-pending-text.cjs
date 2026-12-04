'use strict';

const { encodeDMText } = require('./dm-message-delivery.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { readDirectConsentRoute } = require('./friends-accepted-consent.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');

const namespace = 'friends-pending-text';
const maxEntries = 128;
const maxRecordBytes = 1024 * 1024;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected pending Friends text');

const intentKeys = ['localDeviceId', 'peerProfileId', 'peerRosterHead', 'localRosterHead', 'route',
  'selectionRevision', 'grantId', 'grantRevision', 'pairRevision', 'friendSinceMs', 'messageId', 'text', 'createdAtMs', 'expiresAtMs'];
const temporaryIntentKeys = ['localDeviceId', 'peerProfileId', 'peerRosterHead', 'localRosterHead', 'temporaryRoom',
  'cohortDigest', 'selectionRevision', 'pairRevision', 'friendSinceMs', 'messageId', 'text', 'createdAtMs', 'expiresAtMs'];

function readIntent(localProfileId, input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw invalid();
  const temporary = Object.hasOwn(input, 'temporaryRoom');
  const keys = temporary ? temporaryIntentKeys : intentKeys;
  if (Object.keys(input).length !== keys.length || !keys.every(field => Object.hasOwn(input, field))) throw invalid();
  const { localDeviceId, peerProfileId, peerRosterHead, localRosterHead, selectionRevision, grantId,
    grantRevision, pairRevision, friendSinceMs, messageId, text, createdAtMs, expiresAtMs, cohortDigest } = input;
  const temporaryRoom = temporary ? readTemporaryIncomingRoom(input.temporaryRoom) : null;
  const route = temporary ? null : readDirectConsentRoute(input.route);
  const validBinding = temporary
    ? temporaryRoom && isId(cohortDigest) && Number.isSafeInteger(selectionRevision) && selectionRevision >= 0
    : route && validRelayPublicationGrant(grantId) && isTime(selectionRevision) && isTime(grantRevision);
  if (![localDeviceId, peerProfileId, peerRosterHead, localRosterHead, messageId].every(isId) ||
      peerProfileId === localProfileId || !validBinding ||
      ![pairRevision, friendSinceMs, createdAtMs, expiresAtMs].every(isTime) ||
      createdAtMs < friendSinceMs || expiresAtMs <= createdAtMs) throw invalid();
  // Addresses use fixed-length IDs. Use a placeholder of that same shape for
  // text encoding checks without binding an unverified recipient device.
  let encoded;
  try {
    encoded = encodeDMText({ envelopeId: messageId, senderProfileId: localProfileId, senderDeviceId: localDeviceId,
      recipientProfileId: peerProfileId, recipientDeviceId: peerProfileId }, messageId, text);
  } catch {
    throw invalid();
  } finally {
    encoded?.fill(0);
  }
  if (temporary) return Object.freeze({ localDeviceId, peerProfileId, peerRosterHead, localRosterHead, temporaryRoom,
    cohortDigest, selectionRevision, pairRevision, friendSinceMs, messageId, text, createdAtMs, expiresAtMs });
  return Object.freeze({ localDeviceId, peerProfileId, peerRosterHead, localRosterHead, route, selectionRevision,
    grantId, grantRevision, pairRevision, friendSinceMs, messageId, text, createdAtMs, expiresAtMs });
}

function encodeIndex(localProfileId, intents) {
  return Buffer.from(JSON.stringify({ version: 1, localProfileId, intents }));
}

async function readIndex(tx, localProfileId) {
  if (!isId(localProfileId)) throw invalid();
  // Generic protected state namespaces alone do not infer the profile owner.
  await tx.readInboxActivityHead({ profileId: localProfileId });
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecordBytes) throw invalid();
    const decoded = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(decoded?.intents) || !decoded.intents.length || decoded.intents.length > maxEntries) throw invalid();
    const intents = decoded.intents.map(input => readIntent(localProfileId, input));
    canonical = encodeIndex(localProfileId, intents);
    if (!raw.equals(canonical) || intents.some((intent, index) => index > 0 && intents[index - 1].messageId >= intent.messageId)) {
      throw invalid();
    }
    return intents;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeIndex(tx, localProfileId, intents) {
  if (!intents.length) {
    await tx.removeState(namespace, localProfileId);
    return true;
  }
  const raw = encodeIndex(localProfileId, intents);
  try {
    if (raw.length > maxRecordBytes) return false;
    await tx.putState(namespace, localProfileId, raw);
    return true;
  } finally {
    raw.fill(0);
  }
}

function samePayload(left, right) {
  const { createdAtMs: _leftCreated, expiresAtMs: _leftExpiry, ...a } = left;
  const { createdAtMs: _rightCreated, expiresAtMs: _rightExpiry, ...b } = right;
  return JSON.stringify(a) === JSON.stringify(b);
}

// The caller holds the exact current strict-send scope and verifies it in this
// writer. This index has no ciphertext, delivery acknowledgement or authority.
async function enqueuePendingFriendsTextFromTransaction(tx, { localProfileId, intent: supplied, nowMs }) {
  if (!isId(localProfileId) || !isTime(nowMs)) throw invalid();
  const intent = readIntent(localProfileId, supplied);
  if (intent.createdAtMs > nowMs) throw invalid();
  const queue = await readIndex(tx, localProfileId);
  const existing = queue.find(item => item.messageId === intent.messageId);
  if (existing) {
    if (!samePayload(existing, intent) || existing.createdAtMs > nowMs) return { status: 'conflict' };
    if (existing.expiresAtMs <= nowMs) return { status: 'expired' };
    return { status: 'already-queued', intent: existing };
  }
  if (intent.expiresAtMs <= nowMs) return { status: 'expired' };
  if (queue.length >= maxEntries) return { status: 'capacity' };
  queue.push(intent);
  queue.sort((left, right) => left.messageId < right.messageId ? -1 : 1);
  if (!await writeIndex(tx, localProfileId, queue)) return { status: 'capacity' };
  return { status: 'queued', intent };
}

// Lifecycle must decide when to retire expired or stale entries and can do so
// without replacing their contents. Discovery order stays stable across reopen.
async function listPendingFriendsTextFromTransaction(tx, { localProfileId, localDeviceId }) {
  if (localDeviceId !== undefined && !isId(localDeviceId)) throw invalid();
  const intents = await readIndex(tx, localProfileId);
  return Object.freeze(localDeviceId === undefined ? intents : intents.filter(intent => intent.localDeviceId === localDeviceId));
}

// When usable, an intent is consumed in the same transaction as its ratchet
// changes, outbox and history. Callers may also retire an exact expired entry.
async function consumePendingFriendsTextFromTransaction(tx, { localProfileId, intent: supplied }) {
  if (!isId(localProfileId)) throw invalid();
  const intent = readIntent(localProfileId, supplied);
  const queue = await readIndex(tx, localProfileId);
  const index = queue.findIndex(item => item.messageId === intent.messageId);
  if (index === -1 || JSON.stringify(queue[index]) !== JSON.stringify(intent)) return false;
  queue.splice(index, 1);
  return writeIndex(tx, localProfileId, queue);
}

module.exports = { enqueuePendingFriendsTextFromTransaction, listPendingFriendsTextFromTransaction, consumePendingFriendsTextFromTransaction };
