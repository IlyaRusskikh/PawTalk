'use strict';

const { createHash } = require('node:crypto');
const { createSharedPinChange, newSharedPinChange, projectSharedPinHistory, readSharedPinReference } = require('./dm-shared-pin.cjs');

const journalNamespace = 'dm-friends-shared-pin';
const pendingNamespace = 'dm-friends-shared-pin-pending';
const maxJournal = 64;
const maxPending = 24;
const maxPendingPerRoom = 6;
const maxRecordBytes = 64 * 1024;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid authenticated Friends shared pin state'), { code: 'DM_SHARED_PIN_INVALID' });
const unavailable = () => Object.assign(new Error('Friends shared pin journal capacity reached'), { code: 'DM_SHARED_PIN_CAPACITY' });
const sameReference = (left, right) => left.authorProfileId === right.authorProfileId && left.messageId === right.messageId;
const ownerKey = ({ profileId, deviceId }) => profileId + '.' + deviceId;
const findParticipants = ({ profileId, peerId }) => [profileId, peerId];

function readRoom({ profileId, deviceId, peerId, friendSinceMs }) {
  if (![profileId, deviceId, peerId].every(id) || profileId === peerId || !positive(friendSinceMs)) throw invalid();
  return { profileId, deviceId, peerId, friendSinceMs };
}

function journalKey(room, { authorProfileId, messageId }) {
  return createHash('sha256').update([ownerKey(room), room.peerId, room.friendSinceMs, authorProfileId, messageId].join('.')).digest('hex');
}

function normalizeEvent(raw, participants) {
  const event = createSharedPinChange(raw, participants);
  if (event.eventId !== raw.eventId) throw invalid();
  return event;
}

async function load(tx, namespace, key, limit, normalize) {
  const bytes = await tx.getState(namespace, key);
  if (bytes === null) return [];
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length > maxRecordBytes) throw invalid();
    const data = JSON.parse(bytes.toString('utf8'));
    if (!Array.isArray(data) || !data.length || data.length > limit) throw invalid();
    const records = data.map(normalize);
    const canonical = Buffer.from(JSON.stringify(records));
    try { if (!bytes.equals(canonical)) throw invalid(); }
    finally { canonical.fill(0); }
    return records;
  } finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
}

async function save(tx, namespace, key, records) {
  if (!records.length) return tx.removeState(namespace, key);
  const bytes = Buffer.from(JSON.stringify(records));
  try {
    if (bytes.length > maxRecordBytes) throw unavailable();
    await tx.putState(namespace, key, bytes);
  } finally { bytes.fill(0); }
}

async function readJournal(tx, room, reference) {
  readSharedPinReference(reference, findParticipants(room));
  const events = await load(tx, journalNamespace, journalKey(room, reference), maxJournal, raw => {
    const event = normalizeEvent(raw, findParticipants(room));
    if (!sameReference(event, reference)) throw invalid();
    return event;
  });
  if (new Set(events.map(event => event.eventId)).size !== events.length || projectSharedPinHistory(events).pending.length) throw invalid();
  return events;
}

function readPending(tx, room, nowMs) {
  return load(tx, pendingNamespace, ownerKey(room), maxPending, raw => {
    const { peerId, friendSinceMs, expiresAtMs, authorization } = raw ?? {};
    if (!id(peerId) || peerId === room.profileId || !positive(friendSinceMs) || !positive(expiresAtMs) || !id(authorization)) throw invalid();
    const event = normalizeEvent(raw.event, [room.profileId, peerId]);
    if (event.actorProfileId !== peerId) throw invalid();
    return { peerId, friendSinceMs, expiresAtMs, authorization, event };
  }).then(records => records.filter(record => record.expiresAtMs > nowMs));
}

async function readSharedPinWinner(tx, scope, reference) {
  const room = readRoom(scope);
  return projectSharedPinHistory(await readJournal(tx, room, reference)).winner;
}

async function readSharedPinChange(tx, scope, reference, eventId) {
  if (!id(eventId)) throw invalid();
  const room = readRoom(scope);
  return (await readJournal(tx, room, reference)).find(event => event.eventId === eventId) ?? null;
}

async function applyOwnDeviceSharedPin(tx, scope, reference, raw, sourceDeviceId) {
  const room = readRoom(scope);
  const event = normalizeEvent(raw, findParticipants(room));
  if (!id(sourceDeviceId) || sourceDeviceId === room.deviceId || event.actorProfileId !== room.profileId ||
      event.actorDeviceId !== sourceDeviceId || !sameReference(event, reference)) throw invalid();
  const history = await readJournal(tx, room, reference);
  if (history.some(previous => previous.eventId === event.eventId)) return 'duplicate';
  const { pending } = projectSharedPinHistory([...history, event]);
  if (pending.length) return 'waiting-for-predecessor';
  if (history.length >= maxJournal) throw unavailable();
  await save(tx, journalNamespace, journalKey(room, reference), [...history, event]);
  return 'applied';
}

async function stageOwnSharedPin(tx, scope, reference, pinned) {
  const room = readRoom(scope);
  const key = journalKey(room, readSharedPinReference(reference, findParticipants(room)));
  const history = await readJournal(tx, room, reference);
  const previous = projectSharedPinHistory(history).winner;
  if (previous?.pinned === pinned) return null;
  if (history.length >= maxJournal) throw unavailable();
  const event = newSharedPinChange({ ...reference, actorProfileId: room.profileId, actorDeviceId: room.deviceId, pinned }, findParticipants(room), previous);
  await save(tx, journalNamespace, key, [...history, event]);
  return event;
}

// Reconcile only the exact consent under which the pending event was received.
// Current pair/device admission and reference eligibility come from the caller's
// guarded transaction, not from claims in the event.
async function settleSharedPin(tx, scope, reference, { incoming, authorization, actorDeviceId, referenceAvailable, nowMs, expiresAtMs }) {
  const room = readRoom(scope);
  if (!id(authorization) || !id(actorDeviceId) || !positive(nowMs) || typeof referenceAvailable !== 'boolean') throw invalid();
  readSharedPinReference(reference, findParticipants(room));
  const key = journalKey(room, reference);
  const history = await readJournal(tx, room, reference);
  const pending = await readPending(tx, room, nowMs);
  if (incoming) {
    const event = normalizeEvent(incoming, findParticipants(room));
    if (event.actorProfileId !== room.peerId || event.actorDeviceId !== actorDeviceId || !sameReference(event, reference) ||
        !positive(expiresAtMs) || expiresAtMs <= nowMs || (!referenceAvailable && event.authorProfileId !== room.peerId)) throw invalid();
    if (history.some(prior => prior.eventId === event.eventId) || pending.some(prior => prior.peerId === room.peerId &&
        prior.friendSinceMs === room.friendSinceMs && prior.event.eventId === event.eventId)) throw invalid();
    pending.push({ peerId: room.peerId, friendSinceMs: room.friendSinceMs, expiresAtMs, authorization, event });
  }
  const eligible = referenceAvailable ? pending.filter(record => record.peerId === room.peerId && record.friendSinceMs === room.friendSinceMs &&
    record.authorization === authorization && record.event.actorDeviceId === actorDeviceId && sameReference(record.event, reference)) : [];
  if (!incoming && !eligible.length) return { changed: false };

  const previous = projectSharedPinHistory(history).winner;
  const { winner, pending: unresolved } = projectSharedPinHistory([...history, ...eligible.map(record => record.event)]);
  const ready = eligible.filter(record => !unresolved.includes(record.event));
  const remaining = pending.filter(record => !ready.includes(record));
  if (remaining.length > maxPending || remaining.filter(record => record.peerId === room.peerId).length > maxPendingPerRoom ||
      history.length + ready.length > maxJournal) throw unavailable();
  if (ready.length) await save(tx, journalNamespace, key, [...history, ...ready.map(record => record.event)]);
  await save(tx, pendingNamespace, ownerKey(room), remaining);
  return { changed: (previous?.pinned ?? false) !== (winner?.pinned ?? false) };
}

module.exports = { applyOwnDeviceSharedPin, readSharedPinChange, readSharedPinWinner, settleSharedPin, stageOwnSharedPin };
