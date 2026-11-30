'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');

const sharedPinKind = 'friends-shared-pin';
const root = '0'.repeat(64);
const maxRevision = 0x7fff_ffff;
const maxEnvelopeBytes = 1600;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid authenticated Friends shared pin'), { code: 'DM_SHARED_PIN_INVALID' });

function readSharedPinReference(input, participants) {
  const { authorProfileId, messageId } = input ?? {};
  if (!Array.isArray(participants) || participants.length !== 2 || !participants.every(id) || participants[0] === participants[1] ||
      !id(authorProfileId) || !id(messageId) || !participants.includes(authorProfileId)) throw invalid();
  return { authorProfileId, messageId };
}

function createSharedPinChange(input, participants) {
  const { actorProfileId, actorDeviceId, previousId, revision, pinned } = input ?? {};
  const reference = readSharedPinReference(input, participants);
  if (!id(actorProfileId) || !id(actorDeviceId) || !participants.includes(actorProfileId) || !id(previousId) ||
      !positive(revision) || revision > maxRevision || (previousId === root) !== (revision === 1) || typeof pinned !== 'boolean') throw invalid();
  const eventId = createHash('sha256').update(signatureFrame('pawtalk-friends-shared-pin-event-v1',
    ...[...participants].sort(), reference.authorProfileId, reference.messageId, actorProfileId, actorDeviceId,
    previousId, String(revision), pinned ? 'pin' : 'remove')).digest('hex');
  return { ...reference, actorProfileId, actorDeviceId, eventId, previousId, revision, pinned };
}

function newSharedPinChange(input, participants, previous) {
  return createSharedPinChange({ ...input, previousId: previous?.eventId ?? root, revision: (previous?.revision ?? 0) + 1 }, participants);
}

function encodeDMSharedPin(inputAddress, input, binding) {
  const address = copyDMAddress(inputAddress);
  const { senderProfileId, senderDeviceId, recipientProfileId } = address;
  const { originAuthorization, recipientAuthorization } = binding ?? {};
  if (!Object.values(address).every(id) || senderProfileId === recipientProfileId || !id(originAuthorization) || !id(recipientAuthorization) ||
      !positive(input?.expiresAtMs)) throw invalid();
  const event = createSharedPinChange(input, [senderProfileId, recipientProfileId]);
  if (event.actorProfileId !== senderProfileId || event.actorDeviceId !== senderDeviceId || event.eventId !== input.eventId) throw invalid();
  return Buffer.from(JSON.stringify({ kind: sharedPinKind, version: 1, ...address, originAuthorization, recipientAuthorization,
    ...event, expiresAtMs: input.expiresAtMs }));
}

function decodeDMSharedPin(address, bytes, binding) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxEnvelopeBytes) throw invalid();
  let input;
  try { input = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const canonical = encodeDMSharedPin(address, input, binding);
  try { if (!canonical.equals(bytes)) throw invalid(); } finally { canonical.fill(0); }
  return { event: createSharedPinChange(input, [address.senderProfileId, address.recipientProfileId]), expiresAtMs: input.expiresAtMs };
}

function compareChanges(left, right) {
  if (left.revision !== right.revision) return left.revision - right.revision;
  // Removal wins when both participants act without observing the other's
  // change. Ordering otherwise identical outcomes merely picks a stable parent.
  return Number(right.pinned) - Number(left.pinned) || (left.eventId < right.eventId ? -1 : Number(left.eventId > right.eventId));
}

function projectSharedPinHistory(entries) {
  const known = new Map();
  const pending = [];
  let winner;
  for (const event of [...entries].sort(compareChanges)) {
    const previous = known.get(event.previousId);
    if (event.previousId !== root && (!previous || previous.revision + 1 !== event.revision)) {
      pending.push(event);
      continue;
    }
    known.set(event.eventId, event);
    winner = event;
  }
  return { winner, pending };
}

module.exports = { createSharedPinChange, decodeDMSharedPin, encodeDMSharedPin, newSharedPinChange, projectSharedPinHistory,
  readSharedPinReference, sharedPinKind };
