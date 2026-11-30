'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { createSharedPinChange, readSharedPinReference } = require('./dm-shared-pin.cjs');
const { applyOwnDeviceSharedPin, readSharedPinChange } = require('./dm-shared-pin-state.cjs');

const kind = 'own-shared-pin';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid authorized own-device shared pin');

function createOwnSharedPinTransfer({ storage, context, role, deviceId, options: input }) {
  const keys = ['peerId', 'friendSinceMs', 'pairRevision', 'episodeId', 'authorProfileId', 'messageId', 'eventId', 'requireCurrent'];
  if (!input || typeof input !== 'object' || Reflect.ownKeys(input).length !== keys.length || !keys.every(key => Object.hasOwn(input, key))) throw invalid();
  const { profileId, senderDeviceId, recipientDeviceId } = context;
  const { peerId, friendSinceMs, pairRevision, episodeId, eventId, requireCurrent } = input;
  if (![peerId, episodeId, eventId].every(id) || peerId === profileId || !positive(friendSinceMs) || !positive(pairRevision) ||
      typeof requireCurrent !== 'function') throw invalid();
  const participants = [profileId, peerId];
  const reference = readSharedPinReference(input, participants);
  const room = Object.freeze({ profileId, deviceId, peerId, friendSinceMs });
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const scope = Object.freeze({ context, role, ...room, pairRevision, episodeId, eventId, ...reference });
  const current = () => requireCurrent(scope) === true;

  async function permits(tx, nowMs) {
    if (!current()) return false;
    const pair = (await pairs.readPairFromTransaction(tx, profileId, peerId))?.pair;
    return !!pair && !pair.blocked && pair.changedAtMs <= nowMs && pair.friendSinceMs === friendSinceMs && pair.revision === pairRevision && current() &&
      acceptedFriendsEpisode(pair, profileId, peerId) === episodeId &&
      await tx.readSharedPinTextReference?.({ ...room, ...reference }) === 'ready';
  }

  function normalizeChange(raw) {
    const event = createSharedPinChange(raw, participants);
    if (event.eventId !== eventId || event.eventId !== raw.eventId || event.actorProfileId !== profileId || event.actorDeviceId !== senderDeviceId ||
        event.authorProfileId !== reference.authorProfileId || event.messageId !== reference.messageId) throw invalid();
    return event;
  }

  function body(binding, envelopeId, expiresAtMs, raw) {
    if (!id(binding) || !id(envelopeId) || !positive(expiresAtMs) || expiresAtMs > context.expiresAtMs) throw invalid();
    return { version: 1, kind, binding, envelopeId, expiresAtMs, revision: 1, peerId, episodeId, event: normalizeChange(raw) };
  }

  function decode(bytes, binding, envelopeId, expiresAtMs) {
    const parsed = JSON.parse(bytes.toString('utf8'));
    const result = body(binding, envelopeId, expiresAtMs, parsed?.event);
    const canonical = Buffer.from(JSON.stringify(result));
    try { if (!bytes.equals(canonical)) throw invalid(); } finally { canonical.fill(0); }
    return result;
  }

  return Object.freeze({ key: `${profileId}.${senderDeviceId}.${recipientDeviceId}.${episodeId}.${eventId}`, current, permits, body, decode,
    async capture(tx) {
      if (role !== 'sender') return null;
      const event = await readSharedPinChange(tx, room, reference, eventId);
      return event && current() ? normalizeChange(event) : null;
    },
    async apply(tx, raw) {
      if (role !== 'recipient' || !current()) throw invalid();
      const status = await applyOwnDeviceSharedPin(tx, room, reference, normalizeChange(raw), senderDeviceId);
      if (!current()) throw invalid();
      return status;
    },
  });
}

module.exports = { createOwnSharedPinTransfer };
