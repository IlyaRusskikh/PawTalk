'use strict';

const { decodeTemporaryRouteRendezvous, stageTemporaryRouteRendezvousFromTransaction } =
  require('./friends-temporary-route-rendezvous.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const namespace = 'friends-temp-route-receipt';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Invalid temporary route rendezvous envelope');

async function readTemporaryRouteRendezvousReceipt(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(namespace, address.envelopeId);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 2048) throw invalid();
    const record = JSON.parse(raw.toString('utf8'));
    if (Object.keys(record).length !== 8 || record.version !== 1 || !id(record.digest) ||
        !id(record.carrier) || !id(record.episodeId) ||
        typeof record.peerRoot !== 'string' || !Number.isSafeInteger(record.expiresAtMs) ||
        record.expiresAtMs <= 0 || !readTemporaryIncomingRoom(record.room) || !record.address ||
        Object.keys(record.address).length !== 5 ||
        !['envelopeId', 'senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId']
          .every(field => record.address[field] === address[field]) ||
        JSON.stringify(record) !== raw.toString('utf8')) throw invalid();
    return record;
  } finally { raw.fill(0); }
}

function createTemporaryRouteRendezvousReceiver({ storage, address, carrier, requireCurrent, verifyPair, clock, whisperType }) {
  const current = async tx => {
    if (requireCurrent() !== true || await verifyPair(tx) !== true || requireCurrent() !== true) throw invalid();
  };
  return Object.freeze({
    isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === whisperType,
    async stage(tx, target, plaintext, digest, expiresAtMs) {
      await current(tx);
      if (!id(digest) || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= clock() ||
          Object.keys(address).some(field => target[field] !== address[field]) ||
          await readTemporaryRouteRendezvousReceipt(tx, target)) throw invalid();
      const proof = decodeTemporaryRouteRendezvous(plaintext);
      if (!proof || expiresAtMs > proof.expiresAtMs || expiresAtMs > proof.rendezvous.expiresAtMs) throw invalid();
      // This stores a signed candidate only. Opening it still requires this
      // device's independent current admission and explicit protected choice.
      const staged = await stageTemporaryRouteRendezvousFromTransaction(tx, { storage, address: target,
        plaintext, carrier, room: proof.room, nowMs: clock() });
      if (!staged) throw invalid();
      await current(tx);
      const raw = Buffer.from(JSON.stringify({ version: 1, address: target, digest, expiresAtMs,
        episodeId: proof.episodeId, peerRoot: proof.root, carrier, room: proof.room }));
      try { await tx.putState(namespace, target.envelopeId, raw); }
      finally { raw.fill(0); }
      return { kind: 'friends-temporary-route-rendezvous', duplicate: false };
    },
    async retry(tx, target, receipt, digest, expiresAtMs) {
      await current(tx);
      if (!id(digest) || receipt.digest !== digest || receipt.carrier !== carrier ||
          receipt.expiresAtMs !== expiresAtMs ||
          expiresAtMs <= clock() || Object.keys(address).some(field => target[field] !== address[field])) throw invalid();
      const pair = await new FriendsPairStore({ storage,
        localProfileId: target.recipientProfileId }).readPairFromTransaction(tx,
        target.recipientProfileId, target.senderProfileId);
      if (pair?.peerRoot !== receipt.peerRoot ||
          acceptedFriendsEpisode(pair.pair, target.recipientProfileId, target.senderProfileId) !== receipt.episodeId) throw invalid();
      return { kind: 'friends-temporary-route-rendezvous', duplicate: true };
    },
  });
}

module.exports = { createTemporaryRouteRendezvousReceiver, readTemporaryRouteRendezvousReceipt };
