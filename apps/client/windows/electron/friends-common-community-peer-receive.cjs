'use strict';

const { encodeDMReceipt } = require('./dm-message-delivery.cjs');
const { kind, receiptNamespace, addressOf, receiptSlot, decodeSharedCommunityPeerEvent,
  storeSharedCommunityPeerCandidate, readSharedCommunityPeerCandidate, readSharedCommunityPeerReceipt } =
  require('./friends-common-community-peer-event.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Shared Community peer consent unavailable');
const maxReceiptBytes = 64 * 1024;

function createSharedCommunityPeerReceiver({ relayId, generationId, verifyPair,
  acceptedEpisode, requireCurrent, clock = Date.now }) {
  if (![relayId, generationId].every(id) || [verifyPair, acceptedEpisode,
    requireCurrent, clock].some(value => typeof value !== 'function')) throw invalid();
  function current() {
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 1 || requireCurrent() !== true) throw invalid();
    return now;
  }
  async function authorized(tx, address, episodeId) {
    if (await verifyPair(tx) !== true ||
        await acceptedEpisode(tx, address) !== episodeId || requireCurrent() !== true) throw invalid();
  }
  return Object.freeze({
    async stage(tx, addressInput, plaintext, packetDigest) {
      const address = addressOf(addressInput);
      const { action, episodeId } = decodeSharedCommunityPeerEvent(address, plaintext);
      const now = current();
      if (!id(packetDigest) || action.relayId !== relayId ||
          action.generationId !== generationId) throw invalid();
      await authorized(tx, address, episodeId);
      const scope = { localProfileId: address.recipientProfileId,
        peerProfileId: address.senderProfileId, peerDeviceId: address.senderDeviceId,
        relayId, generationId };
      await storeSharedCommunityPeerCandidate(tx, scope,
        { version: 1, episodeId, action, packetDigest, receivedAtMs: now });
      current();
      const receipt = Buffer.from(await tx.encryptReceipt(address,
        encodeDMReceipt(address, packetDigest)));
      if (!receipt.length || receipt.length > maxReceiptBytes) throw invalid();
      await tx.insertState(receiptNamespace, receiptSlot(address),
        Buffer.concat([Buffer.from(packetDigest, 'hex'), receipt]));
      return { kind, duplicate: false, receipt };
    },
    async retry(tx, addressInput, record, packetDigest) {
      const address = addressOf(addressInput);
      current();
      const candidate = await readSharedCommunityPeerCandidate(tx,
        { localProfileId: address.recipientProfileId, peerProfileId: address.senderProfileId,
          peerDeviceId: address.senderDeviceId,
          relayId, generationId });
      if (!id(packetDigest) || !Buffer.isBuffer(record) || record.length < 33 ||
          record.length > 32 + maxReceiptBytes ||
          record.toString('hex', 0, 32) !== packetDigest ||
          candidate?.packetDigest !== packetDigest ||
          await acceptedEpisode(tx, address) !== candidate.episodeId ||
          await verifyPair(tx) !== true) throw invalid();
      current();
      return { kind, duplicate: true, receipt: Buffer.from(record.subarray(32)) };
    },
    readReceipt: readSharedCommunityPeerReceipt,
  });
}

module.exports = { createSharedCommunityPeerReceiver };
