'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress, encodeDMText } = require('./dm-message-delivery.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const namespace = 'dm-outgoing-text';
const markerVersion = 1;
const digestOffset = 33;
const expiryOffset = 65;
const revisionOffset = 73;
const markerBytes = 81;
const isPositiveInteger = value => Number.isSafeInteger(value) && value > 0;

class OutgoingAuthorizationLost extends Error {}

function addressScope(input) {
  const address = copyDMAddress(input);
  if (address.senderProfileId === address.recipientProfileId) throw new Error('Invalid outgoing DM address');
  // This matches the exact physical direction of the encrypted outbox packet.
  const key = [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
    address.recipientDeviceId, address.envelopeId].join('.');
  return { address, key };
}

async function currentRevision(tx, storage, { senderProfileId, recipientProfileId }, nowMs) {
  const pairs = new FriendsPairStore({ storage, localProfileId: senderProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, senderProfileId, recipientProfileId);
  const pair = snapshot?.pair;
  if (!pair || pair.blocked || pair.friendSinceMs === null || pair.changedAtMs > nowMs) return null;
  return pair.revision;
}

async function readMarker(tx, key) {
  const marker = await tx.getState(namespace, key);
  if (marker === null) return null;
  if (!Buffer.isBuffer(marker) || marker.length !== markerBytes || marker[0] !== markerVersion) {
    throw new Error('Invalid outgoing DM text marker');
  }
  const expiresAtMs = Number(marker.readBigUInt64BE(expiryOffset));
  const revision = Number(marker.readBigUInt64BE(revisionOffset));
  if (!isPositiveInteger(expiresAtMs) || !isPositiveInteger(revision)) throw new Error('Invalid outgoing DM text marker');
  return { marker, expiresAtMs, revision };
}

function encodeMarker(messageId, digest, expiresAtMs, revision) {
  const record = Buffer.alloc(markerBytes);
  record[0] = markerVersion;
  record.write(messageId, 1, 32, 'hex');
  digest.copy(record, digestOffset);
  record.writeBigUInt64BE(BigInt(expiresAtMs), expiryOffset);
  record.writeBigUInt64BE(BigInt(revision), revisionOffset);
  return record;
}

// The trusted caller holds its device/route authorization outside this writer.
// requireCurrent only checks that held authorization and never opens a transaction.
async function stageOutgoingDMText({ storage, address: input, messageId, text, expiresAtMs, requireCurrent, now = Date.now }) {
  if (!isPositiveInteger(expiresAtMs) || typeof requireCurrent !== 'function' || typeof now !== 'function') {
    throw new Error('Invalid outgoing DM text authorization');
  }
  const { address, key } = addressScope(input);
  const plaintext = encodeDMText(address, messageId, text);
  const digest = createHash('sha256').update(plaintext).digest();
  let observedAt = 0;
  function authorizedTime() {
    const at = now();
    if (!isPositiveInteger(at) || at < observedAt || at >= expiresAtMs || requireCurrent() !== true) {
      throw new OutgoingAuthorizationLost();
    }
    observedAt = at;
    return at;
  }

  try {
    return await storage.transaction(async tx => {
      const revision = await currentRevision(tx, storage, address, authorizedTime());
      if (revision === null) return { status: 'unavailable' };
      const expected = encodeMarker(messageId, digest, expiresAtMs, revision);
      const previous = await readMarker(tx, key);
      const packet = await tx.getOutgoing(address);
      authorizedTime();
      if (previous || packet) {
        return { status: previous?.marker.equals(expected) && packet ? 'already-staged' : 'unavailable' };
      }
      if (typeof tx.encryptMessage !== 'function') return { status: 'unavailable' };
      const ciphertext = await tx.encryptMessage(address, plaintext, { requireWhisper: true });
      await tx.saveOutgoing(address, ciphertext);
      await tx.insertState(namespace, key, expected);
      authorizedTime();
      return { status: 'staged' };
    });
  } catch (error) {
    if (error instanceof OutgoingAuthorizationLost) return { status: 'unavailable' };
    throw error;
  } finally {
    plaintext.fill(0);
  }
}

async function readStagedOutgoingDMTextFromTransaction(tx, { storage, address: input, nowMs }) {
  if (!isPositiveInteger(nowMs)) return null;
  const { address, key } = addressScope(input);
  const staged = await readMarker(tx, key);
  if (!staged || staged.expiresAtMs <= nowMs || staged.revision !== await currentRevision(tx, storage, address, nowMs)) return null;
  const packet = await tx.getOutgoing(address);
  return packet ? { ...packet, expiresAtMs: staged.expiresAtMs } : null;
}

module.exports = { stageOutgoingDMText, readStagedOutgoingDMTextFromTransaction };
