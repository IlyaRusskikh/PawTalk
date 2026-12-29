'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { importLifecycleOriginFromTransaction } = require('./friends-lifecycle-freshness.cjs');

const receiptSpace = 'friends-lifecycle-envelope-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const denied = () => new Error('Invalid Friends lifecycle origin control envelope');
const addressKey = address => [address.recipientProfileId, address.recipientDeviceId,
  address.senderProfileId, address.senderDeviceId, address.envelopeId].join('.');

async function readLifecycleOriginEnvelopeReceipt(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(receiptSpace, addressKey(copyDMAddress(address)));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 512) throw denied();
    const value = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(value) !== raw.toString('utf8') || value?.version !== 1 ||
        !hex(value.digest) || !hex(value.episodeId) || Object.keys(value).length !== 3) throw denied();
    return value;
  } finally { raw.fill(0); }
}

function createLifecycleOriginReceiver({ storage, address: input, verifyPair, requireCurrent, clock }) {
  const address = copyDMAddress(input);
  if (typeof verifyPair !== 'function' || typeof requireCurrent !== 'function' || typeof clock !== 'function') throw denied();
  const exactAddress = target => Object.keys(address).every(key => target[key] === address[key]);
  const current = async tx => requireCurrent() === true && await verifyPair(tx) === true && requireCurrent() === true;
  async function stage(tx, target, plaintext, digest) {
    if (!exactAddress(target) || !hex(digest) || !await current(tx)) throw denied();
    let decoded;
    try { decoded = JSON.parse(plaintext.toString('utf8')); } catch { throw denied(); }
    if (decoded?.kind !== 'friends-lifecycle-origin' ||
        Object.keys(decoded).length !== 2 || !decoded.packet || Object.keys(decoded.packet).length !== 3 ||
        decoded.packet.origin?.profileId !== address.recipientProfileId ||
        decoded.packet.origin?.peerId !== address.senderProfileId ||
        !hex(decoded.packet.origin?.episodeId)) throw denied();
    const scope = { profileId: address.recipientProfileId, peerId: address.senderProfileId,
      episodeId: decoded.packet.origin.episodeId };
    const result = await importLifecycleOriginFromTransaction(tx, { storage, scope, packet: decoded.packet,
      nowMs: clock(), requireCurrent: () => requireCurrent() === true });
    if (!result || !await current(tx)) throw denied();
    const receipt = { version: 1, digest, episodeId: scope.episodeId };
    const bytes = Buffer.from(JSON.stringify(receipt));
    try { await tx.insertState(receiptSpace, addressKey(address), bytes); }
    finally { bytes.fill(0); }
    return { kind: 'friends-lifecycle-origin', duplicate: false };
  }
  async function retry(tx, target, receipt, digest) {
    if (!exactAddress(target) || !hex(digest) || receipt.digest !== digest || !await current(tx)) throw denied();
    return { kind: 'friends-lifecycle-origin', duplicate: true };
  }
  return Object.freeze({ stage, retry });
}

module.exports = { createLifecycleOriginReceiver, readLifecycleOriginEnvelopeReceipt };
