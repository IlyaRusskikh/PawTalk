'use strict';

const { copyDMAddress, encodeDMReceipt } = require('./dm-message-delivery.cjs');
const { decodeDMSharedPin, sharedPinKind } = require('./dm-shared-pin.cjs');
const { settleSharedPin } = require('./dm-shared-pin-state.cjs');

const receipts = 'dm-incoming-shared-pin';
const maxReceiptBytes = 64 * 1024;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid authenticated Friends shared pin');
const exactAddress = address => Object.values(copyDMAddress(address)).join('.');

async function readDMSharedPinReceipt(tx, address) {
  return await tx.getState?.(receipts, exactAddress(address)) ?? null;
}

function createDMSharedPinReceiver({ binding, friendSinceMs, expiresAtMs, requireCurrent, authorize, clock = Date.now }) {
  const { originAuthorization, recipientAuthorization } = binding ?? {};
  if (!id(originAuthorization) || !id(recipientAuthorization) || !time(friendSinceMs) || !time(expiresAtMs) ||
      [requireCurrent, authorize, clock].some(method => typeof method !== 'function')) throw invalid();
  let observed = 0;
  function current() {
    const now = clock();
    if (!time(now) || now < observed || now >= expiresAtMs || requireCurrent() !== true) throw invalid();
    observed = now;
    return now;
  }
  function scope(address) {
    return { profileId: address.recipientProfileId, peerId: address.senderProfileId, deviceId: address.recipientDeviceId, friendSinceMs };
  }
  return Object.freeze({
    async stage(tx, address, plaintext, packetDigest) {
      const { event, expiresAtMs: declaredExpiry } = decodeDMSharedPin(address, plaintext, binding);
      const nowMs = current();
      if (!id(packetDigest) || declaredExpiry !== expiresAtMs || !await authorize(tx)) throw invalid();
      const room = scope(address);
      const reference = { authorProfileId: event.authorProfileId, messageId: event.messageId };
      const status = await tx.readSharedPinTextReference?.({ ...room, ...reference });
      if (status !== 'ready' && status !== 'missing') throw invalid();
      const { changed } = await settleSharedPin(tx, room, reference, { incoming: event, referenceAvailable: status === 'ready', nowMs,
        expiresAtMs, actorDeviceId: address.senderDeviceId, authorization: recipientAuthorization });
      current();
      const receipt = Buffer.from(await tx.encryptReceipt(address, encodeDMReceipt(address, packetDigest)));
      if (!receipt.length || receipt.length > maxReceiptBytes) throw invalid();
      await tx.insertState(receipts, exactAddress(address), Buffer.concat([Buffer.from(packetDigest + recipientAuthorization, 'hex'), receipt]));
      return { kind: sharedPinKind, duplicate: false, receipt, historyChanged: changed };
    },
    async retry(tx, record, packetDigest) {
      current();
      if (!await authorize(tx) || !Buffer.isBuffer(record) || record.length < 65 || record.length > 64 + maxReceiptBytes ||
          record.toString('hex', 0, 64) !== packetDigest + recipientAuthorization) throw invalid();
      current();
      return { kind: sharedPinKind, duplicate: true, receipt: Buffer.from(record.subarray(64)) };
    },
    async observeText(tx, address, messageId) {
      const nowMs = current();
      if (!await authorize(tx)) return { changed: false };
      const room = scope(address);
      const reference = { authorProfileId: address.senderProfileId, messageId };
      await tx.allowSharedPinTextReference({ ...room, ...reference });
      const result = await settleSharedPin(tx, room, reference, { referenceAvailable: true, nowMs,
        actorDeviceId: address.senderDeviceId, authorization: recipientAuthorization });
      current();
      return result;
    },
  });
}

module.exports = { createDMSharedPinReceiver, readDMSharedPinReceipt };
