'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');

const maxTextBytes = 64 * 1024;
const maxTransfers = 10;
const headerBytes = 10;
const transferBytes = 3 * 32 + 8;
const maxRecordBytes = maxTextBytes + headerBytes + maxTransfers * transferBytes;
const validTime = value => Number.isSafeInteger(value) && value > 0;

function invalidHistory() {
  return new Error('Invalid outgoing DM history record');
}

function transferKey({ senderDeviceId, recipientDeviceId, envelopeId }) {
  return senderDeviceId + recipientDeviceId + envelopeId;
}

function markKey(address) {
  return [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
    address.recipientDeviceId, address.envelopeId].join('.');
}

function readOutgoingHistoryRecord(record, senderProfileId, recipientProfileId, includeText = true) {
  if (!Buffer.isBuffer(record) || record.length > maxRecordBytes || record.length < headerBytes || record[0] !== 1) {
    throw invalidHistory();
  }
  const count = record[1];
  const sentAtMs = Number(record.readBigUInt64BE(2));
  const bodyOffset = headerBytes + count * transferBytes;
  if (!count || count > maxTransfers || !validTime(sentAtMs) || record.length <= bodyOffset) throw invalidHistory();
  const transfers = [];
  let previous = '';
  for (let offset = headerBytes; offset < bodyOffset; offset += transferBytes) {
    const key = record.toString('hex', offset, offset + 96);
    const expiresAtMs = Number(record.readBigUInt64BE(offset + 96));
    if (key <= previous || !validTime(expiresAtMs)) throw invalidHistory();
    transfers.push({ address: copyDMAddress({ senderProfileId, recipientProfileId, senderDeviceId: key.slice(0, 64),
      recipientDeviceId: key.slice(64, 128), envelopeId: key.slice(128) }), expiresAtMs });
    previous = key;
  }
  const body = record.subarray(bodyOffset);
  if (body.length > maxTextBytes) throw invalidHistory();
  if (!includeText) return { sentAtMs, transfers };
  let text;
  try {
    text = JSON.parse(body.toString('utf8'));
  } catch {
    throw invalidHistory();
  }
  if (typeof text !== 'string' || !text || !body.equals(Buffer.from(JSON.stringify(text)))) throw invalidHistory();
  return { sentAtMs, text, transfers };
}

function addOutgoingHistoryTransfer(current, { address, text, sentAtMs, expiresAtMs }) {
  if (typeof text !== 'string' || !text || !validTime(sentAtMs) || !validTime(expiresAtMs) || expiresAtMs <= sentAtMs) {
    throw invalidHistory();
  }
  if (current && current.text !== text) throw invalidHistory();
  const previous = current?.transfers ?? [];
  const key = transferKey(address);
  const existing = previous.find(item => transferKey(item.address) === key);
  if (existing) {
    if (existing.expiresAtMs !== expiresAtMs) throw invalidHistory();
    return null;
  }
  if (previous.length >= maxTransfers) throw invalidHistory();
  const transfers = [...previous, { address, expiresAtMs }].sort((left, right) => {
    const leftKey = transferKey(left.address);
    const rightKey = transferKey(right.address);
    return (leftKey > rightKey) - (leftKey < rightKey);
  });
  const body = Buffer.from(JSON.stringify(text));
  if (body.length > maxTextBytes) throw invalidHistory();
  const bodyOffset = headerBytes + transfers.length * transferBytes;
  const record = Buffer.alloc(bodyOffset + body.length);
  record[0] = 1;
  record[1] = transfers.length;
  record.writeBigUInt64BE(BigInt(current?.sentAtMs ?? sentAtMs), 2);
  for (const [index, item] of transfers.entries()) {
    const offset = headerBytes + index * transferBytes;
    record.write(transferKey(item.address), offset, 96, 'hex');
    record.writeBigUInt64BE(BigInt(item.expiresAtMs), offset + 96);
  }
  body.copy(record, bodyOffset);
  return record;
}

function projectOutgoingDelivery(transfers, nowMs) {
  if (transfers.some(item => item.delivered)) return 'device-delivered';
  const live = transfers.filter(item => nowMs < item.expiresAtMs);
  if (live.some(item => item.accepted)) return 'relay-accepted';
  return live.length ? 'queued' : 'expired';
}

module.exports = { readOutgoingHistoryRecord, addOutgoingHistoryTransfer, outgoingAcceptanceKey: markKey,
  projectOutgoingDelivery, maxOutgoingHistoryRecordBytes: maxRecordBytes };
