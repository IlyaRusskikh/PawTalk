'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { projectHistoryAttachment } = require('./dm-history-attachment.cjs');

const textVersion = 1;
const attachmentVersion = 2;
const retryTextVersion = 3;
const pendingTextVersion = 4;
const pendingAuthorizationTextVersion = 5;
const dispatchNamespace = 'dm-text-dispatch';
const retryOriginNamespace = 'dm-text-retry-origin';
const maxTextBytes = 64 * 1024;
const maxTransfers = 10;
const maxFileTransfers = 255;
const headerBytes = 10;
const transferBytes = 3 * 32 + 8;
const maxRecordBytes = maxTextBytes + headerBytes + maxFileTransfers * transferBytes;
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
  if (!Buffer.isBuffer(record) || record.length > maxRecordBytes || record.length < headerBytes ||
      ![textVersion, attachmentVersion, retryTextVersion, pendingTextVersion, pendingAuthorizationTextVersion].includes(record[0])) {
    throw invalidHistory();
  }
  const count = record[1];
  const sentAtMs = Number(record.readBigUInt64BE(2));
  const bodyOffset = headerBytes + count * transferBytes;
  const isAttachment = record[0] === attachmentVersion;
  const pendingText = record[0] === pendingTextVersion || record[0] === pendingAuthorizationTextVersion;
  if ((!count && record[0] === textVersion) || (count && pendingText) ||
      count > (record[0] === textVersion ? maxTransfers : maxFileTransfers) ||
      !validTime(sentAtMs) || record.length <= bodyOffset) throw invalidHistory();
  const transfers = [];
  let previous = '';
  for (let offset = headerBytes; offset < bodyOffset; offset += transferBytes) {
    const key = record.toString('hex', offset, offset + 96);
    const expiresAtMs = Number(record.readBigUInt64BE(offset + 96));
    if (key <= previous || !validTime(expiresAtMs) || (isAttachment && expiresAtMs <= sentAtMs)) throw invalidHistory();
    transfers.push({ address: copyDMAddress({ senderProfileId, recipientProfileId, senderDeviceId: key.slice(0, 64),
      recipientDeviceId: key.slice(64, 128), envelopeId: key.slice(128) }), expiresAtMs });
    previous = key;
  }
  const body = record.subarray(bodyOffset);
  if (body.length > maxTextBytes) throw invalidHistory();
  if (isAttachment) {
    let attachment;
    try {
      attachment = projectHistoryAttachment(JSON.parse(body.toString('utf8'))?.attachment);
    } catch {
      throw invalidHistory();
    }
    if (!body.equals(attachmentBody(attachment))) throw invalidHistory();
    return includeText ? { sentAtMs, text: attachment.name, attachment, transfers } : { sentAtMs, transfers, isAttachment: true };
  }
  const state = pendingText ? { pendingText: true, ...(record[0] === pendingAuthorizationTextVersion && { authorizationRequired: true }) }
    : record[0] === retryTextVersion ? { retryHistory: true } : {};
  if (!includeText) return { sentAtMs, transfers, ...state };
  let text;
  try {
    text = JSON.parse(body.toString('utf8'));
  } catch {
    throw invalidHistory();
  }
  if (typeof text !== 'string' || !text || !body.equals(Buffer.from(JSON.stringify(text)))) throw invalidHistory();
  return { sentAtMs, text, transfers, ...state };
}

function withTransfer(previous, address, expiresAtMs, retryFloor) {
  const key = transferKey(address);
  const existing = previous.find(item => transferKey(item.address) === key);
  if (existing) {
    if (existing.expiresAtMs !== expiresAtMs) throw invalidHistory();
    return null;
  }
  if (retryFloor === undefined) {
    if (previous.length >= maxTransfers) throw invalidHistory();
  } else if (previous.length >= maxFileTransfers || expiresAtMs <= retryFloor ||
      previous.filter(item => item.expiresAtMs > retryFloor).length >= maxTransfers) {
    throw invalidHistory();
  }
  return [...previous, { address, expiresAtMs }].sort((left, right) => {
    const leftKey = transferKey(left.address);
    const rightKey = transferKey(right.address);
    return (leftKey > rightKey) - (leftKey < rightKey);
  });
}

function writeRecord(version, sentAtMs, transfers, body) {
  if (body.length > maxTextBytes) throw invalidHistory();
  const bodyOffset = headerBytes + transfers.length * transferBytes;
  const record = Buffer.alloc(bodyOffset + body.length);
  record[0] = version;
  record[1] = transfers.length;
  record.writeBigUInt64BE(BigInt(sentAtMs), 2);
  for (const [index, item] of transfers.entries()) {
    const offset = headerBytes + index * transferBytes;
    record.write(transferKey(item.address), offset, 96, 'hex');
    record.writeBigUInt64BE(BigInt(item.expiresAtMs), offset + 96);
  }
  body.copy(record, bodyOffset);
  return record;
}

function addOutgoingHistoryTransfer(current, { address, text, sentAtMs, expiresAtMs }) {
  if (typeof text !== 'string' || !text || !validTime(sentAtMs) || !validTime(expiresAtMs) || expiresAtMs <= sentAtMs) {
    throw invalidHistory();
  }
  if (current && (current.attachment || current.text !== text)) throw invalidHistory();
  const transfers = withTransfer(current?.transfers ?? [], address, expiresAtMs, current?.retryHistory ? sentAtMs : undefined);
  return transfers && writeRecord(current?.retryHistory ? retryTextVersion : textVersion,
    current?.sentAtMs ?? sentAtMs, transfers, Buffer.from(JSON.stringify(text)));
}

function createRetryTextHistoryRecord({ text, sentAtMs, transfers = [] }) {
  if (typeof text !== 'string' || !text || !validTime(sentAtMs) || transfers.length > maxFileTransfers) throw invalidHistory();
  return writeRecord(retryTextVersion, sentAtMs, transfers, Buffer.from(JSON.stringify(text)));
}

function createPendingTextHistoryRecord({ text, sentAtMs, authorizationRequired = false }) {
  if (typeof text !== 'string' || !text || !validTime(sentAtMs)) throw invalidHistory();
  return writeRecord(authorizationRequired ? pendingAuthorizationTextVersion : pendingTextVersion,
    sentAtMs, [], Buffer.from(JSON.stringify(text)));
}

function rewriteOutgoingTextHistory(current, text) {
  if (!current || current.attachment || typeof text !== 'string' || !text) throw invalidHistory();
  return writeRecord(current.retryHistory ? retryTextVersion : textVersion,
    current.sentAtMs, current.transfers, Buffer.from(JSON.stringify(text)));
}

async function readTextDispatch(tx, address) {
  const value = await tx.getState(dispatchNamespace, markKey(address));
  if (value === null) return 'unknown';
  if (!Buffer.isBuffer(value) || value.length !== 1 || value[0] > 2) throw invalidHistory();
  return ['prepared', 'attempted', 'retired'][value[0]];
}

function recordTextPrepared(tx, address) {
  return tx.insertState(dispatchNamespace, markKey(address), Buffer.of(0));
}

async function markTextDispatch(tx, address) {
  const status = await readTextDispatch(tx, address);
  if (status === 'prepared') await tx.putState(dispatchNamespace, markKey(address), Buffer.of(1));
  return status !== 'retired';
}

function retireTextDispatch(tx, address) {
  return tx.putState(dispatchNamespace, markKey(address), Buffer.of(2));
}

function textRetryOriginKey({ profileId, peerId, messageId }) {
  return [profileId, peerId, messageId].join('.');
}

function retryOrigin({ localDeviceId, friendSinceMs }) {
  if (typeof localDeviceId !== 'string' || !/^[a-f0-9]{64}$/.test(localDeviceId) || !validTime(friendSinceMs)) throw invalidHistory();
  const record = Buffer.alloc(40);
  record.write(localDeviceId, 0, 32, 'hex');
  record.writeBigUInt64BE(BigInt(friendSinceMs), 32);
  return record;
}

async function retainTextRetryOrigin(tx, scope) {
  const key = textRetryOriginKey(scope);
  const expected = retryOrigin(scope);
  const prior = await tx.getState(retryOriginNamespace, key);
  if (prior === null) await tx.insertState(retryOriginNamespace, key, expected);
  else if (!prior.equals(expected)) throw invalidHistory();
}

async function matchesTextRetryOrigin(tx, scope) {
  return (await tx.getState(retryOriginNamespace, textRetryOriginKey(scope)))?.equals(retryOrigin(scope)) === true;
}

function attachmentBody(metadata) {
  return Buffer.from(JSON.stringify({ attachment: projectHistoryAttachment(metadata) }));
}

function createOutgoingFileHistoryRecord({ metadata, sentAtMs }) {
  if (!validTime(sentAtMs)) throw invalidHistory();
  return writeRecord(attachmentVersion, sentAtMs, [], attachmentBody(metadata));
}

function addOutgoingFileHistoryTransfer(current, address, expiresAtMs, retryFloor = 0) {
  if (!current?.attachment || !validTime(expiresAtMs) || expiresAtMs <= current.sentAtMs) throw invalidHistory();
  const transfers = withTransfer(current.transfers, address, expiresAtMs, retryFloor);
  return transfers && writeRecord(attachmentVersion, current.sentAtMs, transfers, attachmentBody(current.attachment));
}

function outgoingFileHistoryHasRetryCapacity(transfers, recoveryAtMs) {
  if (recoveryAtMs !== undefined) {
    return transfers.length < maxFileTransfers && transfers.filter(item => item.expiresAtMs > recoveryAtMs).length < maxTransfers;
  }
  return transfers.length <= maxFileTransfers - maxTransfers;
}

function outgoingHistoryBody({ text, attachment }) {
  return attachment ? attachmentBody(attachment) : Buffer.from(JSON.stringify(text));
}

const outgoingRelayStorageNamespace = 'dm-outgoing-relay-storage';
const outgoingAcceptanceNamespace = 'dm-outgoing-relay-accepted';

// Keep the acceptance marker readable by Paw versions that predate storage classes.
async function recordOutgoingAcceptance(tx, address, storageClass) {
  const key = markKey(address);
  await tx.putState(outgoingAcceptanceNamespace, key, Buffer.of(1));
  if (storageClass === 'volatile' || storageClass === 'persistent') {
    await tx.putState(outgoingRelayStorageNamespace, key, Buffer.of(storageClass === 'volatile' ? 1 : 2));
  } else {
    await tx.removeState(outgoingRelayStorageNamespace, key);
  }
}

async function removeOutgoingAcceptance(tx, key) {
  await tx.removeState(outgoingAcceptanceNamespace, key);
  await tx.removeState(outgoingRelayStorageNamespace, key);
}

function readOutgoingRelayStorage(marker) {
  if (marker?.length === 1) {
    if (marker[0] === 1) return 'volatile';
    if (marker[0] === 2) return 'persistent';
  }
}

function projectOutgoingDelivery(transfers, nowMs) {
  if (transfers.length === 0) return 'queued';
  if (transfers.some(item => item.delivered)) return 'device-delivered';
  const live = transfers.filter(item => nowMs < item.expiresAtMs);
  if (live.some(item => item.accepted)) return 'relay-accepted';
  return live.length ? 'queued' : 'expired';
}

module.exports = { readOutgoingHistoryRecord, addOutgoingHistoryTransfer, outgoingAcceptanceKey: markKey,
  createOutgoingFileHistoryRecord, addOutgoingFileHistoryTransfer, outgoingFileHistoryHasRetryCapacity,
  outgoingHistoryBody, projectOutgoingDelivery, recordOutgoingAcceptance, removeOutgoingAcceptance,
  outgoingRelayStorageNamespace, readOutgoingRelayStorage, createRetryTextHistoryRecord, createPendingTextHistoryRecord,
  rewriteOutgoingTextHistory,
  readTextDispatch, recordTextPrepared, markTextDispatch, retireTextDispatch,
  retainTextRetryOrigin, matchesTextRetryOrigin, textRetryOriginKey, retryOriginNamespace,
  outgoingTextHistoryHasRetryCapacity: transfers => transfers.length <= maxFileTransfers - maxTransfers,
  maxOutgoingHistoryRecordBytes: maxRecordBytes };
