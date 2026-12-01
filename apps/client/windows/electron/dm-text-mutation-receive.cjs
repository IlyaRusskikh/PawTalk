'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress, encodeDMReceipt } = require('./dm-message-delivery.cjs');
const { applyTextChange, decodeDMTextMutation, readTextMutation, textMutationKind, maxTextMutationBytes } = require('./dm-text-mutation.cjs');

const receiptNamespace = 'dm-incoming-text-mutation';
const pendingNamespace = 'dm-pending-text-mutation';
const revisionNamespace = 'dm-text-mutation-revision';
const maxPending = 24;
const maxPendingPerAuthor = 6;
const maxReceiptBytes = 64 * 1024;
const maxPendingBytes = maxPending * (maxTextMutationBytes + 800);
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Invalid authenticated Friends text mutation state');
const physicalKey = address => Object.values(copyDMAddress(address)).join('.');
const ownerKey = ({ recipientProfileId, recipientDeviceId }) => recipientProfileId + '.' + recipientDeviceId;

async function readDMTextMutationReceipt(tx, address) {
  return await tx.getState?.(receiptNamespace, physicalKey(address)) ?? null;
}

function parsePending(value) {
  try {
    if (!Buffer.isBuffer(value) || value.length > maxPendingBytes) throw invalid();
    const records = JSON.parse(value.toString('utf8'));
    if (!Array.isArray(records) || !records.length || records.length > maxPending) throw invalid();
    const normalized = records.map(record => {
      const { original, authorization, mutation } = record ?? {};
      const address = copyDMAddress(original);
      if (!isId(authorization) || !Object.values(address).every(isId)) throw invalid();
      const body = readTextMutation(mutation);
      if (body.originalEnvelopeId !== address.envelopeId) throw invalid();
      return { original: address, authorization, mutation: body };
    });
    const canonical = Buffer.from(JSON.stringify(normalized));
    try { if (!value.equals(canonical)) throw invalid(); } finally { canonical.fill(0); }
    return normalized;
  } finally { if (Buffer.isBuffer(value)) value.fill(0); }
}

async function readPending(tx, address, nowMs) {
  const value = await tx.getState(pendingNamespace, ownerKey(address));
  return value === null ? [] : parsePending(value).filter(record => record.mutation.expiresAtMs > nowMs);
}

async function savePending(tx, address, records) {
  const key = ownerKey(address);
  if (!records.length) return tx.removeState(pendingNamespace, key);
  if (records.length > maxPending) throw invalid();
  const bytes = Buffer.from(JSON.stringify(records));
  try {
    if (bytes.length > maxPendingBytes) throw invalid();
    await tx.putState(pendingNamespace, key, bytes);
  } finally { bytes.fill(0); }
}

function createDMTextMutationReceiver({ binding, expiresAtMs, requireCurrent, authorize, clock = Date.now }) {
  const { originAuthorization, recipientAuthorization } = binding ?? {};
  if (![originAuthorization, recipientAuthorization].every(isId) || !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs < 1 || typeof requireCurrent !== 'function' || typeof authorize !== 'function' || typeof clock !== 'function') throw invalid();
  let observed = 0;
  function time() {
    const next = clock();
    if (!Number.isSafeInteger(next) || next <= 0 || next < observed || requireCurrent() !== true) throw invalid();
    observed = next;
    return next;
  }

  function updated(duplicate, receipt, historyChanged = false) {
    return { kind: textMutationKind, duplicate, receipt, historyChanged };
  }

  return Object.freeze({
    async stage(tx, address, plaintext, packetDigest) {
      const mutation = decodeDMTextMutation(address, plaintext, binding);
      const at = time();
      if (!isId(packetDigest) || mutation.expiresAtMs !== expiresAtMs || expiresAtMs <= at || !await authorize(tx) ||
          typeof tx.applyIncomingTextMutation !== 'function') throw invalid();
      const { senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId } = address;
      // Transport replays use the stored exact receipt. A different physical
      // packet cannot allocate a second receipt for this author's revision.
      const revisionKey = createHash('sha256').update([
        senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, mutation.messageId, mutation.revision,
      ].join('.')).digest('hex');
      if (await tx.getState(revisionNamespace, revisionKey) !== null) throw invalid();
      const result = await tx.applyIncomingTextMutation(address, mutation);
      if (result.status === 'missing') {
        const original = copyDMAddress({ ...address, envelopeId: mutation.originalEnvelopeId });
        const records = await readPending(tx, original, at);
        const match = records.findIndex(record => physicalKey(record.original) === physicalKey(original));
        if (match === -1) {
          if (records.filter(record => record.original.senderProfileId === address.senderProfileId).length >= maxPendingPerAuthor) throw invalid();
          records.push({ original, authorization: recipientAuthorization, mutation });
        }
        else {
          const previous = records[match];
          if (previous.authorization !== recipientAuthorization || previous.mutation.messageId !== mutation.messageId ||
              previous.mutation.originalCiphertextDigest !== mutation.originalCiphertextDigest) throw invalid();
          if (applyTextChange(previous.mutation, mutation) === mutation) records[match] = { original, authorization: recipientAuthorization, mutation };
        }
        await savePending(tx, original, records);
      } else if (!['changed', 'unchanged'].includes(result.status)) throw invalid();
      if (time() >= expiresAtMs) throw invalid();
      const receipt = Buffer.from(await tx.encryptReceipt(address, encodeDMReceipt(address, packetDigest)));
      if (!receipt.length || receipt.length > maxReceiptBytes) throw invalid();
      await tx.insertState(receiptNamespace, physicalKey(address), Buffer.concat([
        Buffer.from(packetDigest + recipientAuthorization, 'hex'), receipt,
      ]));
      await tx.insertState(revisionNamespace, revisionKey, Buffer.from(address.envelopeId, 'hex'));
      return updated(false, receipt, result.status === 'changed');
    },
    async retry(tx, record, packetDigest) {
      if (time() >= expiresAtMs || !await authorize(tx) || !Buffer.isBuffer(record) || record.length < 65 || record.length > 64 + maxReceiptBytes ||
          record.toString('hex', 0, 64) !== packetDigest + recipientAuthorization) throw invalid();
      return updated(true, Buffer.from(record.subarray(64)));
    },
    async applyAfterOriginal(tx, address, messageId, packetDigest) {
      const at = time();
      const records = await readPending(tx, address, at);
      const match = records.findIndex(record => physicalKey(record.original) === physicalKey(address));
      if (match === -1 || !await authorize(tx)) return {};
      const [record] = records.splice(match, 1);
      await savePending(tx, address, records);
      if (record.authorization !== recipientAuthorization || record.mutation.messageId !== messageId ||
          record.mutation.originalCiphertextDigest !== packetDigest || time() >= record.mutation.expiresAtMs) return {};
      const result = await tx.applyIncomingTextMutation(address, record.mutation);
      // Roll back the original and the mutation together if the lease
      // expires while materializing. The next delivery can keep the original.
      if (result.status === 'missing' || time() >= record.mutation.expiresAtMs) throw invalid();
      return { historyChanged: result.status === 'changed', suppressNotification: record.mutation.action === 'delete' };
    },
  });
}

module.exports = { createDMTextMutationReceiver, readDMTextMutationReceipt };
