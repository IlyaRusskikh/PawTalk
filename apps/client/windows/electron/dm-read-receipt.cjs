'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readOutgoingDMTextEvidenceFromTransaction } = require('./dm-outgoing-text.cjs');

const dmReadReceiptKind = 'friends-read-receipt';
const receiptNamespace = 'dm-incoming-read-receipt';
const evidenceNamespace = 'dm-read-receipt-evidence';
const wireVersion = 1;
const maxPlaintextBytes = 1024;
const evidenceRecordBytes = 65;
const receiptRecordBytes = 129;
const id = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && id.test(value);
const invalid = () => Object.assign(new Error('Friends read receipt state or address mismatch'), { code: 'DM_READ_RECEIPT_INVALID' });

function receiptAddress(input) {
  let address;
  try { address = copyDMAddress(input); } catch { throw invalid(); }
  if (!Object.values(address).every(isId) || address.senderProfileId === address.recipientProfileId) throw invalid();
  return address;
}

function reverse(address, envelopeId) {
  return receiptAddress({ envelopeId, senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
    recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId });
}

function addressKey(address) {
  return Object.values(address).join('.');
}

function dmReadReceiptAddress(input, evidence) {
  const original = receiptAddress(input);
  const { messageId, ciphertextDigest } = evidence ?? {};
  if (![messageId, ciphertextDigest].every(isId)) throw invalid();
  const envelopeId = createHash('sha256').update('pawtalk-friends-read-receipt-v1\0')
    .update(Object.values(original).join('') + messageId + ciphertextDigest, 'hex').digest('hex');
  if (envelopeId === original.envelopeId) throw invalid();
  return reverse(original, envelopeId);
}

function encodeDMReadReceipt(input, evidence) {
  const original = receiptAddress(input);
  const address = dmReadReceiptAddress(original, evidence);
  const { messageId, ciphertextDigest } = evidence;
  return Buffer.from(JSON.stringify({ version: wireVersion, kind: dmReadReceiptKind, ...address,
    originalEnvelopeId: original.envelopeId, messageId, ciphertextDigest }));
}

function decodeDMReadReceipt(input, plaintext) {
  const address = receiptAddress(input);
  if (!Buffer.isBuffer(plaintext) || plaintext.length === 0 || plaintext.length > maxPlaintextBytes) throw invalid();
  let value;
  try { value = JSON.parse(plaintext.toString('utf8')); } catch { throw invalid(); }
  const { originalEnvelopeId, messageId, ciphertextDigest } = value ?? {};
  const original = reverse(address, originalEnvelopeId);
  const evidence = { messageId, ciphertextDigest };
  const expected = encodeDMReadReceipt(original, evidence);
  try {
    if (value.envelopeId !== address.envelopeId || !plaintext.equals(expected)) throw invalid();
  } finally {
    expected.fill(0);
  }
  return { original, ...evidence };
}

function encodeEvidence({ messageId, ciphertextDigest }) {
  return Buffer.concat([Buffer.of(wireVersion), Buffer.from(messageId + ciphertextDigest, 'hex')]);
}

async function readProtected(tx, namespace, address, count) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(namespace, addressKey(receiptAddress(address)));
  if (raw === null) return null;
  if (Buffer.isBuffer(raw) && raw.length === count && raw[0] === wireVersion) return raw;
  if (Buffer.isBuffer(raw)) raw.fill(0);
  throw invalid();
}

function readDMReadReceiptRecord(tx, input) {
  return readProtected(tx, receiptNamespace, input, receiptRecordBytes);
}

async function readDMReadReceiptEvidenceFromTransaction(tx, input) {
  const raw = await readProtected(tx, evidenceNamespace, input, evidenceRecordBytes);
  if (!raw) return null;
  try {
    return { messageId: raw.toString('hex', 1, 33), ciphertextDigest: raw.toString('hex', 33) };
  } finally {
    raw.fill(0);
  }
}

function createDMReadReceiptReceiver({ requireCurrent = () => true } = {}) {
  if (typeof requireCurrent !== 'function') throw invalid();
  const check = () => { if (requireCurrent() !== true) throw invalid(); };
  return Object.freeze({
    async accept(tx, input, plaintext, packetDigest) {
      check();
      const address = receiptAddress(input);
      if (!isId(packetDigest)) throw invalid();
      const { original, messageId, ciphertextDigest } = decodeDMReadReceipt(address, plaintext);
      const outgoing = await readOutgoingDMTextEvidenceFromTransaction(tx, original);
      if (outgoing?.messageId !== messageId || outgoing.ciphertextDigest !== ciphertextDigest ||
          await readDMReadReceiptEvidenceFromTransaction(tx, original)) throw invalid();
      check();
      const receipt = Buffer.concat([Buffer.of(wireVersion),
        Buffer.from(packetDigest + original.envelopeId + messageId + ciphertextDigest, 'hex')]);
      const evidence = encodeEvidence({ messageId, ciphertextDigest });
      try {
        await tx.insertState(receiptNamespace, addressKey(address), receipt);
        await tx.insertState(evidenceNamespace, addressKey(original), evidence);
        await tx.markOutgoingReadReceipt?.({ profileId: original.senderProfileId, peerId: original.recipientProfileId, messageId });
        check();
        return { kind: dmReadReceiptKind, duplicate: false };
      } finally {
        receipt.fill(0);
        evidence.fill(0);
      }
    },
    async retry(tx, input, saved, packetDigest) {
      check();
      const address = receiptAddress(input);
      if (!Buffer.isBuffer(saved) || saved.length !== receiptRecordBytes || saved[0] !== wireVersion ||
          !isId(packetDigest) || saved.toString('hex', 1, 33) !== packetDigest) throw invalid();
      const original = reverse(address, saved.toString('hex', 33, 65));
      const messageId = saved.toString('hex', 65, 97);
      const ciphertextDigest = saved.toString('hex', 97);
      const expected = dmReadReceiptAddress(original, { messageId, ciphertextDigest });
      const observed = await readDMReadReceiptEvidenceFromTransaction(tx, original);
      if (expected.envelopeId !== address.envelopeId || observed?.messageId !== messageId ||
          observed.ciphertextDigest !== ciphertextDigest) throw invalid();
      check();
      return { kind: dmReadReceiptKind, duplicate: true };
    },
  });
}

module.exports = { dmReadReceiptKind, dmReadReceiptAddress, encodeDMReadReceipt, decodeDMReadReceipt,
  createDMReadReceiptReceiver, readDMReadReceiptRecord, readDMReadReceiptEvidenceFromTransaction };
