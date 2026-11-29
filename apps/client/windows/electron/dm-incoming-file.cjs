'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress, encodeDMReceipt } = require('./dm-message-delivery.cjs');
const { decodeDMFileEnvelope, readDMFileEnvelopeCandidate } = require('./dm-file-envelope.cjs');

const maxPacketBytes = 8 * 1024;
const maxReceiptBytes = 256 * 1024;
const id = /^[0-9a-f]{64}$/;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const invalid = () => Object.assign(new Error('Incoming Friends file state or authority mismatch'), { code: 'DM_INCOMING_FILE_INVALID' });

function readBytes(value, maximum) {
  if (typeof value !== 'string' || value.length > Math.ceil(maximum * 4 / 3)) throw invalid();
  const bytes = Buffer.from(value, 'base64url');
  if (!bytes.length || bytes.length > maximum || bytes.toString('base64url') !== value) {
    bytes.fill(0);
    throw invalid();
  }
  return bytes;
}

function encodeRecord(packetDigest, envelope, receipt) {
  return Buffer.from(JSON.stringify({ version: 1, packetDigest, envelope, receipt }));
}

// Instantiated by trusted main for the exact addressed packet and TLS route.
// Session decrypt and candidate storage share a transaction. Transport and
// file publication run after commit, outside the shared ratchet writer.
function createDMIncomingFileReceiver({ storage, address: input, originAuthorization, recipientAuthorization,
  relayId, generationId, expiresAtMs, requireCurrent, resolveReference, persist, now = Date.now, signal }) {
  const address = copyDMAddress(input);
  if (![originAuthorization, recipientAuthorization, relayId, generationId].every(value => typeof value === 'string' && id.test(value)) ||
      !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0 || address.senderProfileId === address.recipientProfileId ||
      [requireCurrent, resolveReference, persist, now].some(fn => typeof fn !== 'function')) throw invalid();
  const scope = Object.freeze({ originAuthorization, recipientAuthorization, relayId, generationId, expiresAtMs });
  const addressJSON = JSON.stringify(address);
  let observedAt = 0;
  function ensureCurrent(target = address) {
    signal?.throwIfAborted();
    const at = now();
    if (!Number.isSafeInteger(at) || at <= 0 || at < observedAt || at >= expiresAtMs || requireCurrent() !== true ||
        JSON.stringify(copyDMAddress(target)) !== addressJSON) throw invalid();
    observedAt = at;
  }

  function parseRecord(record, packetDigest) {
    let value;
    try { value = JSON.parse(record.toString('utf8')); } catch { throw invalid(); }
    if (value?.version !== 1 || value.packetDigest !== packetDigest || !id.test(packetDigest)) throw invalid();
    const canonical = encodeRecord(packetDigest, value.envelope, value.receipt);
    try {
      if (!canonical.equals(record)) throw invalid();
    } finally {
      canonical.fill(0);
    }
    const envelope = readBytes(value.envelope, maxPacketBytes);
    try {
      const candidate = readDMFileEnvelopeCandidate(address, envelope, scope);
      const receipt = value.receipt === null ? null : readBytes(value.receipt, maxReceiptBytes);
      return { candidate, envelope, receipt };
    } catch (error) {
      envelope.fill(0);
      throw error;
    }
  }

  return Object.freeze({
    async stage(tx, target, plaintext, packetDigest) {
      ensureCurrent(target);
      if (!id.test(packetDigest)) throw invalid();
      const { manifest } = readDMFileEnvelopeCandidate(address, plaintext, scope);
      const canonical = Buffer.from(JSON.stringify(manifest));
      const record = encodeRecord(packetDigest, plaintext.toString('base64url'), null);
      try {
        await tx.reserveIncomingFile(address, { messageId: manifest.file.messageId, manifestDigest: digest(canonical), record });
        ensureCurrent();
        return { kind: 'attachment', duplicate: false };
      } finally {
        canonical.fill(0);
        record.fill(0);
      }
    },
    retry(target, record, packetDigest) {
      ensureCurrent(target);
      const { envelope, receipt } = parseRecord(record, packetDigest);
      envelope.fill(0);
      receipt?.fill(0);
      return { kind: 'attachment', duplicate: true };
    },
    async finish(packetDigest) {
      const read = async tx => {
        ensureCurrent();
        const record = await tx.getIncomingFile(address);
        if (record === null) throw invalid();
        return record;
      };
      const original = await storage.transaction(read);
      let saved;
      try {
        saved = parseRecord(original, packetDigest);
        ensureCurrent();
        const reference = await resolveReference(saved.candidate.reference.objectId);
        ensureCurrent();
        const { manifest } = decodeDMFileEnvelope(address, saved.envelope, { originAuthorization, recipientAuthorization, reference });
        await persist({ address, manifest, reference, signal, requireCurrent: () => { ensureCurrent(); return true; } });
        ensureCurrent();

        return await storage.transaction(async tx => {
          const current = await read(tx);
          let parsed;
          let next;
          try {
            parsed = parseRecord(current, packetDigest);
            if (parsed.receipt) return { receipt: parsed.receipt, duplicate: true };
            if (!current.equals(original)) throw invalid();
            const receipt = await tx.encryptReceipt(address, encodeDMReceipt(address, packetDigest));
            if (!Buffer.isBuffer(receipt) || receipt.length === 0 || receipt.length > maxReceiptBytes) throw invalid();
            next = encodeRecord(packetDigest, saved.envelope.toString('base64url'), receipt.toString('base64url'));
            ensureCurrent();
            await tx.updateIncomingFile(address, original, next);
            ensureCurrent();
            return { receipt: Buffer.from(receipt), duplicate: false };
          } finally {
            current.fill(0);
            parsed?.envelope.fill(0);
            next?.fill(0);
          }
        });
      } finally {
        original.fill(0);
        saved?.envelope.fill(0);
        saved?.receipt?.fill(0);
      }
    },
  });
}

module.exports = { createDMIncomingFileReceiver };
