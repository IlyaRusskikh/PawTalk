'use strict';

const { copyDMAddress, encodeDMReceipt } = require('./dm-message-delivery.cjs');

const kind = 'friends-file-recovery';
const namespace = 'dm-file-recovery-inbox';
const capacity = 128;
const maxPlaintextBytes = 1024;
// A recovery receipt only carries the normal fixed addressed packet digest.
const maxReceiptBytes = 4 * 1024;
const maxRecordBytes = Math.ceil((maxReceiptBytes + maxPlaintextBytes) * 4 / 3) + 256;
const maxIndexBytes = capacity * 384 + 2;
const id = /^[a-f0-9]{64}(?![\s\S])/;
const indexedAddress = /^[a-f0-9]{64}(?:\.[a-f0-9]{64}){4}(?![\s\S])/;
const isId = value => typeof value === 'string' && id.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Friends file recovery state or authority mismatch'), { code: 'DM_FILE_RECOVERY_INVALID' });
const requestFields = ['originalEnvelopeId', 'messageId', 'manifestDigest', 'expiresAtMs'];

function addressedKey({ recipientProfileId, recipientDeviceId, senderProfileId, senderDeviceId, envelopeId }) {
  return `${recipientProfileId}.${recipientDeviceId}.${senderProfileId}.${senderDeviceId}.${envelopeId}`;
}

function encodeDMFileRecoveryRequest(input, request) {
  const address = copyDMAddress(input);
  if (!Object.values(address).every(isId) || address.senderProfileId === address.recipientProfileId ||
      !request || typeof request !== 'object' || Reflect.ownKeys(request).length !== requestFields.length ||
      !requestFields.every(field => Object.hasOwn(request, field))) throw invalid();
  const { originalEnvelopeId, messageId, manifestDigest, expiresAtMs } = request;
  if (![originalEnvelopeId, messageId, manifestDigest].every(isId) || !isTime(expiresAtMs) ||
      originalEnvelopeId === address.envelopeId) throw invalid();
  return Buffer.from(JSON.stringify({ version: 1, kind, ...address, originalEnvelopeId, messageId, manifestDigest, expiresAtMs }));
}

function decodeRequest(address, plaintext, expiry) {
  if (!Buffer.isBuffer(plaintext) || !plaintext.length || plaintext.length > maxPlaintextBytes) throw invalid();
  let parsed;
  try { parsed = JSON.parse(plaintext.toString('utf8')); } catch { throw invalid(); }
  const { originalEnvelopeId, messageId, manifestDigest, expiresAtMs } = parsed ?? {};
  if (expiresAtMs !== expiry) throw invalid();
  const expected = encodeDMFileRecoveryRequest(address, { originalEnvelopeId, messageId, manifestDigest, expiresAtMs });
  try { if (!plaintext.equals(expected)) throw invalid(); } finally { expected.fill(0); }
  return { address: copyDMAddress({ envelopeId: originalEnvelopeId, senderProfileId: address.recipientProfileId,
    senderDeviceId: address.recipientDeviceId, recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId }),
    messageId, manifestDigest };
}

function readBytes(encoded, limit) {
  if (typeof encoded !== 'string' || encoded.length > Math.ceil(limit * 4 / 3)) throw invalid();
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.length !== 0 && bytes.length <= limit && bytes.toString('base64url') === encoded) return bytes;
  bytes.fill(0);
  throw invalid();
}

function readJSON(buffer, limit) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0 || buffer.length > limit) throw invalid();
  try { return JSON.parse(buffer.toString('utf8')); } catch { throw invalid(); }
}

function recordBytes(packetDigest, envelope, receipt) {
  return Buffer.from(JSON.stringify({ version: 1, packetDigest, envelope, receipt }));
}

async function readDMFileRecoveryRecord(tx, target) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(namespace, addressedKey(copyDMAddress(target)));
  if (raw === null) return null;
  if (Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= maxRecordBytes) return raw;
  if (Buffer.isBuffer(raw)) raw.fill(0);
  throw invalid();
}

function parseRecord(address, buffer, packetDigest, expiresAtMs) {
  const record = readJSON(buffer, maxRecordBytes);
  if (record?.version !== 1 || !isId(packetDigest) || record.packetDigest !== packetDigest) throw invalid();
  const expected = recordBytes(packetDigest, record.envelope, record.receipt);
  try { if (!buffer.equals(expected)) throw invalid(); } finally { expected.fill(0); }
  const envelope = readBytes(record.envelope, maxPlaintextBytes);
  let request;
  try { request = decodeRequest(address, envelope, expiresAtMs); } finally { envelope.fill(0); }
  return { request, envelope: record.envelope,
    receipt: record.receipt === null ? null : readBytes(record.receipt, maxReceiptBytes) };
}

async function reserveSlot(tx, profileId, key, expiresAtMs, now) {
  const raw = await tx.getState(namespace, profileId);
  const retained = [];
  if (raw !== null) {
    try {
      const entries = readJSON(raw, maxIndexBytes);
      if (!Array.isArray(entries) || entries.length === 0 || entries.length > capacity) throw invalid();
      let last = '';
      for (const entry of entries) {
        if (!Array.isArray(entry) || entry.length !== 2) throw invalid();
        const [storedKey, expiry] = entry;
        if (typeof storedKey !== 'string' || !indexedAddress.test(storedKey) || !storedKey.startsWith(`${profileId}.`) ||
            storedKey <= last || storedKey === key || !isTime(expiry)) throw invalid();
        last = storedKey;
        if (expiry > now) retained.push([storedKey, expiry]);
        else await tx.removeState(namespace, storedKey);
      }
    } finally { raw.fill(0); }
  }
  if (retained.length >= capacity) throw invalid();
  retained.push([key, expiresAtMs]);
  retained.sort(([left], [right]) => left < right ? -1 : Number(left > right));
  const next = Buffer.from(JSON.stringify(retained));
  try { await tx.putState(namespace, profileId, next); } finally { next.fill(0); }
}

// The supplied writer uses the same protected store as Signal. The Relay
// request is settled only after the separately idempotent file-queue operation.
function createDMFileRecoveryReceiver({ storage, address: input, expiresAtMs, apply, requireCurrent, now = Date.now, signal }) {
  const address = copyDMAddress(input);
  if (!Object.values(address).every(isId) || address.senderProfileId === address.recipientProfileId || !isTime(expiresAtMs) ||
      [storage?.transaction, apply, requireCurrent, now].some(fn => typeof fn !== 'function')) throw invalid();
  const key = addressedKey(address);
  let observedAt = 0;
  function live(target = address) {
    signal?.throwIfAborted();
    const at = now();
    if (!isTime(at) || at < observedAt || at >= expiresAtMs || requireCurrent() !== true ||
        addressedKey(copyDMAddress(target)) !== key) throw invalid();
    observedAt = at;
    return at;
  }
  async function lookup(tx, packetDigest) {
    live();
    const raw = await tx.getState(namespace, key);
    if (raw === null) throw invalid();
    try { return parseRecord(address, raw, packetDigest, expiresAtMs); } finally { raw.fill(0); }
  }
  const beforeCommit = () => { live(); };

  return Object.freeze({
    read(tx, target) {
      live(target);
      return readDMFileRecoveryRecord(tx, target);
    },
    async stage(tx, target, plaintext, packetDigest) {
      const at = live(target);
      if (!isId(packetDigest)) throw invalid();
      decodeRequest(address, plaintext, expiresAtMs);
      await reserveSlot(tx, address.recipientProfileId, key, expiresAtMs, at);
      const bytes = recordBytes(packetDigest, plaintext.toString('base64url'), null);
      try { await tx.insertState(namespace, key, bytes); } finally { bytes.fill(0); }
      live();
      return { kind, duplicate: false };
    },
    retry(_tx, target, record, packetDigest) {
      live(target);
      const { receipt } = parseRecord(address, record, packetDigest, expiresAtMs);
      receipt?.fill(0);
      return { kind, duplicate: true };
    },
    async finish(packetDigest) {
      const initial = await storage.transaction(tx => lookup(tx, packetDigest), beforeCommit);
      live();
      if (initial.receipt) return { receipt: initial.receipt, duplicate: true };
      const result = await apply(initial.request);
      live();
      if (result?.status === 'busy') return { pending: true };
      if (!['queued', 'already-queued', 'none', 'unavailable'].includes(result?.status)) throw invalid();
      return storage.transaction(async tx => {
        const current = await lookup(tx, packetDigest);
        if (current.envelope !== initial.envelope) {
          current.receipt?.fill(0);
          throw invalid();
        }
        if (current.receipt) return { receipt: current.receipt, duplicate: true };
        const message = encodeDMReceipt(address, packetDigest);
        let receipt;
        try {
          receipt = await tx.encryptReceipt(address, message);
          if (!Buffer.isBuffer(receipt) || receipt.length === 0 || receipt.length > maxReceiptBytes) throw invalid();
          live();
          const bytes = recordBytes(packetDigest, current.envelope, receipt.toString('base64url'));
          try { await tx.putState(namespace, key, bytes); } finally { bytes.fill(0); }
          live();
          return { receipt: Buffer.from(receipt), duplicate: false };
        } finally {
          message.fill(0);
          if (Buffer.isBuffer(receipt)) receipt.fill(0);
        }
      }, beforeCommit);
    },
  });
}

module.exports = { encodeDMFileRecoveryRequest, createDMFileRecoveryReceiver, readDMFileRecoveryRecord };
