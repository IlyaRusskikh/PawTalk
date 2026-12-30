'use strict';

const { createHash } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readStagedPreacceptEventFromTransaction } = require('./friends-preaccept-event-outbox.cjs');
const { verifyPreacceptReceipt } = require('./friends-preaccept-receipt.cjs');

const namespace = 'friends-preaccept-outcomes-v1';
const plaintextBytes = 2048;
const maxCiphertextBytes = 3072;
const scopeFields = ['localProfileId', 'localDeviceId', 'peerProfileId', 'requestId', 'relayId', 'generationId'];
const recordFields = ['version', 'scope', 'logicalId', 'kind', 'entries'];
const entryFields = ['deviceId', 'eventId', 'receiptId', 'ciphertextDigest', 'proof'];
const receiptFields = ['version', 'type', 'proof'];
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function outcomeKey(scope, logicalId) {
  if (!exact(scope, scopeFields) || !scopeFields.every(field => hex(scope[field])) ||
      scope.localProfileId === scope.peerProfileId || !hex(logicalId)) {
    throw new Error('Invalid preaccept outcome scope');
  }
  return createHash('sha256').update('pawtalk-friends-preaccept-outcome-state-v1\x00')
    .update(JSON.stringify([...scopeFields.map(field => scope[field]), logicalId])).digest('hex');
}

function readRecord(raw, scope, logicalId, kind) {
  if (raw === null) return { version: 1, scope, logicalId, kind, entries: [] };
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 32_000) throw new Error();
    const record = JSON.parse(utf8.decode(raw));
    if (!exact(record, recordFields) || record.version !== 1 || record.logicalId !== logicalId ||
        record.kind !== kind || !exact(record.scope, scopeFields) ||
        scopeFields.some(field => record.scope[field] !== scope[field]) ||
        !Array.isArray(record.entries) || record.entries.length > 16 ||
        !raw.equals(Buffer.from(JSON.stringify(record)))) throw new Error();
    let previous = '';
    for (const entry of record.entries) {
      if (!exact(entry, entryFields) || ![entry.deviceId, entry.eventId, entry.receiptId,
        entry.ciphertextDigest].every(hex) || entry.deviceId <= previous ||
        !entry.proof || typeof entry.proof !== 'object') throw new Error();
      previous = entry.deviceId;
    }
    return record;
  } catch { throw new Error('Invalid protected preaccept outcome'); }
  finally { raw.fill(0); }
}

function decodePaddedReceipt(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length !== plaintextBytes) return null;
  try {
    const value = JSON.parse(utf8.decode(plaintext));
    if (!exact(value, receiptFields) || value.version !== 1 || value.type !== 'preaccept-receipt') return null;
    const encoded = Buffer.from(JSON.stringify(value));
    if (encoded.length > plaintextBytes || !plaintext.subarray(0, encoded.length).equals(encoded) ||
        plaintext.subarray(encoded.length).some(byte => byte !== 0x20)) return null;
    return value.proof;
  } catch { return null; }
}

function addressedStatus(outbox, record) {
  if (record.entries.some(entry => entry.proof.outcome === 'accepted')) return 'accepted-reported';
  if (record.entries.length !== outbox.packets.length) return 'unconfirmed';
  if (outbox.kind === 'withdraw' && record.entries.every(entry => entry.proof.outcome === 'closed')) {
    return 'addressed-closed-unverified';
  }
  if (outbox.kind === 'shorten' && record.entries.every(entry => entry.proof.outcome === 'shortened')) {
    return 'addressed-shortened-unverified';
  }
  return 'unconfirmed';
}

// Qualified active Signal receive only; no prekey establishment or archived
// session recovery from a reverse receipt. The protected writer owns the
// Signal state transition together with the outcome record.
function createPreacceptReceiptSignalOpener({ api, local, peer }) {
  const bind = createDMSignalBinding({ api, local, peer, continueExistingSession: true });
  return async ({ tx, scope, senderDeviceId, receiptId, ciphertext }) => {
    const signal = bind(tx);
    if (!await signal.hasCurrentSession() || ciphertext[0] !== api.CiphertextMessageType.Whisper) {
      throw new Error('Preaccept receipt requires an active Whisper session');
    }
    return signal.decryptMessage({ senderProfileId: scope.peerProfileId,
      senderDeviceId, recipientProfileId: scope.localProfileId,
      recipientDeviceId: scope.localDeviceId, envelopeId: receiptId }, ciphertext,
    { requireExistingSession: true });
  };
}

// This records only signed device reports for the exact addressed audience.
// It does not assert that every historically capable device responded, and an
// accepted report still needs the ordinary signed acceptance proof.
async function commitPreacceptApplicationReceipt({ storage, scope, logicalId, eventId, receiptId,
  senderDeviceId, deviceKey, expiresAtMs, ciphertext, openPacket, requireCurrent, now = Date.now }) {
  const key = outcomeKey(scope, logicalId);
  if (!hex(eventId) || !hex(receiptId) || !hex(senderDeviceId) || !tick(expiresAtMs) ||
      !Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > maxCiphertextBytes ||
      typeof storage?.transaction !== 'function' || typeof openPacket !== 'function' ||
      typeof requireCurrent !== 'function') throw new Error('Invalid preaccept outcome input');
  const bytes = Buffer.from(ciphertext);
  const ciphertextDigest = createHash('sha256').update(bytes).digest('hex');
  try {
    return await storage.transaction(async tx => {
      const observedAtMs = now();
      if (!tick(observedAtMs) || observedAtMs >= expiresAtMs || !requireCurrent()) {
        return { status: 'unavailable' };
      }
      const outbox = await readStagedPreacceptEventFromTransaction(tx, scope, logicalId);
      if (!outbox || outbox.expiresAtMs !== expiresAtMs) return { status: 'unavailable' };
      const target = outbox.packets.find(packet => packet.recipientDeviceId === senderDeviceId &&
        packet.envelopeId === eventId);
      if (!target) return { status: 'unavailable' };
      const eventBytes = Buffer.from(target.ciphertext, 'base64url');
      const eventDigest = createHash('sha256').update(eventBytes).digest('hex');
      eventBytes.fill(0);
      const expected = { requesterProfileId: scope.localProfileId, requesterDeviceId: scope.localDeviceId,
        recipientProfileId: scope.peerProfileId, recipientDeviceId: senderDeviceId,
        relayId: scope.relayId, generationId: scope.generationId, requestId: scope.requestId,
        eventId, receiptId, requestDigest: outbox.requestDigest, eventDigest, expiresAtMs };
      const record = readRecord(await tx.getState(namespace, key), scope, logicalId, outbox.kind);
      const previous = record.entries.find(entry => entry.deviceId === senderDeviceId);
      if (previous) {
        if (previous.eventId !== eventId || previous.receiptId !== receiptId ||
            previous.ciphertextDigest !== ciphertextDigest) return { status: 'conflict' };
        if (!verifyPreacceptReceipt({ proof: previous.proof, expected, deviceKey,
          nowMs: observedAtMs, eventKind: outbox.kind })) throw new Error('Invalid protected preaccept outcome proof');
        return { status: 'already-committed', addressed: addressedStatus(outbox, record) };
      }
      let opened;
      try {
        opened = await openPacket({ tx, scope, senderDeviceId, receiptId, ciphertext: bytes });
        const proof = decodePaddedReceipt(opened);
        if (!verifyPreacceptReceipt({ proof, expected, deviceKey,
          nowMs: observedAtMs, eventKind: outbox.kind })) throw new Error('Invalid preaccept application receipt');
        const next = { ...record, entries: [...record.entries, { deviceId: senderDeviceId,
          eventId, receiptId, ciphertextDigest, proof }].sort((a, b) => a.deviceId.localeCompare(b.deviceId)) };
        if (next.entries.length > outbox.packets.length) throw new Error('Preaccept outcome audience exceeded');
        const encoded = Buffer.from(JSON.stringify(next));
        try { await tx.putState(namespace, key, encoded); }
        finally { encoded.fill(0); }
        if (!requireCurrent() || now() >= expiresAtMs) throw new Error('Preaccept outcome authority expired before commit');
        return { status: 'committed', addressed: addressedStatus(outbox, next) };
      } finally { opened?.fill(0); }
    }, () => {
      if (!requireCurrent() || now() >= expiresAtMs) throw new Error('Preaccept outcome authority expired before commit');
    });
  } finally { bytes.fill(0); }
}

module.exports = { createPreacceptReceiptSignalOpener, commitPreacceptApplicationReceipt };
