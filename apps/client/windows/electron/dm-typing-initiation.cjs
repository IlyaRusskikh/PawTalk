'use strict';

const { createHash, randomBytes } = require('node:crypto');
const control = require('./dm-typing-mutual-control.cjs');

// An ordinary E2EE control that introduces a fresh typing session ID to the
// other device. Neither an untrusted Relay ACK nor this request qualifies the
// isolated session; the later offer/setup/response/confirm still must finish.
const outboxSpace = 'typing-initiation-outbox-v1';
const inboxSpace = 'typing-initiation-inbox-v1';
const usedIDSpace = 'typing-initiation-id-v1';
const slotSpace = 'typing-initiation-slot-v1';
const hex = /^[a-f0-9]{64}$/;
const maxRecordBytes = 20 * 1024;

function current(requireCurrent) {
  if (typeof requireCurrent !== 'function' || requireCurrent() !== true) {
    throw new Error('Typing initiation authority unavailable');
  }
}

function check(input) {
  const { storage, baseScope, bindOrdinary, requireCurrent, api, controlExpiresAtMs } = input ?? {};
  if (typeof storage?.transaction !== 'function' || typeof bindOrdinary !== 'function' ||
      !api?.CiphertextMessageType || typeof requireCurrent !== 'function' ||
      !Number.isSafeInteger(controlExpiresAtMs)) throw new Error('Invalid typing initiation writer');
  return { storage, baseScope: control.exactBaseScope(baseScope), bindOrdinary,
    requireCurrent, types: api.CiphertextMessageType, controlExpiresAtMs };
}

function key(parts) {
  if (!parts.every(part => typeof part === 'string' && hex.test(part))) {
    throw new Error('Invalid typing initiation key');
  }
  return createHash('sha256').update('pawtalk-typing-initiation-state-v1\n').update(parts.join('.')).digest('hex');
}

function outboxKey(base, intentId) {
  return key([base.senderProfileId, base.senderDeviceId, intentId]);
}

function inboxKey(base, address) {
  return key([base.recipientProfileId, base.recipientDeviceId, base.senderProfileId,
    base.senderDeviceId, address.envelopeId]);
}

function usedIDKey(localProfileId, localDeviceId, sessionId) {
  return key([localProfileId, localDeviceId, sessionId]);
}

function slotKey(base) {
  return key([base.conversationId, base.relayId, base.generationId,
    base.senderProfileId, base.senderDeviceId, base.recipientProfileId, base.recipientDeviceId]);
}

async function readSlot(tx, base) {
  const raw = await tx.getState(slotSpace, slotKey(base));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 1024) throw new Error('Invalid typing initiation slot');
    const value = JSON.parse(raw.toString('utf8'));
    const scope = control.exactScope(value?.scope);
    if (!value || Object.keys(value).length !== 3 || value.version !== 1 ||
        JSON.stringify(value.scope) !== JSON.stringify(scope) ||
        JSON.stringify(Object.fromEntries(Object.keys(base).map(field => [field, scope[field]]))) !== JSON.stringify(base) ||
        !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs <= 0 ||
        !raw.equals(Buffer.from(JSON.stringify(value)))) throw new Error('Changed typing initiation slot');
    return value;
  } finally { raw.fill(0); }
}

async function claimSlot(tx, base, scope, expiresAtMs, nowMs) {
  const prior = await readSlot(tx, base);
  if (prior && prior.expiresAtMs > nowMs &&
      (prior.scope.sessionId !== scope.sessionId || prior.expiresAtMs !== expiresAtMs)) {
    throw new Error('Another typing initiation is active');
  }
  await tx.putState(slotSpace, slotKey(base), Buffer.from(JSON.stringify({ version: 1,
    scope: control.exactScope(scope), expiresAtMs })));
}

async function readActiveInitiationFromTransaction(tx, baseScope, nowMs) {
  const base = control.exactBaseScope(baseScope);
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid typing initiation clock');
  const value = await readSlot(tx, base);
  return value && value.expiresAtMs > nowMs ? value.scope : null;
}

function packet(value) {
  if (!Buffer.isBuffer(value) || value.length < 2 || value.length > 12 * 1024) {
    throw new Error('Invalid typing initiation Signal packet');
  }
  return value;
}

function digest(value) { return createHash('sha256').update(packet(value)).digest('hex'); }

function address(base, envelopeId) {
  if (!hex.test(envelopeId)) throw new Error('Invalid typing initiation envelope');
  return { senderProfileId: base.senderProfileId, senderDeviceId: base.senderDeviceId,
    recipientProfileId: base.recipientProfileId, recipientDeviceId: base.recipientDeviceId, envelopeId };
}

function sameAddress(left, right) {
  return left && right && Object.keys(left).length === 5 && Object.keys(right).length === 5 &&
    ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId', 'envelopeId']
      .every(field => left[field] === right[field]);
}

async function read(tx, space, recordKey, base) {
  const raw = await tx.getState(space, recordKey);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxRecordBytes) {
      throw new Error('Invalid protected typing initiation');
    }
    const value = JSON.parse(raw.toString('utf8'));
    const exact = control.exactScope(value?.scope);
    if (!value || Object.keys(value).length !== 7 || value.version !== 1 ||
        value.marker !== 'ordinary-whisper' ||
        JSON.stringify(value.scope) !== JSON.stringify(exact) ||
        JSON.stringify(Object.fromEntries(Object.keys(base).map(field => [field, exact[field]]))) !== JSON.stringify(base) ||
        !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs <= 0 ||
        !hex.test(value.packetDigest ?? '') || !hex.test(value.address?.envelopeId ?? '') ||
        !sameAddress(value.address, address(base, value.address.envelopeId)) ||
        !raw.equals(Buffer.from(JSON.stringify(value))) ||
        typeof value.ciphertext !== 'string') throw new Error('Changed protected typing initiation');
    const ciphertext = Buffer.from(value.ciphertext, 'base64url');
    try {
      if (ciphertext.toString('base64url') !== value.ciphertext || digest(ciphertext) !== value.packetDigest) {
        throw new Error('Changed protected typing initiation');
      }
      return { ...value, ciphertext };
    } catch (error) { ciphertext.fill(0); throw error; }
  } finally { raw.fill(0); }
}

async function write(tx, space, recordKey, scope, expiresAtMs, exactAddress, ciphertext) {
  const value = { version: 1, scope: control.exactScope(scope), expiresAtMs, address: exactAddress,
    packetDigest: digest(ciphertext), ciphertext: ciphertext.toString('base64url'),
    marker: 'ordinary-whisper' };
  const raw = Buffer.from(JSON.stringify(value));
  try {
    if (raw.length > maxRecordBytes) throw new Error('Oversized protected typing initiation');
    await tx.insertState(space, recordKey, raw);
  } finally { raw.fill(0); }
  return { ...value, ciphertext: Buffer.from(ciphertext) };
}

function expiry(nowMs, controlExpiresAtMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || !Number.isSafeInteger(nowMs + 60_000) ||
      controlExpiresAtMs <= nowMs) throw new Error('Typing initiation route unavailable');
  return Math.min(nowMs + 60_000, controlExpiresAtMs);
}

function liveRecord(record, nowMs, controlExpiresAtMs) {
  if (!record || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
      record.expiresAtMs <= nowMs || record.expiresAtMs > controlExpiresAtMs) {
    throw new Error('Typing initiation expired or changed');
  }
  return record;
}

async function prepareInitiation(input, local, intentId, nowMs) {
  const { storage, baseScope: base, bindOrdinary, requireCurrent, types, controlExpiresAtMs } = check(input);
  if (!hex.test(intentId) || local?.profileId !== base.senderProfileId || local?.deviceId !== base.senderDeviceId) {
    throw new Error('Invalid typing initiation authority');
  }
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    const recordKey = outboxKey(base, intentId);
    const prior = await read(tx, outboxSpace, recordKey, base);
    if (prior) {
      try {
        liveRecord(prior, nowMs, controlExpiresAtMs);
        if ((await readSlot(tx, base))?.scope.sessionId !== prior.scope.sessionId) {
          throw new Error('Typing initiation slot changed');
        }
        if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing initiation session retired');
        return prior;
      } catch (error) { prior.ciphertext.fill(0); throw error; }
    }
    const sessionId = randomBytes(32).toString('hex');
    const scope = control.exactScope({ sessionId, ...base });
    const expiresAtMs = expiry(nowMs, controlExpiresAtMs);
    await claimSlot(tx, base, scope, expiresAtMs, nowMs);
    const exactAddress = address(base, randomBytes(32).toString('hex'));
    if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing initiation requires ordinary session');
    const plaintext = control.encodeInitiation(scope, expiresAtMs);
    let ciphertext;
    try { ciphertext = await bindOrdinary(tx).encryptMessage(exactAddress, plaintext, { requireWhisper: true }); }
    finally { plaintext.fill(0); }
    try {
      if (ciphertext[0] !== types.Whisper) throw new Error('Typing initiation requires ordinary Whisper');
      await tx.insertState(usedIDSpace, usedIDKey(local.profileId, local.deviceId, sessionId),
        Buffer.from(key([scope.sessionId, scope.conversationId, scope.relayId, scope.generationId]), 'hex'));
      current(requireCurrent);
      return await write(tx, outboxSpace, recordKey, scope, expiresAtMs, exactAddress, ciphertext);
    } finally { ciphertext.fill(0); }
  }, () => current(requireCurrent));
}

async function preparedInitiation(input, intentId, nowMs) {
  const { storage, baseScope: base, bindOrdinary, requireCurrent, controlExpiresAtMs } = check(input);
  if (!hex.test(intentId)) throw new Error('Invalid typing initiation intent');
  current(requireCurrent);
  return storage.transaction(async tx => {
    const prior = await read(tx, outboxSpace, outboxKey(base, intentId), base);
    try {
      liveRecord(prior, nowMs, controlExpiresAtMs);
      if ((await readSlot(tx, base))?.scope.sessionId !== prior.scope.sessionId) {
        throw new Error('Typing initiation slot changed');
      }
      if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing initiation session retired');
      return prior;
    } catch (error) { if (prior) prior.ciphertext.fill(0); throw error; }
  }, () => current(requireCurrent));
}

async function readInitiationEnvelopeFromTransaction(tx, baseScope, incomingAddress) {
  const base = control.exactBaseScope(baseScope);
  const exactAddress = address(base, incomingAddress?.envelopeId);
  if (!sameAddress(incomingAddress, exactAddress)) throw new Error('Typing initiation address changed');
  const prior = await read(tx, inboxSpace, inboxKey(base, exactAddress), base);
  if (!prior) return null;
  try { return { scope: prior.scope, expiresAtMs: prior.expiresAtMs, packetDigest: prior.packetDigest }; }
  finally { prior.ciphertext.fill(0); }
}

async function stageDecryptedInitiationFromTransaction(tx, input, incomingAddress,
  incomingCiphertext, plaintext, envelopeExpiresAtMs, nowMs) {
  const { baseScope: base, requireCurrent, types, controlExpiresAtMs } = check(input);
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || !Number.isSafeInteger(envelopeExpiresAtMs) ||
      envelopeExpiresAtMs <= nowMs || envelopeExpiresAtMs > controlExpiresAtMs ||
      !Buffer.isBuffer(plaintext)) throw new Error('Invalid typing initiation stage');
  const exactAddress = address(base, incomingAddress?.envelopeId);
  if (!sameAddress(incomingAddress, exactAddress) || incomingCiphertext?.[0] !== types.Whisper) {
    throw new Error('Typing initiation address or Signal type changed');
  }
  current(requireCurrent);
  if (await readInitiationEnvelopeFromTransaction(tx, base, exactAddress) !== null) {
    throw new Error('Typing initiation envelope already staged');
  }
  const decoded = control.decodeInitiation(plaintext, base);
  if (decoded.expiresAtMs !== envelopeExpiresAtMs || decoded.expiresAtMs <= nowMs) {
    throw new Error('Typing initiation envelope expiry changed');
  }
  if (!Number.isSafeInteger(nowMs + 60_000) || decoded.expiresAtMs > nowMs + 60_000) {
    throw new Error('Typing initiation lifetime exceeded');
  }
  await claimSlot(tx, base, decoded.scope, decoded.expiresAtMs, nowMs);
  await tx.insertState(usedIDSpace, usedIDKey(base.recipientProfileId, base.recipientDeviceId, decoded.scope.sessionId),
    Buffer.from(key([decoded.scope.sessionId, decoded.scope.conversationId,
      decoded.scope.relayId, decoded.scope.generationId]), 'hex'));
  current(requireCurrent);
  const record = await write(tx, inboxSpace, inboxKey(base, exactAddress), decoded.scope,
    decoded.expiresAtMs, exactAddress, incomingCiphertext);
  try { return { scope: record.scope, expiresAtMs: record.expiresAtMs,
    packetDigest: record.packetDigest }; }
  finally { record.ciphertext.fill(0); }
}

async function acceptInitiation(input, incomingAddress, incomingCiphertext, envelopeExpiresAtMs, nowMs) {
  const { storage, baseScope: base, bindOrdinary, requireCurrent, types, controlExpiresAtMs } = check(input);
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid typing initiation clock');
  const exactAddress = address(base, incomingAddress?.envelopeId);
  if (!sameAddress(incomingAddress, exactAddress) || !Number.isSafeInteger(envelopeExpiresAtMs) ||
      envelopeExpiresAtMs <= nowMs || envelopeExpiresAtMs > controlExpiresAtMs) {
    throw new Error('Typing initiation address or route changed');
  }
  const incoming = digest(incomingCiphertext);
  current(requireCurrent);
  return storage.transaction(async tx => {
    current(requireCurrent);
    const recordKey = inboxKey(base, exactAddress);
    const prior = await read(tx, inboxSpace, recordKey, base);
    if (prior) {
      try {
        liveRecord(prior, nowMs, controlExpiresAtMs);
        if ((await readSlot(tx, base))?.scope.sessionId !== prior.scope.sessionId) {
          throw new Error('Typing initiation slot changed');
        }
        if (prior.packetDigest !== incoming || prior.expiresAtMs !== envelopeExpiresAtMs ||
            !sameAddress(prior.address, exactAddress)) throw new Error('Conflicting typing initiation retry');
        if (!await bindOrdinary(tx).hasCurrentSession()) throw new Error('Typing initiation session retired');
        return { scope: prior.scope, expiresAtMs: prior.expiresAtMs,
          packetDigest: prior.packetDigest };
      } finally { prior.ciphertext.fill(0); }
    }
    if (incomingCiphertext[0] !== types.Whisper) throw new Error('Typing initiation requires ordinary Whisper');
    const plaintext = await bindOrdinary(tx).decryptMessage(exactAddress, incomingCiphertext,
      { requireExistingSession: true });
    try { return await stageDecryptedInitiationFromTransaction(tx, input, exactAddress,
      incomingCiphertext, plaintext, envelopeExpiresAtMs, nowMs); }
    finally { plaintext.fill(0); }
  }, () => current(requireCurrent));
}

module.exports = { prepareInitiation, preparedInitiation, acceptInitiation,
  readActiveInitiationFromTransaction, readInitiationEnvelopeFromTransaction,
  stageDecryptedInitiationFromTransaction };
