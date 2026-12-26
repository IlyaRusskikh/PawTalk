'use strict';

// Disabled DM-10 adapter contract for the ordinary opaque device mailbox.
// No production caller, HTTP method, credential issuer or Signal implementation.
const { randomBytes, createHash } = require('node:crypto');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const wireBytes = 1024;
const maxEventsPerDevice = 8;

function createPreacceptEpisode({ sender, recipients, requestId, originalExpiresAtMs, authority, seal,
  now = Date.now, newId = () => randomBytes(32).toString('hex') }) {
  if (!hex(sender?.profileId) || !hex(sender?.deviceId) || !hex(requestId) || !time(originalExpiresAtMs) ||
      !Array.isArray(recipients) || !recipients.length || recipients.length > 16 ||
      recipients.some(item => !hex(item.profileId) || !hex(item.deviceId) || item.profileId === sender.profileId) ||
      new Set(recipients.map(item => item.profileId + item.deviceId)).size !== recipients.length ||
      typeof authority !== 'function' || typeof seal !== 'function') throw new TypeError('Invalid pre-accept episode');
  const targets = recipients.map(item => Object.freeze({ ...item }));
  const sent = new Map();
  const slots = new Map(targets.map(item => [item.profileId + item.deviceId, 0]));

  async function prepare({ kind, payload, logicalId, signal }) {
    const payloadDigest = digest(payload);
    if (!['request', 'shorten', 'withdraw'].includes(kind) || !hex(logicalId) || !payloadDigest) return null;
    const nowMs = now();
    if (!time(nowMs) || nowMs >= originalExpiresAtMs) return null;
    const gate = await authority({ sender, targets, requestId, originalExpiresAtMs, nowMs });
    if (!gate || gate.blocked !== false || gate.current !== true || gate.scope !== 'pending-friend-episode' ||
        !time(gate.expiresAtMs) || gate.expiresAtMs < originalExpiresAtMs ||
        targets.some(item => !gate.devices?.includes(item.profileId + item.deviceId))) return null;
    const existing = sent.get(logicalId);
    if (existing) return existing.kind === kind && existing.payloadDigest === payloadDigest ? existing.packets : null;
    if ([...slots.values()].some(count => count >= maxEventsPerDevice)) return null;
    const prepared = [];
    for (const target of targets) {
      signal?.throwIfAborted();
      // Kind and the shortened expiry are passed only into the Signal plaintext.
      const sealed = await seal({ sender, target, requestId, kind, payload, logicalId });
      if (!Buffer.isBuffer(sealed?.ciphertext) || sealed.ciphertext.length !== wireBytes || sealed.wireType !== 'PreKey') return null;
      const envelopeId = newId();
      if (!hex(envelopeId)) return null;
      prepared.push(Object.freeze({ recipientId: target.profileId, recipientDeviceId: target.deviceId,
        envelopeId, expiresAtMs: originalExpiresAtMs, ciphertext: Buffer.from(sealed.ciphertext) }));
    }
    // Caller must commit the complete result and Signal session changes in one
    // protected writer before any submit; no partial fanout may escape.
    const packets = Object.freeze(prepared);
    sent.set(logicalId, { kind, payloadDigest, packets });
    for (const item of targets) slots.set(item.profileId + item.deviceId, slots.get(item.profileId + item.deviceId) + 1);
    return packets;
  }
  return Object.freeze({ prepare });
}

function digest(value) {
  if (!Buffer.isBuffer(value) || value.length < 1 || value.length > 2048) return null;
  return createHash('sha256').update(value).digest('hex');
}

module.exports = { createPreacceptEpisode, wireBytes, maxEventsPerDevice };
