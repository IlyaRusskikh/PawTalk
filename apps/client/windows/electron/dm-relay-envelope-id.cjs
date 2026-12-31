'use strict';

const { randomBytes } = require('node:crypto');

// Shared by every durable device-mailbox event. The prefix identifies the
// replay-bounded transport generation, never the encrypted event kind.
const prefix = 'e1e4a6c85f02';
const maxTimestampMs = 0xffffffffffff;

function createRelayEnvelopeIdV2(nowMs = Date.now()) {
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || nowMs > maxTimestampMs) {
    throw new TypeError('Invalid Relay envelope clock');
  }
  return prefix + nowMs.toString(16).padStart(12, '0') + randomBytes(20).toString('hex');
}

function parseRelayEnvelopeIdV2(value) {
  if (typeof value !== 'string' || value.length !== 64 || !value.startsWith(prefix) ||
      !/^[0-9a-f]{64}$/.test(value)) return null;
  const timestampMs = Number.parseInt(value.slice(prefix.length, prefix.length + 12), 16);
  return Number.isSafeInteger(timestampMs) && timestampMs > 0 ? timestampMs : null;
}

module.exports = Object.freeze({ createRelayEnvelopeIdV2, parseRelayEnvelopeIdV2 });
