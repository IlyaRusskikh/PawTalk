'use strict';

const { randomBytes } = require('node:crypto');
const { exactScope } = require('./dm-typing-mutual-control.cjs');

// This module cannot establish, recover or qualify a Signal session. The
// caller supplies the protected typing-live binding and a current route check.
// A Relay transport ACK is never treated as recipient progress.
const hex64 = /^[a-f0-9]{64}$/;
const hex32 = /^[a-f0-9]{32}$/;
const lifetimeMs = 5_000;
const intervalMs = 2_000;
const maxWireBytes = 4_096;

function current(requireCurrent) {
  if (typeof requireCurrent !== 'function' || requireCurrent() !== true) {
    throw new Error('Live typing authority unavailable');
  }
}

function address(scope, envelopeId) {
  if (!hex64.test(envelopeId)) throw new Error('Invalid live typing envelope');
  return { senderProfileId: scope.senderProfileId, senderDeviceId: scope.senderDeviceId,
    recipientProfileId: scope.recipientProfileId, recipientDeviceId: scope.recipientDeviceId, envelopeId };
}

function sameAddress(left, right) {
  return left && right && Object.keys(left).length === 5 &&
    Object.keys(right).length === 5 && Object.keys(right).every(key => left[key] === right[key]);
}

function encode(scope, challenge, envelopeId, createdAtMs) {
  if (!hex32.test(challenge) || !Number.isSafeInteger(createdAtMs) || createdAtMs <= 0 ||
      !Number.isSafeInteger(createdAtMs + lifetimeMs)) throw new Error('Invalid live typing challenge');
  return Buffer.from(JSON.stringify({ kind: 'friends-live-typing', version: 1,
    scope: exactScope(scope), challenge, envelopeId, createdAtMs,
    expiresAtMs: createdAtMs + lifetimeMs }));
}

function decode(plaintext, scope, expectedChallenge, expectedAddress, nowMs) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length < 2 || plaintext.length > 2048 ||
      !hex32.test(expectedChallenge) || !Number.isSafeInteger(nowMs) || nowMs <= 0) {
    throw new Error('Invalid live typing pulse');
  }
  let value;
  try { value = JSON.parse(plaintext.toString('utf8')); }
  catch { throw new Error('Invalid live typing pulse'); }
  const exact = exactScope(scope);
  if (!value || Object.keys(value).length !== 7 || value.kind !== 'friends-live-typing' ||
      value.version !== 1 || JSON.stringify(value.scope) !== JSON.stringify(exact) ||
      value.challenge !== expectedChallenge || !hex64.test(value.envelopeId ?? '') ||
      !sameAddress(expectedAddress, address(exact, value.envelopeId)) ||
      !Number.isSafeInteger(value.createdAtMs) || !Number.isSafeInteger(value.expiresAtMs) ||
      value.createdAtMs > nowMs || value.expiresAtMs <= nowMs ||
      value.expiresAtMs !== value.createdAtMs + lifetimeMs ||
      !plaintext.equals(encode(exact, expectedChallenge, value.envelopeId, value.createdAtMs))) {
    throw new Error('Live typing challenge, scope or lifetime changed');
  }
  return { expiresAtMs: value.expiresAtMs };
}

function createLiveTypingPulse({ storage, bindTyping, requireCurrent, authorize, submit, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || typeof bindTyping !== 'function' ||
      typeof requireCurrent !== 'function' || (authorize !== undefined && typeof authorize !== 'function') ||
      typeof submit !== 'function' || typeof now !== 'function') {
    throw new Error('Invalid live typing provider');
  }
  let sending = false;
  let lastAttemptAtMs = 0;
  return Object.freeze({
    async send(scopeInput, challenge) {
      const scope = exactScope(scopeInput);
      const startedAtMs = now();
      if (sending || !Number.isSafeInteger(startedAtMs) || startedAtMs <= 0 ||
          startedAtMs < lastAttemptAtMs || startedAtMs - lastAttemptAtMs < intervalMs) {
        throw new Error('Live typing send is busy');
      }
      const envelopeId = randomBytes(32).toString('hex');
      const exactAddress = address(scope, envelopeId);
      const plaintext = encode(scope, challenge, envelopeId, startedAtMs);
      sending = true;
      lastAttemptAtMs = startedAtMs;
      let ciphertext;
      try {
        current(requireCurrent);
        ciphertext = await storage.transaction(async tx => {
          current(requireCurrent);
          if (authorize && await authorize(tx) !== true) throw new Error('Live typing pair authority expired');
          let wire;
          try {
            wire = await bindTyping(tx).encryptTypingPulse(exactAddress, plaintext);
            if (!Buffer.isBuffer(wire) || wire.length < 2 || wire.length > maxWireBytes) {
              throw new Error('Invalid live typing Signal packet');
            }
            current(requireCurrent);
            if (authorize && await authorize(tx) !== true) throw new Error('Live typing pair authority expired');
            return wire;
          } catch (error) {
            if (Buffer.isBuffer(wire)) wire.fill(0);
            throw error;
          }
        }, () => current(requireCurrent));
        current(requireCurrent);
        // Exactly one handoff. A timeout or process crash loses this pulse and
        // retains the durable loss slot already consumed with the ratchet.
        await submit({ scope, address: exactAddress, challenge, ciphertext });
        return { attempted: true };
      } finally {
        sending = false;
        plaintext.fill(0);
        if (Buffer.isBuffer(ciphertext)) ciphertext.fill(0);
      }
    },
    async receive(scopeInput, expectedAddress, expectedChallenge, ciphertext) {
      const scope = exactScope(scopeInput);
      if (!sameAddress(expectedAddress, address(scope, expectedAddress?.envelopeId)) ||
          !Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > maxWireBytes) {
        throw new Error('Invalid live typing packet');
      }
      current(requireCurrent);
      return storage.transaction(async tx => {
        current(requireCurrent);
        if (authorize && await authorize(tx) !== true) throw new Error('Live typing pair authority expired');
        const plaintext = await bindTyping(tx).decryptMessage(expectedAddress, ciphertext);
        try {
          const result = decode(plaintext, scope, expectedChallenge, expectedAddress, now());
          current(requireCurrent);
          if (authorize && await authorize(tx) !== true) throw new Error('Live typing pair authority expired');
          return result;
        } finally { plaintext.fill(0); }
      }, () => current(requireCurrent));
    },
  });
}

module.exports = { createLiveTypingPulse };
