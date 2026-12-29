'use strict';

const { createHash } = require('node:crypto');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const writer = require('./dm-typing-mutual-writer.cjs');
const { exactScope } = require('./dm-typing-mutual-control.cjs');

// Uses the ordinary authorized mailbox. This is not a typing pulse lane.
// The normal inbox must select a candidate exact scope before calling receive;
// no Client or UI entry point is registered here.
const phases = new Set(['offer', 'setup', 'response', 'confirm']);
const hex = /^[a-f0-9]{64}$/;

function exactRoute(mailbox, local, expected, operation, scope) {
  if (!expected || typeof expected.origin !== 'string' || typeof expected.tlsFingerprint !== 'string' ||
      !hex.test(expected.tlsFingerprint) || expected.relayId !== scope.relayId ||
      expected.generationId !== scope.generationId) throw new Error('Typing control route unavailable');
  const actual = readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, operation);
  if (!actual || ['origin', 'relayId', 'generationId', 'tlsFingerprint']
    .some(field => actual[field] !== expected[field])) throw new Error('Typing control route changed');
  return actual;
}

function phaseAddress(scope, phase) {
  const backward = phase === 'offer' || phase === 'response';
  return backward ? { senderProfileId: scope.recipientProfileId, senderDeviceId: scope.recipientDeviceId,
    recipientProfileId: scope.senderProfileId, recipientDeviceId: scope.senderDeviceId }
    : { senderProfileId: scope.senderProfileId, senderDeviceId: scope.senderDeviceId,
      recipientProfileId: scope.recipientProfileId, recipientDeviceId: scope.recipientDeviceId };
}

function validAddress(address, expected) {
  return address && typeof address === 'object' && hex.test(address.envelopeId) &&
    Object.keys(expected).every(key => address[key] === expected[key]);
}

function requireCurrent(requireCurrent, signal) {
  if (signal?.aborted || requireCurrent() !== true) throw new Error('Typing control authority unavailable');
}

async function fenced(withCurrent, requireAuthority, signal, work) {
  if (typeof withCurrent !== 'function' || typeof requireAuthority !== 'function') {
    throw new Error('Typing control authority unavailable');
  }
  requireCurrent(requireAuthority, signal);
  const result = await withCurrent(async held => {
    const live = () => !signal?.aborted && requireAuthority() === true && held() === true;
    requireCurrent(live, signal);
    return work(live);
  });
  if (result === null || result === undefined) throw new Error('Typing control authority unavailable');
  return result;
}

async function readPrepared(input, phase, nowMs, live) {
  const role = phase === 'offer' || phase === 'response' ? 'offer-outbox' : 'offer-inbox';
  const secured = { ...input, nowMs, requireCurrent: live };
  const offer = await writer.preparedOffer(secured, role);
  try {
    const record = phase === 'offer' ? offer : await writer.prepared(secured, phase);
    if (!record) throw new Error('Typing control packet unavailable');
    return { offer, record };
  } catch (error) {
    if (Buffer.isBuffer(offer.ciphertext)) offer.ciphertext.fill(0);
    throw error;
  }
}

function exactPacket(left, right, phase) {
  const key = phase === 'offer' ? 'address' : 'outgoingAddress';
  return validAddress(left[key], right[key]) && validAddress(right[key], left[key]) &&
    left.ciphertext.equals(right.ciphertext);
}

function requireRelaySequence(sequence) {
  if (typeof sequence !== 'string' || !/^[1-9][0-9]{0,18}$/.test(sequence) ||
      BigInt(sequence) > 9223372036854775807n) throw new Error('Typing control Relay acceptance unavailable');
  return sequence;
}

function clearPrepared(prepared) {
  for (const value of [prepared?.offer?.ciphertext, prepared?.record?.ciphertext,
    prepared?.record?.setup, prepared?.record?.response]) if (Buffer.isBuffer(value)) value.fill(0);
}

async function submitPreparedTypingControl({ input, phase, mailbox, route, withCurrent, requireAuthority,
  signal, clock = Date.now }) {
  const scope = exactScope(input?.scope);
  if (!phases.has(phase) || typeof clock !== 'function') throw new Error('Invalid typing control dispatch');
  const local = phaseAddress(scope, phase);
  exactRoute(mailbox, { profileId: local.senderProfileId, deviceId: local.senderDeviceId }, route, 'send', scope);
  const prepared = await fenced(withCurrent, requireAuthority, signal, async live =>
    readPrepared(input, phase, clock(), live));
  try {
    const key = phase === 'offer' ? 'address' : 'outgoingAddress';
    const address = prepared.record[key];
    const expiry = prepared.offer.offer.expiresAtMs;
    if (!validAddress(address, local) || !Number.isSafeInteger(expiry) || expiry <= clock() ||
        expiry > input.controlExpiresAtMs) throw new Error('Typing control packet expired or changed');
    const ciphertext = Buffer.from(prepared.record.ciphertext);
    try {
      const sequence = await mailbox.submit({ recipientId: address.recipientProfileId,
        recipientDeviceId: address.recipientDeviceId, envelopeId: address.envelopeId,
        expiresAtMs: expiry, ciphertext }, { signal, async withSend(start) {
        await fenced(withCurrent, requireAuthority, signal, async live => {
          exactRoute(mailbox, { profileId: local.senderProfileId, deviceId: local.senderDeviceId }, route, 'send', scope);
          if (clock() >= expiry) throw new Error('Typing control packet expired');
          const current = await readPrepared(input, phase, clock(), live);
          try {
            if (current.offer.offer.expiresAtMs !== expiry || !exactPacket(current.record, prepared.record, phase)) {
              throw new Error('Typing control packet changed');
            }
            start();
            return true;
          } finally { clearPrepared(current); }
        });
      } });
      return { relaySubmitted: true, sequence: requireRelaySequence(sequence), envelopeId: address.envelopeId };
    } finally { ciphertext.fill(0); }
  } finally {
    clearPrepared(prepared);
  }
}

async function receiveTypingControl({ input, phase, mailbox, route, withCurrent, requireAuthority,
  reference, expiresAtMs, pinnedIdentity, signal, clock = Date.now }) {
  const scope = exactScope(input?.scope);
  if (!phases.has(phase) || typeof clock !== 'function' || !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= clock() || expiresAtMs > input.controlExpiresAtMs) {
    throw new Error('Invalid typing control receive');
  }
  const expected = phaseAddress(scope, phase);
  const local = { profileId: expected.recipientProfileId, deviceId: expected.recipientDeviceId };
  exactRoute(mailbox, local, route, 'receive', scope);
  if (!reference || reference.senderId !== expected.senderProfileId ||
      reference.senderDeviceId !== expected.senderDeviceId || !hex.test(reference.envelopeId)) {
    throw new Error('Typing control address changed');
  }
  const packet = await mailbox.fetch(reference, { signal, async withSend(start) {
    await fenced(withCurrent, requireAuthority, signal, live => {
      exactRoute(mailbox, local, route, 'receive', scope);
      requireCurrent(live, signal);
      start();
      return true;
    });
  } });
  try {
    if (!packet || packet.expiresAtMs !== expiresAtMs || clock() >= expiresAtMs ||
        !Buffer.isBuffer(packet.ciphertext)) throw new Error('Typing control envelope changed');
    const incomingAddress = { ...expected, envelopeId: reference.envelopeId };
    const outcome = await fenced(withCurrent, requireAuthority, signal, async live => {
      const secured = { ...input, nowMs: clock(), requireCurrent: live };
      if (phase === 'offer') return writer.acceptOffer(secured, incomingAddress, packet.ciphertext,
        pinnedIdentity, clock(), expiresAtMs);
      const offer = await writer.preparedOffer(secured, phase === 'response' ? 'offer-inbox' : 'offer-outbox');
      if (offer.offer.expiresAtMs !== expiresAtMs) throw new Error('Typing control envelope expiry changed');
      if (phase === 'setup') return writer.acceptSetup(secured, incomingAddress, packet.ciphertext);
      if (phase === 'response') return writer.acceptResponse(secured, incomingAddress, packet.ciphertext);
      return writer.acceptConfirmation(secured, incomingAddress, packet.ciphertext);
    });
    const digest = createHash('sha256').update(packet.ciphertext).digest('hex');
    let relayAcknowledged = false;
    try {
      await mailbox.acknowledge(reference, digest, { signal, async withSend(start) {
        await fenced(withCurrent, requireAuthority, signal, live => {
          exactRoute(mailbox, local, route, 'receive', scope);
          requireCurrent(live, signal);
          start();
          return true;
        });
      } });
      relayAcknowledged = true;
    } catch (error) {
      if (typeof error?.code !== 'string' || !error.code.startsWith('DM_RELAY_MAILBOX_')) throw error;
      // The protected result is committed. A later exact fetch may settle the
      // Relay copy; a transport ACK is never mutual cryptographic progress.
    }
    return { outcome, relayAcknowledged };
  } finally {
    if (Buffer.isBuffer(packet?.ciphertext)) packet.ciphertext.fill(0);
  }
}

module.exports = { submitPreparedTypingControl, receiveTypingControl, requireRelaySequence };
