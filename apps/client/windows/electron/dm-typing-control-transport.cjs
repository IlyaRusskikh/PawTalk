'use strict';

const { createHash } = require('node:crypto');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const writer = require('./dm-typing-mutual-writer.cjs');
const initiation = require('./dm-typing-initiation.cjs');
const { exactScope, exactBaseScope } = require('./dm-typing-mutual-control.cjs');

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

async function acknowledgeProtected(mailbox, reference, ciphertext, local, route, base,
  withCurrent, requireAuthority, signal) {
  const digest = createHash('sha256').update(ciphertext).digest('hex');
  try {
    await mailbox.acknowledge(reference, digest, { signal, async withSend(start) {
      await fenced(withCurrent, requireAuthority, signal, live => {
        exactRoute(mailbox, local, route, 'receive', base);
        requireCurrent(live, signal);
        start();
        return true;
      });
    } });
    return true;
  } catch (error) {
    if (typeof error?.code !== 'string' || !error.code.startsWith('DM_RELAY_MAILBOX_')) throw error;
    // The protected result is committed; a later exact fetch may settle the
    // Relay copy. Transport acknowledgement is not cryptographic progress.
    return false;
  }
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
    const relayAcknowledged = await acknowledgeProtected(mailbox, reference, packet.ciphertext,
      local, route, scope, withCurrent, requireAuthority, signal);
    return { outcome, relayAcknowledged };
  } finally {
    if (Buffer.isBuffer(packet?.ciphertext)) packet.ciphertext.fill(0);
  }
}

async function submitPreparedTypingInitiation({ input, intentId, mailbox, route, withCurrent,
  requireAuthority, signal, clock = Date.now }) {
  const base = exactBaseScope(input?.baseScope);
  if (typeof clock !== 'function') throw new Error('Invalid typing initiation dispatch');
  const local = { profileId: base.senderProfileId, deviceId: base.senderDeviceId };
  exactRoute(mailbox, local, route, 'send', base);
  const read = live => initiation.preparedInitiation({ ...input, requireCurrent: live }, intentId, clock());
  const prepared = await fenced(withCurrent, requireAuthority, signal, read);
  try {
    const exactAddress = { senderProfileId: base.senderProfileId, senderDeviceId: base.senderDeviceId,
      recipientProfileId: base.recipientProfileId, recipientDeviceId: base.recipientDeviceId };
    if (!validAddress(prepared.address, exactAddress) || prepared.expiresAtMs <= clock()) {
      throw new Error('Typing initiation expired or changed');
    }
    const ciphertext = Buffer.from(prepared.ciphertext);
    try {
      const sequence = await mailbox.submit({ recipientId: base.recipientProfileId,
        recipientDeviceId: base.recipientDeviceId, envelopeId: prepared.address.envelopeId,
        expiresAtMs: prepared.expiresAtMs, ciphertext }, { signal, async withSend(start) {
        await fenced(withCurrent, requireAuthority, signal, async live => {
          exactRoute(mailbox, local, route, 'send', base);
          const current = await read(live);
          try {
            if (clock() >= prepared.expiresAtMs || current.expiresAtMs !== prepared.expiresAtMs ||
                !sameInitiation(current, prepared)) throw new Error('Typing initiation changed');
            start();
            return true;
          } finally { current.ciphertext.fill(0); }
        });
      } });
      return { relaySubmitted: true, sequence: requireRelaySequence(sequence),
        scope: prepared.scope, envelopeId: prepared.address.envelopeId };
    } finally { ciphertext.fill(0); }
  } finally { prepared.ciphertext.fill(0); }
}

function sameInitiation(left, right) {
  return left && right && left.packetDigest === right.packetDigest &&
    JSON.stringify(left.address) === JSON.stringify(right.address) &&
    JSON.stringify(left.scope) === JSON.stringify(right.scope) && left.ciphertext.equals(right.ciphertext);
}

async function receiveTypingInitiation({ input, mailbox, route, withCurrent, requireAuthority,
  reference, expiresAtMs, signal, clock = Date.now }) {
  const base = exactBaseScope(input?.baseScope);
  if (typeof clock !== 'function' || !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= clock() || expiresAtMs > input.controlExpiresAtMs) {
    throw new Error('Invalid typing initiation receive');
  }
  const local = { profileId: base.recipientProfileId, deviceId: base.recipientDeviceId };
  exactRoute(mailbox, local, route, 'receive', base);
  if (!reference || reference.senderId !== base.senderProfileId ||
      reference.senderDeviceId !== base.senderDeviceId || !hex.test(reference.envelopeId)) {
    throw new Error('Typing initiation address changed');
  }
  const packet = await mailbox.fetch(reference, { signal, async withSend(start) {
    await fenced(withCurrent, requireAuthority, signal, live => {
      exactRoute(mailbox, local, route, 'receive', base);
      requireCurrent(live, signal);
      start();
      return true;
    });
  } });
  try {
    if (!packet || packet.expiresAtMs !== expiresAtMs || !Buffer.isBuffer(packet.ciphertext) ||
        clock() >= expiresAtMs) throw new Error('Typing initiation envelope changed');
    const incomingAddress = { senderProfileId: base.senderProfileId, senderDeviceId: base.senderDeviceId,
      recipientProfileId: base.recipientProfileId, recipientDeviceId: base.recipientDeviceId,
      envelopeId: reference.envelopeId };
    const accepted = await fenced(withCurrent, requireAuthority, signal, live =>
      initiation.acceptInitiation({ ...input, requireCurrent: live }, incomingAddress,
        packet.ciphertext, expiresAtMs, clock()));
    try {
      const relayAcknowledged = await acknowledgeProtected(mailbox, reference, packet.ciphertext,
        local, route, base, withCurrent, requireAuthority, signal);
      return { scope: accepted.scope, relayAcknowledged };
    } finally { accepted.ciphertext.fill(0); }
  } finally { if (Buffer.isBuffer(packet?.ciphertext)) packet.ciphertext.fill(0); }
}

module.exports = { submitPreparedTypingControl, receiveTypingControl,
  submitPreparedTypingInitiation, receiveTypingInitiation, requireRelaySequence };
