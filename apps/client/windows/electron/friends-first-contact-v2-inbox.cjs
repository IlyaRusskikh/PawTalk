'use strict';

// Disabled transport prototype. The Relay's transport ACK is never an
// application receipt. Only the exact protected writer may settle this pair.
const { createHash } = require('node:crypto');
const { readPacket } = require('./friends-first-contact-inbox.cjs');
const { rememberReceivedFriendWithdrawalFromTransaction } = require('./friends-request-withdraw-pending.cjs');
const { verifyPrivateFriendRequest } = require('./friends-request-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const stagedNamespace = 'friends-first-contact-v2-stage';
const receiptNamespace = 'friends-first-contact-v2-receipt';
const maximumCiphertextBytes = 40 * 1024;
const maximumPlaintextBytes = 2048;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const withdrawalFields = ['version', 'kind', 'requestProof', 'withdrawalProof'];
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'];
const proofFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function scope(input) {
  const { localProfileId, localDeviceId, senderProfileId, senderDeviceId } = input;
  if (![localProfileId, localDeviceId, senderProfileId, senderDeviceId].every(id) ||
      localProfileId === senderProfileId) throw new TypeError('Invalid opaque first-contact scope');
  return [localProfileId, localDeviceId, senderProfileId, senderDeviceId].join('.');
}
function stagedKey(input) { return input.localProfileId + '.' + input.localDeviceId; }
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function readCanonical(raw, expected, limit) {
  if (!Buffer.isBuffer(raw) || raw.length < 1 || raw.length > limit) throw new Error('Invalid protected opaque event');
  let encoded;
  try {
    const value = JSON.parse(utf8.decode(raw));
    if (!exact(value, expected)) throw new Error('Invalid protected opaque event');
    encoded = Buffer.from(JSON.stringify(value));
    if (!raw.equals(encoded)) throw new Error('Invalid protected opaque event');
    return value;
  } catch { throw new Error('Invalid protected opaque event'); }
  finally { encoded?.fill(0); raw.fill(0); }
}
function readStage(raw) {
  if (raw === null) return null;
  const value = readCanonical(raw, ['version', 'senderProfileId', 'senderDeviceId', 'eventId',
    'expiresAtMs', 'observedAtMs', 'digest', 'ciphertext'],
    2 * maximumCiphertextBytes);
  if (value.version !== 1 || ![value.senderProfileId, value.senderDeviceId, value.eventId, value.digest].every(id) ||
      !time(value.expiresAtMs) ||
      !time(value.observedAtMs) || value.observedAtMs >= value.expiresAtMs ||
      typeof value.ciphertext !== 'string') throw new Error('Invalid protected opaque stage');
  const ciphertext = Buffer.from(value.ciphertext, 'base64url');
  if (ciphertext.length < 2 || ciphertext.length > maximumCiphertextBytes ||
      ciphertext.toString('base64url') !== value.ciphertext || digest(ciphertext) !== value.digest) {
    ciphertext.fill(0);
    throw new Error('Invalid protected opaque stage');
  }
  return { ...value, ciphertext };
}
function readWithdrawal(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length < 1 || plaintext.length > maximumPlaintextBytes) return null;
  try {
    const packet = JSON.parse(utf8.decode(plaintext));
    if (!exact(packet, withdrawalFields) || packet.version !== 2 || packet.kind !== 'friend-withdraw' ||
        !exact(packet.requestProof, requestFields) || !exact(packet.withdrawalProof, proofFields)) return null;
    const canonical = Buffer.from(JSON.stringify({ version: 2, kind: 'friend-withdraw',
      requestProof: Object.fromEntries(requestFields.map(field => [field, packet.requestProof[field]])),
      withdrawalProof: Object.fromEntries(proofFields.map(field => [field, packet.withdrawalProof[field]])) }));
    try { return plaintext.equals(canonical) ? packet : null; }
    finally { canonical.fill(0); }
  } catch { return null; }
}
function receiptKey(input, eventId) { return scope(input) + '.' + eventId; }
function readReceipt(raw) {
  if (raw === null) return null;
  const value = readCanonical(raw, ['version', 'digest'], 96);
  if (value.version !== 1 || !id(value.digest)) throw new Error('Invalid opaque receipt');
  return value.digest;
}
function valid(input) {
  scope(input);
  if (friendsProfileIdForRoot(input.localRoot) !== input.localProfileId ||
      friendsProfileIdForRoot(input.senderRoot) !== input.senderProfileId ||
      !id(input.eventId) || !time(input.expiresAtMs) || typeof input.requireCurrent !== 'function' ||
      typeof input.now !== 'function') throw new TypeError('Invalid opaque first-contact authority');
}
function requireLive(input, prior = 0) {
  const nowMs = input.now();
  if (!time(nowMs) || nowMs < prior || nowMs >= input.expiresAtMs || input.requireCurrent() !== true) {
    throw new Error('Opaque first-contact authority expired');
  }
  return nowMs;
}

// One unopened Signal packet per local device, including across sender pairs.
// Libsignal may emit a second PreKey until the initiator receives a reply. A conflicting event is
// deferred, never dropped or acknowledged. This is intentionally not an inbox
// sweep or network handler while the v2 issuer and Host projection are open.
async function stageOpaqueWithdrawal({ storage, ciphertext, ...input }) {
  valid(input);
  if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > maximumCiphertextBytes) {
    return { status: 'invalid-event' };
  }
  const bytes = Buffer.from(ciphertext);
  const eventDigest = digest(bytes);
  const key = stagedKey(input);
  try {
    return await storage.transaction(async tx => {
      const observedAtMs = requireLive(input);
      const settled = readReceipt(await tx.getState(receiptNamespace, receiptKey(input, input.eventId)));
      if (settled) return { status: settled === eventDigest ? 'duplicate' : 'event-conflict' };
      const prior = readStage(await tx.getState(stagedNamespace, key));
      try {
        if (prior && observedAtMs < prior.observedAtMs) return { status: 'clock-rollback' };
        if (prior && observedAtMs < prior.expiresAtMs) return { status: prior.senderProfileId === input.senderProfileId &&
          prior.senderDeviceId === input.senderDeviceId && prior.eventId === input.eventId && prior.digest === eventDigest ?
          'staged' : 'capacity' };
        if (prior) await tx.removeState(stagedNamespace, key);
        const record = Buffer.from(JSON.stringify({ version: 1, senderProfileId: input.senderProfileId,
          senderDeviceId: input.senderDeviceId, eventId: input.eventId,
          expiresAtMs: input.expiresAtMs, observedAtMs, digest: eventDigest, ciphertext: bytes.toString('base64url') }));
        try { await tx.insertState(stagedNamespace, key, record); }
        finally { record.fill(0); }
        requireLive(input, observedAtMs);
        return { status: 'staged' };
      } finally { prior?.ciphertext.fill(0); }
    }, () => requireLive(input) > 0);
  } finally { bytes.fill(0); }
}

// Caller must have verified the exact current sender roster and pinned local
// receive authority. openPacket must be a qualified libsignal binding using tx.
// Its two decryptions, consumed prekeys, tombstone, receipts and stage removal
// commit together; any failure rolls all of them back.
async function commitOpaqueWithdrawalPair({ storage, requestCiphertext, requestEventId, openPacket, ...input }) {
  valid(input);
  if (!id(requestEventId) || requestEventId === input.eventId ||
      !Buffer.isBuffer(requestCiphertext) || requestCiphertext.length < 2 ||
      requestCiphertext.length > maximumCiphertextBytes || typeof openPacket !== 'function') {
    return { status: 'invalid-event' };
  }
  const request = Buffer.from(requestCiphertext);
  const requestDigest = digest(request);
  const key = stagedKey(input);
  try {
    return await storage.transaction(async tx => {
      const observedAtMs = requireLive(input);
      const earlier = readReceipt(await tx.getState(receiptNamespace, receiptKey(input, requestEventId)));
      if (earlier) return { status: earlier === requestDigest ? 'duplicate' : 'event-conflict' };
      const stage = readStage(await tx.getState(stagedNamespace, key));
      if (!stage) return { status: 'deferred' };
      try {
        if (stage.senderProfileId !== input.senderProfileId || stage.senderDeviceId !== input.senderDeviceId ||
            stage.eventId !== input.eventId || stage.expiresAtMs !== input.expiresAtMs ||
            observedAtMs < stage.observedAtMs) return { status: 'event-conflict' };
        const address = eventId => ({ senderProfileId: input.senderProfileId, senderDeviceId: input.senderDeviceId,
          recipientProfileId: input.localProfileId, recipientDeviceId: input.localDeviceId, envelopeId: eventId });
        let opened;
        let withdrawn;
        try {
          opened = await openPacket({ tx, address: address(requestEventId), ciphertext: request });
          const parsed = readPacket(opened);
          // senderCard is parsed only to preserve the existing request shape.
          // It grants no authority here: the caller must pin senderRoot and
          // hold the exact current signed roster through this transaction.
          if (!parsed || parsed.proof.requestId !== requestEventId || parsed.proof.senderRoot !== input.senderRoot ||
              parsed.senderCard.profileRoot !== input.senderRoot) throw new Error('Invalid opaque request proof');
          withdrawn = await openPacket({ tx, address: address(stage.eventId), ciphertext: stage.ciphertext });
          const control = readWithdrawal(withdrawn);
          if (!control || JSON.stringify(control.requestProof) !== JSON.stringify(parsed.proof)) {
            throw new Error('Invalid opaque withdrawal binding');
          }
          // A Relay may replay a valid ciphertext under another outer ID.
          // Derive the opaque event ID from the exact signed proof bytes so
          // only one addressed event can settle this control packet.
          if (stage.eventId !== digest(Buffer.from(JSON.stringify(control.withdrawalProof)))) {
            throw new Error('Invalid opaque withdrawal event ID');
          }
          const verified = await verifyPrivateFriendRequest({ proof: parsed.proof,
            expectedSenderProfileId: input.senderProfileId, expectedRecipientProfileId: input.localProfileId,
            pinnedSenderRoot: input.senderRoot, nowMs: requireLive(input, observedAtMs) });
          if (verified.status !== 'verified') throw new Error('Invalid opaque request signature');
          const result = await rememberReceivedFriendWithdrawalFromTransaction(tx, { storage,
            localProfileId: input.localProfileId, localRoot: input.localRoot, senderProfileId: input.senderProfileId,
            senderRoot: input.senderRoot, requestProof: parsed.proof, withdrawalProof: control.withdrawalProof,
            nowMs: requireLive(input, observedAtMs), policy: input.policy, maximumRequests: input.maximumRequests });
          if (!['tombstoned', 'withdrawn-locally', 'duplicate', 'accepted'].includes(result.status)) {
            throw new Error('Opaque withdrawal rejected: ' + result.status);
          }
          for (const [eventId, eventDigest] of [[requestEventId, requestDigest], [stage.eventId, stage.digest]]) {
            const receipt = Buffer.from(JSON.stringify({ version: 1, digest: eventDigest }));
            try { await tx.insertState(receiptNamespace, receiptKey(input, eventId), receipt); }
            finally { receipt.fill(0); }
          }
          await tx.removeState(stagedNamespace, key);
          requireLive(input, observedAtMs);
          return { status: 'committed', decision: result.status };
        } finally { opened?.fill(0); withdrawn?.fill(0); }
      } finally { stage.ciphertext.fill(0); }
    }, () => requireLive(input) > 0);
  } finally { request.fill(0); }
}

// Used only by the opt-in v2 request writer. Invalid protected state is never
// treated as an expired event or silently discarded.
module.exports = { stageOpaqueWithdrawal, commitOpaqueWithdrawalPair, readStage };
