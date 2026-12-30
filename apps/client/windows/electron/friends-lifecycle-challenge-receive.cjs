'use strict';

const { randomBytes } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { lifecycleContextDigest, createLifecycleResponseFromTransaction } = require('./friends-lifecycle-freshness.cjs');

const receiptSpace = 'friends-lifecycle-chal-rcpt-v1';
const replySpace = 'friends-lifecycle-reply-v1';
const responseReceiptSpace = 'friends-lifecycle-resp-rcpt-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const denied = () => new Error('Invalid Friends lifecycle challenge envelope');
const key = address => Object.values(copyDMAddress(address)).join('.');
const replyKey = ({ senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId }) =>
  [senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId].join('.');
const same = (left, right) => Object.keys(right).every(field => left?.[field] === right[field]);
const samePair = (left, right) => ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId']
  .every(field => left?.[field] === right?.[field]);

async function readChallengeReceipt(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(receiptSpace, key(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 256) throw denied();
    const value = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(value) !== raw.toString('utf8') || value?.version !== 1 ||
        !hex(value.digest) || !hex(value.challengeId) || Object.keys(value).length !== 3) throw denied();
    return value;
  } finally { raw.fill(0); }
}

async function readLifecycleReplyOutbox(tx, address) {
  const raw = await tx.getState(replySpace, replyKey(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 16 * 1024) throw denied();
    const value = JSON.parse(raw.toString('utf8'));
    const ciphertext = Buffer.from(value.ciphertext ?? '', 'base64');
    if (JSON.stringify(value) !== raw.toString('utf8') || value?.version !== 1 ||
        !samePair(value.address, address) || !hex(value.address.envelopeId) ||
        !hex(value.challengeId) || !positive(value.expiresAtMs) || !positive(value.observedAtMs) ||
        value.observedAtMs >= value.expiresAtMs || typeof value.accepted !== 'boolean' ||
        ciphertext.length < 2 || ciphertext.length > 8 * 1024 || ciphertext.toString('base64') !== value.ciphertext ||
        Object.keys(value).length !== 7) throw denied();
    return value;
  } finally { raw.fill(0); }
}

function createLifecycleChallengeReceiver({ storage, address: input, verifyPair, requireCurrent,
  clock, signResponse, encryptResponse }) {
  const address = copyDMAddress(input);
  if (typeof verifyPair !== 'function' || typeof requireCurrent !== 'function' ||
      typeof clock !== 'function' || typeof signResponse !== 'function' ||
      typeof encryptResponse !== 'function') throw denied();
  const live = async tx => requireCurrent() === true && await verifyPair(tx) === true && requireCurrent() === true;
  async function stage(tx, target, plaintext, digest) {
    if (!same(target, address) || !hex(digest) || !await live(tx)) throw denied();
    let wire;
    try { wire = JSON.parse(plaintext.toString('utf8')); } catch { throw denied(); }
    const challenge = wire?.challenge;
    const scope = challenge?.scope;
    const now = clock();
    if (wire?.kind !== 'friends-lifecycle-challenge' || Object.keys(wire).length !== 2 ||
        challenge?.version !== 1 || Object.keys(challenge).length !== 13 ||
        !scope || Object.keys(scope).length !== 3 ||
        scope.profileId !== address.senderProfileId || scope.peerId !== address.recipientProfileId ||
        !hex(scope.episodeId) || !hex(challenge.id) || !hex(challenge.rosterHead) ||
        !hex(challenge.contextDigest) || !positive(challenge.issuedAtMs) ||
        !positive(challenge.expiresAtMs) || challenge.expiresAtMs - challenge.issuedAtMs > 60_000 ||
        !positive(now) || challenge.issuedAtMs > now + 30_000 ||
        challenge.expiresAtMs > now + 90_000 || challenge.expiresAtMs <= now) throw denied();
    let computed;
    try { computed = lifecycleContextDigest({ ...scope, category: challenge.category,
      operationId: challenge.operationId, senderDeviceId: challenge.senderDeviceId,
      recipientDeviceId: challenge.recipientDeviceId, role: challenge.role, route: challenge.route }); }
    catch { throw denied(); }
    if (computed !== challenge.contextDigest) throw denied();
    const response = await createLifecycleResponseFromTransaction(tx, { storage, scope, challenge,
      nowMs: clock(), sign: input => signResponse(input, { requireCurrent }), requireCurrent });
    if (!response || response.deviceId !== address.recipientDeviceId || !await live(tx)) throw denied();
    const reverse = { envelopeId: randomBytes(32).toString('hex'), senderProfileId: address.recipientProfileId,
      senderDeviceId: address.recipientDeviceId, recipientProfileId: address.senderProfileId,
      recipientDeviceId: address.senderDeviceId };
    const previous = await readLifecycleReplyOutbox(tx, reverse);
    // The accepted response is already at the Relay. Never overwrite a
    // pending response whose exact ciphertext may still need a retry.
    if (previous && !previous.accepted && previous.expiresAtMs > clock()) throw denied();
    const answer = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-response', response }));
    let ciphertext;
    try {
      ciphertext = await encryptResponse(tx, reverse, answer);
      if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > 8 * 1024 ||
          !await live(tx)) throw denied();
      const saved = { version: 1, address: reverse, challengeId: challenge.id,
        observedAtMs: clock(), expiresAtMs: challenge.expiresAtMs, accepted: false,
        ciphertext: ciphertext.toString('base64') };
      if (saved.observedAtMs >= saved.expiresAtMs) throw denied();
      const bytes = Buffer.from(JSON.stringify(saved));
      try { await tx.putState(replySpace, replyKey(reverse), bytes); }
      finally { bytes.fill(0); }
    } finally { answer.fill(0); ciphertext?.fill(0); }
    const receipt = Buffer.from(JSON.stringify({ version: 1, digest, challengeId: challenge.id }));
    try { await tx.insertState(receiptSpace, key(address), receipt); }
    finally { receipt.fill(0); }
    return { kind: 'friends-lifecycle-challenge', duplicate: false };
  }
  async function retry(tx, target, receipt, digest) {
    if (!same(target, address) || receipt.digest !== digest || !await live(tx)) throw denied();
    return { kind: 'friends-lifecycle-challenge', duplicate: true };
  }
  return Object.freeze({ stage, retry });
}

async function readLifecycleResponseReceipt(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const raw = await tx.getState(responseReceiptSpace, key(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 256) throw denied();
    const value = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(value) !== raw.toString('utf8') || value?.version !== 1 ||
        !hex(value.digest) || !hex(value.challengeId) || Object.keys(value).length !== 3) throw denied();
    return value;
  } finally { raw.fill(0); }
}

function createLifecycleResponseReceiver({ freshness, address: input, verifyPair, requireCurrent, clock }) {
  const address = copyDMAddress(input);
  if (typeof freshness?.recordResponse !== 'function' || typeof verifyPair !== 'function' ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function') throw denied();
  const live = async tx => requireCurrent() === true && await verifyPair(tx) === true && requireCurrent() === true;
  async function stage(tx, target, plaintext, digest) {
    if (!same(target, address) || !hex(digest) || !await live(tx)) throw denied();
    let wire;
    try { wire = JSON.parse(plaintext.toString('utf8')); } catch { throw denied(); }
    const response = wire?.response;
    if (wire?.kind !== 'friends-lifecycle-response' || Object.keys(wire).length !== 2 ||
        response?.profileId !== address.recipientProfileId || response?.peerId !== address.senderProfileId ||
        response?.deviceId !== address.senderDeviceId || !hex(response?.challengeId) ||
        !await freshness.recordResponse(tx, { response, nowMs: clock(), requireCurrent })) throw denied();
    if (!await live(tx)) throw denied();
    const receipt = Buffer.from(JSON.stringify({ version: 1, digest, challengeId: response.challengeId }));
    try { await tx.insertState(responseReceiptSpace, key(address), receipt); }
    finally { receipt.fill(0); }
    return { kind: 'friends-lifecycle-response', duplicate: false };
  }
  async function retry(tx, target, receipt, digest) {
    if (!same(target, address) || receipt.digest !== digest || !await live(tx)) throw denied();
    return { kind: 'friends-lifecycle-response', duplicate: true };
  }
  return Object.freeze({ stage, retry });
}

module.exports = { createLifecycleChallengeReceiver, createLifecycleResponseReceiver,
  readChallengeReceipt, readLifecycleResponseReceipt, readLifecycleReplyOutbox };
