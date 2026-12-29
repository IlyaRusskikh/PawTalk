'use strict';

const { createHash } = require('node:crypto');

// Inert Client-side primitive for a separately established libsignal typing
// session. No production path writes the mutual qualification record yet.
// Until that authenticated control path exists, reserve() always fails closed.
const hex = /^[a-f0-9]{64}$/;
const maxUnconfirmed = 64;
const qualificationNamespace = 'typing-mutual-v1';
const budgetNamespace = 'typing-loss-budget-v1';

function scopeKey({ sessionId, conversationId, senderProfileId, senderDeviceId, recipientProfileId,
  recipientDeviceId, relayId, generationId }) {
  const parts = [sessionId, conversationId, senderProfileId, senderDeviceId, recipientProfileId,
    recipientDeviceId, relayId, generationId];
  if (!parts.every(part => typeof part === 'string' && hex.test(part)) ||
      senderProfileId === recipientProfileId && senderDeviceId === recipientDeviceId) {
    throw new Error('Invalid isolated typing budget scope');
  }
  return createHash('sha256').update('pawtalk-typing-budget-scope-v1\n')
    .update(parts.join('.')).digest('hex');
}

async function reserveIsolatedTypingPulse(tx, scope, qualificationDigest, encrypt) {
  if (!tx || typeof tx.getState !== 'function' || typeof tx.putState !== 'function' ||
      typeof encrypt !== 'function' || typeof qualificationDigest !== 'string' || !hex.test(qualificationDigest)) {
    throw new Error('Invalid isolated typing reservation');
  }
  const key = scopeKey(scope);
  await requireIsolatedTypingQualification(tx, scope, qualificationDigest);
  const previous = await tx.getState(budgetNamespace, key);
  let count = 0;
  try {
    if (previous !== null) {
      if (!Buffer.isBuffer(previous) || previous.length !== 2 || previous[0] !== 1 ||
          previous[1] > maxUnconfirmed) throw new Error('Invalid isolated typing loss budget');
      count = previous[1];
    }
  } finally { if (Buffer.isBuffer(previous)) previous.fill(0); }
  if (count === maxUnconfirmed) throw new Error('Isolated typing loss budget exhausted');
  // The Signal writer and this counter must share the same protected SQLCipher
  // transaction. A failed encryption rolls back both; an ambiguous network
  // handoff retains the consumed slot. There is intentionally no reset API.
  await tx.putState(budgetNamespace, key, Buffer.from([1, count + 1]));
  const ciphertext = await encrypt();
  if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2) throw new Error('Invalid isolated typing ciphertext');
  return ciphertext;
}

async function requireIsolatedTypingQualification(tx, scope, qualificationDigest) {
  if (!tx || typeof tx.getState !== 'function' || typeof qualificationDigest !== 'string' ||
      !hex.test(qualificationDigest)) throw new Error('Invalid isolated typing qualification');
  const key = scopeKey(scope);
  const confirmed = await tx.getState(qualificationNamespace, key);
  try {
    if (!Buffer.isBuffer(confirmed) || confirmed.length !== 32 ||
        confirmed.toString('hex') !== qualificationDigest) {
      throw new Error('Mutual typing session is not authenticated');
    }
  } finally { if (Buffer.isBuffer(confirmed)) confirmed.fill(0); }
}

module.exports = { reserveIsolatedTypingPulse, requireIsolatedTypingQualification, scopeKey };
