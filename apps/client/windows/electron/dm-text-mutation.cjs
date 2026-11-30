'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');

const kind = 'friends-text-mutation';
const version = 1;
const maxRevision = 64;
const maxEditBytes = 4096;
const maxEnvelopeBytes = maxEditBytes * 6 + 1400;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid authenticated Friends text change'), { code: 'DM_TEXT_MUTATION_INVALID' });

function readTextChange(value) {
  const { action, revision, text } = value ?? {};
  if (!Number.isSafeInteger(revision) || revision < 1 || revision > maxRevision ||
      !['edit', 'delete'].includes(action) || (action === 'delete' ? text !== undefined :
        typeof text !== 'string' || !text.trim() || Buffer.byteLength(text) > maxEditBytes)) throw invalid();
  return { action, revision, ...(action === 'edit' && { text }) };
}

function readTextMutation(input) {
  const { messageId, originalEnvelopeId, originalCiphertextDigest, expiresAtMs } = input ?? {};
  if (![messageId, originalEnvelopeId, originalCiphertextDigest].every(isId) || !isTime(expiresAtMs)) throw invalid();
  return { messageId, originalEnvelopeId, originalCiphertextDigest, expiresAtMs, ...readTextChange(input) };
}

function encodeDMTextMutation(address, input, binding) {
  const target = copyDMAddress(address);
  const mutation = readTextMutation(input);
  const { originAuthorization, recipientAuthorization } = binding ?? {};
  if (!Object.values(target).every(isId) || target.senderProfileId === target.recipientProfileId ||
      target.envelopeId === mutation.originalEnvelopeId || ![originAuthorization, recipientAuthorization].every(isId)) throw invalid();
  const bytes = Buffer.from(JSON.stringify({ kind, version, ...target, originAuthorization, recipientAuthorization, ...mutation }));
  if (bytes.length > maxEnvelopeBytes) throw invalid();
  return bytes;
}

function decodeDMTextMutation(address, bytes, binding) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > maxEnvelopeBytes) throw invalid();
  let input;
  try { input = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const canonical = encodeDMTextMutation(address, input, binding);
  try {
    if (!canonical.equals(bytes)) throw invalid();
    return readTextMutation(input);
  } finally { canonical.fill(0); }
}

function applyTextChange(previous, next) {
  if (!previous) return next;
  if (previous.revision === next.revision) {
    if (previous.action !== next.action || previous.text !== next.text) throw invalid();
    return previous;
  }
  if (previous.action === 'delete') return previous;
  return next.action === 'delete' || next.revision > previous.revision ? next : previous;
}

module.exports = { encodeDMTextMutation, decodeDMTextMutation, readTextMutation, readTextChange, applyTextChange,
  textMutationKind: kind, maxTextMutationRevision: maxRevision, maxTextMutationBytes: maxEnvelopeBytes };
