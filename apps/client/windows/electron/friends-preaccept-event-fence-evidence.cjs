'use strict';

// F7 qualification codec. This module does not authorize a Relay route.
const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');
const { opaqueAudienceDigest, opaqueFenceScopeDigest, verifyOpaqueFenceReceipt,
  verifyOpaqueFenceHistoricalClosedReceipt } =
  require('./friends-preaccept-event-fence.cjs');

const commitmentDomain = 'pawtalk-friends-preaccept-event-fence-requester-v1';
const partialDomain = 'pawtalk-friends-preaccept-event-fence-partial-receipts-v1\0';
const fields = ['version', 'scopeDigest', 'eventDigest', 'audienceDigest', 'decisionHeadDigest',
  'requesterDeviceId', 'issuedAtMs', 'expiresAtMs'];
const receiptFields = ['version', 'scopeDigest', 'recipientDeviceId', 'eventId', 'receiptId',
  'issuedAtMs', 'expiresAtMs', 'signature'];
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const keyId = key => {
  if (typeof key !== 'string') return null;
  const raw = Buffer.from(key, 'base64url');
  return raw.length === 32 && raw.toString('base64url') === key ?
    createHash('sha256').update(raw).digest('hex') : null;
};

function prepareRequesterCommitment(value) {
  if (!exact(value, fields) || value.version !== 1 ||
      [value.scopeDigest, value.eventDigest, value.audienceDigest,
        value.decisionHeadDigest, value.requesterDeviceId].some(item => !hex(item)) ||
      !tick(value.issuedAtMs) || !tick(value.expiresAtMs) ||
      value.issuedAtMs >= value.expiresAtMs) return null;
  const frame = signatureFrame(commitmentDomain, ...fields.map(field => String(value[field])));
  return { proof: Object.freeze({ ...value }), frame };
}

function verifyRequesterCommitmentSignature(commitment, scope, trustedRequesterKey,
  nowMs, historicalClosed) {
  if (!exact(commitment, [...fields, 'signature']) || !tick(nowMs) ||
      keyId(trustedRequesterKey) !== commitment.requesterDeviceId ||
      commitment.scopeDigest !== opaqueFenceScopeDigest(scope) ||
      commitment.eventDigest !== scope.eventDigest ||
      commitment.audienceDigest !== scope.audienceDigest ||
      commitment.decisionHeadDigest !== scope.decisionHeadDigest ||
      commitment.requesterDeviceId !== scope.requesterDeviceId ||
      commitment.issuedAtMs > nowMs ||
      (!historicalClosed && nowMs >= commitment.expiresAtMs)) return false;
  const prepared = prepareRequesterCommitment(Object.fromEntries(fields.map(field =>
    [field, commitment[field]])));
  const signature = typeof commitment.signature === 'string' ?
    Buffer.from(commitment.signature, 'base64url') : null;
  return Boolean(prepared && signature?.length === 64 &&
    signature.toString('base64url') === commitment.signature &&
    verifyFriendsRootSignature(trustedRequesterKey, prepared.frame, signature));
}


function verifyRequesterCommitment(commitment, scope, trustedRequesterKey, nowMs) {
  return verifyRequesterCommitmentSignature(commitment, scope, trustedRequesterKey, nowMs, false);
}

function inspectOpaqueFenceEvidence(raw, { scope, trustedRequesterKey, verifyDecisionChain,
  verifyHistoricalAudience,
  phase, nowMs }) {
  if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 32768 ||
      !['PENDING', 'COMPLETE', 'CLOSED'].includes(phase) ||
      typeof verifyDecisionChain !== 'function' ||
      typeof verifyHistoricalAudience !== 'function') return null;
  let evidence;
  try { evidence = JSON.parse(raw.toString('utf8')); } catch { return null; }
  if (!exact(evidence, ['version', 'requesterCommitment', 'decisionChain', 'holders']) ||
      evidence.version !== 1 || !Array.isArray(evidence.holders) ||
      evidence.holders.length < 1 || evidence.holders.length > 17 ||
      !verifyRequesterCommitmentSignature(evidence.requesterCommitment, scope,
        trustedRequesterKey, nowMs, phase === 'CLOSED')) return null;
  const ordered = { version: 1,
    requesterCommitment: Object.fromEntries([...fields, 'signature'].map(field =>
      [field, evidence.requesterCommitment[field]])),
    decisionChain: evidence.decisionChain,
    holders: evidence.holders.map(holder => ({ deviceId: holder?.deviceId,
      deviceKey: holder?.deviceKey,
      receipt: holder?.receipt === null ? null :
        Object.fromEntries(receiptFields.map(field => [field, holder?.receipt?.[field]])) })) };
  if (!raw.equals(Buffer.from(JSON.stringify(ordered)))) return null;
  const ids = evidence.holders.map(holder => holder?.deviceId);
  if (ids.some(id => !hex(id)) || ids.some((id, index) => index && id <= ids[index - 1]) ||
      opaqueAudienceDigest(ids) !== scope.audienceDigest ||
      !verifyDecisionChain(evidence.decisionChain, scope) ||
      !verifyHistoricalAudience(evidence.holders.map(({ deviceId, deviceKey }) =>
        ({ deviceId, deviceKey })), scope)) return null;
  const receipts = [];
  const eventIds = new Set();
  const receiptIds = new Set();
  for (const holder of evidence.holders) {
    if (!exact(holder, ['deviceId', 'deviceKey', 'receipt']) ||
        keyId(holder.deviceKey) !== holder.deviceId) return null;
    if (holder.receipt === null) continue;
    if (eventIds.has(holder.receipt.eventId) || receiptIds.has(holder.receipt.receiptId) ||
        holder.receipt.issuedAtMs < evidence.requesterCommitment.issuedAtMs ||
        holder.receipt.expiresAtMs > evidence.requesterCommitment.expiresAtMs) return null;
    const verifyReceipt = phase === 'CLOSED' ?
      verifyOpaqueFenceHistoricalClosedReceipt : verifyOpaqueFenceReceipt;
    if (!verifyReceipt({ receipt: holder.receipt,
      scopeDigest: evidence.requesterCommitment.scopeDigest,
      recipientDeviceId: holder.deviceId, deviceKey: holder.deviceKey,
      eventId: holder.receipt.eventId, receiptId: holder.receipt.receiptId, nowMs })) return null;
    eventIds.add(holder.receipt.eventId);
    receiptIds.add(holder.receipt.receiptId);
    receipts.push(holder.receipt);
  }
  if (phase === 'COMPLETE' && receipts.length !== ids.length) return null;
  // CLOSED is a Host tombstone, not proof that incomplete delivery completed.
  const receiptsRoot = createHash('sha256').update(partialDomain)
    .update(JSON.stringify(receipts)).digest('hex');
  return { evidence, receiptsRoot, receiptCount: receipts.length,
    complete: receipts.length === ids.length, mayAdmitReceipt: phase === 'PENDING' };
}

// The Host must still perform its own protected CAS. This local check prevents
// a closed tombstone from being interpreted as a fresh pending event.
function opaqueFenceTransitionAllowed(prior, next) {
  if (!prior || !next ||
      !['PENDING', 'COMPLETE', 'CLOSED'].includes(prior.phase) ||
      !['PENDING', 'COMPLETE', 'CLOSED'].includes(next.phase) ||
      !hex(prior.receiptsRoot) || !hex(next.receiptsRoot) ||
      !hex(prior.evidenceDigest) || !hex(next.evidenceDigest)) return false;
  if (prior.phase === 'CLOSED') return next.phase === 'CLOSED' &&
    prior.receiptsRoot === next.receiptsRoot &&
    prior.evidenceDigest === next.evidenceDigest;
  if (prior.phase === 'COMPLETE' && next.phase === 'PENDING') return false;
  return true;
}

module.exports = { prepareRequesterCommitment, verifyRequesterCommitment,
  inspectOpaqueFenceEvidence, opaqueFenceTransitionAllowed, commitmentDomain, partialDomain };
