'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const domain = 'pawtalk-friend-decision-holder-lease-v1';
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const scopeFields = ['project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'];
const headFields = ['revision', 'operation', 'digest'];
const lineageFields = ['predecessorHead', 'transitionHead', 'approvalDigest'];
const decisionFields = ['requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
  'currentDeviceId', 'epoch', 'headDigest', 'phase', 'pendingDigest', 'ackDigest', 'closedAtMs'];
const holderFields = ['deviceId', 'deviceKey', 'rosterHead', 'signalPublicKey', 'grantCommitment'];
const budgetFields = ['audienceCount', 'maxCapabilitiesPerRequest', 'maxEventsPerCapability',
  'maxEnvelopeBytes', 'maxReservedBytes', 'maxCapabilityLifetimeMs'];
const leaseFields = ['schema', 'scope', 'head', 'lineage', 'decision', 'holder', 'budget',
  'capabilityDigest', 'clientNonce', 'issuedAtMs', 'expiresAtMs', 'issuerKeyId', 'signature'];
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const hex = (value, size = 64) => typeof value === 'string' &&
  value.length === size && !/[^0-9a-f]/.test(value);
const integer = value => Number.isSafeInteger(value) && value > 0;
const same = (left, right, fields) => fields.every(field => left?.[field] === right?.[field]);
const head = value => exact(value, headFields) && integer(value.revision) &&
  hex(value.operation) && hex(value.digest);
const scope = value => exact(value, scopeFields) && /^pawtalk-[0-9a-f]{12}$/.test(value.project) &&
  hex(value.serverId, 32) && ['cutoverDigest', 'relayId', 'generationId'].every(key => hex(value[key]));
const base64 = (value, length) => typeof value === 'string' &&
  Buffer.from(value, 'base64url').length === length &&
  Buffer.from(value, 'base64url').toString('base64url') === value;

// Transport responses are never authority. This verifier requires a separately
// pinned Host key and the caller's current head, decision, holder and bearer.
// Complete historical audience and live grant/roster remain separate gates.
function verifyF7HolderLease({ lease, pinnedPublicKey, expectedScope, expectedHead,
  expectedLineage, expectedDecision, expectedHolder, opaqueBearer, clientNonce, nowMs }) {
  try {
    if (!exact(lease, leaseFields) || lease.schema !== 1 || !scope(lease.scope) ||
        !scope(expectedScope) || !same(lease.scope, expectedScope, scopeFields) ||
        !head(lease.head) || !head(expectedHead) || !same(lease.head, expectedHead, headFields) ||
        !exact(lease.lineage, lineageFields) || !exact(expectedLineage, lineageFields) ||
        !head(lease.lineage.predecessorHead) || !head(lease.lineage.transitionHead) ||
        !same(lease.lineage, expectedLineage, lineageFields.filter(field => field === 'approvalDigest')) ||
        !same(lease.lineage.predecessorHead, expectedLineage.predecessorHead, headFields) ||
        !same(lease.lineage.transitionHead, expectedLineage.transitionHead, headFields) ||
        lease.lineage.transitionHead.revision !== lease.lineage.predecessorHead.revision + 1 ||
        lease.head.revision < lease.lineage.transitionHead.revision ||
        !hex(lease.lineage.approvalDigest) ||
        !exact(lease.decision, decisionFields) || !exact(expectedDecision, decisionFields) ||
        !same(lease.decision, expectedDecision, decisionFields) ||
        lease.decision.phase !== 'ACTIVE' || !integer(lease.decision.epoch) ||
        lease.decision.epoch > 17 || lease.decision.pendingDigest !== '' ||
        lease.decision.ackDigest !== '' || lease.decision.closedAtMs !== 0 ||
        !['requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
          'currentDeviceId', 'headDigest'].every(field => hex(lease.decision[field])) ||
        lease.decision.requesterId === lease.decision.recipientId ||
        !exact(lease.holder, holderFields) || !exact(expectedHolder, holderFields) ||
        !same(lease.holder, expectedHolder, holderFields) ||
        !['deviceId', 'rosterHead', 'grantCommitment'].every(field => hex(lease.holder[field])) ||
        !base64(lease.holder.deviceKey, 32) ||
        createHash('sha256').update(Buffer.from(lease.holder.deviceKey, 'base64url')).digest('hex') !== lease.holder.deviceId ||
        !base64(lease.holder.signalPublicKey, 33) ||
        Buffer.from(lease.holder.signalPublicKey, 'base64url')[0] !== 5 ||
        !exact(lease.budget, budgetFields) || !integer(lease.budget.audienceCount) ||
        lease.budget.audienceCount > 17 ||
        lease.budget.maxCapabilitiesPerRequest !== 3 + 2 * lease.budget.audienceCount ||
        !integer(lease.budget.maxEventsPerCapability) || lease.budget.maxEventsPerCapability < 16 ||
        lease.budget.maxEventsPerCapability > 64 ||
        !integer(lease.budget.maxEnvelopeBytes) || lease.budget.maxEnvelopeBytes < 3072 ||
        lease.budget.maxEnvelopeBytes > 65536 ||
        !integer(lease.budget.maxReservedBytes) || lease.budget.maxReservedBytes > 1 << 30 ||
        lease.budget.maxReservedBytes < lease.budget.maxCapabilitiesPerRequest *
          lease.budget.maxEnvelopeBytes * lease.budget.maxEventsPerCapability ||
        !integer(lease.budget.maxCapabilityLifetimeMs) || lease.budget.maxCapabilityLifetimeMs > 900000 ||
        !base64(opaqueBearer, 32) || !hex(lease.capabilityDigest) ||
        createHash('sha256').update(Buffer.from(opaqueBearer, 'base64url')).digest('hex') !== lease.capabilityDigest ||
        !hex(clientNonce) || lease.clientNonce !== clientNonce || !integer(nowMs) ||
        !integer(lease.issuedAtMs) || !integer(lease.expiresAtMs) ||
        nowMs < lease.issuedAtMs || nowMs >= lease.expiresAtMs ||
        lease.expiresAtMs - lease.issuedAtMs > 30000 ||
        !Buffer.isBuffer(pinnedPublicKey) || pinnedPublicKey.length !== 32 ||
        lease.issuerKeyId !== createHash('sha256').update(pinnedPublicKey).digest('hex') ||
        !base64(lease.signature, 64)) return false;
    const fields = [domain, ...scopeFields.map(key => lease.scope[key]),
      ...headFields.map(key => String(lease.head[key])),
      ...[lease.lineage.predecessorHead, lease.lineage.transitionHead]
        .flatMap(value => headFields.map(key => String(value[key]))), lease.lineage.approvalDigest,
      ...decisionFields.map(key => String(lease.decision[key])),
      ...holderFields.map(key => lease.holder[key]),
      ...budgetFields.map(key => String(lease.budget[key])), lease.capabilityDigest,
      lease.clientNonce, String(lease.issuedAtMs), String(lease.expiresAtMs), lease.issuerKeyId];
    const key = createPublicKey({ key: Buffer.concat([spkiPrefix, pinnedPublicKey]), format: 'der', type: 'spki' });
    return verify(null, signatureFrame(...fields), key, Buffer.from(lease.signature, 'base64url'));
  } catch { return false; }
}

// Host computes audienceCount from every verified historical holder. The
// caller supplies the signed decision and monotone Host head; local history
// alone cannot establish completeness. Every holder must have a distinct,
// current Host lease from the same head and decision snapshot.
function verifyF7HolderAudience({ entries, expectedDeviceIds, pinnedPublicKey,
  expectedScope, expectedHead, expectedLineage, expectedDecision, nowMs }) {
  if (!Array.isArray(entries) || !Array.isArray(expectedDeviceIds) ||
      entries.length < 1 || entries.length > 17 || entries.length !== expectedDeviceIds.length ||
      expectedDeviceIds.some((id, index) => !hex(id) ||
        (index > 0 && id <= expectedDeviceIds[index - 1]))) return null;
  let expiresAtMs = Number.MAX_SAFE_INTEGER;
  const nonces = new Set();
  const bearers = new Set();
  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index];
    if (!entry || entry.lease?.holder?.deviceId !== expectedDeviceIds[index] ||
        entry.lease.budget?.audienceCount !== entries.length ||
        nonces.has(entry.clientNonce) || bearers.has(entry.opaqueBearer) ||
        !verifyF7HolderLease({ ...entry, pinnedPublicKey, expectedScope,
          expectedHead, expectedLineage, expectedDecision, nowMs })) return null;
    nonces.add(entry.clientNonce);
    bearers.add(entry.opaqueBearer);
    expiresAtMs = Math.min(expiresAtMs, entry.lease.expiresAtMs);
  }
  return Object.freeze({ status: 'verified', epoch: expectedDecision.epoch,
    head: expectedDecision.headDigest,
    historicalHolderDeviceIds: Object.freeze([...expectedDeviceIds]), expiresAtMs });
}

module.exports = { verifyF7HolderLease, verifyF7HolderAudience };
