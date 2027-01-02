'use strict';

const { createHash } = require('node:crypto');
const { canonicalMixedDecisionChain } = require('./friends-preaccept-decision-chain-v7.cjs');
const { verifyF7DecisionFrame } = require('./friends-preaccept-decision-frame-v7.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

// Portable proof check only. The caller must separately establish Host freshness,
// an independent checkpoint, current roster/grants and the complete audience.
// No production transport invokes this builder until the Server v7 parser lands.
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const deviceKeyMatches = (key, id) => {
  if (typeof key !== 'string' || !hex(id)) return false;
  const raw = Buffer.from(key, 'base64url');
  return raw.length === 32 && raw.toString('base64url') === key &&
    createHash('sha256').update(raw).digest('hex') === id;
};
const sameScope = (left, right) => left && right &&
  ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'].every(name =>
    left[name] === right[name]);

function inspectF7DecisionChainForRequest({ request, record }) {
  if (request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
      !hex(request.senderProfileId) || !hex(request.recipientProfileId) ||
      !hex(request.requestId) || !hex(request.requestDigest) ||
      friendsProfileIdForRoot(request.senderRoot) !== request.senderProfileId ||
      !tick(request.issuedAtMs) || !tick(request.expiresAtMs) ||
      request.expiresAtMs <= request.issuedAtMs ||
      !deviceKeyMatches(request.recipientDeviceKey, request.recipientDeviceId) ||
      canonicalMixedDecisionChain(record) === null ||
      record.genesis.originProtocol !== 7 || record.pending !== null ||
      record.closure !== null || record.transfers.some(edge => edge.originProtocol !== 7)) return null;
  const scope = { localProfileId: request.recipientProfileId,
    peerProfileId: request.senderProfileId, requestId: request.requestId,
    requestDigest: request.requestDigest };
  const genesis = record.genesis.proof;
  if (!sameScope(record.scope, scope) || !sameScope(genesis.scope, scope) ||
      genesis.holderDeviceId !== request.recipientDeviceId ||
      genesis.holderDeviceKey !== request.recipientDeviceKey ||
      !deviceKeyMatches(genesis.holderDeviceKey, genesis.holderDeviceId) ||
      !hex(genesis.rosterHead) || genesis.issuedAtMs < request.issuedAtMs ||
      genesis.expiresAtMs > request.expiresAtMs ||
      genesis.expiresAtMs <= genesis.issuedAtMs ||
      !verifyF7DecisionFrame('genesis', genesis, genesis.holderDeviceKey)) return null;
  let holderDeviceId = genesis.holderDeviceId;
  let holderDeviceKey = genesis.holderDeviceKey;
  let epoch = 1;
  let head = digest(genesis);
  let headAtMs = genesis.issuedAtMs;
  const historicalHolderDeviceIds = [holderDeviceId];
  for (const edge of record.transfers) {
    const { intent, requesterAck: ack, confirmation } = edge;
    if (!sameScope(intent.scope, scope) || !sameScope(confirmation.scope, scope) ||
        [intent, ack, confirmation].some(proof => proof.predecessorProtocol !== 7) ||
        intent.fromEpoch !== epoch || intent.toEpoch !== epoch + 1 ||
        intent.fromDeviceId !== holderDeviceId || intent.toDeviceId === holderDeviceId ||
        intent.predecessor !== head || !hex(intent.rosterHead) ||
        !deviceKeyMatches(intent.toDeviceKey, intent.toDeviceId) ||
        !tick(intent.issuedAtMs) || intent.issuedAtMs < headAtMs ||
        !tick(intent.expiresAtMs) || intent.expiresAtMs <= intent.issuedAtMs ||
        intent.expiresAtMs > genesis.expiresAtMs ||
        !verifyF7DecisionFrame('transfer', intent, holderDeviceKey) ||
        ack.requestId !== scope.requestId || ack.requestDigest !== scope.requestDigest ||
        ack.intentDigest !== digest(intent) || ack.fromEpoch !== intent.fromEpoch ||
        ack.toEpoch !== intent.toEpoch || ack.fromDeviceId !== intent.fromDeviceId ||
        ack.toDeviceId !== intent.toDeviceId || ack.predecessor !== intent.predecessor ||
        !tick(ack.issuedAtMs) || ack.issuedAtMs < intent.issuedAtMs ||
        ack.issuedAtMs >= intent.expiresAtMs ||
        !verifyF7DecisionFrame('ack', ack, request.senderRoot) ||
        confirmation.transferDigest !== digest(intent) ||
        confirmation.requesterAckDigest !== digest(ack) ||
        confirmation.deviceId !== intent.toDeviceId ||
        !tick(confirmation.issuedAtMs) ||
        confirmation.issuedAtMs < ack.issuedAtMs ||
        confirmation.issuedAtMs >= intent.expiresAtMs ||
        !verifyF7DecisionFrame('confirm', confirmation, intent.toDeviceKey)) return null;
    holderDeviceId = intent.toDeviceId;
    holderDeviceKey = intent.toDeviceKey;
    epoch++;
    head = digest(confirmation);
    headAtMs = confirmation.issuedAtMs;
    historicalHolderDeviceIds.push(holderDeviceId);
  }
  return Object.freeze({ phase: 'active', epoch, head, holderDeviceId,
    holderDeviceKey, historicalHolderDeviceIds: Object.freeze([...new Set(historicalHolderDeviceIds)].sort()),
    authoritative: false });
}

function prepareF7TransferSubmission({ request, record, decisionTransfer }) {
  const chain = inspectF7DecisionChainForRequest({ request, record });
  if (!chain || !decisionTransfer || !sameScope(decisionTransfer.scope, record.scope) ||
      decisionTransfer.predecessorProtocol !== 7 ||
      decisionTransfer.fromEpoch !== chain.epoch ||
      decisionTransfer.toEpoch !== chain.epoch + 1 ||
      decisionTransfer.fromDeviceId !== chain.holderDeviceId ||
      decisionTransfer.toDeviceId === chain.holderDeviceId ||
      decisionTransfer.predecessor !== chain.head || !hex(decisionTransfer.rosterHead) ||
      !deviceKeyMatches(decisionTransfer.toDeviceKey, decisionTransfer.toDeviceId) ||
      !tick(decisionTransfer.issuedAtMs) || decisionTransfer.issuedAtMs <
        (record.transfers.at(-1)?.confirmation.issuedAtMs ?? record.genesis.proof.issuedAtMs) ||
      !tick(decisionTransfer.expiresAtMs) ||
      decisionTransfer.expiresAtMs <= decisionTransfer.issuedAtMs ||
      decisionTransfer.expiresAtMs > record.genesis.proof.expiresAtMs ||
      !verifyF7DecisionFrame('transfer', decisionTransfer, chain.holderDeviceKey)) return null;
  return Object.freeze({ requesterId: request.senderProfileId, requestId: request.requestId,
    decisionGenesis: record.genesis.proof, decisionTransfer });
}

module.exports = { inspectF7DecisionChainForRequest, prepareF7TransferSubmission };
