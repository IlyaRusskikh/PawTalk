'use strict';

const { createHash } = require('node:crypto');
const { verifyFriendDecisionHostProof } = require('./friends-decision-host-proof.cjs');
const { inspectShadowDecisionChainForRequest } = require('./friends-preaccept-decision-authority-prototype.cjs');

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

// Reconcile three independently protected views: Host-signed v5 authority,
// original signed Client handoff chain, and the checkpoint outside SQLCipher.
// Audience closure and live roster/grant still require separate verification.
async function observeFriendDecisionHostChain({ artifact, request, record, checkpoint,
  pinnedPublicKey, expectedScope, expectedClientNonce, nowMs }) {
  try {
    if (typeof checkpoint?.observe !== 'function' ||
        !verifyFriendDecisionHostProof({ artifact, pinnedPublicKey, expectedScope,
          expectedRequesterId: request?.senderProfileId, expectedRequestId: request?.requestId,
          expectedRequestDigest: request?.requestDigest, expectedClientNonce, nowMs })) return null;
    const chain = inspectShadowDecisionChainForRequest({ request, record });
    const head = artifact.decision;
    if (!chain || head.recipientId !== request.recipientProfileId ||
        head.currentDeviceId !== chain.holderDeviceId || head.epoch !== chain.epoch ||
        head.headDigest !== chain.head || head.phase !== chain.phase.toUpperCase()) return null;
    const pending = record.pending?.intent ?? record.pending;
    if (head.pendingDigest !== (pending ? digest(pending) : '') ||
        head.ackDigest !== (record.pending?.requesterAck ? digest(record.pending.requesterAck) : '') ||
        (chain.phase === 'closed') !== (head.closedAtMs > 0)) return null;
    const observed = await checkpoint.observe({ request, record });
    if (observed?.decision !== 'observed' || observed.epoch !== chain.epoch ||
        observed.phase !== chain.phase || observed.head !== chain.head ||
        observed.authoritative !== false) return null;
    // Every confirmed transfer leaves a former holder that may still retain
    // a pending acceptance. A pending transfer has no confirmed successor yet.
    const historicalHolderDeviceIds = [...new Set([record.genesis.holderDeviceId,
      ...record.transfers.map(entry => entry.intent.toDeviceId)])].sort();
    if (historicalHolderDeviceIds.length !== chain.epoch ||
        !historicalHolderDeviceIds.includes(chain.holderDeviceId)) return null;
    return Object.freeze({ matched: true, epoch: chain.epoch, phase: chain.phase,
      holderDeviceId: chain.holderDeviceId, historicalHolderDeviceIds: Object.freeze(historicalHolderDeviceIds),
      head: chain.head, authoritative: false });
  } catch { return null; }
}

module.exports = { observeFriendDecisionHostChain };
