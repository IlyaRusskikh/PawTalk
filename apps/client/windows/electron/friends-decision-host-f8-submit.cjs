'use strict';

const { randomBytes } = require('node:crypto');
const { verifyFriendDecisionHostProof } = require('./friends-decision-host-proof.cjs');
const { inspectF7DecisionChainForRequest } = require('./friends-preaccept-transfer-submission-v7.cjs');

// Submit-only observation. This proves a current signed decision and a
// separate local checkpoint. It does not prove every issued holder marker.
async function observeF8SubmitBasis({ mailbox, request, record, pinnedPublicKey,
  expectedScope, expectedLineage, checkpoint, requireCurrent, now = Date.now }) {
  if (mailbox?.supportsDecisionV8SubmitObservation !== true ||
      typeof mailbox.observeFriendDecisionHostSubmitV8 !== 'function' ||
      typeof checkpoint?.observeF7 !== 'function' ||
      typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
  const chain = inspectF7DecisionChainForRequest({ request, record });
  if (!chain || chain.phase !== 'active') return null;
  const started = now();
  const clientNonce = randomBytes(32).toString('hex');
  let artifact;
  try {
    artifact = await mailbox.observeFriendDecisionHostSubmitV8({
      requesterId: request.senderProfileId, requestId: request.requestId,
      digest: request.requestDigest, clientNonce },
    { beforeSend: () => { if (requireCurrent() !== true) throw new Error('F8 route changed'); } });
    if (!verifyFriendDecisionHostProof({ artifact, pinnedPublicKey, expectedScope,
      expectedRequesterId: request.senderProfileId, expectedRequestId: request.requestId,
      expectedRequestDigest: request.requestDigest, expectedClientNonce: clientNonce,
      expectedSchema: 4, expectedLineage, nowMs: now() })) return null;
    const decision = artifact.decision;
    if (decision.recipientId !== request.recipientProfileId ||
        decision.currentDeviceId !== chain.holderDeviceId || decision.epoch !== chain.epoch ||
        decision.headDigest !== chain.head || decision.phase !== 'ACTIVE' ||
        decision.pendingDigest !== '' || decision.ackDigest !== '' ||
        decision.closedAtMs !== 0 ||
        artifact.head.revision < artifact.lineage.transitionHead.revision) return null;
    const pinned = await checkpoint.observeF7({ request, record });
    if (pinned?.decision !== 'observed' || pinned.epoch !== chain.epoch ||
        pinned.phase !== chain.phase || pinned.head !== chain.head ||
        pinned.authoritative !== false || requireCurrent() !== true ||
        now() - started >= 5000 || now() >= artifact.expiresAtMs) return null;
    return Object.freeze({ status: 'verified', scope: artifact.scope, head: artifact.head,
      lineage: artifact.lineage, decision: artifact.decision,
      expiresAtMs: artifact.expiresAtMs });
  } catch { return null; }
}

module.exports = { observeF8SubmitBasis };
