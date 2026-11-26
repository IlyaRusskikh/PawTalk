'use strict';

const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const friendship = import('../../../../shared/dm-friendship.mjs');

// Internal service boundary. Only the trusted transport or local signer may
// supply the authenticated actor, clock, pins and request admission. The store
// returns null only for a confirmed absent pair, and compares the exact read
// state atomically before writing. Storage errors propagate without an ACK.
// The caller must serialize pin and admission changes with this operation.
// Result statuses are private and may reveal state about the pair.
async function processPrivateFriendProof({
  store, localProfileId, peerProfileId, actorProfileId, actorRoot,
  nowMs, policy, maximumRequests, admission, authorizePending, type, proof,
}) {
  if (localProfileId === peerProfileId
    || (actorProfileId !== localProfileId && actorProfileId !== peerProfileId)) {
    return { status: 'identity-mismatch' };
  }

  if (actorRoot === null || actorRoot === undefined) return { status: 'unconfirmed-actor' };

  const previous = await store.readPair(localProfileId, peerProfileId);
  const { applyFriendshipEvent } = await friendship;
  let event;
  if (type === 'request') {
    if (!Number.isSafeInteger(admission?.expiresAtMs) || admission.expiresAtMs <= nowMs
      || !Number.isSafeInteger(admission.issuedNotBeforeMs) || admission.issuedNotBeforeMs <= 0
      || admission.issuedNotBeforeMs >= admission.expiresAtMs) return { status: 'admission-required' };

    const result = await verifyPrivateFriendRequest({
      proof, expectedSenderProfileId: actorProfileId,
      expectedRecipientProfileId: actorProfileId === localProfileId ? peerProfileId : localProfileId,
      pinnedSenderRoot: actorRoot, nowMs,
    });
    if (result.status !== 'verified') return { status: result.status };
    if (result.request.issuedAtMs < admission.issuedNotBeforeMs) return { status: 'admission-mismatch' };
    event = {
      kind: 'request', actorProfileId, proofKind: admission.proofKind,
      request: { ...result.request, expiresAtMs: Math.min(result.request.expiresAtMs, admission.expiresAtMs) },
    };
  } else if (type === 'resolution') {
    const request = Array.isArray(previous?.requests)
      ? previous.requests.find(row => row?.requestId === proof?.requestId) : undefined;
    if (!request) return { status: 'request-unavailable' };
    if (proof.actorProfileId !== actorProfileId) return { status: 'identity-mismatch' };
    const result = await verifyPrivateFriendResolution({ request, proof, pinnedActorRoot: actorRoot, nowMs });
    if (result.status !== 'verified') return { status: result.status };
    event = result.event;
  } else {
    return { status: 'invalid-event' };
  }

  const outcome = applyFriendshipEvent({
    localProfileId, peerProfileId, previous, event, nowMs, policy, maximumRequests,
  });
  // A previously admitted half can lose its authority before crossing or
  // explicit acceptance. The caller must revalidate it in the current scope.
  if (outcome.decision === 'friends') {
    const pending = previous.requests.find(row => row.status === 'pending');
    if (typeof authorizePending !== 'function' || await authorizePending(pending) !== true) {
      return { status: 'pending-admission-required' };
    }
  }
  if (outcome.nextState
    && !await store.compareAndSetPair(localProfileId, peerProfileId, previous, outcome.nextState)) {
    return { status: 'storage-conflict' };
  }
  return { status: outcome.decision };
}

module.exports = { processPrivateFriendProof };
