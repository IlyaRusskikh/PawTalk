'use strict';

const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-identity.cjs');
const friendship = import('../../../../shared/dm-friendship.mjs');

// Internal service boundary. Only the trusted transport or local signer may
// supply the authenticated actor, clock, scoped identity and request admission. The store
// returns null only for a confirmed absent pair, and compares the exact read
// state atomically before writing. Storage errors propagate without an ACK.
// The first observed peer root must come from the exact validated contact
// identity in scope. The caller serializes admission changes with this operation.
// Result statuses are private and may reveal state about the pair.
async function processPrivateFriendProof({
  store, localProfileId, localRoot, peerProfileId, observedPeerRoot, actorProfileId,
  nowMs, policy, maximumRequests, admission, authorizePending, type, proof,
}) {
  if (localProfileId === peerProfileId
    || (actorProfileId !== localProfileId && actorProfileId !== peerProfileId)) {
    return { status: 'identity-mismatch' };
  }

  const derivedLocalId = friendsProfileIdForRoot(localRoot);
  if (derivedLocalId === null || derivedLocalId !== localProfileId || typeof peerProfileId !== 'string'
    || peerProfileId.length !== 64 || /[^0-9a-f]/.test(peerProfileId)) return { status: 'identity-mismatch' };

  const snapshot = await store.readPair(localProfileId, peerProfileId);
  if (snapshot !== null && (friendsProfileIdForRoot(snapshot?.peerRoot) !== peerProfileId
    || snapshot.peerTrust !== 'tofu' || snapshot.pair?.localProfileId !== localProfileId
    || snapshot.pair.peerProfileId !== peerProfileId)) return { status: 'invalid-state' };

  if (snapshot !== null && observedPeerRoot !== undefined && observedPeerRoot !== snapshot.peerRoot) {
    return { status: 'pin-mismatch' };
  }
  const peerRoot = snapshot === null ? observedPeerRoot : snapshot.peerRoot;
  if (peerRoot === undefined || peerRoot === null) return { status: 'unconfirmed-actor' };
  if (friendsProfileIdForRoot(peerRoot) !== peerProfileId) return { status: 'identity-mismatch' };

  const actorRoot = actorProfileId === localProfileId ? localRoot : peerRoot;
  const previous = snapshot === null ? null : snapshot.pair;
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
    && !await store.compareAndSetPair(localProfileId, peerProfileId, snapshot, {
      peerRoot, peerTrust: 'tofu', pair: outcome.nextState,
    })) {
    return { status: 'storage-conflict' };
  }
  return { status: outcome.decision };
}

module.exports = { processPrivateFriendProof };
