'use strict';

const { verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const { verifyPrivateFriendAcceptanceV2 } = require('./friends-request-decision-v2.cjs');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { verifyPrivateContactCard } = require('./friends-contact-card.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const friendship = import('../../../../shared/dm-friendship.mjs');

// Internal service boundary. Only the trusted transport or local signer may
// supply the authenticated actor, clock, scoped identity and request admission. The store
// returns null only for a confirmed absent pair, and compares the exact read
// state atomically before writing. Storage errors propagate without an ACK.
// The first peer root comes from a signed card for the exact scoped ID.
// The caller serializes live admission changes with this operation.
// Result statuses are private and may reveal state about the pair.
async function planPrivateFriendProof({
  store, localProfileId, localRoot, peerProfileId, peerCard, maxCardLifetimeMs, actorProfileId,
  nowMs, policy, maximumRequests, admission, authorizePending, type, proof, historicalIdentityCard = false,
  verifyRecipientDevice, verifySenderDevice,
  verifyDecisionAuthority, readVerifiedV2Request,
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

  let peerRoot = snapshot === null ? null : snapshot.peerRoot;
  if (peerCard !== undefined) {
    let cardTime = nowMs;
    if (historicalIdentityCard) {
      // An identity-only card proves the sender root at packet creation. It
      // conveys no route permission and cannot extend the signed request.
      cardTime = Math.max(peerCard?.issuedAtMs, proof?.issuedAtMs);
      if (type !== 'request' || actorProfileId !== peerProfileId || peerCard?.purpose !== 'identity-only' ||
          !Array.isArray(peerCard.routes) || peerCard.routes.length !== 0 ||
          !Number.isSafeInteger(cardTime) || cardTime > nowMs || cardTime >= proof?.expiresAtMs ||
          cardTime >= admission?.expiresAtMs) return { status: 'invalid-card-window' };
    }
    const result = verifyPrivateContactCard({
      card: peerCard, expectedProfileId: peerProfileId, pinnedRoot: peerRoot, nowMs: cardTime,
      maxLifetimeMs: maxCardLifetimeMs,
    });
    if (result.status !== 'verified-card') return { status: result.status };
    peerRoot = result.identity.profileRoot;
  }
  if (peerRoot === null) return { status: 'unconfirmed-actor' };

  const actorRoot = actorProfileId === localProfileId ? localRoot : peerRoot;
  const previous = snapshot === null ? null : snapshot.pair;
  const { applyFriendshipEvent } = await friendship;
  let event;
  if (type === 'request') {
    if (!Number.isSafeInteger(admission?.expiresAtMs) || admission.expiresAtMs <= nowMs
      || !Number.isSafeInteger(admission.issuedNotBeforeMs) || admission.issuedNotBeforeMs <= 0
      || admission.issuedNotBeforeMs >= admission.expiresAtMs
      || !['targeted-friend-code', 'visible-community-member'].includes(admission.proofKind)) return { status: 'admission-required' };

    const recipientProfileId = actorProfileId === localProfileId ? peerProfileId : localProfileId;
    if (admission.senderProfileId !== actorProfileId || admission.recipientProfileId !== recipientProfileId) {
      return { status: 'admission-mismatch' };
    }

    const result = await verifyVersionedRequest({
      proof, expectedSenderProfileId: actorProfileId,
      expectedRecipientProfileId: recipientProfileId,
      pinnedSenderRoot: actorRoot, nowMs, verifyRecipientDevice, verifySenderDevice,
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
    // The v2 floor can never fall back to a root-only v1 resolution. A caller
    // must supply a trusted, current decision-epoch verifier; without it the
    // pending request remains unresolved. Renderer and Relay data are not
    // eligible authority providers.
    if (request.decisionFloor === 'decision-epoch-v2' &&
        (proof.kind !== 'accept' || typeof verifyDecisionAuthority !== 'function' ||
          typeof readVerifiedV2Request !== 'function')) {
      return { status: 'decision-authority-unverified' };
    }
    const qualified = request.decisionFloor === 'decision-epoch-v2'
      ? await readVerifiedV2Request({ row: request, nowMs }) : null;
    const fullRequest = qualified?.authoritative === true && qualified?.bound === true &&
      qualified.request?.version === 2 && qualified.request?.decisionFloor === 'decision-epoch-v2' &&
      qualified.request.senderRoot === (request.senderProfileId === localProfileId ? localRoot : peerRoot) &&
      ['requestId', 'requestDigest', 'senderProfileId', 'recipientProfileId', 'issuedAtMs',
        'recipientDeviceId', 'senderDeviceId', 'senderRosterHead'].every(
        field => qualified.request[field] === request[field]) &&
      qualified.request.expiresAtMs >= request.expiresAtMs && nowMs < request.expiresAtMs
      ? qualified.request : null;
    if (request.decisionFloor === 'decision-epoch-v2' && !fullRequest) {
      return { status: 'decision-authority-unverified' };
    }
    const result = fullRequest
      ? await verifyPrivateFriendAcceptanceV2({ request: fullRequest, proof, pinnedActorRoot: actorRoot,
        nowMs, verifyDecisionAuthority })
      : await verifyPrivateFriendResolution({ request, proof, pinnedActorRoot: actorRoot, nowMs });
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
  const transition = outcome.nextState
    ? { previous: snapshot, next: { peerRoot, peerTrust: 'tofu', pair: outcome.nextState } }
    : null;
  return { status: outcome.decision, transition };
}

async function processPrivateFriendProof(input) {
  const { status, transition } = await planPrivateFriendProof(input);
  if (transition && !await input.store.compareAndSetPair(input.localProfileId, input.peerProfileId,
    transition.previous, transition.next)) return { status: 'storage-conflict' };
  return { status };
}

module.exports = { planPrivateFriendProof, processPrivateFriendProof };
