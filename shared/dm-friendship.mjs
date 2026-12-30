import { permitsFriendRequest } from './friend-request-policy.mjs';

export const friendRequestMaxAgeMs = 30 * 24 * 60 * 60 * 1000;

const identifier = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;
const requestStates = new Set(['pending', 'accepted', 'declined', 'withdrawn', 'closed']);

function withinPair(local, peer, sender, recipient) {
  return (sender === local && recipient === peer) || (sender === peer && recipient === local);
}

function validRequest(request, local, peer) {
  return request != null && identifier(request.requestId) && identifier(request.requestDigest)
    && withinPair(local, peer, request.senderProfileId, request.recipientProfileId)
    && timestamp(request.issuedAtMs) && timestamp(request.expiresAtMs)
    && request.expiresAtMs > request.issuedAtMs
    && request.expiresAtMs - request.issuedAtMs <= friendRequestMaxAgeMs
    && (request.decisionFloor === undefined
      ? request.version === undefined && request.recipientDeviceId === undefined &&
        request.senderDeviceId === undefined && request.senderRosterHead === undefined
      : request.decisionFloor === 'decision-epoch-v2' && request.version === 2 &&
        identifier(request.recipientDeviceId) && identifier(request.senderDeviceId) &&
        identifier(request.senderRosterHead));
}

function sameRequest(left, right) {
  // The signed digest commits to the send window. A route may only cap the
  // local expiry on first admission. A replay never replaces that deadline.
  return left.decisionFloor === right.decisionFloor && left.version === right.version &&
    left.recipientDeviceId === right.recipientDeviceId &&
    left.senderDeviceId === right.senderDeviceId &&
    left.senderRosterHead === right.senderRosterHead &&
    left.requestDigest === right.requestDigest && left.senderProfileId === right.senderProfileId
    && left.recipientProfileId === right.recipientProfileId && left.issuedAtMs === right.issuedAtMs;
}

function openState(previous, local, peer) {
  if (previous === null) {
    return { localProfileId: local, peerProfileId: peer, blocked: false, closedThroughMs: 0,
      revision: 0, changedAtMs: 0, friendSinceMs: null, requests: [] };
  }
  if (previous?.localProfileId !== local || previous.peerProfileId !== peer
    || typeof previous.blocked !== 'boolean' || !timestamp(previous.changedAtMs)
    || !Number.isSafeInteger(previous.revision) || previous.revision < 1
    || !Number.isSafeInteger(previous.closedThroughMs) || previous.closedThroughMs < 0
    || previous.closedThroughMs > previous.changedAtMs
    || (previous.friendSinceMs !== null && (!timestamp(previous.friendSinceMs)
      || previous.friendSinceMs > previous.changedAtMs || previous.friendSinceMs <= previous.closedThroughMs))
    || (previous.blocked && previous.friendSinceMs !== null)
    || !Array.isArray(previous.requests)) return null;
  const seen = new Set();
  const acceptedFrom = new Set();
  let pending = false;
  for (const row of previous.requests) {
    if (!validRequest(row, local, peer) || !requestStates.has(row.status) || seen.has(row.requestId)
      || row.issuedAtMs > previous.changedAtMs) return null;
    seen.add(row.requestId);
    if (row.status === 'accepted') {
      if (previous.friendSinceMs === null || row.issuedAtMs > previous.friendSinceMs
        || row.expiresAtMs <= previous.friendSinceMs || acceptedFrom.has(row.senderProfileId)) return null;
      acceptedFrom.add(row.senderProfileId);
    }
    if (row.status === 'accepted' || row.status === 'pending') {
      if (row.issuedAtMs <= previous.closedThroughMs) return null;
    }
    if (row.status === 'pending') {
      if (previous.blocked || previous.friendSinceMs !== null || pending) return null;
      pending = true;
    }
  }
  if (previous.friendSinceMs !== null && acceptedFrom.size === 0) return null;
  return previous;
}

export function isValidDMFriendshipState(previous, localProfileId, peerProfileId) {
  return identifier(localProfileId) && identifier(peerProfileId) && localProfileId !== peerProfileId &&
    previous !== null && openState(previous, localProfileId, peerProfileId) !== null;
}

function update(state, now, decision, change) {
  if (state.revision === Number.MAX_SAFE_INTEGER) return { decision: 'history-limit' };
  return { decision, nextState: { ...state, ...change, revision: state.revision + 1, changedAtMs: now } };
}

function closePair(state, now, blocked, decision) {
  return update(state, now, decision, {
    blocked, closedThroughMs: now, friendSinceMs: null,
    requests: state.requests.map(row => row.status === 'pending' || row.status === 'accepted'
      ? { ...row, status: 'closed' } : row),
  });
}

function settleRequest(state, row, status) {
  return state.requests.map(existing => existing.requestId === row.requestId ? { ...existing, status } : existing);
}

function receiveRequest(state, event, now, policy, maximumRequests) {
  const { request, proofKind } = event;
  if (!validRequest(request, state.localProfileId, state.peerProfileId)
    || request.senderProfileId !== event.actorProfileId || request.issuedAtMs > now) return { decision: 'invalid-request' };
  const recorded = state.requests.find(row => row.requestId === request.requestId);
  if (recorded) return { decision: sameRequest(recorded, request) ? 'duplicate' : 'conflicting-request' };
  if (state.blocked) return { decision: 'blocked' };
  if (request.expiresAtMs <= now) return { decision: 'expired' };
  if (request.issuedAtMs <= state.closedThroughMs) return { decision: 'stale-request' };
  if (state.friendSinceMs !== null) return { decision: 'already-friends' };
  if (request.senderProfileId === state.peerProfileId && !permitsFriendRequest({ policy, blocked: state.blocked, proofKind })) {
    return { decision: 'policy-denied' };
  }

  const active = state.requests.find(row => row.status === 'pending' && row.expiresAtMs > now);
  if (active && (active.decisionFloor === 'decision-epoch-v2' ||
      request.decisionFloor === 'decision-epoch-v2')) return { decision: 'decision-authority-unverified' };
  if (active?.senderProfileId === request.senderProfileId) return { decision: 'already-pending' };
  if (state.requests.length >= maximumRequests) return { decision: 'history-limit' };

  // Expired rows retain their IDs for replay checks but stop occupying pending slots.
  const settled = state.requests.map(row => {
    if (row.status !== 'pending') return row;
    if (row.requestId === active?.requestId) return { ...row, status: 'accepted' };
    return { ...row, status: 'closed' };
  });
  const row = {
    requestId: request.requestId, requestDigest: request.requestDigest, senderProfileId: request.senderProfileId,
    recipientProfileId: request.recipientProfileId, issuedAtMs: request.issuedAtMs,
    expiresAtMs: request.expiresAtMs, status: active ? 'accepted' : 'pending',
    ...(request.decisionFloor === 'decision-epoch-v2' && { version: 2,
      decisionFloor: request.decisionFloor, recipientDeviceId: request.recipientDeviceId,
      senderDeviceId: request.senderDeviceId, senderRosterHead: request.senderRosterHead }),
  };
  return update(state, now, active ? 'friends' : 'pending', {
    friendSinceMs: active ? now : null,
    requests: [...settled, row].sort((left, right) => left.requestId < right.requestId ? -1 : 1),
  });
}

// Only the trusted v2 cryptographic verifier may seal an in-process decision.
// JSON from Relay or renderer cannot carry this WeakSet membership across the
// transport boundary. The verifier still needs independent current authority.
const verifiedV2Acceptances = new WeakSet();
export function sealVerifiedV2FriendAcceptance(event) {
  if (event?.kind !== 'accept' || !identifier(event.requestId) ||
      !identifier(event.requestDigest) || !identifier(event.actorProfileId) ||
      !Number.isSafeInteger(event.decisionEpoch) || event.decisionEpoch < 1 ||
      !identifier(event.decisionDeviceId) || !identifier(event.decisionHead)) {
    throw new TypeError('Invalid verified v2 acceptance');
  }
  const sealed = Object.freeze({ kind: 'accept', requestId: event.requestId,
    requestDigest: event.requestDigest, actorProfileId: event.actorProfileId,
    decisionEpoch: event.decisionEpoch, decisionDeviceId: event.decisionDeviceId,
    decisionHead: event.decisionHead });
  verifiedV2Acceptances.add(sealed);
  return sealed;
}

function resolveRequest(state, event, now) {
  if (!identifier(event.requestId) || !identifier(event.requestDigest)) return { decision: 'invalid-request' };
  const row = state.requests.find(request => request.requestId === event.requestId);
  if (row?.decisionFloor === 'decision-epoch-v2' &&
      (event.kind !== 'accept' || !verifiedV2Acceptances.has(event))) {
    return { decision: 'decision-authority-unverified' };
  }
  if (row?.requestDigest !== event.requestDigest) return { decision: 'request-unavailable' };
  const actor = event.kind === 'withdraw' ? row.senderProfileId : row.recipientProfileId;
  if (event.actorProfileId !== actor) return { decision: 'wrong-actor' };
  const status = { accept: 'accepted', decline: 'declined', withdraw: 'withdrawn' }[event.kind];
  if (row.status === status) return { decision: 'duplicate' };
  if (state.blocked || row.status !== 'pending') return { decision: 'request-unavailable' };
  if (row.expiresAtMs <= now) return { decision: 'expired' };
  return update(state, now, event.kind === 'accept' ? 'friends' : status, {
    friendSinceMs: event.kind === 'accept' ? now : null,
    requests: settleRequest(state, row, status),
  });
}

// Input is private, authenticated and normalized by the caller. In particular,
// issue/expiry must be checked against current admission and queue authority.
// Pass null only for a confirmed new pair. Commit nextState under an exact
// previous-state comparison before acknowledging any transition. A friendship
// here grants no route or delivery authority. Retained IDs require a separate
// safe cleanup and anti-rollback policy.
export function applyFriendshipEvent({
  localProfileId, peerProfileId, previous, event, nowMs, policy, maximumRequests,
}) {
  if (!identifier(localProfileId) || !identifier(peerProfileId) || localProfileId === peerProfileId
    || !timestamp(nowMs) || !Number.isSafeInteger(maximumRequests) || maximumRequests <= 0) {
    return { decision: 'invalid-context' };
  }
  const state = openState(previous, localProfileId, peerProfileId);
  if (!state) return { decision: 'invalid-state' };
  if (nowMs < state.changedAtMs) return { decision: 'stale-clock' };
  if (event?.actorProfileId !== localProfileId && event?.actorProfileId !== peerProfileId) return { decision: 'wrong-actor' };

  switch (event.kind) {
    case 'request':
      return receiveRequest(state, event, nowMs, policy, maximumRequests);
    case 'accept':
    case 'decline':
    case 'withdraw':
      return resolveRequest(state, event, nowMs);
    case 'remove':
    case 'block':
    case 'unblock':
      // Preferences are local. Applying remote removals requires a current
      // friendship incarnation and a separately verified revocation path.
      if (event.actorProfileId !== localProfileId) return { decision: 'wrong-actor' };
      if (event.expectedRevision !== state.revision) return { decision: 'stale-intent' };
      if (event.kind === 'remove') {
        if (state.friendSinceMs === null) return { decision: 'unchanged' };
        return closePair(state, nowMs, false, 'removed');
      }
      if (state.blocked === (event.kind === 'block')) return { decision: 'unchanged' };
      return closePair(state, nowMs, event.kind === 'block', event.kind === 'block' ? 'blocked' : 'unblocked');
    default:
      return { decision: 'invalid-event' };
  }
}
