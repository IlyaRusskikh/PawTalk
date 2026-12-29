'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');

// The caller has verified both v2 signatures and the current exact sender
// roster under the same pinned receive lease. This writer never accepts a
// root-only v1 resolution for a v2 pair.
async function applyVerifiedPreacceptWithdrawalV2FromTransaction(tx, { storage, scope,
  request, verified, nowMs }) {
  if (verified?.status !== 'verified' || verified.event?.kind !== 'withdraw-v2' ||
      request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
      verified.event.requestId !== request.requestId ||
      verified.event.requestDigest !== request.requestDigest ||
      verified.event.actorProfileId !== scope?.peerProfileId ||
      request.recipientProfileId !== scope?.localProfileId ||
      request.senderProfileId !== scope?.peerProfileId) return { status: 'invalid' };
  const pairs = new FriendsPairStore({ storage, localProfileId: scope.localProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
  const row = snapshot?.pair.requests.find(entry => entry.requestId === request.requestId &&
    entry.requestDigest === request.requestDigest && entry.status === 'pending');
  if (!snapshot || snapshot.pair.blocked || !row || snapshot.pair.friendSinceMs !== null ||
      row.decisionFloor !== 'decision-epoch-v2' ||
      row.senderDeviceId !== request.senderDeviceId ||
      row.senderRosterHead !== request.senderRosterHead ||
      !Number.isSafeInteger(nowMs) || nowMs < snapshot.pair.changedAtMs ||
      nowMs >= row.expiresAtMs || snapshot.pair.revision === Number.MAX_SAFE_INTEGER) {
    return { status: 'unavailable' };
  }
  const next = { ...snapshot, pair: { ...snapshot.pair,
    revision: snapshot.pair.revision + 1, changedAtMs: nowMs,
    requests: snapshot.pair.requests.map(entry => entry.requestId === request.requestId ?
      { ...entry, status: 'withdrawn' } : entry) } };
  if (!await pairs.compareAndSetPairFromTransaction(tx, scope.localProfileId,
    scope.peerProfileId, snapshot, next)) return { status: 'unavailable' };
  return { status: 'withdrawn-locally' };
}
module.exports = { applyVerifiedPreacceptWithdrawalV2FromTransaction };
