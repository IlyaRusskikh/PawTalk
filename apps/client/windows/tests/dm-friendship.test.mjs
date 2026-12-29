import assert from 'node:assert/strict';
import test from 'node:test';
import { applyFriendshipEvent, friendRequestMaxAgeMs } from '../../../../shared/dm-friendship.mjs';

const local = 'a'.repeat(64);
const peer = 'b'.repeat(64);
const stranger = 'c'.repeat(64);
const start = 1_800_000_000_000;
const permissions = 'community-members';

function request(sender, id, options = {}) {
  return {
    kind: 'request', actorProfileId: sender, proofKind: 'targeted-friend-code',
    request: {
      requestId: id.repeat(64), requestDigest: 'd'.repeat(64), senderProfileId: sender,
      recipientProfileId: sender === local ? peer : local, issuedAtMs: start - 20,
      expiresAtMs: start + 100, ...options,
    },
  };
}

function resolve(kind, actor, source) {
  return { kind, actorProfileId: actor, requestId: source.request.requestId, requestDigest: source.request.requestDigest };
}

function apply(previous, event, nowMs = start, context = {}) {
  return applyFriendshipEvent({ localProfileId: local, peerProfileId: peer, previous, event, nowMs,
    policy: permissions, maximumRequests: 8, ...context });
}

function expectDenied(result, decision) {
  assert.deepEqual(result, { decision });
}

test('a verified request is pending and its exact replay after reopening is idempotent', () => {
  const incoming = request(peer, '1');
  const first = apply(null, incoming);
  assert.equal(first.decision, 'pending');
  assert.deepEqual(first.nextState.requests.map(row => row.status), ['pending']);
  const restored = JSON.parse(JSON.stringify(first.nextState));
  expectDenied(apply(restored, incoming, start + 20), 'duplicate');
  for (const changed of [
    { requestDigest: 'e'.repeat(64) }, { issuedAtMs: start - 10 },
  ]) {
    expectDenied(apply(restored, { ...incoming, request: { ...incoming.request, ...changed } }), 'conflicting-request');
  }
  expectDenied(apply(restored, { ...incoming, request: { ...incoming.request, expiresAtMs: start + 99 } }), 'duplicate');
  const collision = request(local, '1');
  expectDenied(apply(restored, collision), 'conflicting-request');
  assert.deepEqual(restored, first.nextState);
});

test('v2 decision floor survives the request row and fences legacy resolution and crossing', () => {
  for (const malformed of [{ version: 2 }, { recipientDeviceId: 'e'.repeat(64) },
    { version: 1, decisionFloor: 'decision-epoch-v2', recipientDeviceId: 'e'.repeat(64) },
    { version: 2, decisionFloor: 'decision-epoch-v2' }]) {
    expectDenied(apply(null, request(peer, '9', malformed)), 'invalid-request');
  }
  const v2 = request(peer, '7', { version: 2, decisionFloor: 'decision-epoch-v2',
    recipientDeviceId: 'e'.repeat(64), senderDeviceId: 'f'.repeat(64),
    senderRosterHead: 'a'.repeat(64) });
  const first = apply(null, v2);
  assert.equal(first.decision, 'pending');
  assert.equal(first.nextState.requests[0].decisionFloor, 'decision-epoch-v2');
  const restored = JSON.parse(JSON.stringify(first.nextState));
  const { version, decisionFloor, recipientDeviceId, senderDeviceId,
    senderRosterHead, ...legacyRequest } = v2.request;
  expectDenied(apply(restored, { ...v2, request: legacyRequest }), 'conflicting-request');
  expectDenied(apply(restored, resolve('accept', local, v2)), 'decision-authority-unverified');
  expectDenied(apply(restored, resolve('withdraw', peer, v2)), 'decision-authority-unverified');
  expectDenied(apply(restored, request(local, '8')), 'decision-authority-unverified');
});

test('crossed authenticated requests establish exactly one friendship in either order', () => {
  const incoming = request(peer, '1');
  const outgoing = request(local, '2');
  for (const [first, second] of [[incoming, outgoing], [outgoing, incoming]]) {
    const pending = apply(null, first).nextState;
    const result = apply(pending, second, start + 10);
    assert.equal(result.decision, 'friends');
    assert.equal(result.nextState.friendSinceMs, start + 10);
    assert.deepEqual(result.nextState.requests.map(row => [row.requestId, row.status]),
      [[incoming.request.requestId, 'accepted'], [outgoing.request.requestId, 'accepted']]);
    expectDenied(apply(result.nextState, second, start + 11), 'duplicate');
    expectDenied(apply(result.nextState, request(peer, '3'), start + 11), 'already-friends');
  }
});

test('same-direction requests and unauthorized or mismatched peers do not establish a friendship', () => {
  const first = apply(null, request(peer, '1')).nextState;
  expectDenied(apply(first, request(peer, '2')), 'already-pending');
  expectDenied(apply(first, request(stranger, '2')), 'wrong-actor');
  expectDenied(apply(first, request(local, '2', { recipientProfileId: stranger })), 'invalid-request');
  expectDenied(apply(first, { ...request(local, '2'), actorProfileId: peer }), 'invalid-request');
  const incoming = request(peer, '3');
  expectDenied(apply(null, incoming, start, { policy: 'nobody' }), 'policy-denied');
  expectDenied(apply(null, { ...incoming, proofKind: 'visible-community-member' }, start, { policy: 'codes-only' }), 'policy-denied');
  expectDenied(apply(null, { ...incoming, proofKind: 'direct-id' }), 'policy-denied');
  assert.equal(apply(null, incoming, start, { policy: 'codes-only' }).decision, 'pending');
});

test('only the exact recipient can accept or decline, and only the sender can withdraw', () => {
  const outgoing = request(local, '1');
  const pending = apply(null, outgoing).nextState;
  expectDenied(apply(pending, resolve('accept', local, outgoing)), 'wrong-actor');
  expectDenied(apply(pending, resolve('decline', local, outgoing)), 'wrong-actor');
  expectDenied(apply(pending, resolve('withdraw', peer, outgoing)), 'wrong-actor');
  expectDenied(apply(pending, { ...resolve('accept', peer, outgoing), requestDigest: 'e'.repeat(64) }), 'request-unavailable');
  const accepted = apply(pending, resolve('accept', peer, outgoing), start + 1);
  assert.equal(accepted.decision, 'friends');
  expectDenied(apply(accepted.nextState, resolve('accept', peer, outgoing), start + 2), 'duplicate');
  expectDenied(apply(accepted.nextState, resolve('decline', peer, outgoing), start + 2), 'request-unavailable');
  const declined = apply(pending, resolve('decline', peer, outgoing)).nextState;
  expectDenied(apply(declined, resolve('accept', peer, outgoing)), 'request-unavailable');
  const withdrawn = apply(pending, resolve('withdraw', local, outgoing)).nextState;
  assert.equal(apply(withdrawn, request(peer, '2')).decision, 'pending');
});

test('effective expiry is exclusive, bounded by issue time, and never renewed by arrival', () => {
  const incoming = request(peer, '1', { expiresAtMs: start + 1 });
  const pending = apply(null, incoming).nextState;
  expectDenied(apply(pending, resolve('accept', local, incoming), start + 1), 'expired');
  expectDenied(apply(null, incoming, start + 1), 'expired');
  expectDenied(apply(pending, incoming, start + 1), 'duplicate');
  const later = apply(pending, request(local, '2'), start + 1);
  assert.equal(later.decision, 'pending');
  assert.deepEqual(later.nextState.requests.map(row => row.status), ['closed', 'pending']);
  expectDenied(apply(null, request(peer, '3', { expiresAtMs: start - 19 + friendRequestMaxAgeMs })), 'invalid-request');
  expectDenied(apply(null, request(peer, '3', { issuedAtMs: start + 1 })), 'invalid-request');

  const friend = apply(pending, resolve('accept', local, incoming)).nextState;
  expectDenied(apply(friend, request(peer, '2'), start + 10), 'already-friends');
  assert.equal(friend.friendSinceMs, start);
});

test('a removal records a cutoff and delayed old consent cannot reopen the pair', () => {
  const incoming = request(peer, '1');
  const pending = apply(null, incoming).nextState;
  const friend = apply(pending, resolve('accept', local, incoming)).nextState;
  expectDenied(apply(friend, { kind: 'remove', actorProfileId: peer }, start + 1), 'wrong-actor');
  const removed = apply(friend, { kind: 'remove', actorProfileId: local, expectedRevision: friend.revision }, start + 1).nextState;
  assert.equal(removed.friendSinceMs, null);
  expectDenied(apply(removed, resolve('accept', local, incoming), start + 2), 'request-unavailable');
  expectDenied(apply(removed, request(peer, '2'), start + 2), 'stale-request');
  const fresh = request(peer, '3', { issuedAtMs: start + 2 });
  assert.equal(apply(removed, fresh, start + 2).decision, 'pending');
});

test('block and unblock do not restore old state or affect another pair', () => {
  const incoming = request(peer, '1');
  const pending = apply(null, incoming).nextState;
  const blocked = apply(pending, { kind: 'block', actorProfileId: local, expectedRevision: pending.revision }, start + 1).nextState;
  expectDenied(apply(blocked, { kind: 'unblock', actorProfileId: peer }, start + 2), 'wrong-actor');
  expectDenied(apply(blocked, request(peer, '2', { issuedAtMs: start + 2 }), start + 2), 'blocked');
  const unblocked = apply(blocked, { kind: 'unblock', actorProfileId: local, expectedRevision: blocked.revision }, start + 3).nextState;
  assert.equal(unblocked.friendSinceMs, null);
  expectDenied(apply(unblocked, request(peer, '2', { issuedAtMs: start + 2 }), start + 3), 'stale-request');
  expectDenied(apply(unblocked, resolve('accept', local, incoming), start + 4), 'request-unavailable');
  expectDenied(apply(unblocked, request(peer, '3', { issuedAtMs: start + 4 }), start + 4,
    { peerProfileId: stranger }), 'invalid-state');
  assert.equal(apply(unblocked, request(peer, '3', { issuedAtMs: start + 4 }), start + 4).decision, 'pending');
});

test('older clocks, missing persisted state and exhausted replay budget fail closed', () => {
  const incoming = request(peer, '1');
  expectDenied(apply(undefined, incoming), 'invalid-state');
  const pending = apply(null, incoming).nextState;
  expectDenied(apply(pending, incoming, start - 1), 'stale-clock');
  expectDenied(apply(pending, request(local, '2'), start + 1, { maximumRequests: 1 }), 'history-limit');
  assert.equal(apply(pending, resolve('decline', local, incoming), start + 1,
    { maximumRequests: 1 }).decision, 'declined');
  const corrupt = { ...pending, requests: [...pending.requests, pending.requests[0]] };
  expectDenied(apply(corrupt, request(local, '2'), start + 1), 'invalid-state');
});

test('stale local actions cannot remove a later friendship or undo a later block', () => {
  const incoming = request(peer, '1');
  const pending = apply(null, incoming).nextState;
  const first = apply(pending, resolve('accept', local, incoming)).nextState;
  const remove = { kind: 'remove', actorProfileId: local, expectedRevision: first.revision };
  const removed = apply(first, remove, start + 1).nextState;
  const fresh = request(peer, '2', { issuedAtMs: start + 2 });
  const secondPending = apply(removed, fresh, start + 2).nextState;
  const second = apply(secondPending, resolve('accept', local, fresh), start + 2).nextState;
  const reopened = state => JSON.parse(JSON.stringify(state));
  expectDenied(apply(reopened(second), remove, start + 3), 'stale-intent');

  const block = state => ({ kind: 'block', actorProfileId: local, expectedRevision: state.revision });
  const blocked = apply(second, block(second), start + 3).nextState;
  const unblock = { kind: 'unblock', actorProfileId: local, expectedRevision: blocked.revision };
  const unblocked = apply(blocked, unblock, start + 3).nextState;
  const blockedAgain = apply(unblocked, block(unblocked), start + 3).nextState;
  expectDenied(apply(reopened(blockedAgain), unblock, start + 4), 'stale-intent');
});
