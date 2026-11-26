import assert from 'node:assert/strict';
import test from 'node:test';
import { defaultFriendRequestPolicy, permitsFriendRequest } from '../../../../shared/friend-request-policy.mjs';

test('default accepts verified common membership and an explicitly shared code', () => {
  assert.equal(defaultFriendRequestPolicy, 'community-members');
  const policy = defaultFriendRequestPolicy;
  assert.equal(permitsFriendRequest({ policy, blocked: false, proofKind: 'visible-community-member' }), true);
  assert.equal(permitsFriendRequest({ policy, blocked: false, proofKind: 'targeted-friend-code' }), true);
  for (const proofKind of ['hidden-member', 'stable-profile-id', 'relay-invitation', 'expired-friend-code', undefined]) {
    assert.equal(permitsFriendRequest({ policy, blocked: false, proofKind }), false);
  }
});

test('codes-only and nobody keep separate consent boundaries', () => {
  assert.equal(permitsFriendRequest({
    policy: 'codes-only', blocked: false, proofKind: 'visible-community-member',
  }), false);
  assert.equal(permitsFriendRequest({
    policy: 'codes-only', blocked: false, proofKind: 'targeted-friend-code',
  }), true);
  assert.equal(permitsFriendRequest({
    policy: 'nobody', blocked: false, proofKind: 'targeted-friend-code',
  }), false);
});

test('a block or unavailable privacy state denies even an authenticated request', () => {
  for (const proofKind of ['visible-community-member', 'targeted-friend-code']) {
    assert.equal(permitsFriendRequest({ policy: defaultFriendRequestPolicy, blocked: true, proofKind }), false);
    assert.equal(permitsFriendRequest({ policy: defaultFriendRequestPolicy, proofKind }), false);
    assert.equal(permitsFriendRequest({ blocked: false, proofKind }), false);
    assert.equal(permitsFriendRequest({ blocked: false, policy: 'unsupported', proofKind }), false);
  }
});
