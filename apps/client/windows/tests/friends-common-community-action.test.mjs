import assert from 'node:assert/strict';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import actionWire from '../electron/friends-common-community-action.cjs';

const { sharedCommunityConsentFrame, validSharedCommunityConsentAction } = actionWire;
const action = { version: 1, serverId: '1'.repeat(32), cutoverDigest: '2'.repeat(64),
  relayId: '3'.repeat(64), generationId: '4'.repeat(64),
  ownerFriendsProfileId: '5'.repeat(64), peerFriendsProfileId: '6'.repeat(64),
  friendsDeviceId: '7'.repeat(64), friendsRosterHead: '8'.repeat(64),
  communityProfileId: '9'.repeat(64), communityDeviceId: 'a'.repeat(64),
  grantId: 'grant-1', purpose: 'shared-community-card-v1', state: 'active',
  revision: 1, issuedAtMs: 1_700_000_000_000, expiresAtMs: 1_700_000_030_000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };

test('Client signs the exact existing Go consent frame, including revoke', () => {
  const expected = signatureFrame('pawtalk-shared-community-consent-v1',
    '1', action.serverId, action.cutoverDigest, action.relayId, action.generationId,
    action.ownerFriendsProfileId, action.peerFriendsProfileId, action.friendsDeviceId,
    action.friendsRosterHead, action.communityProfileId, action.communityDeviceId,
    action.grantId, action.purpose, action.state, '1',
    String(action.issuedAtMs), String(action.expiresAtMs));
  assert.deepEqual(sharedCommunityConsentFrame(action), expected);
  assert.equal(validSharedCommunityConsentAction(action), true);
  const revoked = { ...action, state: 'revoked', revision: 2, communityDeviceId: '',
    grantId: '', communitySignature: '' };
  assert.ok(sharedCommunityConsentFrame(revoked));
  assert.equal(validSharedCommunityConsentAction(revoked), true);
  for (const bad of [
    { ...action, extra: true }, { ...action, grantId: '' },
    { ...action, communityDeviceId: '' }, { ...action, ownerFriendsProfileId: action.peerFriendsProfileId },
    { ...action, issuedAtMs: action.expiresAtMs },
    { ...revoked, communitySignature: action.communitySignature },
    { ...revoked, grantId: action.grantId },
  ]) assert.equal(validSharedCommunityConsentAction(bad), false);
});
