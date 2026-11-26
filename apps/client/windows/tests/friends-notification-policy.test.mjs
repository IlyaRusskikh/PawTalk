import assert from 'node:assert/strict';
import test from 'node:test';
import policy from '../electron/friends-notification-policy.cjs';

const { resolveFriendsNotificationPreferences } = policy;
const now = 1_800_000_000_000;
const globalDefaults = Object.freeze({ mode: 'all', preview: 'generic', muteUntilMs: null });
const peerDefaults = Object.freeze({ mode: 'inherit', preview: 'inherit', muteUntilMs: null });
test('Friends preferences inherit defaults and permit an explicit peer preview', () => {
  assert.deepEqual(resolveFriendsNotificationPreferences(globalDefaults, peerDefaults, now), globalDefaults);
  assert.deepEqual(resolveFriendsNotificationPreferences(
    { ...globalDefaults, preview: 'name' }, peerDefaults, now,
  ), { ...globalDefaults, preview: 'name' });
  assert.deepEqual(resolveFriendsNotificationPreferences(
    globalDefaults, { ...peerDefaults, preview: 'full' }, now,
  ), { ...globalDefaults, preview: 'full' });
  assert.deepEqual(resolveFriendsNotificationPreferences(
    { ...globalDefaults, preview: 'full' }, { ...peerDefaults, preview: 'generic' }, now,
  ), globalDefaults);
});

test('global and peer off or silent cannot be raised by the other scope', () => {
  for (const [globalMode, peerMode, expected] of [
    ['off', 'all', 'off'], ['off', 'silent', 'off'], ['all', 'off', 'off'], ['silent', 'off', 'off'],
    ['silent', 'all', 'silent'], ['silent', 'inherit', 'silent'], ['all', 'silent', 'silent'],
  ]) {
    const global = { ...globalDefaults, mode: globalMode };
    const peer = { ...peerDefaults, mode: peerMode, preview: 'full' };
    assert.deepEqual(resolveFriendsNotificationPreferences(global, peer, now),
      { mode: expected, preview: 'full', muteUntilMs: null });
  }
});

test('the later active mute deadline wins without rewriting the effective mode', () => {
  const global = { ...globalDefaults, muteUntilMs: now + 15 };
  const peer = { ...peerDefaults, muteUntilMs: now + 9, mode: 'silent', preview: 'name' };
  assert.deepEqual(resolveFriendsNotificationPreferences(global, peer, now),
    { mode: 'silent', preview: 'name', muteUntilMs: now + 15 });
  assert.deepEqual(resolveFriendsNotificationPreferences(global, peerDefaults, now),
    { ...globalDefaults, muteUntilMs: now + 15 });
  assert.deepEqual(resolveFriendsNotificationPreferences(globalDefaults, peer, now),
    { mode: 'silent', preview: 'name', muteUntilMs: now + 9 });
  assert.deepEqual(resolveFriendsNotificationPreferences(global, peer, now + 9),
    { mode: 'silent', preview: 'name', muteUntilMs: now + 15 });
  assert.deepEqual(resolveFriendsNotificationPreferences(global, peer, now + 15),
    { mode: 'silent', preview: 'name', muteUntilMs: null });
});

test('malformed protected preferences or clock fail closed', () => {
  const closed = { mode: 'off', preview: 'generic', muteUntilMs: null };
  for (const [global, peer, clock] of [
    [null, peerDefaults, now],
    [globalDefaults, null, now],
    [{ ...globalDefaults, mode: 'inherit' }, peerDefaults, now],
    [globalDefaults, { ...peerDefaults, preview: 'body' }, now],
    [globalDefaults, { ...peerDefaults, muteUntilMs: Infinity }, now],
    [globalDefaults, { ...peerDefaults, muteUntilMs: 0 }, now],
    [globalDefaults, peerDefaults, NaN],
  ]) {
    assert.deepEqual(resolveFriendsNotificationPreferences(global, peer, clock), closed);
  }
});
