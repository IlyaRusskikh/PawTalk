import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyInstalledCommunityJoin } from './friends-stock-community-join-result.mjs';

const serverId = 'a'.repeat(32);
const state = { apiProtocolVersion: 3, serverId, profileId: 'b'.repeat(64), joinPending: false };

test('installed Community join accepts the actual membership IPC value envelope', () => {
  assert.equal(verifyInstalledCommunityJoin({ value: state }, serverId), state);
});

test('installed Community join rejects errors, pending state and invented ok envelopes', () => {
  for (const result of [{ error: { code: 'NOT_A_MEMBER' } },
    { value: { ...state, joinPending: true } }, { ok: true, value: state }]) {
    assert.throws(() => verifyInstalledCommunityJoin(result, serverId));
  }
});
