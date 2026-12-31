import assert from 'node:assert/strict';

// membership IPC returns exactly {value} or {error}; a renderer success flag
// would silently make the installed B38 path fail before its first Host check.
export function verifyInstalledCommunityJoin(result, expectedServerId) {
  assert.deepEqual(Object.keys(result ?? {}), ['value'],
    `Installed API 3 Community join failed: ${result?.error?.code ?? 'invalid IPC response'}`);
  const state = result.value;
  assert.equal(state?.apiProtocolVersion, 3);
  assert.equal(state?.serverId, expectedServerId);
  assert.match(state?.profileId ?? '', /^[a-f0-9]{64}$/u);
  assert.notEqual(state?.joinPending, true, 'Installed Community membership is still pending');
  return state;
}
