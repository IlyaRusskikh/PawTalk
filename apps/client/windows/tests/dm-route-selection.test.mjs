import assert from 'node:assert/strict';
import test from 'node:test';
import { selectDMRoute } from '../../../../shared/dm-route-selection.mjs';

function route(id, overrides = {}) {
  return {
    id,
    compatible: true,
    identityVerified: true,
    authorized: true,
    health: 'healthy',
    recipient: 'unconfirmed',
    queue: 'ready',
    storage: 'persistent',
    delivery: 'reliable',
    rttMs: 100,
    ...overrides,
  };
}

test('unknown compatibility, unverified identity, absent authorization, and unavailable queues exclude a route', () => {
  const result = selectDMRoute({
    routes: [
      route('old', { compatible: undefined }),
      route('untrusted', { identityVerified: false }),
      route('revoked', { authorized: false }),
      route('down', { health: 'down' }),
      route('full', { queue: 'full' }),
      route('duplicate'),
      route('duplicate', { authorized: false }),
      route('blocked'),
    ],
    deniedIds: ['blocked'],
    preferredId: 'revoked',
    previous: { selectedId: 'revoked' },
    nowMs: 0,
  });
  assert.deepEqual(result, {
    selectedId: null, backupId: null, challengerId: null, challengerSinceMs: null,
  });
});

test('an eligible preference applies immediately and a denial overrides it', () => {
  const routes = [route('auto'), route('manual', { health: 'degraded' })];
  const previous = selectDMRoute({ routes, preferredId: 'manual', nowMs: 0 });
  assert.equal(previous.selectedId, 'manual');
  assert.equal(previous.backupId, 'auto');
  const next = selectDMRoute({
    routes, preferredId: 'manual', deniedIds: ['manual'], previous, nowMs: 1,
  });
  assert.equal(next.selectedId, 'auto');
  assert.equal(next.backupId, null);
});

test('automatic routing uses availability, reachability, resources and history ahead of RTT', () => {
  const candidates = [
    route('reachable', { recipient: 'reachable', rttMs: 500 }),
    route('temp', { storage: 'volatile', rttMs: 2 }),
    route('queue-pressure', { queue: 'limited', rttMs: 1 }),
    route('poor-delivery', { delivery: 'unreliable', rttMs: 1 }),
    route('unknown', { rttMs: 80 }),
    route('unreachable', { recipient: 'unreachable', rttMs: 1 }),
    route('degraded', { health: 'degraded', recipient: 'reachable', rttMs: 1 }),
  ];
  const expected = ['reachable', 'unknown', 'poor-delivery', 'temp', 'queue-pressure', 'unreachable', 'degraded'];
  for (const [index, id] of expected.entries()) {
    const result = selectDMRoute({ routes: candidates, deniedIds: expected.slice(0, index), nowMs: 0 });
    assert.equal(result.selectedId, id);
    assert.equal(result.backupId, expected[index + 1] ?? null);
  }
});

test('a noisy RTT does not switch and a sustained improvement does', () => {
  const first = selectDMRoute({ routes: [route('a')], nowMs: 0 });
  const slight = [route('a'), route('b', { rttMs: 80 })];
  const noSwitch = selectDMRoute({ routes: slight, previous: first, nowMs: 1 });
  assert.equal(noSwitch.selectedId, 'a');
  assert.equal(noSwitch.challengerId, null);

  const improvement = [route('a'), route('b', { rttMs: 50 })];
  const candidate = selectDMRoute({ routes: improvement, previous: noSwitch, nowMs: 2 });
  assert.equal(candidate.selectedId, 'a');
  assert.equal(candidate.challengerId, 'b');

  const interruption = selectDMRoute({ routes: slight, previous: candidate, nowMs: 15_000 });
  assert.equal(interruption.challengerId, null);
  const restarted = selectDMRoute({ routes: improvement, previous: interruption, nowMs: 15_002 });
  assert.equal(restarted.selectedId, 'a');
  const switched = selectDMRoute({ routes: improvement, previous: restarted, nowMs: 30_002 });
  assert.equal(switched.selectedId, 'b');
  assert.equal(switched.backupId, 'a');
});

test('degradation triggers immediate failover and ties are stable across input order', () => {
  const left = route('a');
  const right = route('b');
  const previous = selectDMRoute({ routes: [right, left], nowMs: 0 });
  assert.equal(previous.selectedId, 'a');
  assert.deepEqual(selectDMRoute({ routes: [left, right], nowMs: 0 }), previous);
  const failedOver = selectDMRoute({
    routes: [{ ...left, health: 'degraded' }, right], previous, nowMs: 1,
  });
  assert.equal(failedOver.selectedId, 'b');
  assert.equal(failedOver.backupId, 'a');
  const recovered = selectDMRoute({ routes: [right, left], previous: failedOver, nowMs: 2 });
  assert.equal(recovered.selectedId, 'b');
  assert.equal(recovered.challengerId, null);
});

test('an RTT-only switch requires two measurements and both improvements', () => {
  const unmeasured = route('a', { rttMs: undefined });
  const measured = route('b', { rttMs: 50 });
  const previous = selectDMRoute({ routes: [unmeasured], nowMs: 0 });
  const first = selectDMRoute({ routes: [unmeasured, measured], previous, nowMs: 1 });
  assert.equal(first.challengerId, null);
  const later = selectDMRoute({ routes: [unmeasured, measured], previous: first, nowMs: 30_000 });
  assert.equal(later.selectedId, 'a');

  const slower = route('a', { rttMs: 300 });
  const faster = route('b', { rttMs: 250 });
  const belowRatio = selectDMRoute({ routes: [slower, faster], previous, nowMs: 30_000 });
  assert.equal(belowRatio.challengerId, null);
});
