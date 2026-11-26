import assert from 'node:assert/strict';
import test from 'node:test';
import { createDMRelayWork } from '../../../../shared/dm-relay-work.mjs';

const relay = (id, dueAtMs = 0, expiresAtMs = 100) => ({ id, dueAtMs, expiresAtMs });

function setup(limits = {}) {
  let now = 0;
  const work = createDMRelayWork({ maxActive: 1, maxTracked: 4, ...limits, nowMs: () => now });
  return { work, time: value => { now = value; } };
}

test('limits concurrent work and claims at most one immutable lease per relay', () => {
  const { work, time } = setup({ maxActive: 2 });
  work.replaceSnapshot([relay('A'), relay('B'), relay('C')]);
  const a = work.claim().lease;
  time(1);
  work.replaceSnapshot([relay('A', 1), relay('B'), relay('C')]);
  const b = work.claim().lease;
  assert.deepEqual([a.relayId, b.relayId], ['A', 'B']);
  assert.throws(() => { a.relayId = 'B'; }, TypeError);
  assert.equal(work.claim().lease, null);
  assert.equal(work.release(b), true);
  const c = work.claim().lease;
  assert.equal(c.relayId, 'C');
  assert.equal(work.release(c), true);
  assert.equal(work.claim().lease, null);
  assert.equal(work.isCurrent(a), true);
  assert.equal(work.isCurrent(b), false);
  assert.equal(work.release(a), true);
  assert.equal(work.claim().lease.relayId, 'A');
});

test('a shortened authorization cannot regain lifetime on an in-flight lease', () => {
  const { work, time } = setup();
  work.replaceSnapshot([relay('A', 0, 100)]);
  const lease = work.claim().lease;
  time(5);
  work.replaceSnapshot([relay('A', 0, 10)]);
  time(6);
  work.replaceSnapshot([relay('A', 6, 20)]);
  assert.equal(work.isCurrent(lease), true);
  time(10);
  assert.equal(work.isCurrent(lease), false);
  assert.deepEqual(work.claim(), { lease: null, invalidated: [lease] });
  assert.equal(work.release(lease), true);
  assert.equal(work.claim().lease.expiresAtMs, 20);
});

test('round robin admits a previously idle due relay despite rapid resubmission elsewhere', () => {
  const { work, time } = setup();
  function turn(expected) {
    const { lease } = work.claim();
    assert.equal(lease.relayId, expected);
    assert.equal(work.release(lease), true);
  }
  work.replaceSnapshot([relay('A'), relay('B'), relay('C', 3)]);
  turn('A');
  time(1);
  work.replaceSnapshot([relay('A', 1), relay('C', 3), relay('B')]);
  turn('B');
  time(2);
  work.replaceSnapshot([relay('B', 2), relay('A', 1), relay('C', 3)]);
  turn('A');
  time(3);
  work.replaceSnapshot([relay('A', 0), relay('B', 2), relay('C', 3)]);
  turn('C');
  turn('B');
  turn('A');
  assert.equal(work.claim().lease, null);
});

test('a repeated snapshot does not replay consumed work and a new due time waits for release', () => {
  const { work, time } = setup();
  work.replaceSnapshot([relay('A')]);
  const first = work.claim().lease;
  work.replaceSnapshot([relay('A')]);
  assert.equal(work.release(first), true);
  assert.equal(work.claim().lease, null);

  work.replaceSnapshot([relay('A', 1)]);
  assert.equal(work.claim().lease, null);
  time(1);
  const second = work.claim().lease;
  work.replaceSnapshot([relay('A', 2)]);
  time(2);
  assert.equal(work.claim().lease, null);
  assert.equal(work.release(second), true);
  const third = work.claim().lease;
  work.replaceSnapshot([relay('A', null)]);
  assert.equal(work.isCurrent(third), true);
  assert.equal(work.release(third), true);
  assert.equal(work.claim().lease, null);
});

test('auth expiry discards pending work and invalidates in-flight work at equality', () => {
  const { work, time } = setup();
  work.replaceSnapshot([relay('A', 0, 10), relay('B', 9, 10)]);
  const first = work.claim().lease;
  time(9);
  assert.equal(work.isCurrent(first), true);
  time(10);
  assert.equal(work.isCurrent(first), false);
  assert.deepEqual(work.claim(), { lease: null, invalidated: [first] });
  assert.deepEqual(work.claim(), { lease: null, invalidated: [] });

  work.replaceSnapshot([relay('B', 10, 10), relay('C', 10, 20)]);
  assert.equal(work.claim().lease, null);
  assert.equal(work.release(first), true);
  assert.equal(work.claim().lease.relayId, 'C');
});

test('revocation remains effective after reauthorization and stale completions cannot free a new lease', () => {
  const { work } = setup();
  work.replaceSnapshot([relay('A')]);
  const before = work.claim().lease;
  assert.deepEqual(work.replaceSnapshot([]).invalidated, [before]);
  assert.equal(work.isCurrent(before), false);
  assert.deepEqual(work.replaceSnapshot([relay('A')]).invalidated, []);
  assert.equal(work.claim().lease, null);
  assert.equal(work.isCurrent(before), false);
  assert.equal(work.release({ ...before }), false);
  assert.equal(work.release(before), true);

  const after = work.claim().lease;
  assert.notEqual(before, after);
  assert.deepEqual(before, after);
  assert.equal(work.release(before), false);
  assert.equal(work.isCurrent(after), true);
  assert.equal(work.release(after), true);
  assert.equal(work.release(after), false);
});

test('later expiry never extends an existing lease and a shorter authorization stops it early', () => {
  const { work, time } = setup();
  work.replaceSnapshot([relay('A', 0, 10)]);
  const a = work.claim().lease;
  time(3);
  work.replaceSnapshot([relay('A', 3, 20)]);
  time(10);
  assert.deepEqual(work.claim(), { lease: null, invalidated: [a] });
  assert.equal(work.release(a), true);
  const renewed = work.claim().lease;
  assert.equal(renewed.expiresAtMs, 20);
  work.replaceSnapshot([relay('A', null, 11)]);
  time(11);
  assert.equal(work.isCurrent(renewed), false);
  assert.deepEqual(work.claim().invalidated, [renewed]);
});

test('tracked bound includes revoked work until the connector confirms teardown', () => {
  const { work } = setup({ maxActive: 2, maxTracked: 2 });
  work.replaceSnapshot([relay('A'), relay('B')]);
  const a = work.claim().lease;
  const b = work.claim().lease;
  const replacement = [relay('C'), relay('D')];
  assert.deepEqual(work.replaceSnapshot(replacement), {
    state: 'applied', invalidated: [a, b], deferred: 2,
  });
  assert.equal(work.claim().lease, null);

  work.release(b);
  assert.deepEqual(work.replaceSnapshot(replacement), { state: 'applied', invalidated: [], deferred: 1 });
  assert.equal(work.claim().lease.relayId, 'C');
  work.release(a);
  assert.equal(work.replaceSnapshot(replacement).deferred, 0);
  assert.equal(work.claim().lease.relayId, 'D');
});

test('duplicate, malformed and over-limit snapshots fail closed', () => {
  const { work } = setup();
  work.replaceSnapshot([relay('A')]);
  const a = work.claim().lease;
  assert.deepEqual(work.replaceSnapshot([relay('A'), relay('A'), relay('B')]).invalidated, [a]);
  assert.equal(work.isCurrent(a), false);
  work.release(a);
  const b = work.claim().lease;
  assert.equal(b.relayId, 'B');

  assert.deepEqual(work.replaceSnapshot([relay('A'), relay('B'), relay('C'), relay('D'), relay('E')]), {
    state: 'over-limit', invalidated: [b], deferred: 0,
  });
  assert.equal(work.isCurrent(b), false);
  work.release(b);
  assert.equal(work.claim().lease, null);

  work.replaceSnapshot([relay('A')]);
  const active = work.claim().lease;
  assert.deepEqual(work.replaceSnapshot([{ id: 'A', dueAtMs: 0, expiresAtMs: Infinity }]).invalidated, [active]);
  work.release(active);
  assert.equal(work.replaceSnapshot(undefined).state, 'invalid');
  assert.deepEqual(work.claim(), { lease: null, invalidated: [] });
});

test('zero slots pause claims and clock regression does not prevent exact release', () => {
  const noSlots = setup({ maxActive: 0 }).work;
  noSlots.replaceSnapshot([relay('A')]);
  assert.equal(noSlots.claim().lease, null);
  assert.throws(() => setup({ maxActive: 3, maxTracked: 2 }), RangeError);
  const { work, time } = setup();
  time(1);
  work.replaceSnapshot([relay('A')]);
  const lease = work.claim().lease;
  time(0);
  assert.throws(() => work.isCurrent(lease), RangeError);
  assert.throws(() => work.claim(), RangeError);
  assert.equal(work.release(lease), true);
});
