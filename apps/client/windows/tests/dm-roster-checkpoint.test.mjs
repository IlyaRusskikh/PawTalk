import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evaluateDMRosterCheckpoint } from '../../../../shared/dm-roster-checkpoint.mjs';

const pinnedRoot = 'Friends-root';
const genesis = { root: pinnedRoot, revision: 1, digest: 'checkpoint-one', predecessor: null };
const second = { root: pinnedRoot, revision: 2, digest: 'checkpoint-two', predecessor: genesis.digest };
const third = { root: pinnedRoot, revision: 3, digest: 'checkpoint-three', predecessor: second.digest };

function observe(previous, checkpoint) {
  return evaluateDMRosterCheckpoint({ pinnedRoot, previous, checkpoint });
}

test('anchors a first observation only to the already pinned root', () => {
  assert.deepEqual(observe(null, { ...genesis, root: 'foreign-root' }), { decision: 'foreign-root' });
  const candidate = { ...third, devices: ['fixture-device'] };
  const accepted = observe(null, candidate);
  assert.deepEqual(accepted, {
    decision: 'accepted',
    nextState: {
      head: { root: pinnedRoot, revision: 3, digest: 'checkpoint-three' },
      quarantined: false,
    },
  });
  candidate.digest = 'changed-after-observation';
  assert.equal(accepted.nextState.head.digest, 'checkpoint-three');
  assert.throws(() => { accepted.nextState.quarantined = true; }, TypeError);
  assert.throws(() => { accepted.nextState.head.revision = 4; }, TypeError);
});

test('accepts the direct successor and treats repeated observations idempotently', () => {
  const initial = observe(null, genesis).nextState;
  assert.deepEqual(observe(initial, genesis), { decision: 'unchanged' });
  const advanced = observe(initial, second);
  assert.equal(advanced.decision, 'accepted');
  assert.equal(advanced.nextState.head.digest, second.digest);
  assert.deepEqual(observe(advanced.nextState, second), { decision: 'unchanged' });
  assert.deepEqual(observe(advanced.nextState, genesis), { decision: 'rollback' });
  assert.deepEqual(observe(advanced.nextState, { ...second, root: 'foreign-root' }), { decision: 'foreign-root' });
});

test('a forward jump or missing adjacent evidence can be retried with the contiguous chain', () => {
  const initial = observe(null, genesis).nextState;
  assert.deepEqual(observe(initial, third), { decision: 'missing-ancestry' });
  assert.deepEqual(observe(initial, { ...third, predecessor: genesis.digest }), { decision: 'missing-ancestry' });
  assert.deepEqual(observe(initial, { ...second, predecessor: null }), { decision: 'missing-ancestry' });
  const contiguous = observe(initial, second).nextState;
  const finished = observe(contiguous, third).nextState;
  assert.equal(finished.head.digest, third.digest);
  assert.deepEqual(observe(finished, second), { decision: 'rollback' });
});

test('same-revision forks and inconsistent adjacent predecessors persist quarantine', () => {
  const initial = observe(null, genesis).nextState;
  for (const conflict of [
    { ...genesis, digest: 'fork-of-genesis' },
    { ...second, predecessor: 'unknown-branch' },
  ]) {
    const result = observe(initial, conflict);
    assert.deepEqual(result, { decision: 'conflict', nextState: { head: initial.head, quarantined: true } });
    const reloaded = JSON.parse(JSON.stringify(result.nextState));
    for (const candidate of [genesis, second, third, conflict, null]) {
      assert.deepEqual(observe(reloaded, candidate), { decision: 'quarantined' });
    }
  }
  assert.equal(observe(initial, second).decision, 'accepted');
});

test('missing or mismatched persisted state cannot be treated as first observation', () => {
  const initial = observe(null, genesis).nextState;
  for (const previous of [
    undefined, {}, { head: initial.head }, { ...initial, quarantined: 'false' },
    { ...initial, head: { ...initial.head, root: 'different-pin' } },
    { ...initial, head: { ...initial.head, revision: NaN } },
  ]) {
    assert.deepEqual(observe(previous, second), { decision: 'invalid-state' });
  }
  assert.deepEqual(evaluateDMRosterCheckpoint({ previous: null, checkpoint: genesis }), { decision: 'invalid-state' });
});

test('malformed checkpoints do not advance or quarantine the known head', () => {
  const initial = observe(null, genesis).nextState;
  for (const checkpoint of [
    null, {}, { ...second, revision: -1 }, { ...second, revision: 2.5 },
    { ...second, revision: Number.MAX_SAFE_INTEGER + 1 }, { ...second, revision: '2' },
    { ...second, digest: '' }, { ...second, digest: 'trailing-control\n' }, { ...second, digest: 'x'.repeat(257) },
    { ...second, predecessor: undefined }, { ...second, predecessor: '' },
    { ...second, predecessor: second.digest }, { ...second, digest: genesis.digest, predecessor: null },
  ]) {
    assert.deepEqual(observe(initial, checkpoint), { decision: 'invalid-checkpoint' });
  }
  assert.equal(observe(initial, second).decision, 'accepted');
});
