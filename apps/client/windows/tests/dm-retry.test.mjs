import assert from 'node:assert/strict';
import test from 'node:test';
import { planDMRetry } from '../../../../shared/dm-retry.mjs';

function retry(overrides = {}) {
  return planDMRetry({
    failedAttemptIndex: 0,
    maxAttempts: 10,
    baseDelayMs: 8,
    maxDelayMs: 20,
    nowMs: 100,
    expiresAtMs: 1000,
    random: 0,
    retryable: true,
    ...overrides,
  });
}

test('jitter is deterministic for an injected sample and never schedules an immediate retry', () => {
  assert.deepEqual(retry(), { state: 'scheduled', delayMs: 4, retryAtMs: 104 });
  const plan = retry({ random: 0.5 });
  assert.deepEqual(plan, { state: 'scheduled', delayMs: 6, retryAtMs: 106 });
  assert.deepEqual(retry({ random: 0.5 }), plan);
  assert.deepEqual(retry({ baseDelayMs: 1, maxDelayMs: 1 }), {
    state: 'scheduled', delayMs: 1, retryAtMs: 101,
  });
});

test('the jitter range grows exponentially and stays within the configured cap', () => {
  const sampleNearOne = 1 - Number.EPSILON;
  for (const [failedAttemptIndex, expectedDelayMs] of [[0, 8], [1, 16], [2, 20], [8, 20]]) {
    assert.deepEqual(retry({ failedAttemptIndex, random: sampleNearOne }), {
      state: 'scheduled', delayMs: expectedDelayMs, retryAtMs: 100 + expectedDelayMs,
    });
  }
  assert.deepEqual(retry({ failedAttemptIndex: 8 }), {
    state: 'scheduled', delayMs: 10, retryAtMs: 110,
  });
});

test('the deadline is exclusive and is never extended or used to shorten the delay', () => {
  assert.deepEqual(retry({ expiresAtMs: 105 }), { state: 'scheduled', delayMs: 4, retryAtMs: 104 });
  for (const expiresAtMs of [99, 100, 103, 104]) {
    assert.deepEqual(retry({ expiresAtMs }), { state: 'expired' });
  }
});

test('non-retryable errors and spent attempt budgets stop scheduling', () => {
  assert.deepEqual(retry({ retryable: false }), { state: 'non-retryable' });
  assert.equal(retry({ failedAttemptIndex: 8 }).state, 'scheduled');
  assert.deepEqual(retry({ failedAttemptIndex: 9 }), { state: 'exhausted' });
  assert.deepEqual(retry({ failedAttemptIndex: 12 }), { state: 'exhausted' });
  assert.deepEqual(retry({ maxAttempts: 1 }), { state: 'exhausted' });
});

test('large attempt indices and valid time limits keep delay and time arithmetic bounded', () => {
  const maximum = Number.MAX_SAFE_INTEGER;
  assert.deepEqual(retry({ failedAttemptIndex: maximum - 2, maxAttempts: maximum }), {
    state: 'scheduled', delayMs: 10, retryAtMs: 110,
  });
  assert.deepEqual(retry({ nowMs: maximum - 5, expiresAtMs: maximum }), {
    state: 'scheduled', delayMs: 4, retryAtMs: maximum - 1,
  });
  assert.deepEqual(retry({ nowMs: maximum - 4, expiresAtMs: maximum }), { state: 'expired' });
  assert.deepEqual(retry({
    baseDelayMs: maximum, maxDelayMs: maximum, nowMs: 0, expiresAtMs: maximum,
    random: 1 - Number.EPSILON,
  }), { state: 'expired' });
});

test('invalid classification, delay bounds, attempt counters, clock values and samples fail closed', () => {
  for (const overrides of [
    { failedAttemptIndex: -1 }, { failedAttemptIndex: 0.5 }, { failedAttemptIndex: Number.MAX_VALUE },
    { maxAttempts: 0 }, { maxAttempts: 1.5 },
    { baseDelayMs: 0 }, { baseDelayMs: 0.5 }, { maxDelayMs: 7 }, { maxDelayMs: Infinity },
    { nowMs: -1 }, { nowMs: 1.5 }, { expiresAtMs: Infinity },
    { random: -0.01 }, { random: 1 }, { random: NaN }, { random: '0.5' },
  ]) {
    assert.throws(() => retry(overrides), RangeError);
  }
  assert.throws(() => retry({ retryable: 1 }), TypeError);
  assert.throws(() => retry({ retryable: undefined }), TypeError);
});
