import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const { createRelayEnvelopeIdV2, parseRelayEnvelopeIdV2 } = require('../electron/dm-relay-envelope-id.cjs');

test('v2 durable envelope IDs share one opaque event-independent shape', () => {
  const issued = 1_767_225_600_000;
  const first = createRelayEnvelopeIdV2(issued);
  const second = createRelayEnvelopeIdV2(issued);
  assert.match(first, /^[0-9a-f]{64}$/);
  assert.notEqual(first, second);
  assert.equal(parseRelayEnvelopeIdV2(first), issued);
  assert.equal(parseRelayEnvelopeIdV2(second), issued);
  assert.equal(parseRelayEnvelopeIdV2(first.toUpperCase()), null);
  assert.equal(parseRelayEnvelopeIdV2('0'.repeat(64)), null);
});

test('v2 generator rejects unusable clocks', () => {
  for (const clock of [0, -1, 1.5, Number.MAX_SAFE_INTEGER]) {
    assert.throws(() => createRelayEnvelopeIdV2(clock), TypeError);
  }
});
