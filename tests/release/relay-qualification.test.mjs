import test from 'node:test';
import assert from 'node:assert/strict';
import {
  pendingRelayQualification, requiredRelayChecks, validatePendingRelayQualification,
} from '../../tooling/release/relay-qualification.mjs';

const digest = 'sha256:' + 'a'.repeat(64);
const observed = (id, result = 'pass') => ({
  id, result, imageDigest: digest, sourceSha: 'b'.repeat(40), sourceRun: 123,
  sourceAttempt: 1, evidenceSha256: 'c'.repeat(64),
});

test('legacy artifact and even all reported passes remain pending without authenticated evidence', () => {
  const legacy = pendingRelayQualification({imageDigest: digest, protocol: 3});
  assert.equal(legacy.status, 'pending');
  assert.deepEqual(legacy.checks.map(check => check.result), requiredRelayChecks.map(() => 'missing'));
  assert.deepEqual(validatePendingRelayQualification(legacy), legacy);
  const reported = pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: requiredRelayChecks.map(id => observed(id))});
  assert.equal(reported.status, 'pending');
  assert.deepEqual(validatePendingRelayQualification(reported), reported);
});

test('a failed check denies; a forged ready state or contradictory status is rejected', () => {
  const denied = pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: [observed(requiredRelayChecks[0], 'fail')]});
  assert.equal(denied.status, 'denied');
  assert.deepEqual(validatePendingRelayQualification(denied), denied);
  for (const status of ['ready', 'qualified', 'pending']) {
    assert.throws(() => validatePendingRelayQualification({...denied, status}));
  }
});

test('exact image, protocol, checks and evidence references are required', () => {
  for (const imageDigest of ['sha256:' + 'A'.repeat(64), 'sha256:' + 'a'.repeat(63), 'other']) {
    assert.throws(() => pendingRelayQualification({imageDigest, protocol: 3}));
  }
  for (const protocol of [0, true, 65536, 1.5]) assert.throws(() => pendingRelayQualification({imageDigest: digest, protocol}));
  assert.throws(() => pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: [observed('unknown-check')]}));
  assert.throws(() => pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: [observed(requiredRelayChecks[0]), observed(requiredRelayChecks[0])]}));
  assert.throws(() => pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: [{...observed(requiredRelayChecks[0]), imageDigest: 'sha256:' + 'd'.repeat(64)}]}));
  assert.throws(() => pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: [{...observed(requiredRelayChecks[0]), sourceRun: 0}]}));
  const receipt = pendingRelayQualification({imageDigest: digest, protocol: 3});
  for (const changed of [
    {...receipt, status: 'qualified'},
    {...receipt, image: 'other/server'},
    {...receipt, checks: receipt.checks.slice(1)},
    {...receipt, checks: [{id: requiredRelayChecks[0], result: 'pass'}, ...receipt.checks.slice(1)]},
    {...receipt, checks: receipt.checks.toReversed()},
    {...receipt, claim: true},
  ]) assert.throws(() => validatePendingRelayQualification(changed));
});
