import test from 'node:test';
import assert from 'node:assert/strict';
import {
  pendingRelayQualification, requiredRelayChecks, validatePendingRelayQualification,
  validatePendingRelayCandidate,
} from '../../tooling/release/relay-qualification.mjs';

const digest = 'sha256:' + 'a'.repeat(64);
const observed = (id, result = 'pass') => ({
  id, result, imageDigest: digest, sourceSha: 'b'.repeat(40), sourceRun: 123,
  sourceAttempt: 1, evidenceSha256: 'c'.repeat(64),
});

test('diagnostic observations are bound to the exact prepared Server source and image', () => {
  const receipt = pendingRelayQualification({imageDigest: digest, protocol: 3,
    observations: [observed(requiredRelayChecks[0])]});
  const candidate = {repository: 'IlyaRusskikh/PawTalk', component: 'server',
    sha: 'b'.repeat(40), run: 123, attempt: 1,
    files: {'server-image.tar': {sha256: 'd'.repeat(64), size: 42}}};
  assert.deepEqual(validatePendingRelayCandidate(receipt, candidate, digest), receipt);
  assert.deepEqual(validatePendingRelayCandidate(receipt,
    {...candidate, run: '123', attempt: '1'}, digest), receipt);
  for (const changed of [
    {...candidate, sha: 'e'.repeat(40)}, {...candidate, run: 124},
    {...candidate, attempt: 2}, {...candidate, repository: 'someone/else'},
    {...candidate, files: {}},
    {...candidate, run: '0123'}, {...candidate, attempt: '1.0'},
    {...candidate, run: '9007199254740992'},
  ]) assert.throws(() => validatePendingRelayCandidate(receipt, changed, digest));
  assert.throws(() => validatePendingRelayCandidate(receipt, candidate, 'sha256:' + 'e'.repeat(64)));
  assert.throws(() => validatePendingRelayCandidate({...receipt, status: 'qualified'}, candidate, digest));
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
