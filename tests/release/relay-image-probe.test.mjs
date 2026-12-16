import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { exactIndexDigest, exactImageObservation, verifyExactImageEvidence } from '../../tooling/release/relay-image-probe.mjs';
import { pendingRelayQualification, validatePendingRelayQualification } from '../../tooling/release/relay-qualification.mjs';

const manifest = (arch, char) => ({platform: {architecture: arch}, digest: 'sha256:' + char.repeat(64)});
const indexRaw = Buffer.from(JSON.stringify({manifests: [manifest('amd64', 'a'), manifest('arm64', 'b')]}));
const source = {sourceSha: 'c'.repeat(40), sourceRun: 123, sourceAttempt: 1};
const runtime = {status: 0, stdout: 'pawtalk-relay-wipe-v1\n', stderr: ''};

test('exact OCI index runtime result creates only a pending receipt and matching evidence hash', () => {
  const imageDigest = 'sha256:' + createHash('sha256').update(indexRaw).digest('hex');
  assert.equal(exactIndexDigest(indexRaw), imageDigest);
  const probe = exactImageObservation({indexRaw, registryRaw: indexRaw, runtime, ...source});
  assert.equal(probe.evidence.imageDigest, imageDigest);
  assert.equal(probe.observation.evidenceSha256, createHash('sha256').update(probe.bytes).digest('hex'));
  const pending = pendingRelayQualification({imageDigest, protocol: 3, observations: [probe.observation]});
  assert.equal(pending.status, 'pending');
  assert.equal(pending.checks[0].result, 'pass');
  assert.ok(pending.checks.slice(1).every(check => check.result === 'missing'));
  assert.deepEqual(validatePendingRelayQualification(pending), pending);
  assert.deepEqual(verifyExactImageEvidence(pending, probe.bytes), probe.evidence);
  assert.throws(() => verifyExactImageEvidence(pending, Buffer.concat([probe.bytes, Buffer.from(' ')])));
});

test('wrong registry bytes, incomplete index and nonmatching protocol output cannot pass', () => {
  assert.throws(() => exactImageObservation({indexRaw, registryRaw: Buffer.from('{}'), runtime, ...source}));
  assert.throws(() => exactIndexDigest(Buffer.from(JSON.stringify({manifests: [manifest('amd64', 'a')]}))));
  assert.throws(() => exactIndexDigest(Buffer.from(JSON.stringify({manifests: [manifest('amd64', 'a'), manifest('arm64', 'INVALID')]}))));
  for (const failed of [
    {...runtime, status: 1}, {...runtime, stdout: 'different\n'}, {...runtime, stderr: 'error'},
  ]) {
    const probe = exactImageObservation({indexRaw, registryRaw: indexRaw, runtime: failed, ...source});
    assert.equal(probe.evidence.result, 'fail');
    const denied = pendingRelayQualification({imageDigest: probe.evidence.imageDigest, protocol: 3,
      observations: [probe.observation]});
    assert.equal(denied.status, 'denied');
  }
});
