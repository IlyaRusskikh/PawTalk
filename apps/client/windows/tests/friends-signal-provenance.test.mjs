import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertVerifiedSignalAttestation, verifySignalAttestationCommand } from
  '../scripts/verify-friends-signal-provenance.mjs';

const run = 'https://github.com/signalapp/libsignal/actions/runs/45475493216/attempts/1';
function verified() {
  return [{ verificationResult: {
    signature: { certificate: { runInvocationURI: run } },
    statement: {
      predicateType: 'https://slsa.dev/provenance/v1',
      subject: [{ name: '@signalapp+libsignal-client.node', digest: {
        sha256: '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3',
      } }],
      predicate: {
        runDetails: { metadata: { invocationId: run } },
        buildDefinition: { resolvedDependencies: [{
          uri: 'git+https://github.com/signalapp/libsignal@refs/tags/v0.108.7',
          digest: { gitCommit: '68ba4f58a6c41553ac31c955d34d961b181e062b' },
        }] },
      },
    },
  } }];
}

test('Signal source run must match the verified certificate even when the statement is correct', () => {
  const report = verified();
  assert.doesNotThrow(() => assertVerifiedSignalAttestation(report));
  report[0].verificationResult.signature.certificate.runInvocationURI =
    'https://github.com/signalapp/libsignal/actions/runs/1/attempts/1';
  assert.throws(() => assertVerifiedSignalAttestation(report), /Signal certificate run differs/);
});

test('Signal statement cannot claim a different run than the pinned certificate', () => {
  const report = verified();
  report[0].verificationResult.statement.predicate.runDetails.metadata.invocationId =
    'https://github.com/signalapp/libsignal/actions/runs/1/attempts/1';
  assert.throws(() => assertVerifiedSignalAttestation(report));
});

test('Signal attestation retries only a verifier timeout with the identical pinned request', () => {
  const calls = [];
  const binary = 'C:\\pinned\\signal.node';
  const bundle = 'C:\\pinned\\bundle.json';
  const directory = 'C:\\pinned';
  const fakeSpawn = (command, args, options) => {
    calls.push({ command, args, options });
    return calls.length === 1 ? { error: Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }) } :
      { status: 0, stdout: JSON.stringify(verified()) };
  };
  assert.deepEqual(verifySignalAttestationCommand(binary, bundle, directory, fakeSpawn), verified());
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0], calls[1]);
  assert.deepEqual(calls[0].args.slice(0, 5), ['attestation', 'verify', binary, '--bundle', bundle]);
  assert.equal(calls[0].options.env.GH_CONFIG_DIR, directory);
  let failures = 0;
  assert.throws(() => verifySignalAttestationCommand(binary, bundle, directory, () => {
    failures += 1;
    return { status: 1, stderr: 'unverified' };
  }), /Signal release attestation failed/);
  assert.equal(failures, 1);
});
