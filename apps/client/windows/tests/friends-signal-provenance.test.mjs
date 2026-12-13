import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertVerifiedSignalAttestation } from '../scripts/verify-friends-signal-provenance.mjs';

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
