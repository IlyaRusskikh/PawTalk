import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyFriendsNativePreflightReceipt } from
  '../../tooling/release/verify-friends-native-preflight.mjs';

const digest = 'a'.repeat(64);
const env = { GITHUB_REPOSITORY: 'IlyaRusskikh/PawTalk',
  GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REF: 'refs/heads/main',
  GITHUB_SHA: 'b'.repeat(40), GITHUB_RUN_ID: '1234', GITHUB_RUN_ATTEMPT: '2' };
const receipt = { version: 1,
  scope: 'dormant source-qualified native assets for ordinary Client packaging',
  githubRunId: env.GITHUB_RUN_ID, githubRunAttempt: env.GITHUB_RUN_ATTEMPT,
  githubHeadSha: env.GITHUB_SHA, productionActivation: false,
  pawLockActivation: false,
  sourceCommit: '68ba4f58a6c41553ac31c955d34d961b181e062b',
  sourceArchiveSha256: '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec',
  sqlcipherVersion: '4.20.0', opensslVersion: '3.5.9', electronVersion: '45.2.1',
  cargoLockSha256: 'd8ce6f809ccfb56129c53311284904eacf1d56ba391492c21db26e99428c8326',
  sqlcipherArchiveSha256: '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d',
  opensslArchiveSha256: '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a',
  signalLinkerMapSha256: digest,
  signalNativeSha256: digest, storageSha256: digest,
  dpapiSha256: digest, helloSha256: digest,
  signalRuntimeClosureSha256: digest,
  stageTreeSha256: digest };

test('Friends Preflight requires same-run pinned native receipt on trusted main', () => {
  assert.doesNotThrow(() => verifyFriendsNativePreflightReceipt(receipt, env));
  for (const [changedReceipt, changedEnv] of [
    [{ ...receipt, githubHeadSha: 'c'.repeat(40) }, env],
    [{ ...receipt, githubRunAttempt: '1' }, env],
    [{ ...receipt, signalNativeSha256: 'invalid' }, env],
    [{ ...receipt, helloSha256: 'invalid' }, env],
    [{ ...receipt, sqlcipherArchiveSha256: digest }, env],
    [{ ...receipt, sqlcipherVersion: '4.19.0' }, env],
    [{ ...receipt, productionActivation: true }, env],
    [{ ...receipt, pawLockActivation: true }, env],
    [receipt, { ...env, GITHUB_REF: 'refs/heads/other' }],
    [receipt, { ...env, GITHUB_EVENT_NAME: 'pull_request' }],
  ]) assert.throws(() => verifyFriendsNativePreflightReceipt(changedReceipt, changedEnv));
});
