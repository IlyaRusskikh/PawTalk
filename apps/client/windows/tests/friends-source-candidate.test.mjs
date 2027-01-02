import assert from 'node:assert/strict';
import test from 'node:test';
import { friendsSourceCandidateReceipt, requiredInstalledRelayEvidence, sourceFiles } from
  '../scripts/record-friends-source-candidate.mjs';

const digest = 'a'.repeat(64);
const other = 'b'.repeat(64);
const run = { id: '123', attempt: '2', sha: 'c'.repeat(40), version: '0.16.1' };
const stage = { githubRunId: run.id, githubRunAttempt: run.attempt,
  githubHeadSha: run.sha, productionActivation: false, pawLockActivation: false,
  stageTreeSha256: digest, signalLinkerMapSha256: digest,
  signalNativeSha256: digest, storageSha256: digest, dpapiSha256: digest,
  helloSha256: digest };
const ordinary = { result: 'FRIENDS_ORDINARY_INSTALLER_ACTIVE_MAIN_PASS',
  stockFriendsActivation: true, installerSha256: digest };
const relay = { result: 'FRIENDS_STOCK_INSTALLED_NATIVE_PASS',
  installerSha256: digest, sourceStageQualified: true,
  installedProfilesQualified: 2, relayE2EQualified: true,
  ...Object.fromEntries(requiredInstalledRelayEvidence.map(field => [field, true])),
  stockFriendsUIQualified: false, relaySyntheticPublicAliasOnly: true,
  relayInternetReachabilityQualified: false };
const active = { ...relay, installerSha256: other };
const sourceDigests = Object.fromEntries(sourceFiles.map(file => [file, digest]));
const input = { run, stage, installerSha256: digest,
  sums: `${digest}  PawTalk.Setup.${run.version}.exe`, licenseZipSha256: digest,
  sourceDigests, sourceReceiptSha256: digest, storageReceiptSha256: digest,
  ordinary, relay, active };

test('unpublished Friends source candidate binds exact hosted run and installer evidence', () => {
  const record = friendsSourceCandidateReceipt(input);
  assert.equal(record.githubHeadSha, run.sha);
  assert.equal(record.installerSha256, digest);
  assert.equal(record.nativeStageTreeSha256, digest);
  assert.equal(record.helloSha256, digest);
  assert.equal(record.releaseEligible, false);
  assert.deepEqual(Object.keys(record.installedRelayEvidence).sort(),
    [...requiredInstalledRelayEvidence].sort());
  assert.ok(Object.values(record.installedRelayEvidence).every(value => value === true));
  assert.equal(record.stockFriendsUIQualified, false);
  assert.equal(record.relayInternetReachabilityQualified, false);
  assert.deepEqual(Object.keys(record.sourceDigests).sort(), [...sourceFiles].sort());
  for (const bad of [
    { stage: { ...stage, githubHeadSha: 'd'.repeat(40) } },
    { stage: { ...stage, productionActivation: true } },
    { stage: { ...stage, pawLockActivation: true } },
    { sums: `${other}  PawTalk.Setup.${run.version}.exe` },
    { relay: { ...relay, sourceStageQualified: false } },
    { relay: { ...relay, installerSha256: other } },
    { relay: { ...relay, pendingPreviewUIQualified: false } },
    { relay: { ...relay, pendingOriginalFetchZeroQualified: false } },
    { relay: { ...relay, attachmentReopenQualified: false } },
    { relay: { ...relay, relayInternetReachabilityQualified: true } },
    { active: { ...active, installedProfilesQualified: 1 } },
    { active: { ...active, receiptQualified: false } },
    { active: { ...active, postReopenDeliveryQualified: false } },
    { sourceDigests: { ...sourceDigests, 'licenses/OpenSSL.APACHE2.txt': 'bad' } },
  ]) {
    assert.throws(() => friendsSourceCandidateReceipt({ ...input, ...bad }));
  }
});
