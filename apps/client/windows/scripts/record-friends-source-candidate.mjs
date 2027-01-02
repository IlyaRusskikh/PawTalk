// An opt-in, unpublished record for the exact ordinary installer tested with
// source-built Friends natives. Release Preflight does not consume this record.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { assertFriendsProductionStage } = require('./friends-production-stage.cjs');
const hex = /^[a-f0-9]{64}$/u;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const sourceFiles = Object.freeze([
  'LICENSE', 'THIRD_PARTY_NOTICES.md',
  'licenses/signalapp__libsignal-client.txt',
  'licenses/libsignal-client-acknowledgments.md',
  'licenses/SQLCipher.BSD.txt', 'licenses/OpenSSL.APACHE2.txt',
  'licenses/npm-runtime.txt',
  'apps/client/windows/native/dm-storage/README.md',
  'apps/client/windows/native/dm-storage/tests/qualify-msvc.ps1',
  'apps/client/windows/native/dm-storage/tests/inspect-signal-link-msvc.ps1',
  'apps/client/windows/native/binding.gyp',
  'apps/client/windows/native/paw-lock/hello.cc',
]);
export const requiredRelayE2EFields = Object.freeze([
  'renderedConversationUIQualified', 'pendingPreviewIPCQualified',
  'pendingPreviewUIQualified', 'pendingOriginalFetchZeroQualified',
  'receiptQualified', 'attachmentQualified', 'attachmentReopenQualified',
  'postReopenDeliveryQualified',
]);
export const requiredInstalledRelayEvidence = Object.freeze([
  'stockFriendsMainQualified', 'renderedProfileUIQualified', ...requiredRelayE2EFields,
]);

export function friendsSourceCandidateReceipt({ run, stage, installerSha256, sums,
  licenseZipSha256, sourceDigests, sourceReceiptSha256, storageReceiptSha256,
  ordinary, relay, active }) {
  assert.match(installerSha256, hex);
  assert.match(licenseZipSha256, hex);
  assert.match(sourceReceiptSha256, hex);
  assert.match(storageReceiptSha256, hex);
  assert.equal(sums, `${installerSha256}  PawTalk.Setup.${run.version}.exe`);
  assert.equal(stage.githubRunId, run.id);
  assert.equal(stage.githubRunAttempt, run.attempt);
  assert.equal(stage.githubHeadSha, run.sha);
  assert.equal(stage.productionActivation, false);
  assert.equal(stage.pawLockActivation, false);
  assert.match(stage.stageTreeSha256, hex);
  assert.match(stage.signalLinkerMapSha256, hex);
  assert.match(stage.signalNativeSha256, hex);
  assert.match(stage.storageSha256, hex);
  assert.match(stage.dpapiSha256, hex);
  assert.match(stage.helloSha256, hex);
  assert.deepEqual(Object.keys(sourceDigests).sort(), [...sourceFiles].sort());
  for (const digest of Object.values(sourceDigests)) assert.match(digest, hex);
  assert.equal(ordinary.result, 'FRIENDS_ORDINARY_INSTALLER_ACTIVE_MAIN_PASS');
  assert.equal(ordinary.stockFriendsActivation, true);
  assert.equal(ordinary.installerSha256, installerSha256);
  assert.equal(relay.result, 'FRIENDS_STOCK_INSTALLED_NATIVE_PASS');
  assert.equal(relay.installerSha256, installerSha256);
  assert.equal(relay.sourceStageQualified, true);
  assert.equal(relay.installedProfilesQualified, 2);
  assert.equal(relay.relayE2EQualified, true);
  assert.equal(active.result, 'FRIENDS_STOCK_INSTALLED_NATIVE_PASS');
  assert.equal(active.sourceStageQualified, true);
  assert.equal(active.installedProfilesQualified, 2);
  assert.match(active.installerSha256, hex);
  for (const result of [relay, active]) {
    for (const field of requiredInstalledRelayEvidence) assert.equal(result[field], true,
      `Installed Friends source candidate lacks ${field}`);
    assert.equal(result.stockFriendsUIQualified, false,
      'Installed Friends Main/IPC evidence is not complete UI acceptance');
    assert.equal(result.relaySyntheticPublicAliasOnly, true,
      'Source candidate must not imply public Internet reachability');
    assert.equal(result.relayInternetReachabilityQualified, false,
      'Source candidate must not claim external network reachability');
  }
  return {
    schema: 1,
    scope: 'unpublished ordinary Friends source-native candidate',
    githubRunId: run.id, githubRunAttempt: run.attempt, githubHeadSha: run.sha,
    version: run.version,
    installerSha256, licenseZipSha256,
    sourceDigests, sourceReceiptSha256, storageReceiptSha256,
    nativeStageTreeSha256: stage.stageTreeSha256,
    signalLinkerMapSha256: stage.signalLinkerMapSha256,
    signalNativeSha256: stage.signalNativeSha256,
    storageSha256: stage.storageSha256, dpapiSha256: stage.dpapiSha256,
    helloSha256: stage.helloSha256,
    pawLockActivation: false,
    activeQaInstallerSha256: active.installerSha256,
    installedRelayEvidence: Object.fromEntries(requiredInstalledRelayEvidence.map(field => [field, true])),
    stockFriendsUIQualified: false, relaySyntheticPublicAliasOnly: true,
    relayInternetReachabilityQualified: false,
    releaseEligible: false,
  };
}

async function main() {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.env.GITHUB_ACTIONS, 'true');
  assert.equal(process.env.CI, 'true');
  assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch');
  assert.equal(process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
  assert.match(process.env.GITHUB_RUN_ID ?? '', /^[1-9][0-9]*$/u);
  assert.match(process.env.GITHUB_RUN_ATTEMPT ?? '', /^[1-9][0-9]*$/u);
  assert.match(process.env.GITHUB_SHA ?? '', /^[a-f0-9]{40}$/u);
  assert.equal(process.argv.length, 4,
    'Usage: record-friends-source-candidate.mjs <signal-evidence-dir> <storage-work-root>');
  const root = path.resolve(import.meta.dirname, '../../../..');
  const release = path.join(root, 'release');
  const evidence = path.resolve(process.argv[2]);
  const storage = path.resolve(process.argv[3]);
  const version = JSON.parse(await readFile(path.join(root, 'apps/client/windows/package.json'))).version;
  const run = { id: process.env.GITHUB_RUN_ID, attempt: process.env.GITHUB_RUN_ATTEMPT,
    sha: process.env.GITHUB_SHA, version };
  const readJSON = async file => JSON.parse(await readFile(file, 'utf8'));
  const sourceReceipt = await readFile(path.join(evidence, 'result.json'));
  const storageReceipt = await readFile(path.join(storage, 'qualification-result.json'));
  const installer = await readFile(path.join(release, `PawTalk.Setup.${version}.exe`));
  const licenseZip = await readFile(path.join(release, `PawTalk.Licenses.${version}.zip`));
  const sums = (await readFile(path.join(release, 'SHA256SUMS.txt'), 'utf8')).trim();
  const sourceDigests = Object.fromEntries(await Promise.all(sourceFiles.map(async file =>
    [file, sha256(await readFile(path.join(root, file)))])));
  const record = friendsSourceCandidateReceipt({ run,
    stage: assertFriendsProductionStage(path.join(release, 'friends-production-stage')),
    installerSha256: sha256(installer), sums, licenseZipSha256: sha256(licenseZip),
    sourceDigests, sourceReceiptSha256: sha256(sourceReceipt),
    storageReceiptSha256: sha256(storageReceipt),
    ordinary: await readJSON(path.join(evidence, 'ordinary-installed-result.json')),
    relay: await readJSON(path.join(evidence, 'ordinary-relay-result.json')),
    active: await readJSON(path.join(evidence, 'source-active-result.json')) });
  const output = path.join(release, 'friends-source-candidate-unpublished');
  await mkdir(output);
  await Promise.all([
    writeFile(path.join(output, 'receipt.json'), JSON.stringify(record) + '\n', { flag: 'wx' }),
    writeFile(path.join(output, 'signal-source-result.json'), sourceReceipt, { flag: 'wx' }),
    writeFile(path.join(output, 'storage-source-result.json'), storageReceipt, { flag: 'wx' }),
  ]);
  console.log(JSON.stringify({ result: 'FRIENDS_SOURCE_CANDIDATE_RECORDED', receipt: record }));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
