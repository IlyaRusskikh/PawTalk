// Checks the source-native receipt inside the exact Client license archive that
// Release Preflight signs. The producing Windows job has already installed and
// exercised the ordinary Client with these bytes on this same run and SHA.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const hex = /^[a-f0-9]{64}$/u;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceFiles = Object.freeze([
  'THIRD_PARTY_NOTICES.md',
  'licenses/signalapp__libsignal-client.txt',
  'licenses/libsignal-client-acknowledgments.md',
  'licenses/SQLCipher.BSD.txt', 'licenses/OpenSSL.APACHE2.txt',
  'licenses/npm-runtime.txt',
]);

export function verifyFriendsNativePreflightReceipt(receipt, env) {
  assert.equal(env.GITHUB_REPOSITORY, 'IlyaRusskikh/PawTalk');
  assert.equal(env.GITHUB_EVENT_NAME, 'workflow_dispatch');
  assert.equal(env.GITHUB_REF, 'refs/heads/main');
  assert.match(env.GITHUB_SHA ?? '', /^[a-f0-9]{40}$/u);
  assert.match(env.GITHUB_RUN_ID ?? '', /^[1-9][0-9]*$/u);
  assert.match(env.GITHUB_RUN_ATTEMPT ?? '', /^[1-9][0-9]*$/u);
  assert.equal(receipt.version, 1);
  assert.equal(receipt.scope, 'dormant source-qualified native assets for ordinary Client packaging');
  assert.equal(receipt.githubRunId, env.GITHUB_RUN_ID);
  assert.equal(receipt.githubRunAttempt, env.GITHUB_RUN_ATTEMPT);
  assert.equal(receipt.githubHeadSha, env.GITHUB_SHA);
  assert.equal(receipt.productionActivation, false);
  assert.equal(receipt.pawLockActivation, false);
  assert.equal(receipt.sourceCommit, '68ba4f58a6c41553ac31c955d34d961b181e062b');
  assert.equal(receipt.sourceArchiveSha256,
    '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec');
  assert.equal(receipt.cargoLockSha256,
    'd8ce6f809ccfb56129c53311284904eacf1d56ba391492c21db26e99428c8326');
  assert.equal(receipt.sqlcipherVersion, '4.20.0');
  assert.equal(receipt.opensslVersion, '3.5.9');
  assert.equal(receipt.electronVersion, '45.2.1');
  assert.equal(receipt.sqlcipherArchiveSha256,
    '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d');
  assert.equal(receipt.opensslArchiveSha256,
    '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a');
  for (const key of ['signalLinkerMapSha256', 'signalNativeSha256',
    'storageSha256', 'dpapiSha256', 'helloSha256', 'signalRuntimeClosureSha256',
    'stageTreeSha256']) assert.match(receipt[key] ?? '', hex, key);
}

export async function verifyFriendsNativePreflightArchive(zip, env = process.env) {
  assert.ok(path.isAbsolute(zip), 'Exact Client license archive path required');
  const names = execFileSync('unzip', ['-Z1', zip], { encoding: 'utf8', maxBuffer: 1024 * 1024 })
    .trimEnd().split(/\r?\n/u);
  const receiptName = 'licenses/friends-native-receipt.json';
  assert.equal(names.filter(name => name === receiptName).length, 1,
    'Exactly one source-native receipt required');
  const archiveFile = name => execFileSync('unzip', ['-p', zip, name], { maxBuffer: 8 * 1024 * 1024 });
  const receiptBytes = archiveFile(receiptName);
  assert.ok(receiptBytes.length > 0 && receiptBytes.length < 65536);
  const receipt = JSON.parse(receiptBytes.toString('utf8'));
  verifyFriendsNativePreflightReceipt(receipt, env);
  const root = path.resolve(import.meta.dirname, '../..');
  for (const file of sourceFiles) {
    assert.equal(names.filter(name => name === file).length, 1, `${file} missing or duplicated`);
    assert.equal(sha256(archiveFile(file)), sha256(await readFile(path.join(root, file))),
      `${file} differs from the checked source tree`);
  }
  return receipt;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  assert.equal(process.argv.length, 3,
    'Usage: verify-friends-native-preflight.mjs <absolute-license-zip>');
  const archive = path.resolve(process.argv[2]);
  const receipt = await verifyFriendsNativePreflightArchive(archive);
  console.log(JSON.stringify({ result: 'FRIENDS_NATIVE_PREFLIGHT_RECEIPT_PASS',
    sourceSha: receipt.githubHeadSha, sourceRun: receipt.githubRunId,
    sourceAttempt: receipt.githubRunAttempt, stageTreeSha256: receipt.stageTreeSha256 }));
}
