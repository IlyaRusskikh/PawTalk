import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, stat } from 'node:fs/promises';
import path from 'node:path';

// Installs the unmodified stock-shaped candidate on an ephemeral hosted runner.
// Update/downgrade compatibility and Friends UI remain separate gates.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.GITHUB_ACTIONS, 'true');
assert.equal(process.env.CI, 'true');
assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_QA, 'qualified-native-candidate');
assert.ok(path.isAbsolute(process.env.RUNNER_TEMP ?? ''), 'Hosted runner temp directory required');
const root = path.resolve(import.meta.dirname, '../../../..');
const version = JSON.parse(await readFile(path.join(root, 'apps/client/windows/package.json'))).version;
const output = path.join(root, 'release/friends-stock-qa');
const installer = path.join(output, `PawTalk Setup ${version}.exe`);
assert.ok((await stat(installer)).size > 0);
const work = await mkdtemp(path.join(process.env.RUNNER_TEMP, 'pawtalk-friends-stock-install-'));
const installed = path.join(work, 'installed');
const result = spawnSync(installer, ['/S', `/D=${installed}`], {
  cwd: work, windowsHide: true, encoding: 'utf8', timeout: 120000,
  maxBuffer: 1024 * 1024,
});
if (result.error) throw result.error;
assert.equal(result.status, 0, `Stock candidate install failed: ${result.stderr}`);
assert.ok((await stat(path.join(installed, 'PawTalk.exe'))).size > 0);
const verify = path.join(root, 'apps/client/windows/scripts/verify-friends-stock-candidate.mjs');
for (const packageDir of [path.join(output, 'win-unpacked'), installed]) {
  const check = spawnSync(process.execPath, [verify, packageDir], {
    cwd: root, encoding: 'utf8', windowsHide: true, timeout: 90000,
    maxBuffer: 1024 * 1024,
  });
  if (check.error) throw check.error;
  assert.equal(check.status, 0, `Stock candidate verification failed: ${check.stderr}`);
  assert.equal(JSON.parse(check.stdout.trim()).result, 'FRIENDS_STOCK_CANDIDATE_NATIVE_PASS');
}
// After the native confirmation modal, a headless runner cannot reliably
// reactivate that same window. Reopen the installed app with the same profile
// to verify durable identity and Signal state under a fresh foreground lease.
let initialProfileId;
let initialRootContainer;
let initialMarkerContainer;
const rootCredentialFile = path.join(work, 'profile', 'credentials',
  `${createHash('sha256').update('pawtalk:friends:root:v1').digest('hex')}.secret`);
const markerCredentialFile = profileId => path.join(work, 'profile', 'credentials',
  `${createHash('sha256').update(`pawtalk:paw-lock-registered:v1:${profileId}`).digest('hex')}.secret`);
async function protectedContainer(file) {
  try {
    const bytes = await readFile(file);
    return { length: bytes.length, digest: createHash('sha256').update(bytes).digest('hex'),
      direct: bytes.subarray(0, 21).toString('ascii') === 'PAWTALK-FRIENDS-DPAPI' };
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}
for (const [phase, marker] of [
  ['initialize', 'FRIENDS_STOCK_INSTALLED_MAIN_APPLY_PASS'],
  ['reopen', 'FRIENDS_STOCK_INSTALLED_MAIN_REOPEN_PASS'],
]) {
  const mainCheck = spawnSync(process.execPath,
    [path.join(root, 'apps/client/windows/scripts/verify-friends-stock-main.mjs'), installed,
      path.join(work, 'profile'), phase, ...(initialProfileId ? [initialProfileId] : [])], {
      cwd: root, encoding: 'utf8', windowsHide: true, timeout: 120000,
      maxBuffer: 1024 * 1024,
    });
  if (mainCheck.error) throw mainCheck.error;
  const currentRootContainer = await protectedContainer(rootCredentialFile);
  const currentMarkerContainer = initialProfileId ? await protectedContainer(markerCredentialFile(initialProfileId)) : null;
  const rootEvidence = phase === 'reopen' ? {
    rootContainerPresent: currentRootContainer !== null,
    rootContainerUnchanged: initialRootContainer !== null && currentRootContainer?.digest === initialRootContainer.digest,
    rootContainerSize: currentRootContainer?.length,
    directProtection: currentRootContainer?.direct,
    markerContainerPresent: currentMarkerContainer !== null,
    markerContainerUnchanged: initialMarkerContainer !== null && currentMarkerContainer?.digest === initialMarkerContainer.digest,
    markerContainerSize: currentMarkerContainer?.length,
    markerDirectProtection: currentMarkerContainer?.direct,
  } : null;
  assert.equal(mainCheck.status, 0,
    `Installed Friends Main ${phase} verification failed: ${JSON.stringify(rootEvidence)} ${mainCheck.stderr}`);
  const observation = JSON.parse(mainCheck.stdout.trim());
  assert.equal(observation.result, marker);
  assert.match(observation.profileId ?? '', /^[a-f0-9]{64}$/u);
  if (phase === 'initialize') {
    initialProfileId = observation.profileId;
    initialRootContainer = currentRootContainer;
    initialMarkerContainer = await protectedContainer(markerCredentialFile(initialProfileId));
    assert.ok(initialRootContainer?.direct, 'Fresh installed Friends root did not use direct DPAPI');
    assert.equal(initialRootContainer.digest, observation.rootContainerDigestBeforeExit,
      'Installed Friends root container changed between successful setup and Main process exit');
    assert.equal(initialMarkerContainer?.digest, observation.markerContainerDigestBeforeExit,
      'Installed Friends access marker changed between successful setup and Main process exit');
    const policyDirectory = path.join(work, 'profile', 'paw-lock');
    const setting = JSON.parse(await readFile(path.join(policyDirectory, `${initialProfileId}.json`), 'utf8'));
    const policyMarker = JSON.parse(await readFile(path.join(policyDirectory, `${initialProfileId}.migrated`), 'utf8'));
    assert.deepEqual(setting, { version: 1, profileId: initialProfileId, setting: 'off', idleMinutes: 5 },
      'Fresh installed Friends profile did not persist its Paw access setting');
    assert.deepEqual(policyMarker, { version: 1, profileId: initialProfileId },
      'Fresh installed Friends profile did not persist its Paw access marker');
  } else assert.equal(observation.profileId, initialProfileId);
}
const installerSha256 = createHash('sha256').update(await readFile(installer)).digest('hex');
console.log(JSON.stringify({ result: 'FRIENDS_STOCK_INSTALLED_NATIVE_PASS',
  installerSha256, installed, updateDowngradeQualified: false, stockFriendsUIQualified: false,
  stockFriendsMainQualified: true }));
