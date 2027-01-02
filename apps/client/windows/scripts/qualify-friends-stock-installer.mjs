import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { requiredRelayE2EFields } from './record-friends-source-candidate.mjs';

// Installs the unmodified stock-shaped candidate on an ephemeral hosted runner.
// Update/downgrade compatibility and Friends UI remain separate gates.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.GITHUB_ACTIONS, 'true');
assert.equal(process.env.CI, 'true');
assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_QA, 'qualified-native-candidate');
const sourceStage = process.env.PAWTALK_FRIENDS_SOURCE_ACTIVE_QA === 'source-stage-e2e';
const ordinaryStage = process.env.PAWTALK_FRIENDS_ORDINARY_ACTIVE_QA === 'source-stage-e2e';
const ownContentQA = process.env.PAWTALK_DM03_INSTALLED_QA === 'persistent-content';
assert.ok(!ownContentQA || !ordinaryStage, 'DM-03 requires an unpublished QA profile');
assert.ok(process.env.PAWTALK_FRIENDS_SOURCE_ACTIVE_QA === undefined || sourceStage,
  'Unqualified Friends source-stage QA request');
assert.ok(process.env.PAWTALK_FRIENDS_ORDINARY_ACTIVE_QA === undefined || ordinaryStage,
  'Unqualified ordinary Friends QA request');
assert.ok(!sourceStage || !ordinaryStage, 'Friends qualification modes must be exclusive');
if (sourceStage || ordinaryStage) assert.equal(process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE, 'prepared-source-native');
assert.ok(path.isAbsolute(process.env.RUNNER_TEMP ?? ''), 'Hosted runner temp directory required');
const root = path.resolve(import.meta.dirname, '../../../..');
const version = JSON.parse(await readFile(path.join(root, 'apps/client/windows/package.json'))).version;
const output = path.join(root, ordinaryStage ? 'release' : sourceStage ?
  'release/friends-source-active-qa' : 'release/friends-stock-qa');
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
  const packageReport = JSON.parse(check.stdout.trim());
  assert.equal(packageReport.result, 'FRIENDS_STOCK_CANDIDATE_NATIVE_PASS');
  assert.equal(packageReport.sourceStageQualified, sourceStage || ordinaryStage);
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
  assert.equal(observation.renderedUI?.profileIdVisible, true,
    'Installed Friends profile did not render its own identity');
  assert.ok(observation.renderedUI?.heading, 'Installed Friends profile heading did not render');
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
  } else {
    assert.equal(observation.profileId, initialProfileId);
    assert.equal(rootEvidence.rootContainerUnchanged, true,
      'Installed Friends root container changed on reopen');
    assert.equal(rootEvidence.markerContainerUnchanged, true,
      'Installed Friends access marker changed on reopen');
    assert.equal(rootEvidence.directProtection, true);
    assert.equal(rootEvidence.markerDirectProtection, true);
  }
}
// A second independent Windows userData root must produce a distinct Friends
// identity and pass the same installed Main/renderer reopen path. This tests
// profile isolation without injecting test-only credentials into Main.
const secondProfileDir = path.join(work, 'profile-two');
let secondProfileId;
let secondRootContainer;
let secondMarkerContainer;
for (const [phase, marker] of [
  ['initialize', 'FRIENDS_STOCK_INSTALLED_MAIN_APPLY_PASS'],
  ['reopen', 'FRIENDS_STOCK_INSTALLED_MAIN_REOPEN_PASS'],
]) {
  const secondCheck = spawnSync(process.execPath,
    [path.join(root, 'apps/client/windows/scripts/verify-friends-stock-main.mjs'), installed,
      secondProfileDir, phase, ...(secondProfileId ? [secondProfileId] : [])], {
      cwd: root, encoding: 'utf8', windowsHide: true, timeout: 120000,
      maxBuffer: 1024 * 1024,
    });
  if (secondCheck.error) throw secondCheck.error;
  assert.equal(secondCheck.status, 0, `Second installed Friends profile ${phase} failed: ${secondCheck.stderr}`);
  const observation = JSON.parse(secondCheck.stdout.trim());
  assert.equal(observation.result, marker);
  assert.equal(observation.renderedUI?.profileIdVisible, true);
  if (phase === 'initialize') {
    secondProfileId = observation.profileId;
    assert.match(secondProfileId ?? '', /^[a-f0-9]{64}$/u);
    assert.notEqual(secondProfileId, initialProfileId, 'Independent installed profiles share a Friends identity');
    secondRootContainer = await protectedContainer(path.join(secondProfileDir, 'credentials',
      `${createHash('sha256').update('pawtalk:friends:root:v1').digest('hex')}.secret`));
    secondMarkerContainer = await protectedContainer(path.join(secondProfileDir, 'credentials',
      `${createHash('sha256').update(`pawtalk:paw-lock-registered:v1:${secondProfileId}`).digest('hex')}.secret`));
    assert.equal(secondRootContainer?.direct, true, 'Second installed Friends root did not use direct DPAPI');
    assert.equal(secondMarkerContainer?.direct, true, 'Second installed Friends marker did not use direct DPAPI');
  } else {
    assert.equal(observation.profileId, secondProfileId);
    const rootAfterReopen = await protectedContainer(path.join(secondProfileDir, 'credentials',
      `${createHash('sha256').update('pawtalk:friends:root:v1').digest('hex')}.secret`));
    const markerAfterReopen = await protectedContainer(path.join(secondProfileDir, 'credentials',
      `${createHash('sha256').update(`pawtalk:paw-lock-registered:v1:${secondProfileId}`).digest('hex')}.secret`));
    assert.equal(rootAfterReopen?.digest, secondRootContainer?.digest,
      'Second installed Friends root container changed on reopen');
    assert.equal(markerAfterReopen?.digest, secondMarkerContainer?.digest,
      'Second installed Friends marker container changed on reopen');
  }
}
// Exercise the installed Main fail-closed path with a restrictive policy while
// this QA candidate has no qualified Hello module. This disposable policy is
// test input, not a substitute for an interactive Hello enablement check.
const pawSettingFile = path.join(work, 'profile', 'paw-lock', `${initialProfileId}.json`);
const offSettingBytes = await readFile(pawSettingFile);
const rootBeforePawLock = await protectedContainer(rootCredentialFile);
const markerBeforePawLock = await protectedContainer(markerCredentialFile(initialProfileId));
try {
  await writeFile(pawSettingFile, JSON.stringify({ version: 1, profileId: initialProfileId,
    setting: 'on', idleMinutes: 5 }));
  const lockedCheck = spawnSync(process.execPath,
    [path.join(root, 'apps/client/windows/scripts/verify-friends-stock-main.mjs'), installed,
      path.join(work, 'profile'), 'paw-locked', initialProfileId], {
      cwd: root, encoding: 'utf8', windowsHide: true, timeout: 120000, maxBuffer: 1024 * 1024,
    });
  if (lockedCheck.error) throw lockedCheck.error;
  assert.equal(lockedCheck.status, 0, `Installed Paw Lock fallback failed: ${lockedCheck.stderr}`);
  assert.equal(JSON.parse(lockedCheck.stdout.trim()).result, 'FRIENDS_STOCK_INSTALLED_PAW_LOCKED_PASS');
  assert.deepEqual(await protectedContainer(rootCredentialFile), rootBeforePawLock,
    'Unavailable Hello changed the Friends root');
  assert.deepEqual(await protectedContainer(markerCredentialFile(initialProfileId)), markerBeforePawLock,
    'Unavailable Hello changed the Paw profile marker');
} finally {
  await writeFile(pawSettingFile, offSettingBytes);
}
// Reuse the two independently initialized installed profiles for the full
// stock Main/preload ↔ protected Go Relay ↔ embedded JetStream path. The alias
// exists only on this disposable hosted Windows runner; it is not evidence of
// reachability over the public Internet.
assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch');
const alias = '11.254.255.253';
const interfaceResult = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
  "(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -eq 'Loopback Pseudo-Interface 1' } | Select-Object -First 1).InterfaceIndex"],
{ windowsHide: true, encoding: 'utf8', timeout: 10000 });
if (interfaceResult.error) throw interfaceResult.error;
assert.equal(interfaceResult.status, 0, `Disposable route interface unavailable: ${interfaceResult.stderr}`);
const interfaceIndex = Number(interfaceResult.stdout.trim());
assert.ok(Number.isInteger(interfaceIndex) && interfaceIndex > 0, 'Disposable route interface is invalid');
const aliasCommand = (verb, extra = '') => spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
  `${verb} -InterfaceIndex ${interfaceIndex} -IPAddress ${alias} -PolicyStore ActiveStore ${extra} -ErrorAction Stop | Out-Null`],
{ windowsHide: true, encoding: 'utf8', timeout: 15000 });
const added = aliasCommand('New-NetIPAddress', '-PrefixLength 32 -SkipAsSource $true');
if (added.error) throw added.error;
assert.equal(added.status, 0, `Could not establish disposable stock Relay route: ${added.stderr}`);
let installedRelayEvidence = null;
try {
  const hostsFile = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
  const originalHosts = await readFile(hostsFile);
  const syntheticName = 'relay.pawtalk.net';
  try {
    await writeFile(hostsFile, Buffer.concat([originalHosts,
      Buffer.from(`\r\n${alias} ${syntheticName} ${syntheticName}. # pawtalk-stock-qa\r\n`, 'ascii')]));
    // The production transport uses the OS resolver on the absolute DNS name.
    // Confirm that the runner, not an injected Client resolver, reaches alias.
    const lookup = spawnSync(process.execPath, ['-e',
      `require('node:dns').lookup('${syntheticName}.', { all: true }, (error, answers) => { if (error) throw error; console.log(JSON.stringify(answers)); })`],
    { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 10000 });
    if (lookup.error) throw lookup.error;
    assert.equal(lookup.status, 0, `Disposable DNS mapping failed: ${lookup.stderr}`);
    assert.ok(JSON.parse(lookup.stdout.trim()).some(answer => answer.address === alias && answer.family === 4),
      `The ordinary absolute-name resolver did not return the disposable alias: ${lookup.stdout}`);
    const relayCheck = spawnSync('go', ['test', '.', '-run', '^TestStockInstalledFriendsRelayWindows$', '-count=1', '-v', ownContentQA ? '-timeout=10m' : '-timeout=7m'], {
      cwd: path.join(root, 'apps/server'), encoding: 'utf8', windowsHide: true, timeout: ownContentQA ? 660000 : 540000, maxBuffer: 8 * 1024 * 1024,
      env: { ...process.env, PAWTALK_FRIENDS_STOCK_RELAY_E2E: '1', PAWTALK_FRIENDS_STOCK_INSTALLED: installed,
        ...(ownContentQA && { PAWTALK_DM03_INSTALLED_SIBLING_PROFILE: path.join(work, 'profile-sibling') }),
        PAWTALK_FRIENDS_STOCK_PROFILE_ONE: path.join(work, 'profile'), PAWTALK_FRIENDS_STOCK_PROFILE_TWO: secondProfileDir },
    });
    if (relayCheck.error) throw relayCheck.error;
    assert.equal(relayCheck.status, 0, `Installed stock Relay Go qualification failed:\n${relayCheck.stdout}\n${relayCheck.stderr}`);
    assert.match(relayCheck.stdout, /FRIENDS_STOCK_INSTALLED_RELAY_E2E_PASS/u,
      `Installed stock Relay qualification did not produce its exact success marker:\n${relayCheck.stdout}`);
    assert.match(relayCheck.stdout, /--- PASS: TestStockInstalledFriendsRelayWindows/u,
      'Installed stock Relay Go test did not pass');
    const reportLine = relayCheck.stdout.split(/\r?\n/u)
      .find(line => line.includes('{"result":"FRIENDS_STOCK_INSTALLED_RELAY_E2E_PASS"'));
    assert.ok(reportLine, 'Installed stock Relay did not report rendered conversation evidence');
    const report = JSON.parse(reportLine.slice(reportLine.indexOf('{')));
    if (ownContentQA) {
      assert.match(report.linkedSibling?.siblingDeviceId ?? '', /^[a-f0-9]{64}$/u);
      assert.notEqual(report.linkedSibling.siblingDeviceId, report.linkedSibling.firstDeviceId);
      assert.equal(report.linkedSibling.profileId, initialProfileId);
    }
    assert.equal(report.renderedConversationUIQualified, true,
      'Installed stock Relay did not render the authenticated text in Friends');
    assert.equal(report.pendingPreviewIPCQualified, true,
      'Installed stock Relay did not expose an addressed JPEG before the original download');
    assert.equal(report.pendingPreviewUIQualified, true,
      'Installed stock Relay did not render the addressed JPEG before the original download');
    for (const field of requiredRelayE2EFields) {
      assert.equal(report[field], true, `Installed stock Relay did not qualify ${field}`);
    }
    installedRelayEvidence = Object.fromEntries(requiredRelayE2EFields.map(field => [field, report[field]]));
    if (ownContentQA) installedRelayEvidence.installedSiblingRouteQualified = true;
  } finally {
    await writeFile(hostsFile, originalHosts);
  }
} finally {
  const removed = aliasCommand('Remove-NetIPAddress', '-Confirm:$false');
  if (removed.error) throw removed.error;
  assert.equal(removed.status, 0, `Could not remove disposable stock Relay route: ${removed.stderr}`);
}
const installerSha256 = createHash('sha256').update(await readFile(installer)).digest('hex');
assert.ok(installedRelayEvidence, 'Installed Relay evidence was not recorded');
console.log(JSON.stringify({ result: 'FRIENDS_STOCK_INSTALLED_NATIVE_PASS',
  installerSha256, installed, updateDowngradeQualified: false, stockFriendsUIQualified: false,
  stockFriendsMainQualified: true, installedProfilesQualified: 2, renderedProfileUIQualified: true,
  ...installedRelayEvidence,
  relayE2EQualified: true, sourceStageQualified: sourceStage || ordinaryStage,
  relaySyntheticPublicAliasOnly: true, relayInternetReachabilityQualified: false }));
