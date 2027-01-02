import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { cp, lstat, mkdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { friendsStockProbeEnv } from './friends-stock-probe-env.mjs';
import { enableDM04InstalledQAGate } from './dm04-installed-qa-gate.mjs';

// Manual, unpublished Windows qualification. The stock installer and its
// production dependency manifest are never modified by this script.
assert.equal(process.platform, 'win32', 'Windows MSVC qualification only');
assert.equal(process.arch, 'x64', 'Windows x64 qualification only');
const root = path.resolve(import.meta.dirname, '../../../..');
const work = path.join(os.tmpdir(), 'pawtalk-friends-installed-' + randomUUID().replaceAll('-', ''));
const project = path.join(work, 'project');
const output = path.join(work, 'output');
const installed = path.join(work, 'installed');
const run = (file, args, cwd = root) => execFileSync(file, args, {
  cwd, stdio: 'pipe', encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
});
const digest = async file => createHash('sha256').update(await readFile(file)).digest('hex');
const sourceHead = run('git', ['rev-parse', 'HEAD']).trim();
assert.match(sourceHead, /^[a-f0-9]{40}$/);
const selected = ['apps/client/windows/src', 'apps/client/windows/electron',
  'apps/client/windows/tests',
  'apps/client/windows/native', 'apps/client/windows/scripts/friends-installed-msvc-qa.mjs',
  'apps/client/windows/scripts/dm04-installed-qa-gate.mjs',
  'apps/client/windows/scripts/friends-stock-probe-env.mjs',
  'apps/client/windows/assets', 'apps/client/windows/public', 'apps/client/windows/vite.config.ts',
  'shared', 'vite.config.ts', 'package.json', 'THIRD_PARTY_NOTICES.md', 'licenses',
  'LICENSE', 'apps/server/internal/access/catalog.json'];
assert.equal(run('git', ['diff', '--name-only', 'HEAD', '--', ...selected]).trim(), '',
  'QA source inputs must match HEAD');

const native = {
  ordinary: path.join(root, 'apps/client/windows/native/build/Release/pawtalk.node'),
  hello: path.join(project, 'apps/client/windows/native/build/Release/pawtalk_hello.node'),
  dpapi: path.join(root, 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node'),
  storage: path.join(root, 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node'),
};
for (const [name, file] of Object.entries(native)) {
  if (name !== 'hello') assert.ok((await stat(file)).size > 0, `Missing ${file}`);
}
const server = path.join(root, 'resources/server');
assert.ok((await stat(path.join(server, 'bundled-server.json'))).size > 0);
const ordinaryResources = path.join(root, 'release/win-unpacked/resources');
assert.ok((await stat(path.join(root, 'release/win-unpacked/PawTalk.exe'))).size > 0,
  'ordinary unpacked Client must be built before installed QA');
assert.ok(!(await lstat(path.join(ordinaryResources, 'pawtalk_hello.node')).catch(error => {
  if (error.code === 'ENOENT') return null;
  throw error;
})), 'ordinary installer unexpectedly includes unqualified Windows Hello');
await mkdir(project, { recursive: true });
const archive = path.join(work, 'source.tar');
run('git', ['archive', '-o', archive, sourceHead, ...selected]);
run('tar.exe', ['-xf', archive, '-C', project]);
const typingQAGate = await enableDM04InstalledQAGate({
  source: { main: path.join(root, 'apps/client/windows/electron/main.cjs'),
    preload: path.join(root, 'apps/client/windows/electron/preload.cjs') },
  archived: { main: path.join(project, 'apps/client/windows/electron/main.cjs'),
    preload: path.join(project, 'apps/client/windows/electron/preload.cjs') },
});
run('cmd.exe', ['/d', '/s', '/c', 'npm run build']);
assert.equal(run('git', ['diff', '--name-only', 'HEAD', '--', ...selected]).trim(), '',
  'QA inputs changed during renderer build');
await cp(path.join(root, 'apps/client/windows/dist'), path.join(project, 'apps/client/windows/dist'),
  { recursive: true });
await cp(path.join(root, 'node_modules'), path.join(project, 'node_modules'), { recursive: true });
// Compile Hello from the archived HEAD sources in the isolated QA project.
// Never copy a prebuilt Hello addon from the working checkout into the QA installer.
const archivedNative = path.join(project, 'apps/client/windows/native');
const nodeGyp = path.join(project, 'node_modules/node-gyp/bin/node-gyp.js');
assert.ok((await stat(nodeGyp)).isFile(), 'Pinned QA node-gyp is unavailable');
assert.ok((await stat(path.join(archivedNative, 'binding.gyp'))).isFile(),
  'Archived native build definition is unavailable');
run(process.execPath, [nodeGyp, 'rebuild', '--directory', archivedNative], project);
const builtHello = await lstat(native.hello);
assert.ok(builtHello.isFile() && !builtHello.isSymbolicLink() && builtHello.size > 0,
  'Archived Windows Hello addon did not build');

const signalPackages = [
  ['@signalapp/libsignal-client', '0.108.7',
    'sha512-MMpZQi0shs7xEdMOgFjyJDDJZKxilE5S27RdRbT0QCxstbgScLj3l4k4bTFB+u3JKwLH/MI949DV7MyWP2TiYQ=='],
  ['@signalapp/libsignal-client-win32', '0.108.7',
    'sha512-NiT+b41kBb7D8V/mRWaoKD+KZk8MSdE7Lt16ovWs16//Xmv2C8kJbRig3yaCfj2qar/PzE+UEnYUpBzHCu+Saw=='],
  ['@signalapp/types', '0.3.0',
    'sha512-76xr2s0aNbcGOUY9ciy1Qc7t8alGkNYQrpgGmtoBbFl2YGoww+ZW48J8joQit4VmvDV5oLvWk1DGddWwdEAxzQ=='],
  ['node-gyp-build', '4.8.4',
    'sha512-LA4ZjwlnUblHVgq0oBF3Jl/6h/Nvs5fzBLwdEF4nuxnFdsfajde4WfxtJr3CaiH+F6ewcIB/q4jQ4UzPyid+CQ=='],
  ['type-fest', '5.5.0',
    'sha512-PlBfpQwiUvGViBNX84Yxwjsdhd1TUlXr6zjX7eoirtCPIr08NAmxwa+fcYBTeRQxHo9YC9wwF3m9i700sHma8g=='],
  ['zod', '4.3.6',
    'sha512-rftlrkhHZOcjDwkGlnUtZZkvaPHCsDATp4pGpuOOMDaTdDDXF91wuVDJoWoPsKX/3YPQ5fHuF3STjcYyKr+Qhg=='],
  ['buffer', '6.0.3',
    'sha512-FTiCpNxtwiZZHEZbcbTIcZjERVICn9yq/pDFkTl95/AxzD1naBctN7YO68riM/gLSDY7sdrMby8hofADYuuqOA=='],
  ['semver', '7.7.4',
    'sha512-vFKC2IEtQnVhpT78h1Yp8wzwrf8CM+MzKMHGJZfBtzhZNycRFnXsHk6E5TxIkkMsgNS7mdX3AGB7x2QM2di4lA=='],
  ['uuid', '13.0.0',
    'sha512-XQegIaBTVUjSHliKqcnFqYypAd4S+WCYt5NIeRs6w/UAry7z8Y9j5ZwRRL4kzq9U3sD6v+85er9FvkEaBpji2w=='],
  ['tagged-tag', '1.0.0',
    'sha512-yEFYrVhod+hdNyx7g5Bnkkb0G6si8HJurOoOEgC8B/O0uXLHlaey/65KRv6cuWBNhBgHKAROVpc7QyYqE5gFng=='],
  ['base64-js', '1.5.1',
    'sha512-AKpaYlHn8t4SVbOHCy+b5+KKgvR4vrsD8vbvrbiQJps7fKDTkjkDry6ji0rUJjC0kzbNePLwzxq8iypo41qeWA=='],
  ['ieee754', '1.2.1',
    'sha512-dcyqhDvX1C46lXZcVqCpK+FtMRQVdIMN6/Df5js2zouUsqG7I6sFxitIC+7KYK29KdXOLHdu9zL4sFnoVQnqaA=='],
];
const packageRoot = path.join(project, 'node_modules');
for (const [name, version, integrity] of signalPackages) {
  const [pack] = JSON.parse(run('cmd.exe', ['/d', '/s', '/c',
    `npm pack ${name}@${version} --json --pack-destination .`], work));
  assert.equal(pack.integrity, integrity, `${name} tarball changed`);
  const destination = path.join(packageRoot, ...name.split('/'));
  const relative = path.relative(packageRoot, destination);
  assert.ok(relative && !relative.startsWith('..') && !path.isAbsolute(relative));
  const inherited = await lstat(destination).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  if (inherited) {
    assert.ok(inherited.isDirectory() && !inherited.isSymbolicLink(), `${name} is not a QA-local directory`);
    const canonicalRelative = path.relative(await realpath(packageRoot), await realpath(destination));
    assert.ok(canonicalRelative && !canonicalRelative.startsWith('..') &&
      !path.isAbsolute(canonicalRelative), `${name} escapes the QA project`);
    await rm(destination, { recursive: true });
  }
  await mkdir(destination, { recursive: true });
  run('tar.exe', ['-xzf', path.join(work, pack.filename), '-C', destination,
    '--strip-components=1']);
  assert.equal(JSON.parse(await readFile(path.join(destination, 'package.json'), 'utf8')).version, version);
}
const signal = path.join(project, 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64',
  '@signalapp+libsignal-client.node');
assert.equal(await digest(signal), '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3');

const currentManifest = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
await writeFile(path.join(project, 'package.json'), JSON.stringify({
  name: 'pawtalk-friends-installed-qa', productName: 'PawTalk Friends Installed QA',
  version: '0.0.1', private: true, type: 'module', license: 'AGPL-3.0-only',
  main: 'qa-main.cjs',
  dependencies: { ...currentManifest.dependencies,
    ...Object.fromEntries(signalPackages.map(([name, version]) => [name, version])) },
}, null, 2));
// Packaged Electron ignores a script path passed to its executable. This
// unpublished dispatcher runs only the two pinned qualification fixtures;
// their child windows still load the ordinary packaged Paw Main/preload/UI.
await writeFile(path.join(project, 'qa-main.cjs'), `
'use strict';
const path = require('node:path');
if (process.env.PAWTALK_INSTALLED_QA_FIXTURE === '1') {
  const allowed = new Set([
    'dm-qualified-attachment-preview-relay-native.cjs',
    'ear17-notification-activation-native.cjs',
    'ear16-hello-installed-native.cjs',
    'ear16-hello-installed-negative.cjs',
    'dm-typing-go-native.cjs',
    'qa-dispatch-smoke.cjs',
  ]);
  const matches = process.argv.slice(1).filter(arg =>
    path.isAbsolute(arg) && allowed.has(path.basename(arg)));
  if (matches.length !== 1) throw new Error('Invalid installed Friends QA fixture');
  require(path.join(__dirname, 'apps/client/windows/tests', path.basename(matches[0])));
} else {
  require(path.join(__dirname, 'apps/client/windows/electron/main.cjs'));
}
`);
const dispatchSmoke = path.join(project, 'apps/client/windows/tests/qa-dispatch-smoke.cjs');
await writeFile(dispatchSmoke, `
'use strict';
const { app } = require('electron');
app.whenReady().then(() => {
  require('node:fs').writeFileSync(process.env.PAWTALK_QA_DISPATCH_MARKER, 'installed-qa-dispatch-ok');
  app.quit();
}).catch(error => { console.error(error); app.exit(1); });
`);
run(process.execPath, ['--check', path.join(project, 'qa-main.cjs')]);
const resources = path.join(project, 'qa-resources');
await mkdir(resources);
await cp(server, path.join(resources, 'server'), { recursive: true });
await cp(native.ordinary, path.join(resources, 'pawtalk.node'));
await cp(native.hello, path.join(resources, 'pawtalk_hello.node'));
await cp(native.dpapi, path.join(resources, 'pawtalk_friends_dpapi.node'));
await cp(native.storage, path.join(resources, 'pawtalk_dm_storage.node'));
await cp(path.join(root, 'apps/client/windows/scripts/check-selfhost.ps1'),
  path.join(resources, 'check-selfhost.ps1'));
await cp(path.join(root, 'apps/client/windows/scripts/install-update.ps1'),
  path.join(resources, 'install-update.ps1'));
const config = {
  appId: 'local.pawtalk.friends.installed.qa', productName: 'PawTalk Friends Installed QA',
  publish: null,
  electronVersion: '45.2.1', electronDist: path.join(root, 'node_modules/electron/dist'),
  directories: { output },
  files: ['apps/client/windows/dist/**/*', 'apps/client/windows/electron/**/*',
    'apps/client/windows/tests/**/*', 'qa-main.cjs',
    'apps/server/internal/access/catalog.json', 'apps/client/windows/assets/**/*', 'shared/**/*',
    'package.json', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'licenses/**/*'],
  extraResources: [
    ['pawtalk.node', 'pawtalk.node'], ['pawtalk_hello.node', 'pawtalk_hello.node'],
    ['pawtalk_friends_dpapi.node', 'pawtalk_friends_dpapi.node'],
    ['pawtalk_dm_storage.node', 'pawtalk_dm_storage.node'], ['server', 'server'],
    ['check-selfhost.ps1', 'diagnostics/check-selfhost.ps1'],
    ['install-update.ps1', 'updates/install-update.ps1'],
  ].map(([from, to]) => ({ from: 'qa-resources/' + from, to })),
  asar: true, asarUnpack: ['**/*.node'], npmRebuild: false,
  win: { target: 'nsis', icon: path.join(root, 'apps/client/windows/assets/pawtalk.ico'),
    signAndEditExecutable: false, signExecutable: false },
  nsis: { oneClick: false, allowToChangeInstallationDirectory: true,
    deleteAppDataOnUninstall: false, perMachine: false },
};
const builder = path.join(work, 'builder.cjs');
await writeFile(builder, 'module.exports = ' + JSON.stringify(config, null, 2) + ';\n');
run(process.execPath, [path.join(root, 'node_modules/electron-builder/cli.js'),
  '--projectDir', project, '--config', builder, '--win', 'nsis', '--x64', '--publish', 'never']);
const installer = path.join(output, 'PawTalk Friends Installed QA Setup 0.0.1.exe');
assert.ok((await stat(installer)).size > 0);
const installResult = spawnSync(installer, ['/S', `/D=${installed}`], {
  cwd: work, windowsHide: true, timeout: 120000, encoding: 'utf8', maxBuffer: 1024 * 1024,
});
if (installResult.error) throw installResult.error;
assert.equal(installResult.status, 0, `QA NSIS install failed: ${installResult.stderr}`);
const exe = path.join(installed, 'PawTalk Friends Installed QA.exe');
assert.ok((await stat(exe)).size > 0, 'QA application was not installed');
const dispatchMarker = path.join(work, 'dispatch-smoke.ok');
const dispatchResult = spawnSync(exe, [dispatchSmoke], {
  cwd: work, windowsHide: true, timeout: 30000, encoding: 'utf8',
  env: friendsStockProbeEnv(process.env, { PAWTALK_INSTALLED_QA_FIXTURE: '1',
    PAWTALK_QA_DISPATCH_MARKER: dispatchMarker }),
});
if (dispatchResult.error) throw dispatchResult.error;
assert.equal(dispatchResult.status, 0, `Installed QA dispatch failed: ${dispatchResult.stderr}`);
assert.equal(await readFile(dispatchMarker, 'utf8'), 'installed-qa-dispatch-ok');
const ear16NegativePath = path.join(work, 'ear16-negative.json');
const ear16NegativeFixture = path.join(project, 'apps/client/windows/tests/ear16-hello-installed-negative.cjs');
const ear16NegativeRun = spawnSync(exe, [ear16NegativeFixture], {
  cwd: installed, windowsHide: true, timeout: 30_000, encoding: 'utf8', maxBuffer: 1024 * 1024,
  env: friendsStockProbeEnv(process.env, { PAWTALK_INSTALLED_QA_FIXTURE: '1',
    PAWTALK_EAR16_INSTALLED_NEGATIVE: '1', PAWTALK_EAR16_NEGATIVE_RESULT_PATH: ear16NegativePath }),
});
if (ear16NegativeRun.error) throw ear16NegativeRun.error;
assert.equal(ear16NegativeRun.status, 0,
  `Installed EAR-16 negative Hello failed: ${ear16NegativeRun.stderr || ear16NegativeRun.stdout}`);
const ear16NegativeReport = JSON.parse(await readFile(ear16NegativePath, 'utf8'));
assert.deepEqual({ result: ear16NegativeReport.result, installedQa: ear16NegativeReport.installedQa,
  invalidHandle: ear16NegativeReport.invalidHandle, hiddenWindow: ear16NegativeReport.hiddenWindow,
  destroyedWindow: ear16NegativeReport.destroyedWindow, nativeVerifyCalls: ear16NegativeReport.nativeVerifyCalls },
{ result: 'PASS', installedQa: true, invalidHandle: 'unavailable', hiddenWindow: 'unavailable',
  destroyedWindow: 'unavailable', nativeVerifyCalls: 0 });
const ear17Reports = [];
if (process.env.PAWTALK_EAR17_INSTALLED_QA === '1') {
  const fixture = path.join(project, 'apps/client/windows/tests/ear17-notification-activation-native.cjs');
  const modes = ['unsupported', 'live', 'cold'];
  if (process.env.PAWTALK_EAR17_INTERACTIVE === '1') modes.push('os-live');
  for (const mode of modes) {
    const resultPath = path.join(work, `ear17-${mode}.json`);
    if (mode === 'os-live') console.log('EAR-17: enter qa17 in the installed QA notification within 45 seconds. Use Action Center for its separate manual check.');
    const result = spawnSync(exe, [fixture], {
      cwd: installed, windowsHide: mode !== 'os-live', timeout: mode === 'os-live' ? 65_000 : 25_000,
      encoding: 'utf8', maxBuffer: 1024 * 1024,
      env: friendsStockProbeEnv(process.env, { PAWTALK_INSTALLED_QA_FIXTURE: '1',
        PAWTALK_EAR17_INSTALLED_QA: '1', PAWTALK_EAR17_MODE: mode,
        PAWTALK_EAR17_RESULT_PATH: resultPath }),
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, `Installed EAR-17 ${mode} failed: ${result.stderr || result.stdout}`);
    const report = JSON.parse(await readFile(resultPath, 'utf8'));
    assert.equal(report.mode, mode);
    assert.equal(report.installedQa, true);
    assert.equal(report.result, 'PASS', `Installed EAR-17 ${mode}: ${JSON.stringify(report)}`);
    if (mode === 'os-live') assert.ok(report.callbacks?.object > 0 || report.callbacks?.global > 0,
      'No real Windows reply callback was observed');
    ear17Reports.push(report);
  }
}
let ear16Report = null;
if (process.env.PAWTALK_EAR16_INTERACTIVE === '1') {
  const fixture = path.join(project, 'apps/client/windows/tests/ear16-hello-installed-native.cjs');
  const resultPath = path.join(work, 'ear16-hello.json');
  const lifecycle = process.env.PAWTALK_EAR16_LIFECYCLE === '1';
  console.log(lifecycle
    ? 'EAR-16: the installed QA window will request four real Windows Hello prompts. Cancel the first and approve the next three.'
    : 'EAR-16: the installed QA window will request two real Windows Hello prompts. Cancel the first and approve the second.');
  const result = spawnSync(exe, [fixture], {
    cwd: installed, windowsHide: false, timeout: 180_000, encoding: 'utf8', maxBuffer: 1024 * 1024,
    env: friendsStockProbeEnv(process.env, { PAWTALK_INSTALLED_QA_FIXTURE: '1',
      PAWTALK_EAR16_INTERACTIVE: '1', PAWTALK_EAR16_LIFECYCLE: lifecycle ? '1' : '0',
      PAWTALK_EAR16_RESULT_PATH: resultPath }),
  });
  if (result.error) throw result.error;
  ear16Report = JSON.parse(await readFile(resultPath, 'utf8'));
  assert.equal(result.status, 0, `Installed EAR-16 interactive Hello failed: ${JSON.stringify(ear16Report)}`);
  assert.deepEqual({ result: ear16Report.result, installedQa: ear16Report.installedQa,
    cancelled: ear16Report.cancelled, verified: ear16Report.verified },
  { result: 'PASS', installedQa: true, cancelled: 'cancelled', verified: 'verified' });
  if (lifecycle) assert.deepEqual(ear16Report.lifecycle,
    { unlock: 'verified', manualLock: true, protectedCaptureRevoked: true, settingsClosedAfterLock: true,
      lateVerified: 'stale', accessAfterRevoke: false });
}
const installedResources = path.join(installed, 'resources');
const hashes = {
  ordinary: await digest(native.ordinary), hello: await digest(native.hello), dpapi: await digest(native.dpapi),
  storage: await digest(native.storage), signal: await digest(signal),
};
for (const [name, file] of [
  ['ordinary', 'pawtalk.node'], ['hello', 'pawtalk_hello.node'], ['dpapi', 'pawtalk_friends_dpapi.node'],
  ['storage', 'pawtalk_dm_storage.node'],
]) assert.equal(await digest(path.join(installedResources, file)), hashes[name]);
const installedSignal = path.join(installedResources, 'app.asar.unpacked', 'node_modules', '@signalapp',
  'libsignal-client-win32', 'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node');
assert.equal(await digest(installedSignal), hashes.signal);
const installedSignalPackage = path.join(installedResources, 'app.asar', 'node_modules',
  '@signalapp', 'libsignal-client');
const probe = `
  const assert = require('node:assert/strict');
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const native = require(process.argv[1]);
  const storage = require(process.argv[2]);
  const signal = require(process.argv[3]);
  const signalApi = require(process.argv[4]);
  const hello = require(process.argv[5]);
  assert.ok(Object.keys(signal).length > 0);
  assert.ok(Object.keys(signalApi).length > 0);
  const scope = Buffer.alloc(32, 3);
  const input = Buffer.from('qa synthetic DPAPI check');
  const sealed = native.protect(input, scope);
  assert.deepEqual(native.unprotect(sealed, scope), input);
  assert.throws(() => native.unprotect(sealed, Buffer.alloc(32, 4)));
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-qa-db-'));
  try {
    const db = path.join(scratch, 'test.db');
    const key = Buffer.alloc(32, 5);
    storage.open(db, key, 'initialize').close();
    assert.equal(storage.open(db, key, 'verify'), undefined);
    storage.open(db, key, 'open').close();
    assert.throws(() => storage.open(db, Buffer.alloc(32, 6), 'verify'));
    key.fill(0);
  } finally { fs.rmSync(scratch, {recursive:true}); }
  (async () => {
    assert.match(await hello.availability(), /^(available|unavailable|device-missing|not-configured|policy-denied|busy|error)$/);
    assert.equal(await hello.verify(Buffer.alloc(0)), 'unavailable');
    process.stdout.write(JSON.stringify({electron:process.versions.electron, qa:true,
      libsignalJsLoaded:true, helloLoaded:true})+'\\n');
  })().catch(error => { console.error(error); process.exitCode = 1; });
`;
const probeResult = spawnSync(exe, ['-e', probe,
  path.join(installedResources, 'pawtalk_friends_dpapi.node'),
  path.join(installedResources, 'pawtalk_dm_storage.node'), installedSignal,
  installedSignalPackage, path.join(installedResources, 'pawtalk_hello.node')], {
  cwd: installed, env: friendsStockProbeEnv(process.env, { ELECTRON_RUN_AS_NODE: '1' }),
  windowsHide: true, timeout: 60000, encoding: 'utf8', maxBuffer: 1024 * 1024,
});
if (probeResult.error) throw probeResult.error;
assert.equal(probeResult.status, 0, `Installed QA Electron failed: ${probeResult.stderr}`);
assert.deepEqual(JSON.parse(probeResult.stdout.trim()), { electron: '45.2.1', qa: true,
  libsignalJsLoaded: true, helloLoaded: true });
const integration = spawnSync('go', [
  'test', '-run', '^TestRelayQualifiedAttachmentPreviewElectronNativeHTTPS$', '-count=1', '-v', '.',
], {
  cwd: path.join(root, 'apps/server'), windowsHide: true, timeout: 420000,
  env: friendsStockProbeEnv(process.env, {
    PAWTALK_TEST_SIGNAL_RELAY_ELECTRON: exe,
    PAWTALK_INSTALLED_QA_FIXTURE: '1',
    PAWTALK_TEST_LIBSIGNAL_PACKAGE: path.join(project, 'node_modules/@signalapp/libsignal-client'),
    PAWTALK_TEST_DM_STORAGE_NATIVE: path.join(installedResources, 'pawtalk_dm_storage.node'),
    // The stock Main deliberately refuses the development route provider in
    // packaged apps. This tests installed native composition, not stock DM UI.
    PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS: '0',
  }),
  encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
});
if (integration.error) throw integration.error;
assert.equal(integration.status, 0, `Installed QA native Relay fixture failed:\n${integration.stdout}\n${integration.stderr}`);
assert.match(integration.stdout, /--- PASS: TestRelayQualifiedAttachmentPreviewElectronNativeHTTPS/);
// Reuse the same unpublished installed bytes for a two-profile native typing
// lane against the real pinned Go HTTPS Relay. The production mux and Client
// flags remain closed; this qualifies only the installed native composition.
const typingIntegration = spawnSync('go', [
  'test', '-run', '^TestRelayTypingNativeTwoProfilesPinnedGoHTTPS$', '-count=1', '-v', '.',
], {
  cwd: path.join(root, 'apps/server'), windowsHide: true, timeout: 420000,
  env: friendsStockProbeEnv(process.env, {
    PAWTALK_TEST_SIGNAL_RELAY_ELECTRON: exe,
    PAWTALK_INSTALLED_QA_FIXTURE: '1',
    PAWTALK_TEST_LIBSIGNAL_PACKAGE: installedSignalPackage,
    PAWTALK_TEST_DM_STORAGE_NATIVE: path.join(installedResources, 'pawtalk_dm_storage.node'),
  }),
  encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
});
if (typingIntegration.error) throw typingIntegration.error;
assert.equal(typingIntegration.status, 0,
  `Installed QA native typing fixture failed:\n${typingIntegration.stdout}\n${typingIntegration.stderr}`);
assert.match(typingIntegration.stdout, /--- PASS: TestRelayTypingNativeTwoProfilesPinnedGoHTTPS/);
for (const part of ['main', 'preload']) assert.equal(
  await digest(path.join(root, `apps/client/windows/electron/${part}.cjs`)),
  typingQAGate.productionSourceSha256[part], `Production DM-04 ${part} changed during installed QA`);
const report = { result: 'INSTALLED_QA_NATIVE_PASS', sourceHead, electron: '45.2.1',
  installerSha256: await digest(installer), nativeSha256: hashes,
  work, installed, nativeRelayFixture: true, nativeTypingFixture: true, stockFriendsWindows: false,
  typingCompileTimeGate: typingQAGate, stockTypingMainUI: false,
  noProductionActivation: true,
  ear16Negative: ear16NegativeReport,
  ...(ear16Report && { ear16: { installedNativePrompt: ear16Report,
    lockLifecycle: 'not-tested', productionActivation: false } }),
  ...(ear17Reports.length && { ear17: { cases: ear17Reports,
    actionCenterOrigin: 'manual-observation-required', protectedSend: false } }) };
await writeFile(path.join(work, 'manifest.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report));
