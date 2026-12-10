import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { createReadStream } from 'node:fs';
import { copyFile, mkdir, mkdtemp, open, readFile, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Test-only, pinned Windows Electron/Go qualification. The copied addon lives
// in ignored build output and is never part of a source commit or release.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const electron = process.env.PAWTALK_TEST_SIGNAL_RELAY_ELECTRON;
const libsignal = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const addon = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const go = process.env.PAWTALK_TEST_GO_EXE;
const onlyV5 = process.argv.includes('--only-v5');
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
for (const [label, value] of Object.entries({ electron, libsignal, addon, go })) {
  assert.ok(path.isAbsolute(value ?? ''), `Set an absolute ${label} path`);
}
const expectedAddonSHA = 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6';
const expectedElectronSHA = '32e357fc856feadd1e51531f47811d2621483e5a58815eb4999154d7c9baea3b';
const localAddon = path.join(root, 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node');

async function digest(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

assert.equal(await digest(addon), expectedAddonSHA, 'Pinned QA SQLCipher addon changed');
assert.equal(JSON.parse(await readFile(path.join(libsignal, 'package.json'), 'utf8')).version, '0.108.7');
const runtimeSHA256 = await digest(electron);
assert.equal(runtimeSHA256, expectedElectronSHA, 'Pinned QA Electron runtime changed');
await mkdir(path.join(root, 'release/qa'), { recursive: true });
const output = await mkdtemp(path.join(root, 'release/qa/ear10-stock-windows-'));
const results = [];
let created = false;
try {
  await mkdir(path.dirname(localAddon), { recursive: true });
  await copyFile(addon, localAddon, constants.COPYFILE_EXCL);
  created = true;
  assert.equal(await digest(localAddon), expectedAddonSHA);
  const scenarios = [
    ['v4-two-paw', 'TestRelayCombinedBrokerFirstContactElectronNativeHTTPS', 'PAWTALK_QUALIFY_TWO_SIDED_PAW'],
    ['v5-pending-preview', 'TestRelayQualifiedAttachmentPreviewElectronNativeHTTPS', 'PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS'],
  ].filter(([name]) => !onlyV5 || name === 'v5-pending-preview');
  for (const [name, test, gate] of scenarios) {
    const stdout = path.join(output, name + '.stdout.log');
    const stderr = path.join(output, name + '.stderr.log');
    const out = await open(stdout, 'wx');
    const err = await open(stderr, 'wx');
    let exitCode;
    try {
      exitCode = await new Promise((resolve, reject) => {
        const env = { ...process.env, PAWTALK_TEST_SIGNAL_RELAY_ELECTRON: electron,
          PAWTALK_TEST_LIBSIGNAL_PACKAGE: libsignal, PAWTALK_TEST_DM_STORAGE_NATIVE: addon,
          GOPROXY: 'off', GOSUMDB: 'off' };
        if (name === 'v5-pending-preview') env.PAWTALK_TEST_PREVIEW_RESOURCE_METRICS = path.join(output, 'v5-resource-metrics.json');
        delete env.PAWTALK_QUALIFY_TWO_SIDED_PAW;
        delete env.PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS;
        env[gate] = '1';
        const child = spawn(go, ['test', '-mod=readonly', '-count=1', '-timeout=125s', '-v', '-run', '^' + test + '$', '.'],
          { cwd: path.join(root, 'apps/server'), windowsHide: true, env, stdio: ['ignore', out.fd, err.fd] });
        child.once('error', reject);
        child.once('close', resolve);
      });
    } finally { await Promise.all([out.close(), err.close()]); }
    const transcript = await readFile(stdout, 'utf8');
    let resourceMetrics;
    if (name === 'v5-pending-preview' && exitCode === 0) {
      resourceMetrics = JSON.parse(await readFile(path.join(output, 'v5-resource-metrics.json'), 'utf8'));
      assert.equal(resourceMetrics.previewCount, 8);
      assert.ok(resourceMetrics.largeSourceBytes > 1024 * 1024 && resourceMetrics.largeSourceBytes <= 2 * 1024 * 1024);
      assert.ok(resourceMetrics.mainRSSPeak >= resourceMetrics.mainRSSBefore);
      assert.ok(resourceMetrics.mainRSSPeak - resourceMetrics.mainRSSBefore < 128 * 1024 * 1024);
      assert.ok(resourceMetrics.cancelledCurrentChecks >= 5);
      assert.ok(resourceMetrics.cancelledAfterRealReadBytes > 0);
      assert.ok(resourceMetrics.scannedSealedFiles >= 3);
      assert.ok(resourceMetrics.scannedFixtureFiles >= 3);
      assert.ok(Array.isArray(resourceMetrics.unreadableFixtureFiles));
      assert.ok(resourceMetrics.unreadableFixtureFiles.length <= 3 &&
        resourceMetrics.unreadableFixtureFiles.every(file => path.basename(file) === 'LOCK'));
    }
    const passed = exitCode === 0 && transcript.includes('--- PASS: ' + test) && transcript.includes('\nPASS\n');
    results.push({ name, test, exitCode, passed, stdout, stderr, ...(resourceMetrics && { resourceMetrics }) });
    if (!passed) break;
  }
} finally {
  if (created) {
    assert.equal(await digest(localAddon), expectedAddonSHA, 'QA addon changed; leaving it for investigation');
    await unlink(localAddon);
  }
  await writeFile(path.join(output, 'result.json'), JSON.stringify({ runtimeSHA256, addonSHA256: expectedAddonSHA,
    go, libsignal, results }, null, 2) + '\n', { flag: 'wx' });
}
console.log(`EAR-10 stock windows: ${JSON.stringify(results.map(({ name, exitCode, passed }) => ({ name, exitCode, passed })))}\nEvidence: ${output}`);
if (results.length !== (onlyV5 ? 1 : 2) || results.some(result => !result.passed)) process.exitCode = 1;
