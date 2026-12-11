import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

// Run only against the unpublished QA package manifest. This checks packaged
// Electron loading and current-user DPAPI; it does not qualify the MSVC build.
const manifestPath = process.argv[2];
assert.ok(path.isAbsolute(manifestPath ?? ''), 'Pass the absolute QA manifest path');
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
assert.equal(manifest.qaOnly, true);
assert.equal(manifest.electronVersion, '45.2.1');
assert.match(manifest.dpapiPrototypeSha256, /^[a-f0-9]{64}$/i);
const root = path.dirname(manifestPath);
assert.equal(manifest.packageDir, path.join(root, 'output', 'win-unpacked'));
const addon = path.join(manifest.packageDir, 'resources', 'pawtalk_friends_dpapi.node');
const digest = createHash('sha256').update(await readFile(addon)).digest('hex');
assert.equal(digest, manifest.dpapiPrototypeSha256.toLowerCase());
const executable = path.join(manifest.packageDir, 'PawTalk Current Friends QA.exe');
const probe = `
  const assert = require('node:assert/strict');
  const native = require(process.argv[1]);
  const input = Buffer.from('synthetic packaged user protection check');
  const scope = Buffer.alloc(32, 7);
  const sealed = native.protect(input, scope);
  assert.ok(Buffer.isBuffer(sealed) && !sealed.equals(input));
  assert.deepEqual(native.unprotect(sealed, scope), input);
  assert.throws(() => native.unprotect(sealed, Buffer.alloc(32, 8)));
  process.stdout.write(JSON.stringify({ electron: process.versions.electron,
    platform: process.platform, arch: process.arch, dpapiLoaded: true,
    roundTrip: true, wrongScopeDenied: true }) + '\\n');
`;
const result = spawnSync(executable, ['-e', probe, addon], {
  cwd: manifest.packageDir, env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
  encoding: 'utf8', windowsHide: true, timeout: 30000, maxBuffer: 1024 * 1024,
});
if (result.error) throw result.error;
assert.equal(result.status, 0, `QA Electron exit ${result.status}: ${result.stderr}`);
const report = JSON.parse(result.stdout.trim());
assert.deepEqual(report, { electron: '45.2.1', platform: 'win32', arch: 'x64',
  dpapiLoaded: true, roundTrip: true, wrongScopeDenied: true });
console.log(JSON.stringify({ result: 'PASS', sourceHead: manifest.sourceHead,
  dpapiPrototypeSha256: digest, packagedElectron: report }));
