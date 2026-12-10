import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import asar from '@electron/asar';

const tests = path.dirname(fileURLToPath(import.meta.url));
const repository = path.resolve(tests, '../../../..');
const script = path.join(tests, 'ear17-installed-preflight.mjs');
const files = [
  'apps/client/windows/electron/main.cjs',
  'apps/client/windows/electron/app-identity.cjs',
  'apps/client/windows/electron/friends-windows-notifications.cjs',
  'apps/client/windows/electron/friends-history-service.cjs',
];

test('EAR-17 installed preflight accepts exact packed source and rejects an older notification adapter', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'pawtalk-ear17-package-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const source = path.join(root, 'source');
  const installed = path.join(root, 'installed');
  const resources = path.join(installed, 'resources');
  await mkdir(resources, { recursive:true });
  await writeFile(path.join(installed, 'PawTalk.exe'), 'test-only placeholder');
  for (const file of files) {
    const destination = path.join(source, file);
    await mkdir(path.dirname(destination), { recursive:true });
    await copyFile(path.join(repository, file), destination);
  }
  const archive = path.join(resources, 'app.asar');
  await asar.createPackage(source, archive);
  const run = () => spawnSync(process.execPath, [script], {
    env:{ ...process.env, PAWTALK_EAR17_INSTALLED_ROOT:installed }, encoding:'utf8', timeout:10_000,
  });
  const exact = run();
  assert.equal(exact.status, 0, exact.stderr);
  assert.match(exact.stdout, /^PASS installed EAR-17 source matches/m);

  await writeFile(path.join(source, files[2]), 'stale test-only adapter');
  await asar.createPackage(source, archive);
  const stale = run();
  assert.equal(stale.status, 1);
  assert.match(stale.stderr, /STALE: apps\/client\/windows\/electron\/friends-windows-notifications\.cjs/);
});
