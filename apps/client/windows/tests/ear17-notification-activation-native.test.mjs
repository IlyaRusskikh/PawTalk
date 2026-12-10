import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const directory = path.dirname(fileURLToPath(import.meta.url));
const electron = path.resolve(directory, '../../../../node_modules/electron/dist/electron.exe');
const fixture = path.join(directory, 'ear17-notification-activation-native.cjs');

test('Electron 45 Windows reply capability and in-memory activation boundary', t => {
  if (process.platform !== 'win32' || !existsSync(electron)) {
    t.skip('Windows Electron executable is unavailable');
    return;
  }
  for (const mode of ['unsupported', 'live', 'cold']) {
    const env = { ...process.env, PAWTALK_EAR17_MODE: mode };
    delete env.ELECTRON_RUN_AS_NODE;
    const run = spawnSync(electron, [fixture], { cwd: directory, env, windowsHide: true,
      timeout: 15_000, encoding: 'utf8' });
    assert.equal(run.error, undefined, `${mode}: process error`);
    assert.equal(run.status, 0, `${mode}: ${run.stderr || run.stdout}`);
    if (mode === 'live' && run.stdout.includes('UNAVAILABLE')) {
      t.skip('Native notification capability unavailable on this Windows session; live and cold claims not established');
      return;
    }
    assert.match(run.stdout, /^PASS /m, `${mode}: missing success signal`);
    t.diagnostic(`${mode}: ${run.stdout.trim()}`);
  }
});
