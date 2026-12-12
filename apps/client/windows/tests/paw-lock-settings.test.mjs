import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import * as fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import settings from '../electron/paw-lock-settings.cjs';

const { createPawLockSettings } = settings;
const profile = 'a'.repeat(64);
const other = 'b'.repeat(64);

async function fixture(t, files) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'paw-lock-settings-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { directory, ledger: createPawLockSettings({ directory, files }) };
}

test('explicit migration creates off, then atomic per-profile settings survive reopen', async t => {
  const { directory, ledger } = await fixture(t);
  assert.deepEqual(await ledger.read(profile), { state: 'uninitialized' });
  await assert.rejects(ledger.initializeOff(profile, false), /PAW_LOCK_SETTINGS_INVALID/);
  await assert.rejects(ledger.save(profile, 'off', 5), /PAW_LOCK_SETTINGS_INVALID/);
  assert.deepEqual(await ledger.initializeOff(profile, true), { state: 'off', idleMinutes: 5 });
  assert.deepEqual(await ledger.save(profile, 'on', 1), { state: 'on', idleMinutes: 1 });
  const reopened = createPawLockSettings({ directory });
  assert.deepEqual(await reopened.read(profile), { state: 'on', idleMinutes: 1 });
  assert.deepEqual(await reopened.read(other), { state: 'uninitialized' });
  assert.deepEqual(await reopened.initializeOff(profile, true), { state: 'on', idleMinutes: 1 });
});

test('lost or corrupt post-migration state fails closed', async t => {
  const { directory, ledger } = await fixture(t);
  await ledger.initializeOff(profile, true);
  const setting = path.join(directory, `${profile}.json`);
  await rm(setting);
  assert.deepEqual(await ledger.read(profile), { state: 'unknown' });
  assert.deepEqual(await ledger.initializeOff(profile, true), { state: 'unknown' });
  await assert.rejects(ledger.save(profile, 'off', 5), /PAW_LOCK_SETTINGS_INVALID/);
  await writeFile(setting, JSON.stringify({ version: 1, profileId: profile, setting: 'off', idleMinutes: 99 }));
  assert.deepEqual(await ledger.read(profile), { state: 'unknown' });
  await writeFile(setting, JSON.stringify({ version: 1, profileId: other, setting: 'off', idleMinutes: 5 }));
  assert.deepEqual(await ledger.read(profile), { state: 'unknown' });
});

test('crash between first setting and marker resumes only after proven initial migration', async t => {
  const injected = { ...fs, async rename(from, to) {
    if (to.endsWith('.migrated')) throw new Error('injected crash');
    return fs.rename(from, to);
  } };
  const { directory, ledger } = await fixture(t, injected);
  await assert.rejects(ledger.initializeOff(profile, true), /injected crash/);
  const reopened = createPawLockSettings({ directory });
  assert.deepEqual(await reopened.read(profile), { state: 'unknown' });
  await assert.rejects(readFile(path.join(directory, `${profile}.migrated`)), { code: 'ENOENT' });
  assert.equal((await readFile(path.join(directory, `${profile}.json`), 'utf8')).includes(profile), true);
  await assert.rejects(reopened.initializeOff(profile, false), /PAW_LOCK_SETTINGS_INVALID/);
  assert.deepEqual(await reopened.initializeOff(profile, true), { state: 'off', idleMinutes: 5 });
  assert.deepEqual(await reopened.read(profile), { state: 'off', idleMinutes: 5 });
});

test('failed replacement retains previous on setting and another profile is independent', async t => {
  let fail = false;
  const injected = { ...fs, async rename(from, to) {
    if (fail && to.endsWith('.json')) throw new Error('injected crash');
    return fs.rename(from, to);
  } };
  const { directory, ledger } = await fixture(t, injected);
  await ledger.initializeOff(profile, true);
  await ledger.save(profile, 'on', 15);
  await ledger.initializeOff(other, true);
  fail = true;
  await assert.rejects(ledger.save(profile, 'off', 5), /injected crash/);
  const reopened = createPawLockSettings({ directory });
  assert.deepEqual(await reopened.read(profile), { state: 'on', idleMinutes: 15 });
  assert.deepEqual(await reopened.read(other), { state: 'off', idleMinutes: 5 });
});

test('revoked Main authorization before atomic replacement leaves the prior on setting intact', async t => {
  const { directory, ledger } = await fixture(t);
  await ledger.initializeOff(profile, true);
  await ledger.save(profile, 'on', 5);
  let checks = 0;
  await assert.rejects(ledger.save(profile, 'off', null, () => { checks++; return false; }),
    /PAW_LOCK_SETTINGS_INVALID/);
  assert.equal(checks, 1);
  assert.deepEqual(await createPawLockSettings({ directory }).read(profile), { state: 'on', idleMinutes: 5 });
});

test('verified repair restores only on and never initializes an absent policy', async t => {
  const { directory, ledger } = await fixture(t);
  await assert.rejects(ledger.repairOn(profile), /PAW_LOCK_SETTINGS_INVALID/);
  await ledger.initializeOff(profile, true);
  await ledger.save(profile, 'on', 15);
  await rm(path.join(directory, `${profile}.json`));
  assert.deepEqual(await ledger.read(profile), { state: 'unknown' });
  await assert.rejects(ledger.repairOn(profile, () => false), /PAW_LOCK_SETTINGS_INVALID/);
  assert.deepEqual(await ledger.read(profile), { state: 'unknown' });
  assert.deepEqual(await ledger.repairOn(profile), { state: 'on', idleMinutes: 5 });
  assert.deepEqual(await createPawLockSettings({ directory }).read(profile), { state: 'on', idleMinutes: 5 });
  await assert.rejects(ledger.repairOn(profile), /PAW_LOCK_SETTINGS_INVALID/);
});

test('interrupted repair stays closed or retains a verified on state', async t => {
  let failMarker = true;
  const injected = { ...fs, async rename(from, to) {
    if (failMarker && to.endsWith('.migrated')) throw new Error('injected marker crash');
    return fs.rename(from, to);
  } };
  const { directory, ledger } = await fixture(t, injected);
  failMarker = false;
  await ledger.initializeOff(profile, true);
  await rm(path.join(directory, `${profile}.migrated`));
  failMarker = true;
  await assert.rejects(ledger.repairOn(profile), /injected marker crash/);
  assert.deepEqual(await ledger.read(profile), { state: 'unknown' });
  failMarker = false;
  assert.deepEqual(await ledger.repairOn(profile), { state: 'on', idleMinutes: 5 });
  assert.deepEqual(await ledger.read(profile), { state: 'on', idleMinutes: 5 });
});
