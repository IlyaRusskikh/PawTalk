import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import settingsModule from '../electron/paw-lock-settings.cjs';
import migrationModule from '../electron/paw-lock-profile-migration.cjs';

const { createPawLockSettings } = settingsModule;
const { createPawLockProfileMigration } = migrationModule;
const profileId = 'c'.repeat(64);

test('verified legacy profile initializes off and records an independent protected marker', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'paw-lock-migration-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const settings = createPawLockSettings({ directory });
  const records = new Map();
  const credentials = { load: async key => records.get(key) ?? null,
    async save(key, value) { records.set(key, value); } };
  const migration = createPawLockProfileMigration({ identity: { get: async () => ({ profileId }) },
    settings, credentials });
  assert.deepEqual(await migration.resolve(), { state: 'off', idleMinutes: 5, profileId });
  assert.equal(records.size, 1);
  await settings.save(profileId, 'on', 1);
  assert.deepEqual(await migration.resolve(), { state: 'on', idleMinutes: 1, profileId });
  await rm(directory, { recursive: true, force: true });
  assert.deepEqual(await migration.resolve(), { state: 'unknown', profileId },
    'loss of the settings directory cannot silently switch a protected profile off');
});

test('interrupted marker publication resumes only a complete off migration', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'paw-lock-migration-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const settings = createPawLockSettings({ directory });
  let fail = true;
  const records = new Map();
  const credentials = { load: async key => records.get(key) ?? null,
    async save(key, value) { if (fail) throw new Error('injected credential failure'); records.set(key, value); } };
  const migration = createPawLockProfileMigration({ identity: { get: async () => ({ profileId }) },
    settings, credentials });
  await assert.rejects(migration.resolve(), /injected credential failure/);
  assert.deepEqual(await settings.read(profileId), { state: 'off', idleMinutes: 5 });
  fail = false;
  assert.deepEqual(await migration.resolve(), { state: 'off', idleMinutes: 5, profileId });
});

test('identity failure and damaged registered state fail closed', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'paw-lock-migration-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const settings = createPawLockSettings({ directory });
  const credentials = { load: async () => profileId, save: async () => {} };
  const failure = createPawLockProfileMigration({ identity: { get: async () => { throw new Error('root unavailable'); } },
    settings, credentials });
  await assert.rejects(failure.resolve(), /root unavailable/);
  const registered = createPawLockProfileMigration({ identity: { get: async () => ({ profileId }) },
    settings, credentials });
  assert.deepEqual(await registered.resolve(), { state: 'unknown', profileId });
  const absent = createPawLockProfileMigration({ identity: { get: async () => null }, settings, credentials });
  assert.deepEqual(await absent.resolve(), { state: 'absent' });
});
