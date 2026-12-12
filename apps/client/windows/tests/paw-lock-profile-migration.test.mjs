import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import settingsModule from '../electron/paw-lock-settings.cjs';
import migrationModule from '../electron/paw-lock-profile-migration.cjs';
import credentialModule from '../electron/credentials.cjs';

const { createPawLockSettings } = settingsModule;
const { createPawLockProfileMigration } = migrationModule;
const { CredentialStore } = credentialModule;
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

test('legacy profile marker does not require the new Friends secret provider', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'paw-lock-legacy-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const encryption = { isEncryptionAvailable: async () => true,
    encryptString: async value => Buffer.from(`sealed:${value}`),
    decryptString: async bytes => bytes.toString('utf8').slice('sealed:'.length) };
  const credentials = new CredentialStore(path.join(directory, 'credentials'), encryption,
    { encryptionFor(origin) { if (origin.startsWith('pawtalk:friends:')) throw new Error('new addon unavailable'); return null; } });
  const migration = createPawLockProfileMigration({ identity: { get: async () => ({ profileId }) },
    settings: createPawLockSettings({ directory: path.join(directory, 'policy') }), credentials });
  assert.deepEqual(await migration.resolve(), { state: 'off', idleMinutes: 5, profileId });
  assert.deepEqual(await migration.resolve(), { state: 'off', idleMinutes: 5, profileId });
});

test('repair binds the current root and recovers after a credential-marker write failure', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'paw-lock-repair-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const settings = createPawLockSettings({ directory });
  const records = new Map();
  let fail = false;
  const credentials = { load: async key => records.get(key) ?? null,
    async save(key, value) { if (fail) throw new Error('injected marker failure'); records.set(key, value); } };
  const identity = { get: async () => ({ profileId }) };
  const migration = createPawLockProfileMigration({ identity, settings, credentials });
  await migration.resolve();
  await settings.save(profileId, 'on', 15);
  await rm(directory, { recursive: true, force: true });
  assert.deepEqual(await migration.resolve(), { state: 'unknown', profileId });
  await assert.rejects(migration.repair('d'.repeat(64), () => {}), /PAW_LOCK_PROFILE_INVALID/);
  await assert.rejects(migration.repair(profileId, () => { throw new Error('stale verification'); }),
    /stale verification/);
  assert.deepEqual(await migration.resolve(), { state: 'unknown', profileId });
  assert.deepEqual(await migration.repair(profileId, () => {}), { state: 'on', idleMinutes: 5, profileId });
  assert.deepEqual(await migration.resolve(), { state: 'on', idleMinutes: 5, profileId });
  const origin = [...records.keys()][0];
  records.delete(origin);
  await rm(path.join(directory, `${profileId}.migrated`));
  assert.deepEqual(await migration.resolve(), { state: 'unknown', profileId });
  fail = true;
  await assert.rejects(migration.repair(profileId, () => {}), /injected marker failure/);
  assert.deepEqual(await migration.resolve(), { state: 'unknown', profileId },
    'a repaired on setting without its protected marker still requires Hello');
  fail = false;
  assert.deepEqual(await migration.repair(profileId, () => {}), { state: 'on', idleMinutes: 5, profileId });
  assert.deepEqual(await migration.resolve(), { state: 'on', idleMinutes: 5, profileId });
});
