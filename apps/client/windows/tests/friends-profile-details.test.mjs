import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { CredentialStore } from '../electron/credentials.cjs';
import { registerFriendsProfileDetailsIPC } from '../electron/friends-profile-details.cjs';

const profileId = 'a'.repeat(64);
const recordKey = 'pawtalk:friends:profile-details:v1:' + profileId;
const input = {
  nickname: ' Личный ник ',
  bio: 'Строка\r\nОписание',
  customStatus: 'Свободен',
  avatar: null,
  presence: 'invisible',
  shareLastActivity: false,
  showSharedCommunity: false,
};
const expected = { ...input, nickname: 'Личный ник', bio: 'Строка\nОписание' };

function context(credentials, identity = { get: async () => ({ profileId }) }, presencePolicy) {
  const handlers = new Map();
  let epoch = 0;
  let documentEpoch = 0;
  const event = {};
  const capture = observe => {
    const revision = observe();
    return () => { if (observe() !== revision) throw Error('Access changed'); };
  };
  registerFriendsProfileDetailsIPC({
    ipcMain: { handle: (channel, action) => handlers.set(channel, action) },
    authorized: supplied => assert.equal(supplied, event),
    captureDocument: () => capture(() => documentEpoch),
    captureForeground: () => capture(() => epoch),
    credentials, identity, presencePolicy,
  });
  return {
    get: (id = profileId) => handlers.get('friends-profile-details-get')(event, id),
    set: (details, id = profileId) => handlers.get('friends-profile-details-set')(event, id, details),
    blur: () => { epoch++; },
    navigate: () => { documentEpoch++; },
  };
}

function encryptionFixture() {
  const key = randomBytes(32);
  return {
    isEncryptionAvailable: async () => true,
    async encryptString(value) {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      const bytes = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), bytes]);
    },
    async decryptString(value) {
      const cipher = createDecipheriv('aes-256-gcm', key, value.subarray(0, 12));
      cipher.setAuthTag(value.subarray(12, 28));
      return Buffer.concat([cipher.update(value.subarray(28)), cipher.final()]).toString('utf8');
    },
  };
}

test('own profile details use one protected credential and preserve independent room credentials across reopen', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-profile-details-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const encryption = encryptionFixture();
  const store = new CredentialStore(directory, encryption);
  await store.save('room fixture', 'room credential');
  const api = context(store);
  assert.deepEqual(await api.get(), { status: 'ready', details: {
    nickname: '', bio: '', customStatus: '', avatar: null, presence: 'available', shareLastActivity: true, showSharedCommunity: true,
  } });
  assert.deepEqual(await api.set(input), { status: 'ready', details: expected });
  assert.equal((await readFile(store.file(recordKey))).includes(Buffer.from(expected.nickname)), false);
  const reopened = new CredentialStore(directory, encryption);
  assert.deepEqual(await context(reopened).get(), { status: 'ready', details: expected });
  assert.equal(await reopened.load('room fixture'), 'room credential');
  assert.equal((await context(reopened).get('b'.repeat(64))).status, 'unavailable');
});

test('profile commands reject invalid fields and preserve corrupt or foreign protected state', async () => {
  let reads = 0;
  let writes = 0;
  const store = { load: async () => { reads++; return null; }, save: async () => { writes++; } };
  const api = context(store);
  for (const candidate of [
    { ...input, peerId: 'b'.repeat(64) }, { ...input, nickname: 'x'.repeat(65) },
    { ...input, bio: 'x'.repeat(513) }, { ...input, customStatus: 'x\u202e' },
    { ...input, presence: 'offline' }, { ...input, shareLastActivity: 1 },
    { ...input, avatar: 'https://example.test/avatar.webp' },
    { ...input, avatar: 'data:image/webp;base64,YQ==' }, null,
  ]) assert.deepEqual(await api.set(candidate), { status: 'invalid' });
  assert.deepEqual(await api.set(input, 'b'.repeat(64)), { status: 'unavailable' });
  assert.equal(reads, 0);
  for (const value of ['{', JSON.stringify({ version: 1, profileId: 'b'.repeat(64), details: expected })]) {
    store.load = async () => value;
    assert.deepEqual(await api.get(), { status: 'unavailable' });
    assert.deepEqual(await api.set(input), { status: 'unavailable' });
  }
  assert.equal(writes, 0);
});

test('profile reads and saves recheck the original document and foreground after awaited work', async () => {
  let writes = 0;
  let startRead;
  let releaseRead;
  const reading = new Promise(resolve => { startRead = resolve; });
  const waiting = new Promise(resolve => { releaseRead = resolve; });
  const store = {
    async load() { startRead(); return waiting; },
    async save() { writes++; },
  };
  const api = context(store);
  const update = api.set(input);
  await reading;
  assert.deepEqual(await api.set(input), { status: 'unavailable' });
  api.blur();
  releaseRead(null);
  assert.deepEqual(await update, { status: 'locked' });
  assert.equal(writes, 0);

  const read = api.get();
  api.navigate();
  assert.deepEqual(await read, { status: 'locked' });
});

test('a newly opened profile waits for an earlier explicit save to finish', async () => {
  let startSave;
  let finishSave;
  const saving = new Promise(resolve => { startSave = resolve; });
  const waiting = new Promise(resolve => { finishSave = resolve; });
  let stored = null;
  const api = context({
    load: async () => stored,
    async save(_key, value) {
      startSave();
      await waiting;
      stored = value;
    },
  });
  const update = api.set(input);
  await saving;
  api.navigate();
  const refreshed = api.get();
  finishSave();
  assert.deepEqual(await update, { status: 'locked' });
  assert.deepEqual(await refreshed, { status: 'ready', details: expected });
});

test('presence projection uses saved intent and hides late or private provider results', async () => {
  let stored = null;
  let calls = 0;
  let reply = { status: 'pending-confirmation', privateProof: 'never expose' };
  let startRead;
  let releaseRead;
  const readStarted = new Promise(resolve => { startRead = resolve; });
  const readWaiting = new Promise(resolve => { releaseRead = resolve; });
  let waitForBlur = false;
  const api = context({
    load: async () => stored,
    save: async (_key, value) => { stored = value; },
  }, undefined, async request => {
    calls++;
    assert.equal(request.profileId, profileId);
    assert.deepEqual(request.details, { mode: 'invisible', shareLastActivity: false });
    assert.equal(JSON.parse(stored).details.presence, 'invisible');
    assert.equal(request.current(), true);
    if (waitForBlur) {
      assert.equal(request.save, false);
      startRead();
      await readWaiting;
      assert.equal(request.current(), false);
    } else {
      assert.equal(request.save, calls === 1);
    }
    return reply;
  });

  assert.deepEqual(await api.get('b'.repeat(64)), { status: 'unavailable' });
  assert.equal(calls, 0);
  assert.deepEqual(await api.set(input), { status: 'ready', details: expected,
    presencePolicy: { status: 'pending-confirmation' } });
  reply = { status: 'invalid' };
  assert.deepEqual(await api.get(), { status: 'ready', details: expected,
    presencePolicy: { status: 'unavailable' } });
  reply = undefined;
  assert.deepEqual(await api.get(), { status: 'ready', details: expected });
  waitForBlur = true;
  reply = { status: 'confirmed' };
  const read = api.get();
  await readStarted;
  api.blur();
  releaseRead();
  assert.deepEqual(await read, { status: 'locked' });
});
