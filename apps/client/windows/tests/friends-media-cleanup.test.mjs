import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import cleanup from '../electron/friends-media-cleanup.cjs';
import quota from '../electron/friends-media-quota.cjs';

const { processFriendsMediaDeletions } = cleanup;
const { withFriendsMediaDirectory } = quota;
const profileId = 'a'.repeat(64);
const payload = Buffer.alloc(64, 12);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function fixture(t, count) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-media-deletion-'));
  const queue = [];
  for (let ordinal = 1; ordinal <= count; ordinal++) {
    const name = `${ordinal.toString(16).padStart(64, '0')}.sealed`;
    queue.push({ sequence: ordinal, name, ciphertextBytes: payload.length, ciphertextDigest: digest(payload) });
    await fs.writeFile(path.join(directory, name), payload);
  }
  t.after(async () => {
    for (const entry of await fs.readdir(directory)) await fs.unlink(path.join(directory, entry));
    await fs.rmdir(directory);
  });
  let confirmationError;
  const storage = { transaction: use => use({
    getState() { return null; },
    readFriendsMediaDeletion(scope) {
      assert.deepEqual(scope, { profileId });
      return queue[0] ?? null;
    },
    confirmFriendsMediaDeletion({ profileId: actual, ...request }) {
      assert.equal(actual, profileId);
      assert.deepEqual(request, queue[0]);
      if (confirmationError) throw confirmationError;
      queue.shift();
      return true;
    },
  }) };
  return { directory, queue, setConfirmationError(value) { confirmationError = value; },
    run: options => processFriendsMediaDeletions({ directory, profileId, storage, requireCurrent: () => true, ...options }) };
}

test('clears exact protected media in bounded batches, preserving unrelated entries', async t => {
  const f = await fixture(t, 2);
  const unrelated = 'unexpected.bin';
  await fs.writeFile(path.join(f.directory, unrelated), Buffer.of(1));
  const [first, second] = f.queue;
  assert.deepEqual(await f.run({ limit: 1 }), { removed: 1, more: true });
  assert.deepEqual((await fs.readdir(f.directory)).sort(), [second.name, unrelated].sort());
  assert.equal(f.queue[0], second);
  assert.notEqual(f.queue[0], first);
  assert.deepEqual(await f.run(), { removed: 1, more: false });
  assert.deepEqual(await fs.readdir(f.directory), [unrelated]);
});

test('an interrupted confirmation retries the unchanged journal head after unlink', async t => {
  const f = await fixture(t, 1);
  f.setConfirmationError(new Error('fixture storage interrupted'));
  await assert.rejects(f.run(), /fixture storage interrupted/);
  assert.deepEqual(await fs.readdir(f.directory), []);
  assert.equal(f.queue.length, 1);
  f.setConfirmationError(undefined);
  assert.deepEqual(await f.run(), { removed: 1, more: false });
});

test('a wrong digest or invalid name cannot delete or retire the journal entry', async t => {
  const f = await fixture(t, 1);
  const original = f.queue[0];
  const selected = path.join(f.directory, original.name);
  const changed = Buffer.alloc(payload.length, 22);
  await fs.writeFile(selected, changed);
  await assert.rejects(f.run(), { code: 'DM_FILE_CLEANUP_INTEGRITY' });
  assert.deepEqual(await fs.readFile(selected), changed);
  f.queue[0] = { ...original, name: '../unrelated.bin' };
  await assert.rejects(f.run(), { code: 'DM_FILE_CLEANUP_INTEGRITY' });
  assert.deepEqual(await fs.readdir(f.directory), [original.name]);
  assert.equal(f.queue.length, 1);
});

test('cleanup waits behind the media writer and releases measured capacity', async t => {
  const f = await fixture(t, 1);
  const active = Promise.withResolvers();
  const release = Promise.withResolvers();
  const write = withFriendsMediaDirectory(f.directory, async ({ requireCapacity }) => {
    active.resolve();
    await release.promise;
    await assert.rejects(requireCapacity(1), { code: 'DM_FILE_STORAGE_QUOTA' });
    assert.equal((await fs.readdir(f.directory)).length, 1);
  }, { requireCurrent: () => true, maxBytes: payload.length });
  await active.promise;
  const cleaning = f.run();
  release.resolve();
  await write;
  assert.deepEqual(await cleaning, { removed: 1, more: false });
  await withFriendsMediaDirectory(f.directory, ({ requireCapacity }) => requireCapacity(payload.length),
    { requireCurrent: () => true, maxBytes: payload.length });
});
