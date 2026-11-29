import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import quota from '../electron/friends-media-quota.cjs';
import crypto from '../electron/friends-file-crypto.cjs';

const { withFriendsMediaDirectory } = quota;
const options = { requireCurrent: () => true, maxBytes: 32 };
const quotaError = { code: 'DM_FILE_STORAGE_QUOTA' };
const unavailable = { code: 'DM_FILE_STORAGE_UNAVAILABLE' };

async function mediaDirectory(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-media-quota-'));
  const directory = path.join(root, 'Media');
  await fs.mkdir(directory);
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return directory;
}

test('counts all regular names, including staging, hard links and opaque files', async t => {
  const directory = await mediaDirectory(t);
  const sealed = path.join(directory, 'fixture.sealed');
  await fs.writeFile(sealed, Buffer.alloc(7));
  await fs.link(sealed, path.join(directory, 'hard-linked-name'));
  await fs.writeFile(path.join(directory, 'fixture.pending'), Buffer.alloc(5));
  await fs.writeFile(path.join(directory, 'opaque'), Buffer.alloc(2));
  let expiredCapacity;
  await withFriendsMediaDirectory(directory, async ({ requireCapacity }) => {
    await requireCapacity(11n);
    await assert.rejects(requireCapacity(12), quotaError);
    await assert.rejects(requireCapacity(-1), TypeError);
    await assert.rejects(requireCapacity(Number.MAX_SAFE_INTEGER + 1), TypeError);
    expiredCapacity = requireCapacity;
  }, options);
  await assert.rejects(expiredCapacity(0), unavailable);
  assert.deepEqual((await fs.readdir(directory)).sort(), ['fixture.pending', 'fixture.sealed', 'hard-linked-name', 'opaque']);
});

test('uses the internal byte budget with exact bigint bounds', async t => {
  const directory = await mediaDirectory(t);
  const cap = 128n * BigInt(crypto.maxFileBytes + crypto.fileTagBytes);
  const exactBigInt = BigInt(Number.MAX_SAFE_INTEGER) + 1n;
  await withFriendsMediaDirectory(directory, async ({ requireCapacity }) => {
    await requireCapacity(cap);
    await assert.rejects(requireCapacity(cap + 1n), quotaError);
  }, { requireCurrent: options.requireCurrent });
  await withFriendsMediaDirectory(directory, async ({ requireCapacity }) => {
    await requireCapacity(exactBigInt);
    await assert.rejects(requireCapacity(exactBigInt + 1n), quotaError);
  }, { ...options, maxBytes: exactBigInt });
});

test('serializes aliases, counts the first writer, and leaves other profiles available', async t => {
  const directory = await mediaDirectory(t);
  const other = path.join(path.dirname(directory), 'Another');
  await fs.mkdir(other);
  const aliasName = process.platform === 'win32' ? 'mEdIa' : 'Media';
  const alias = `${path.dirname(directory)}${path.sep}.${path.sep}${aliasName}${path.sep}`;
  const entered = Promise.withResolvers();
  const allowWrite = Promise.withResolvers();
  const first = withFriendsMediaDirectory(directory, async ({ requireCapacity }) => {
    await requireCapacity(20);
    entered.resolve();
    await allowWrite.promise;
    await fs.writeFile(path.join(directory, 'new.pending'), Buffer.alloc(20));
  }, options);
  try {
    await entered.promise;
    let nextEntered = false;
    const next = withFriendsMediaDirectory(alias, async ({ requireCapacity }) => {
      nextEntered = true;
      await requireCapacity(20);
    }, options);
    const expectedRejection = assert.rejects(next, quotaError);
    await withFriendsMediaDirectory(other, ({ requireCapacity }) => requireCapacity(20), options);
    assert.equal(nextEntered, false);
    allowWrite.resolve();
    await Promise.all([first, expectedRejection]);
    assert.equal(nextEntered, true);
  } finally {
    allowWrite.resolve();
    await first;
  }
});

test('aborting a queued operation rejects promptly and preserves the active writer lock', async t => {
  const directory = await mediaDirectory(t);
  const entered = Promise.withResolvers();
  const finish = Promise.withResolvers();
  const order = [];
  const first = withFriendsMediaDirectory(directory, async () => {
    entered.resolve();
    await finish.promise;
    order.push('first finished');
  }, options);
  try {
    await entered.promise;
    const cancellation = new AbortController();
    const queued = withFriendsMediaDirectory(directory, () => assert.fail('aborted operation entered the folder'),
      { ...options, signal: cancellation.signal });
    const aborted = assert.rejects(queued, { name: 'AbortError' });
    cancellation.abort();
    await aborted;
    const next = withFriendsMediaDirectory(directory, () => order.push('next entered'), options);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(order, []);
    finish.resolve();
    await Promise.all([first, next]);
    assert.deepEqual(order, ['first finished', 'next entered']);
  } finally {
    finish.resolve();
    await first;
  }
});

test('cancels a scan between stat operations and releases the directory', async t => {
  const directory = await mediaDirectory(t);
  await fs.writeFile(path.join(directory, 'a'), Buffer.alloc(1));
  await fs.writeFile(path.join(directory, 'b'), Buffer.alloc(1));
  const controller = new AbortController();
  let scanning = false;
  let checksDuringScan = 0;
  await assert.rejects(withFriendsMediaDirectory(directory, ({ requireCapacity }) => {
    scanning = true;
    return requireCapacity(0);
  }, { ...options, signal: controller.signal, requireCurrent: () => {
    if (scanning && ++checksDuringScan === 3) controller.abort();
    return true;
  } }), { name: 'AbortError' });
  await withFriendsMediaDirectory(directory, ({ requireCapacity }) => requireCapacity(30), options);
});

test('refuses a final linked directory, non-directory path, or unexpected nested entry', async t => {
  const directory = await mediaDirectory(t);
  await assert.rejects(withFriendsMediaDirectory('relative', () => assert.fail(), options), TypeError);
  const file = path.join(directory, 'file');
  await fs.writeFile(file, Buffer.alloc(1));
  await assert.rejects(withFriendsMediaDirectory(file, () => assert.fail(), options), unavailable);
  const link = path.join(path.dirname(directory), 'link');
  await fs.symlink(directory, link, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(withFriendsMediaDirectory(link, () => assert.fail(), options), unavailable);
  await fs.mkdir(path.join(directory, 'unexpected'));
  await assert.rejects(withFriendsMediaDirectory(directory, ({ requireCapacity }) => requireCapacity(0), options), unavailable);
});
