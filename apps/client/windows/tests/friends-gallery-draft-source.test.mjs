import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import adapter from '../electron/friends-gallery-draft-source.cjs';
import crypto from '../electron/friends-file-crypto.cjs';

const block = 1024 * 1024;

async function fixture(t, plaintextBytes = 2 * block + 123) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'friends-draft-source-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const input = randomBytes(plaintextBytes);
  const filePath = path.join(directory, 'draft.sealed');
  const staging = await fs.open(filePath, 'wx+');
  const aad = Buffer.from('local test draft');
  const memory = {
    stat: async () => ({ size: plaintextBytes, isFile: () => true }),
    read: async (target, start, length, offset) => ({ bytesRead: input.copy(target, start, offset, offset + length) })
  };
  let sealed;
  try {
    sealed = await crypto.sealFriendsFile(memory, staging, { plaintextBytes, aad });
  } finally {
    await staging.close();
  }
  const parameters = { ...sealed, aad, filePath, requireCurrent: () => true };
  return { directory, filePath, input, parameters };
}

for (const length of [2 * block + 123, 0]) {
  test(`reseals a saved ${length}-byte draft with the existing sealer`, async t => {
    const { directory, input, parameters } = await fixture(t, length);
    const draft = adapter.openGalleryDraftSource(parameters);
    const staging = await fs.open(path.join(directory, 'outgoing.sealed'), 'wx+');
    try {
      await draft.verify();
      const readSizes = [];
      const source = { stat: draft.source.stat, read: (...args) => {
        readSizes.push(args[2]);
        return draft.source.read(...args);
      } };
      const aad = Buffer.from('composed outgoing message');
      const sealed = await crypto.sealFriendsFile(source, staging, { plaintextBytes: length, aad });
      assert.deepEqual(readSizes, length ? [block, block, 123] : []);
      const chunks = [];
      await crypto.readVerifiedFriendsFile(staging, { ...sealed, aad }, bytes => chunks.push(Buffer.from(bytes)));
      assert.deepEqual(Buffer.concat(chunks), input);
      assert.deepEqual((await fs.readdir(directory)).sort(), ['draft.sealed', 'outgoing.sealed']);
      await draft.verify();
    } finally {
      await draft.close();
      await staging.close();
    }
  });
}

test('bad GCM or digest returns no plaintext to a waiting reader', async t => {
  const { filePath, parameters } = await fixture(t);
  async function check(unsafe) {
    const draft = adapter.openGalleryDraftSource(unsafe);
    try {
      await draft.verify();
      const target = Buffer.alloc(17, 0xa5);
      await assert.rejects(draft.source.read(target, 0, target.length, 0), { code: 'FRIENDS_FILE_INTEGRITY' });
      assert.deepEqual(target, Buffer.alloc(target.length, 0xa5));
    } finally {
      await draft.close();
    }
  }
  const ciphertext = await fs.readFile(filePath);
  ciphertext[ciphertext.length - 1] ^= 1;
  const blobDigest = createHash('sha256').update(ciphertext).digest();
  await check({ ...parameters, blobDigest });
  await fs.writeFile(filePath, ciphertext);
  await check({ ...parameters, blobDigest });
});

test('verify pins the file against same-sized path replacement', async t => {
  const { directory, filePath, parameters } = await fixture(t);
  const draft = adapter.openGalleryDraftSource(parameters);
  try {
    await draft.verify();
    const previous = path.join(directory, 'old.sealed');
    await fs.rename(filePath, previous);
    await fs.copyFile(previous, filePath);
    await assert.rejects(draft.source.stat(), { code: 'FRIENDS_FILE_INTEGRITY' });
  } finally {
    await draft.close();
  }
});

test('abort and abandonment release a live, partially consumed source', { timeout: 5000 }, async t => {
  const { input, parameters } = await fixture(t);
  for (const abort of [true, false]) {
    const controller = new AbortController();
    const draft = adapter.openGalleryDraftSource({ ...parameters, signal: controller.signal });
    try {
      const target = Buffer.alloc(43);
      assert.equal((await draft.source.read(target, 3, 37, 0)).bytesRead, 37);
      assert.deepEqual(target.subarray(3, 40), input.subarray(0, 37));
      if (abort) controller.abort();
    } finally {
      await draft.close();
      await draft.close();
    }
    await assert.rejects(draft.source.read(Buffer.alloc(1), 0, 1, 37), { name: 'AbortError' });
  }
});
