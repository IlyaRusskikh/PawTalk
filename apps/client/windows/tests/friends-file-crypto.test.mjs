import assert from 'node:assert/strict';
import { createDecipheriv, createHash } from 'node:crypto';
import { mkdtemp, open, readFile, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate as yieldTurn } from 'node:timers/promises';
import test from 'node:test';
import codec from '../electron/friends-file-crypto.cjs';

const { maxFileBytes, fileTagBytes, sealFriendsFile, readVerifiedFriendsFile } = codec;
const blockBytes = 1024 * 1024;
const hash = bytes => createHash('sha256').update(bytes).digest();
const integrity = { code: 'FRIENDS_FILE_INTEGRITY' };
const invalid = { code: 'FRIENDS_FILE_INVALID' };

async function fixture(t, plaintextBytes = 2 * blockBytes + 7) {
  const directory = await mkdtemp(join(tmpdir(), 'pawtalk-friends-file-'));
  const sourcePath = join(directory, 'source');
  const stagingPath = join(directory, 'ciphertext');
  const plaintext = Buffer.alloc(plaintextBytes);
  for (let index = 0; index < plaintextBytes; index++) plaintext[index] = index % 251;
  const expectedHash = hash(plaintext);
  const firstHash = hash(plaintext.subarray(0, blockBytes));
  await writeFile(sourcePath, plaintext, { flag: 'wx' });
  plaintext.fill(0);
  const source = await open(sourcePath, 'r');
  const staging = await open(stagingPath, 'wx+');
  const aad = Buffer.from('authenticated synthetic Friends AAD');
  t.after(async () => {
    await source.close();
    await staging.close();
    await unlink(sourcePath);
    await unlink(stagingPath);
    await rmdir(directory);
  });
  async function seal(sourceHandle = source, stagingHandle = staging, options = {}) {
    const result = await sealFriendsFile(sourceHandle, stagingHandle, { plaintextBytes, aad, ...options });
    t.after(() => result.key.fill(0));
    return { ...result, aad };
  }
  async function flip(position) {
    const writer = await open(stagingPath, 'r+');
    try {
      const byte = Buffer.alloc(1);
      assert.equal((await writer.read(byte, 0, 1, position)).bytesRead, 1);
      byte[0] ^= 0x40;
      assert.equal((await writer.write(byte, 0, 1, position)).bytesWritten, 1);
      await writer.sync();
    } finally {
      await writer.close();
    }
  }
  return { source, sourcePath, staging, stagingPath, plaintextBytes, aad, expectedHash, firstHash, seal, flip };
}

function observeReads(file, before = async () => {}, after = async () => {}) {
  const calls = [];
  return {
    calls,
    stat: () => file.stat(),
    async read(buffer, offset, length, position) {
      assert.ok(buffer.length <= blockBytes && length <= blockBytes);
      const call = { length, position };
      calls.push(call);
      const atMost = await before(call, calls);
      const result = await file.read(buffer, offset, atMost ?? length, position);
      await after(call, calls);
      return result;
    },
  };
}

test('stream sealing finishes partial writes and fsync before returning independently verifiable ciphertext', async t => {
  const f = await fixture(t);
  const source = observeReads(f.source, async ({ length }) => Math.min(length, 2711));
  const writes = [];
  let synced = false;
  const stage = {
    stat: () => f.staging.stat(),
    async write(buffer, offset, length, position) {
      assert.ok(buffer.length <= blockBytes && length <= blockBytes);
      const result = await f.staging.write(buffer, offset, Math.min(length, 32 * 1024), position);
      writes.push([position, result.bytesWritten]);
      return result;
    },
    async sync() {
      assert.equal((await f.staging.stat()).size, f.plaintextBytes + fileTagBytes);
      synced = true;
      await f.staging.sync();
    },
  };
  const metadata = await f.seal(source, stage);
  assert.equal(synced, true);
  assert.ok(source.calls.length > 3 && writes.length > 4);
  assert.equal(metadata.plaintextBytes, f.plaintextBytes);
  assert.equal(metadata.ciphertextBytes, f.plaintextBytes + fileTagBytes);
  assert.equal(metadata.key.length, 32);
  assert.equal(metadata.nonce.length, 12);
  const sealed = await readFile(f.stagingPath);
  assert.deepEqual(metadata.blobDigest, hash(sealed));
  const reference = createDecipheriv('aes-256-gcm', metadata.key, metadata.nonce, { authTagLength: fileTagBytes });
  reference.setAAD(f.aad);
  reference.setAuthTag(sealed.subarray(-fileTagBytes));
  const payload = reference.update(sealed.subarray(0, -fileTagBytes));
  assert.equal(reference.final().length, 0);
  assert.deepEqual(hash(payload), f.expectedHash);
  payload.fill(0);
  const output = createHash('sha256');
  assert.deepEqual(await readVerifiedFriendsFile(f.staging, metadata, bytes => output.update(bytes)),
    { plaintextBytes: f.plaintextBytes });
  assert.deepEqual(output.digest(), f.expectedHash);
});

test('limits and nonempty staging are rejected before reading plaintext', async t => {
  const f = await fixture(t, 15);
  const source = observeReads(f.source);
  await assert.rejects(f.seal(source, f.staging, { maximumPlaintextBytes: 14 }), invalid);
  await assert.rejects(f.seal(source, f.staging, { maximumPlaintextBytes: maxFileBytes + 1 }), invalid);
  await assert.rejects(f.seal(source, f.staging, { aad: Buffer.alloc(0) }), invalid);
  await assert.rejects(f.seal(source, f.staging, { plaintextBytes: 14 }), integrity);
  await f.staging.write(Buffer.of(42), 0, 1, 0);
  await assert.rejects(f.seal(source), integrity);
  assert.equal(source.calls.length, 0);
  assert.deepEqual(await readFile(f.stagingPath), Buffer.of(42));
});

test('no sealed record is returned on a short staging write, failed fsync, or a cancellation during fsync', async t => {
  const short = await fixture(t, 22);
  const stalled = { stat: () => short.staging.stat(), write: async () => ({ bytesWritten: 0 }),
    sync() { assert.fail('short staging write was synced'); } };
  await assert.rejects(short.seal(short.source, stalled), integrity);

  const failed = await fixture(t, 22);
  const injected = Object.assign(new Error('synthetic fsync failure'), { code: 'EIO' });
  const failedStage = { stat: () => failed.staging.stat(), write: (...args) => failed.staging.write(...args),
    async sync() { throw injected; } };
  await assert.rejects(failed.seal(failed.source, failedStage), error => error === injected);

  const aborted = await fixture(t, 22);
  const controller = new AbortController();
  const blockedStage = { stat: () => aborted.staging.stat(), write: (...args) => aborted.staging.write(...args),
    async sync() { await aborted.staging.sync(); controller.abort(); } };
  await assert.rejects(aborted.seal(aborted.source, blockedStage, { signal: controller.signal }), { name: 'AbortError' });
});

test('a source that grows during sealing cannot produce a sealed record', async t => {
  const f = await fixture(t, 39);
  const source = observeReads(f.source, undefined, async () => {
    const writer = await open(f.sourcePath, 'r+');
    try { await writer.write(Buffer.of(0), 0, 1, f.plaintextBytes); } finally { await writer.close(); }
  });
  await assert.rejects(f.seal(source), integrity);
  assert.equal((await f.staging.stat()).size, f.plaintextBytes, 'staging contains no successful file tag');
});

test('a source overwritten in place cannot produce a sealed record even if its byte count is unchanged', async t => {
  const f = await fixture(t, blockBytes + 7);
  const first = await f.source.stat();
  const source = observeReads(f.source, undefined, async (_call, calls) => {
    if (calls.length !== 1) return;
    const writer = await open(f.sourcePath, 'r+');
    try {
      await writer.write(Buffer.of(0), 0, 1, blockBytes);
      await writer.utimes(first.atime, new Date(first.mtimeMs + 2000));
    } finally { await writer.close(); }
  });
  await assert.rejects(f.seal(source), integrity);
  assert.equal((await f.source.stat()).size, f.plaintextBytes);
  assert.equal((await f.staging.stat()).size, f.plaintextBytes, 'staging contains no successful file tag');
});

test('empty files use a valid tag and each fresh seal uses a new independent key and nonce', async t => {
  const first = await fixture(t, 0);
  const second = await fixture(t, 0);
  const firstManifest = await first.seal(first.source, first.staging, { maximumPlaintextBytes: 0 });
  const secondManifest = await second.seal();
  assert.equal(firstManifest.ciphertextBytes, fileTagBytes);
  assert.notDeepEqual(firstManifest.key, secondManifest.key);
  assert.notDeepEqual(firstManifest.nonce, secondManifest.nonce);
  assert.notDeepEqual(firstManifest.blobDigest, secondManifest.blobDigest);
  assert.deepEqual(await readVerifiedFriendsFile(first.staging, firstManifest,
    () => assert.fail('empty plaintext reached the sink'), { maximumPlaintextBytes: 0 }), { plaintextBytes: 0 });
});

test('the first pass rejects bad digest, context, length or tag before any plaintext callback', async t => {
  const f = await fixture(t, 131);
  const metadata = await f.seal();
  const failure = () => assert.fail('unverified plaintext reached the sink');
  for (const overrides of [
    { blobDigest: Buffer.alloc(32) }, { key: Buffer.alloc(32) }, { nonce: Buffer.alloc(12) },
    { aad: Buffer.from('wrong authenticated context') }, { plaintextBytes: metadata.plaintextBytes + 1 },
  ]) await assert.rejects(readVerifiedFriendsFile(f.staging, { ...metadata, ...overrides }, failure), integrity);
  await assert.rejects(readVerifiedFriendsFile(f.staging, metadata, failure, { maximumPlaintextBytes: 130 }), invalid);
  await f.flip(metadata.plaintextBytes + fileTagBytes - 1);
  const blobDigest = hash(await readFile(f.stagingPath));
  await assert.rejects(readVerifiedFriendsFile(f.staging, { ...metadata, blobDigest }, failure), integrity);
});

test('same-descriptor in-place mutation before the first verified output is rejected', async t => {
  const f = await fixture(t);
  const metadata = await f.seal();
  let firstBlockReads = 0;
  const file = observeReads(f.staging, async ({ position }) => {
    if (position === 0 && ++firstBlockReads === 2) await f.flip(17);
  });
  await assert.rejects(readVerifiedFriendsFile(file, metadata, () => assert.fail('modified bytes reached the sink')), integrity);
  assert.equal(firstBlockReads, 2);
});

test('a blocked sink sees only the canonical prefix when a later block changes', { timeout: 8000 }, async t => {
  const f = await fixture(t);
  const metadata = await f.seal();
  const file = observeReads(f.staging);
  const entered = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const emitted = [];
  let borrowed;
  const result = assert.rejects(readVerifiedFriendsFile(file, metadata, async (bytes, { offset }) => {
    borrowed = bytes;
    emitted.push({ offset, length: bytes.length, digest: hash(bytes) });
    entered.resolve();
    await resume.promise;
  }), integrity);
  await entered.promise;
  try {
    assert.deepEqual(file.calls.map(({ position, length }) => [position, length]), [
      [0, blockBytes], [blockBytes, blockBytes], [2 * blockBytes, 7], [f.plaintextBytes, fileTagBytes],
      [f.plaintextBytes, fileTagBytes], [0, blockBytes],
    ]);
    await f.flip(blockBytes + 19);
    await yieldTurn();
    assert.equal(file.calls.length, 6);
  } finally {
    resume.resolve();
  }
  await result;
  assert.deepEqual(emitted, [{ offset: 0, length: blockBytes, digest: f.firstHash }]);
  assert.equal(borrowed.some(Boolean), false, 'the loaned plaintext is wiped after backpressure ends');
});

test('read cancellation during verification or a cooperatively blocked sink stops later reads', { timeout: 8000 }, async t => {
  const f = await fixture(t);
  const metadata = await f.seal();
  const early = new AbortController();
  const duringVerify = observeReads(f.staging, undefined, async () => { early.abort(); });
  await assert.rejects(readVerifiedFriendsFile(duringVerify, metadata, () => assert.fail('aborted verification reached sink'),
    { signal: early.signal }), { name: 'AbortError' });
  assert.equal(duringVerify.calls.length, 1);

  const late = new AbortController();
  const entered = Promise.withResolvers();
  const duringSink = observeReads(f.staging);
  const result = assert.rejects(readVerifiedFriendsFile(duringSink, metadata, async (bytes, { signal }) => {
    const aborted = new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
    entered.resolve(bytes);
    await aborted;
  }, { signal: late.signal }), { name: 'AbortError' });
  const borrowed = await entered.promise;
  late.abort();
  await result;
  assert.equal(duringSink.calls.length, 6);
  assert.equal(borrowed.some(Boolean), false);
});

test('a sink failure stops the reader and wipes the borrowed input buffer', async t => {
  const f = await fixture(t);
  const metadata = await f.seal();
  const file = observeReads(f.staging);
  let borrowed;
  const failure = new Error('synthetic sink failure');
  await assert.rejects(readVerifiedFriendsFile(file, metadata, async bytes => {
    borrowed = bytes;
    throw failure;
  }), error => error === failure);
  assert.equal(file.calls.length, 6);
  assert.equal(borrowed.some(Boolean), false);
});
