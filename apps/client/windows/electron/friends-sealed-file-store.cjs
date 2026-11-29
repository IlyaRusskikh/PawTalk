'use strict';

const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { Readable } = require('node:stream');
const { sealFriendsFile } = require('./friends-file-crypto.cjs');
const { buildFriendsFileManifest, friendsFileAAD, readFriendsFileManifest } = require('./friends-file-manifest.cjs');

const namespace = 'friends-sealed-file';
const uploadBlockBytes = 1024 * 1024;
const manifestLimitBytes = 4096;

async function sealedPath(directory, fileId) {
  // The caller holds the profile storage lease and supplies its private media
  // directory. Directory creation, ownership and ancestor protection are
  // responsibilities of that caller. Original names never reach this path.
  if (!path.isAbsolute(directory) || !(await fs.lstat(directory)).isDirectory()) {
    throw new TypeError('Friends media directory must be an absolute private directory');
  }
  return path.join(directory, `${fileId}.sealed`);
}

function checkCurrent(requireCurrent, signal) {
  signal?.throwIfAborted();
  if (typeof requireCurrent !== 'function' || requireCurrent() !== true) {
    throw Object.assign(new Error('Friends file storage authorization expired'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  }
}

async function syncPublication(directory) {
  // Node can flush the containing directory on supported Linux filesystems.
  // NTFS directory-entry durability needs validation in the production adapter.
  if (process.platform !== 'linux') return;
  const handle = await fs.open(directory, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

// The caller owns the immutable source snapshot. Publication has two phases:
// a complete file with an exclusive final name, then a protected manifest.
// If the latter fails, keep the ciphertext isolated for later reconciliation.
async function persistFriendsSealedFile({ directory, storage, ownerProfileId, source, context, requireCurrent, commit, signal }) {
  checkCurrent(requireCurrent, signal);
  const file = { ...context };
  const aad = friendsFileAAD(file);
  if (file.originProfileId !== ownerProfileId) throw new TypeError('Wrong Friends file storage owner');
  const finalPath = await sealedPath(directory, file.fileId);
  const stagingPath = path.join(directory, `${randomBytes(32).toString('hex')}.pending`);
  const stage = await fs.open(stagingPath, 'wx+', 0o600);
  let sealed;
  try {
    try {
      sealed = await sealFriendsFile(source, stage, { plaintextBytes: file.plaintextBytes, aad, signal });
    } finally {
      await stage.close();
    }
    const manifest = buildFriendsFileManifest(file, sealed);
    const bytes = Buffer.from(JSON.stringify(manifest));
    try {
      return await storage.transaction(async tx => {
        checkCurrent(requireCurrent, signal);
        const existing = await tx.getState(namespace, file.fileId);
        if (existing !== null) {
          existing.fill(0);
          throw Object.assign(new Error('Friends file already exists'), { code: 'DM_FILE_ALREADY_EXISTS' });
        }
        checkCurrent(requireCurrent, signal);
        // Any dependent outbox/history row is staged before publishing the
        // file and commits in the same writer as its private manifest.
        await commit?.(tx, manifest);
        checkCurrent(requireCurrent, signal);
        await fs.link(stagingPath, finalPath);
        await syncPublication(directory);
        checkCurrent(requireCurrent, signal);
        await tx.insertState(namespace, file.fileId, bytes);
        checkCurrent(requireCurrent, signal);
        return manifest;
      });
    } finally {
      bytes.fill(0);
    }
  } finally {
    sealed?.key.fill(0);
    // The final link is never removed here. In particular, an I/O failure
    // can leave the outcome of COMMIT uncertain.
    await fs.unlink(stagingPath).catch(() => {});
  }
}

async function recordMatches(tx, manifest) {
  const record = await tx.getState(namespace, manifest.file.fileId);
  if (record === null) return false;
  const expected = Buffer.from(JSON.stringify(manifest));
  try {
    return record.equals(expected);
  } finally {
    expected.fill(0);
    record.fill(0);
  }
}

// Private main-process read. Queue discovery includes only the file locator;
// the manifest (including its key) never needs to be sent over IPC.
async function readFriendsSealedManifestFromTransaction(tx, { ownerProfileId, fileId }) {
  if (typeof fileId !== 'string' || fileId.length !== 64 || /[^0-9a-f]/.test(fileId)) throw integrityError();
  const record = await tx.getState(namespace, fileId);
  if (record === null) return null;
  let expected;
  try {
    if (record.length > manifestLimitBytes) throw integrityError();
    const manifest = readFriendsFileManifest(JSON.parse(record.toString('utf8')));
    expected = Buffer.from(JSON.stringify(manifest));
    if (!record.equals(expected) || manifest.file.fileId !== fileId || manifest.file.originProfileId !== ownerProfileId) {
      throw integrityError();
    }
    return manifest;
  } finally {
    expected?.fill(0);
    record.fill(0);
  }
}

async function useSealedFile(directory, manifest, use) {
  const file = await sealedPath(directory, manifest.file.fileId);
  let handle;
  try {
    if (!(await fs.lstat(file)).isFile()) return false;
    handle = await fs.open(file, 'r');
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  try {
    return await use(handle);
  } finally {
    await handle.close();
  }
}

async function readBlock(handle, bytes, offset, signal) {
  for (let filled = 0; filled < bytes.length;) {
    signal?.throwIfAborted();
    const { bytesRead } = await handle.read(bytes, filled, bytes.length - filled, offset + filled);
    if (!bytesRead) return false;
    filled += bytesRead;
  }
  signal?.throwIfAborted();
  return true;
}

async function verifySnapshot(handle, manifest, signal, blockDigests) {
  const before = await handle.stat();
  if (!before.isFile() || before.size !== manifest.ciphertextBytes) return false;
  const hash = createHash('sha256');
  const buffer = Buffer.allocUnsafe(Math.min(uploadBlockBytes, before.size));
  for (let offset = 0; offset < before.size; offset += uploadBlockBytes) {
    const block = buffer.subarray(0, Math.min(buffer.length, before.size - offset));
    if (!await readBlock(handle, block, offset, signal)) return false;
    hash.update(block);
    blockDigests?.push(createHash('sha256').update(block).digest('hex'));
  }
  const after = await handle.stat();
  signal?.throwIfAborted();
  return after.size === before.size && after.mtimeMs === before.mtimeMs && after.ctimeMs === before.ctimeMs &&
    hash.digest('hex') === manifest.ciphertextDigest;
}

// Runs inside the staging transaction. A later upload verifies its own bytes.
async function verifyFriendsSealedFile({ directory, tx, manifest: input, signal }) {
  signal?.throwIfAborted();
  const manifest = readFriendsFileManifest(input);
  return await recordMatches(tx, manifest) &&
    await useSealedFile(directory, manifest, handle => verifySnapshot(handle, manifest, signal));
}

function integrityError() {
  return Object.assign(new Error('Friends sealed file failed verification'), { code: 'DM_FILE_SEALED_INTEGRITY' });
}

// Supplies the existing resumable Relay uploader with preverified ranges. A
// changed file cannot inject bytes into a PATCH, even after the first scan.
// The caller retains the profile and transport authorization for the callback.
async function withFriendsSealedUploadSource({ directory, storage, manifest: input, requireCurrent, signal }, upload) {
  checkCurrent(requireCurrent, signal);
  const manifest = readFriendsFileManifest(input);
  if (!await storage.transaction(tx => recordMatches(tx, manifest))) throw integrityError();
  const outcome = await useSealedFile(directory, manifest, async handle => {
    const blockDigests = [];
    if (!await verifySnapshot(handle, manifest, signal, blockDigests)) return false;
    checkCurrent(requireCurrent, signal);
    async function openSource(offset, length, { signal: transferSignal } = {}) {
      const readSignal = signal && transferSignal ? AbortSignal.any([signal, transferSignal]) : signal ?? transferSignal;
      checkCurrent(requireCurrent, readSignal);
      const size = manifest.ciphertextBytes;
      if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 1 ||
          length > uploadBlockBytes || offset > size - length) throw integrityError();
      const verified = Buffer.allocUnsafe(length);
      for (let position = offset; position < offset + length;) {
        const blockIndex = Math.floor(position / uploadBlockBytes);
        const blockOffset = blockIndex * uploadBlockBytes;
        const block = Buffer.allocUnsafe(Math.min(uploadBlockBytes, size - blockOffset));
        if (!await readBlock(handle, block, blockOffset, readSignal) ||
            createHash('sha256').update(block).digest('hex') !== blockDigests[blockIndex]) throw integrityError();
        const copied = block.copy(verified, position - offset, position - blockOffset);
        position += copied;
      }
      checkCurrent(requireCurrent, readSignal);
      return Readable.from([verified]);
    }
    return { result: await upload(openSource) };
  });
  if (outcome === false) throw integrityError();
  return outcome.result;
}

module.exports = { persistFriendsSealedFile, readFriendsSealedManifestFromTransaction,
  verifyFriendsSealedFile, withFriendsSealedUploadSource };
