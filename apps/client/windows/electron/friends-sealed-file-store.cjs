'use strict';

const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { Readable } = require('node:stream');
const { sealFriendsFile, fileTagBytes } = require('./friends-file-crypto.cjs');
const { buildFriendsFileManifest, friendsFileAAD, readFriendsFileManifest } = require('./friends-file-manifest.cjs');
const { withFriendsMediaDirectory } = require('./friends-media-quota.cjs');
const { beginFriendsMediaPublication, commitFriendsMediaPublication, reconcileFriendsMediaPublication,
  requireAbsentFriendsMediaNames, syncFriendsMediaDirectory, maxGalleryFiles } = require('./friends-media-publication.cjs');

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

async function persistFriendsSealedFile({ source, context, commit, ...options }) {
  const [manifest] = await persistFriendsSealedFiles({ ...options, files: [{ source, context }],
    commit: commit && ((tx, manifests) => commit(tx, manifests[0])) });
  return manifest;
}

// Keep every staged file outside the protected writer until sealing finishes.
// One journal and one transaction publish the complete set and its records.
async function persistFriendsSealedFiles({ directory, storage, ownerProfileId, files, requireCurrent, commit, signal, maxMediaBytes }) {
  checkCurrent(requireCurrent, signal);
  if (!Array.isArray(files) || files.length < 1 || files.length > maxGalleryFiles) {
    throw new TypeError('Invalid Friends media publication size');
  }
  const entries = Array.from(files, ({ source, context }) => {
    const file = { ...context };
    const aad = friendsFileAAD(file);
    if (file.originProfileId !== ownerProfileId) throw new TypeError('Wrong Friends file storage owner');
    return { source, file, aad };
  });
  if (new Set(entries.map(entry => entry.file.fileId)).size !== entries.length) {
    throw new TypeError('Friends media publication contains duplicate files');
  }
  return withFriendsMediaDirectory(directory, async ({ requireCapacity }) => {
    const publicationScope = { storage, directory, profileId: ownerProfileId, requireCurrent, signal };
    await reconcileFriendsMediaPublication(publicationScope);
    await requireCapacity(entries.reduce((total, { file }) => total + file.plaintextBytes + fileTagBytes, 0));
    try {
      return await publishFriendsSealedFiles({ directory, storage, ownerProfileId, entries, requireCurrent, commit, signal });
    } finally {
      // An unavailable writer may hide the commit outcome. Leave the slot
      // and its hard-link witness for the next authorized storage open.
      await reconcileFriendsMediaPublication(publicationScope).catch(() => {});
    }
  }, { requireCurrent, signal, maxBytes: maxMediaBytes });
}

async function publishFriendsSealedFiles({ directory, storage, ownerProfileId, entries, requireCurrent, commit, signal }) {
  async function requireNewManifests(tx) {
    for (const { file } of entries) {
      checkCurrent(requireCurrent, signal);
      const existing = await tx.getState(namespace, file.fileId);
      if (existing !== null) {
        existing.fill(0);
        throw Object.assign(new Error('Friends file already exists'), { code: 'DM_FILE_ALREADY_EXISTS' });
      }
    }
  }
  await storage.transaction(requireNewManifests);
  const names = [];
  for (const { file } of entries) {
    const final = path.basename(await sealedPath(directory, file.fileId));
    const pair = { stage: `${randomBytes(32).toString('hex')}.pending`, final };
    await requireAbsentFriendsMediaNames(directory, pair);
    names.push(pair);
  }
  const publication = names.length === 1 ? names[0] : names;
  checkCurrent(requireCurrent, signal);
  await beginFriendsMediaPublication(storage, ownerProfileId, publication);
  const manifests = [];
  for (const [index, { source, file, aad }] of entries.entries()) {
    checkCurrent(requireCurrent, signal);
    const stage = await fs.open(path.join(directory, names[index].stage), 'wx+', 0o600);
    try {
      const sealed = await sealFriendsFile(source, stage, { plaintextBytes: file.plaintextBytes, aad, signal });
      try {
        manifests.push(buildFriendsFileManifest(file, sealed));
      } finally {
        sealed.key.fill(0);
      }
    } finally {
      await stage.close();
    }
  }
  Object.freeze(manifests);
  return storage.transaction(async tx => {
    await requireNewManifests(tx);
    await commit?.(tx, manifests);
    for (const { stage, final } of names) {
      checkCurrent(requireCurrent, signal);
      await fs.link(path.join(directory, stage), path.join(directory, final));
    }
    await syncFriendsMediaDirectory(directory);
    for (const manifest of manifests) {
      checkCurrent(requireCurrent, signal);
      const bytes = Buffer.from(JSON.stringify(manifest));
      try {
        await tx.insertState(namespace, manifest.file.fileId, bytes);
      } finally {
        bytes.fill(0);
      }
    }
    await commitFriendsMediaPublication(tx, ownerProfileId, publication);
    checkCurrent(requireCurrent, signal);
    return manifests;
  });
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

module.exports = { persistFriendsSealedFile, persistFriendsSealedFiles, readFriendsSealedManifestFromTransaction,
  verifyFriendsSealedFile, withFriendsSealedUploadSource };
