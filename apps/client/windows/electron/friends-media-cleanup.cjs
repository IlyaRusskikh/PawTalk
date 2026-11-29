'use strict';

const { createHash } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { fileTagBytes, maxFileBytes } = require('./friends-file-crypto.cjs');
const { withFriendsMediaDirectory } = require('./friends-media-quota.cjs');
const { readFriendsMediaPublication, reconcileFriendsMediaPublication, syncFriendsMediaDirectory } = require('./friends-media-publication.cjs');

const integrity = () => Object.assign(new Error('Friends media deletion could not verify the stored file'), {
  code: 'DM_FILE_CLEANUP_INTEGRITY',
});

function canonical(entry, profileId) {
  const { sequence, name, ciphertextBytes, ciphertextDigest } = entry ?? {};
  if (!Number.isSafeInteger(sequence) || sequence <= 0 || typeof name !== 'string' ||
      !/^(?:received-)?[0-9a-f]{64}\.sealed$/.test(name) || !Number.isSafeInteger(ciphertextBytes) ||
      ciphertextBytes < fileTagBytes || ciphertextBytes > maxFileBytes + fileTagBytes ||
      typeof ciphertextDigest !== 'string' || !/^[0-9a-f]{64}$/.test(ciphertextDigest)) throw integrity();
  return { profileId, sequence, name, ciphertextBytes, ciphertextDigest };
}

function sameVersion(left, right) {
  return right.isFile() && left.dev === right.dev && left.ino === right.ino && left.size === right.size &&
    left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

async function unlinkVerified(directory, request, check) {
  const file = path.join(directory, request.name);
  let named;
  try {
    named = await fs.lstat(file, { bigint: true });
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  if (!named.isFile() || named.size !== BigInt(request.ciphertextBytes)) throw integrity();
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    if (!sameVersion(named, await handle.stat({ bigint: true }))) throw integrity();
    const scratch = Buffer.allocUnsafe(Math.min(256 * 1024, request.ciphertextBytes));
    const digest = createHash('sha256');
    for (let offset = 0; offset < request.ciphertextBytes;) {
      check();
      const { bytesRead } = await handle.read(scratch, 0, Math.min(scratch.length, request.ciphertextBytes - offset), offset);
      if (!bytesRead) throw integrity();
      digest.update(scratch.subarray(0, bytesRead));
      offset += bytesRead;
    }
    if (digest.digest('hex') !== request.ciphertextDigest || !sameVersion(named, await handle.stat({ bigint: true }))) throw integrity();
  } finally {
    await handle.close();
  }
  if (!sameVersion(named, await fs.lstat(file, { bigint: true }))) throw integrity();
  check();
  await fs.unlink(file);
}

// The protected history transaction authorizes this exact file. Confirm the
// journal head only after unlink or verified absence, with no directory scan
// for deletion candidates. The trusted caller must own the directory tree.
async function processFriendsMediaDeletions({ storage, directory, profileId, requireCurrent, signal, limit = 16 }) {
  if (typeof profileId !== 'string' || !/^[0-9a-f]{64}$/.test(profileId) || !path.isAbsolute(directory) ||
      typeof requireCurrent !== 'function' || !Number.isInteger(limit) || limit < 1 || limit > 32) throw integrity();
  function check() {
    signal?.throwIfAborted();
    if (requireCurrent() !== true) throw Object.assign(new Error('Friends media cleanup lease ended'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  }
  const read = () => storage.transaction(async tx => {
    check();
    const entry = await tx.readFriendsMediaDeletion({ profileId });
    return entry === null ? null : canonical(entry, profileId);
  });
  let removed = 0;
  if (await storage.transaction(tx => { check(); return readFriendsMediaPublication(tx, profileId); })) {
    await withFriendsMediaDirectory(directory, () => reconcileFriendsMediaPublication({ storage, directory, profileId,
      requireCurrent, signal }), { requireCurrent, signal });
  }
  while (removed < limit) {
    const request = await read();
    if (!request) return { removed, more: false };
    const settled = await withFriendsMediaDirectory(directory, async () => {
      const current = await read();
      if (JSON.stringify(current) !== JSON.stringify(request)) return false;
      await unlinkVerified(directory, request, check);
      await syncFriendsMediaDirectory(directory);
      await storage.transaction(async tx => {
        check();
        if (await tx.confirmFriendsMediaDeletion(request) !== true) throw integrity();
        check();
      });
      return true;
    }, { requireCurrent, signal });
    if (!settled) break;
    removed++;
  }
  return { removed, more: await read() !== null };
}

module.exports = { processFriendsMediaDeletions };
