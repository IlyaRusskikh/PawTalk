'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readVerifiedFriendsFile } = require('./friends-file-crypto.cjs');
const { friendsFileReadOptions, readFriendsFileManifest } = require('./friends-file-manifest.cjs');

function integrityError() {
  return Object.assign(new Error('Received Friends file failed verification'), { code: 'DM_FILE_RECEIVED_INTEGRITY' });
}

function checkCurrent(requireCurrent, signal, transferSignal) {
  signal?.throwIfAborted();
  transferSignal?.throwIfAborted();
  if (requireCurrent() !== true) {
    throw Object.assign(new Error('Friends file storage authorization expired'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  }
}

function sameFile(left, right) {
  return left.isFile() && right.isFile() && left.dev === right.dev && left.ino === right.ino;
}

async function verifyFile(handle, manifest, requireCurrent, signal) {
  checkCurrent(requireCurrent, signal);
  const options = friendsFileReadOptions(manifest);
  try {
    await readVerifiedFriendsFile(handle, options, () => checkCurrent(requireCurrent, signal), { signal });
    checkCurrent(requireCurrent, signal);
  } finally {
    options.key.fill(0);
  }
}

async function verifyExisting(file, manifest, requireCurrent, signal) {
  let named;
  try {
    named = await fs.lstat(file, { bigint: true });
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  if (!named.isFile()) throw integrityError();
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    if (!sameFile(named, await handle.stat({ bigint: true }))) throw integrityError();
    await verifyFile(handle, manifest, requireCurrent, signal);
    if (!sameFile(named, await fs.lstat(file, { bigint: true }))) throw integrityError();
    return true;
  } finally {
    await handle.close();
  }
}

async function syncDirectory(directory) {
  // Linux can sync the publication directory. NTFS directory-entry
  // durability needs validation in a production storage adapter.
  if (process.platform !== 'linux') return;
  const handle = await fs.open(directory, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

// The caller owns the profile media lease, protects the directory and its
// ancestors, and supplies an already authenticated address and manifest.
// download awaits each consume call. It resolves only after a complete stream.
// Publication retains ciphertext alone. The caller records its own durable
// inbox state and receipt after this function returns successfully.
async function persistReceivedFriendsFile({ directory, address: input, manifest: rawManifest,
  signal, requireCurrent, download }) {
  if (!path.isAbsolute(directory) || typeof requireCurrent !== 'function' || typeof download !== 'function') {
    throw new TypeError('Invalid received Friends file storage inputs');
  }
  const address = copyDMAddress(input);
  const manifest = readFriendsFileManifest(rawManifest);
  const { file, ciphertextBytes } = manifest;
  if (file.originProfileId !== address.senderProfileId || file.originDeviceId !== address.senderDeviceId ||
      file.peerProfileId !== address.recipientProfileId) throw integrityError();
  checkCurrent(requireCurrent, signal);
  if (!(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const name = createHash('sha256').update('pawtalk-friends-received-file-v1\0')
    .update(address.recipientProfileId + address.recipientDeviceId + address.senderProfileId + address.senderDeviceId +
      file.messageId + file.fileId).digest('hex');
  const final = path.join(directory, `received-${name}.sealed`);
  if (await verifyExisting(final, manifest, requireCurrent, signal)) {
    await syncDirectory(directory);
    checkCurrent(requireCurrent, signal);
    return;
  }
  checkCurrent(requireCurrent, signal);
  const staging = path.join(directory, `received-${randomBytes(32).toString('hex')}.pending`);
  const stage = await fs.open(staging, 'wx+', 0o600);
  try {
    let received = 0;
    checkCurrent(requireCurrent, signal);
    await download({
      offset: 0, ciphertextBytes, signal,
      async consume(bytes, transferSignal) {
        checkCurrent(requireCurrent, signal, transferSignal);
        if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > ciphertextBytes - received) {
          throw integrityError();
        }
        let written = 0;
        while (written < bytes.length) {
          const { bytesWritten } = await stage.write(bytes, written, bytes.length - written, received + written);
          checkCurrent(requireCurrent, signal, transferSignal);
          if (!Number.isInteger(bytesWritten) || bytesWritten < 1 || bytesWritten > bytes.length - written) {
            throw integrityError();
          }
          written += bytesWritten;
        }
        received += written;
      },
    });
    if (received !== ciphertextBytes) throw integrityError();
    await verifyFile(stage, manifest, requireCurrent, signal);
    await stage.sync();
    checkCurrent(requireCurrent, signal);
    try {
      await fs.link(staging, final);
    } catch (error) {
      if (error.code !== 'EEXIST' || !await verifyExisting(final, manifest, requireCurrent, signal)) throw error;
    }
    await syncDirectory(directory);
  } finally {
    try {
      await stage.close();
    } finally {
      // A completed link is never removed here, even if sync or the caller's
      // subsequent inbox transaction fails. An exact retry verifies it.
      await fs.unlink(staging).catch(() => {});
    }
  }
  checkCurrent(requireCurrent, signal);
}

module.exports = { persistReceivedFriendsFile };
