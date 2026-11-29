'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readVerifiedFriendsFile } = require('./friends-file-crypto.cjs');
const { friendsFileReadOptions, readFriendsFileManifest } = require('./friends-file-manifest.cjs');

const exportBlockBytes = 1024 * 1024;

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

async function verifyFile(handle, manifest, requireCurrent, signal, consume = () => {}) {
  const check = () => checkCurrent(requireCurrent, signal);
  check();
  const options = friendsFileReadOptions(manifest);
  const source = {
    async stat() {
      check();
      const result = await handle.stat();
      check();
      return result;
    },
    async read(...args) {
      check();
      const result = await handle.read(...args);
      check();
      return result;
    },
  };
  try {
    await readVerifiedFriendsFile(source, options, (bytes, range) => {
      check();
      consume(bytes, range);
    }, { signal });
    check();
  } finally {
    options.key.fill(0);
  }
}

async function useExistingFile(file, use) {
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
    await use(handle);
    if (!sameFile(named, await fs.lstat(file, { bigint: true }))) throw integrityError();
    return true;
  } finally {
    await handle.close();
  }
}

async function writeBytes(handle, bytes, position, check) {
  for (let written = 0; written < bytes.length;) {
    check();
    const { bytesWritten } = await handle.write(bytes, written, bytes.length - written, position + written);
    check();
    if (!Number.isInteger(bytesWritten) || bytesWritten < 1 || bytesWritten > bytes.length - written) {
      throw integrityError();
    }
    written += bytesWritten;
  }
}

function receivedName(directory, input, manifest) {
  const address = copyDMAddress(input);
  const { file } = manifest;
  if (file.originProfileId !== address.senderProfileId || file.originDeviceId !== address.senderDeviceId ||
      file.peerProfileId !== address.recipientProfileId) throw integrityError();
  const name = createHash('sha256').update('pawtalk-friends-received-file-v1\0')
    .update(address.recipientProfileId + address.recipientDeviceId + address.senderProfileId + address.senderDeviceId +
      file.messageId + file.fileId).digest('hex');
  return path.join(directory, `received-${name}.sealed`);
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
  const manifest = readFriendsFileManifest(rawManifest);
  const { ciphertextBytes } = manifest;
  const final = receivedName(directory, input, manifest);
  checkCurrent(requireCurrent, signal);
  if (!(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const verify = handle => verifyFile(handle, manifest, requireCurrent, signal);
  if (await useExistingFile(final, verify)) {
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
        await writeBytes(stage, bytes, received, () => checkCurrent(requireCurrent, signal, transferSignal));
        received += bytes.length;
      },
    });
    if (received !== ciphertextBytes) throw integrityError();
    await verifyFile(stage, manifest, requireCurrent, signal);
    await stage.sync();
    checkCurrent(requireCurrent, signal);
    try {
      await fs.link(staging, final);
    } catch (error) {
      if (error.code !== 'EEXIST' || !await useExistingFile(final, verify)) throw error;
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

// Read the verified content into bounded main-process memory before creating
// an explicit user destination. No plaintext staging file is created.
async function saveReceivedFriendsFile({ directory, address, manifest: rawManifest, destination,
  requireCurrent, withCurrent, signal }) {
  if (!path.isAbsolute(directory) || !path.isAbsolute(destination) || typeof requireCurrent !== 'function' ||
      typeof withCurrent !== 'function') throw new TypeError('Invalid received Friends file export inputs');
  const manifest = readFriendsFileManifest(rawManifest);
  const file = receivedName(directory, address, manifest);
  const check = () => checkCurrent(requireCurrent, signal);
  check();
  if (!(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const bytes = Buffer.alloc(manifest.file.plaintextBytes);
  try {
    const found = await useExistingFile(file, handle => verifyFile(handle, manifest, requireCurrent, signal,
      (block, { offset }) => block.copy(bytes, offset)));
    if (!found) throw integrityError();
    check();
    let saved = false;
    await withCurrent(async () => {
      if (saved) throw integrityError();
      check();
      const target = await fs.open(destination, 'wx', 0o600);
      let identity;
      let synced = false;
      try {
        identity = await target.stat({ bigint: true });
        if (!identity.isFile()) throw integrityError();
        check();
        for (let offset = 0; offset < bytes.length; offset += exportBlockBytes) {
          await writeBytes(target, bytes.subarray(offset, offset + exportBlockBytes), offset, check);
        }
        await target.sync();
        check();
        synced = true;
      } finally {
        if (!synced && identity?.isFile()) await target.truncate(0).catch(() => {});
        try {
          await target.close();
        } finally {
          if (!synced && identity?.isFile()) {
            // The destination may have been replaced after our exclusive open.
            const named = await fs.lstat(destination, { bigint: true }).catch(() => null);
            if (named && sameFile(identity, named)) await fs.unlink(destination).catch(() => {});
          }
        }
      }
      saved = true;
    });
    if (!saved) {
      throw Object.assign(new Error('Friends file storage authorization expired'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
    }
    return true;
  } finally {
    bytes.fill(0);
  }
}

module.exports = { persistReceivedFriendsFile, saveReceivedFriendsFile };
