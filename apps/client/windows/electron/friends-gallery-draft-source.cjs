'use strict';

const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { fileTagBytes, maxFileBytes, readVerifiedFriendsFile } = require('./friends-file-crypto.cjs');

const maxReadBytes = 1024 * 1024;

function error(code) {
  return Object.assign(new Error(code), { code });
}

function isSnapshot(expected, state) {
  return state.isFile() && expected.dev === state.dev && expected.ino === state.ino &&
    expected.size === state.size && expected.mtimeNs === state.mtimeNs && expected.ctimeNs === state.ctimeNs;
}

// The caller supplies a trusted, private profile path and owns the returned
// source until sealing completes. The decryptor lends one block at a time.
function openGalleryDraftSource({ filePath, plaintextBytes, key, nonce, aad, blobDigest, requireCurrent, signal }) {
  if (typeof filePath !== 'string' || !path.isAbsolute(filePath) ||
      !Number.isSafeInteger(plaintextBytes) || plaintextBytes < 0 || plaintextBytes > maxFileBytes ||
      !Buffer.isBuffer(key) || key.length !== 32 || !Buffer.isBuffer(nonce) || nonce.length !== 12 ||
      !Buffer.isBuffer(aad) || aad.length === 0 || aad.length > 8192 ||
      !Buffer.isBuffer(blobDigest) || blobDigest.length !== 32 || typeof requireCurrent !== 'function') {
    throw error('FRIENDS_FILE_INVALID');
  }
  signal?.throwIfAborted();
  const controller = new AbortController();
  const lifetime = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
  const material = { plaintextBytes, key: Buffer.from(key), nonce: Buffer.from(nonce), aad: Buffer.from(aad),
    blobDigest: Buffer.from(blobDigest) };
  const ciphertextBytes = plaintextBytes + fileTagBytes;
  let snapshot, processing, failure, request, wakeReader;
  let readOffset = 0;

  function current() {
    lifetime.throwIfAborted();
    if (requireCurrent() !== true) throw error('DM_FILE_STORAGE_UNAVAILABLE');
    lifetime.throwIfAborted();
    if (failure) throw failure;
  }

  function onAbort() {
    wakeReader?.();
    if (!processing) material.key.fill(0);
  }

  lifetime.addEventListener('abort', onAbort, { once: true });

  async function verify() {
    current();
    const state = await fs.lstat(filePath, { bigint: true });
    current();
    if (!state.isFile() || state.size !== BigInt(ciphertextBytes) || (snapshot && !isSnapshot(snapshot, state))) {
      throw error('FRIENDS_FILE_INTEGRITY');
    }
    snapshot ??= state;
  }

  async function consume(bytes, { offset }) {
    if (offset !== readOffset) throw error('FRIENDS_FILE_INTEGRITY');
    for (let copied = 0; copied < bytes.length;) {
      current();
      if (!request) await new Promise(resolve => { wakeReader = resolve; });
      wakeReader = null;
      current();
      const { buffer, start, length, resolve } = request;
      request = null;
      const count = Math.min(length, bytes.length - copied);
      bytes.copy(buffer, start, copied, copied + count);
      copied += count;
      readOffset += count;
      resolve({ bytesRead: count, buffer });
    }
  }

  async function decrypt() {
    await verify();
    const file = await fs.open(filePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      const pinned = {
        async stat() {
          current();
          const state = await file.stat({ bigint: true });
          current();
          if (!isSnapshot(snapshot, state)) throw error('FRIENDS_FILE_INTEGRITY');
          return { size: ciphertextBytes, isFile: () => true };
        },
        async read(...args) {
          current();
          const result = await file.read(...args);
          current();
          return result;
        }
      };
      await pinned.stat();
      await verify();
      await readVerifiedFriendsFile(pinned, material, consume, { signal: lifetime });
      await verify();
    } finally {
      await file.close();
    }
  }

  function begin() {
    processing ??= decrypt().catch(cause => {
      failure = cause;
      request?.reject(cause);
      request = null;
    }).finally(() => {
      lifetime.removeEventListener('abort', onAbort);
      material.key.fill(0);
    });
    return processing;
  }

  const source = {
    async stat() {
      await verify();
      // Zero-byte sources still carry an authenticated tag. In every case
      // the final stat waits for the remaining integrity checks and close.
      if (readOffset === plaintextBytes) {
        await begin();
        current();
      }
      return { size: plaintextBytes, isFile: () => true, dev: snapshot.dev, ino: snapshot.ino,
        mtimeMs: snapshot.mtimeMs, ctimeMs: snapshot.ctimeMs };
    },
    async read(buffer, start, length, position) {
      current();
      if (request || !Buffer.isBuffer(buffer) || !Number.isSafeInteger(start) || start < 0 ||
          !Number.isSafeInteger(length) || length < 1 || length > maxReadBytes || start + length > buffer.length ||
          position !== readOffset || readOffset === plaintextBytes) throw error('FRIENDS_FILE_INVALID');
      return new Promise((resolve, reject) => {
        request = { buffer, start, length, resolve, reject };
        wakeReader?.();
        begin();
      });
    }
  };
  return { source, verify, async close() {
    controller.abort();
    await processing;
  } };
}

module.exports = { openGalleryDraftSource };
