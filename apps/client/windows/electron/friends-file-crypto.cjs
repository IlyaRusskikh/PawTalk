'use strict';

const { createCipheriv, createDecipheriv, createHash, randomBytes } = require('node:crypto');

const blockBytes = 1024 * 1024;
const maxFileBytes = 50 * blockBytes;
const fileTagBytes = 16;
const maxAADBytes = 8192;

function fileError(reason) {
  const code = `FRIENDS_FILE_${reason}`;
  return Object.assign(new Error(code), { code });
}

function checkParameters(plaintextBytes, maximumPlaintextBytes, aad) {
  if (!Number.isSafeInteger(maximumPlaintextBytes) || maximumPlaintextBytes < 0 || maximumPlaintextBytes > maxFileBytes ||
      !Number.isSafeInteger(plaintextBytes) || plaintextBytes < 0 || plaintextBytes > maximumPlaintextBytes ||
      !Buffer.isBuffer(aad) || aad.length === 0 || aad.length > maxAADBytes) throw fileError('INVALID');
}

async function checkFile(file, expectedBytes, signal) {
  signal?.throwIfAborted();
  const state = await file.stat();
  signal?.throwIfAborted();
  if (!state.isFile() || state.size !== expectedBytes) throw fileError('INTEGRITY');
  return state;
}

async function readExactly(file, target, length, position, signal) {
  let filled = 0;
  while (filled < length) {
    signal?.throwIfAborted();
    const { bytesRead } = await file.read(target, filled, length - filled, position + filled);
    signal?.throwIfAborted();
    if (!Number.isInteger(bytesRead) || bytesRead <= 0 || bytesRead > length - filled) throw fileError('INTEGRITY');
    filled += bytesRead;
  }
  return target.subarray(0, length);
}

async function writeExactly(file, bytes, position, signal) {
  let written = 0;
  while (written < bytes.length) {
    signal?.throwIfAborted();
    const { bytesWritten } = await file.write(bytes, written, bytes.length - written, position + written);
    signal?.throwIfAborted();
    if (!Number.isInteger(bytesWritten) || bytesWritten <= 0 || bytesWritten > bytes.length - written) throw fileError('INTEGRITY');
    written += bytesWritten;
  }
}

function finish(cipher) {
  let tail;
  try { tail = cipher.final(); } catch { throw fileError('INTEGRITY'); }
  const length = tail.length;
  tail.fill(0);
  if (length !== 0) throw fileError('INTEGRITY');
}

// The caller owns an immutable source snapshot and an exclusive fresh stage.
// Metadata changes fail closed, but do not replace the source snapshot. A
// failed call may leave ciphertext in staging. Discard it before retrying.
async function sealFriendsFile(source, staging, { plaintextBytes, aad, maximumPlaintextBytes = maxFileBytes, signal }) {
  checkParameters(plaintextBytes, maximumPlaintextBytes, aad);
  if (source === staging || typeof source?.stat !== 'function' || typeof source.read !== 'function' ||
      typeof staging?.stat !== 'function' || typeof staging.write !== 'function' || typeof staging.sync !== 'function') {
    throw fileError('INVALID');
  }
  signal?.throwIfAborted();
  const context = Buffer.from(aad);
  const scratch = Buffer.allocUnsafe(Math.min(blockBytes, plaintextBytes));
  const ciphertextBytes = plaintextBytes + fileTagBytes;
  let key;
  let sealed = false;
  try {
    const before = await checkFile(source, plaintextBytes, signal);
    await checkFile(staging, 0, signal);
    key = randomBytes(32);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: fileTagBytes });
    cipher.setAAD(context);
    const hash = createHash('sha256');
    for (let offset = 0; offset < plaintextBytes; offset += blockBytes) {
      const length = Math.min(blockBytes, plaintextBytes - offset);
      const input = await readExactly(source, scratch, length, offset, signal);
      const output = cipher.update(input);
      input.fill(0);
      if (output.length !== length) throw fileError('INTEGRITY');
      await writeExactly(staging, output, offset, signal);
      hash.update(output);
    }
    const after = await checkFile(source, plaintextBytes, signal);
    if (before.dev !== after.dev || before.ino !== after.ino || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) {
      throw fileError('INTEGRITY');
    }
    finish(cipher);
    const tag = cipher.getAuthTag();
    await writeExactly(staging, tag, plaintextBytes, signal);
    await checkFile(staging, ciphertextBytes, signal);
    await staging.sync();
    signal?.throwIfAborted();
    const blobDigest = hash.update(tag).digest();
    sealed = true;
    return { plaintextBytes, ciphertextBytes, blobDigest, key, nonce };
  } finally {
    if (!sealed) key?.fill(0);
    context.fill(0);
    scratch.fill(0);
  }
}

// The caller opens a trusted local file and supplies authenticated manifest
// parameters. Consumer output is borrowed until its promise settles. A sink
// that waits must observe the supplied signal to settle promptly on cancel.
async function readVerifiedFriendsFile(file, { plaintextBytes, key, nonce, aad, blobDigest }, consume,
  { maximumPlaintextBytes = maxFileBytes, signal } = {}) {
  checkParameters(plaintextBytes, maximumPlaintextBytes, aad);
  if (typeof file?.stat !== 'function' || typeof file.read !== 'function' ||
      !Buffer.isBuffer(key) || key.length !== 32 || !Buffer.isBuffer(nonce) || nonce.length !== 12 ||
      !Buffer.isBuffer(blobDigest) || blobDigest.length !== 32 || typeof consume !== 'function') throw fileError('INVALID');
  signal?.throwIfAborted();
  const localNonce = Buffer.from(nonce);
  const context = Buffer.from(aad);
  const expectedDigest = Buffer.from(blobDigest);
  const expectedBytes = plaintextBytes + fileTagBytes;
  const scratch = Buffer.allocUnsafe(Math.min(blockBytes, plaintextBytes));
  const blockHashes = [];
  const hash = createHash('sha256');
  const localKey = Buffer.from(key);
  function start() {
    const decipher = createDecipheriv('aes-256-gcm', localKey, localNonce, { authTagLength: fileTagBytes });
    decipher.setAAD(context);
    return decipher;
  }
  function readTag() {
    return readExactly(file, Buffer.allocUnsafe(fileTagBytes), fileTagBytes, plaintextBytes, signal);
  }

  try {
    await checkFile(file, expectedBytes, signal);
    const first = start();
    for (let offset = 0; offset < plaintextBytes; offset += blockBytes) {
      const length = Math.min(blockBytes, plaintextBytes - offset);
      const bytes = await readExactly(file, scratch, length, offset, signal);
      blockHashes.push(createHash('sha256').update(bytes).digest());
      hash.update(bytes);
      first.update(bytes).fill(0);
    }
    const firstTag = await readTag();
    first.setAuthTag(firstTag);
    finish(first);
    if (!hash.update(firstTag).digest().equals(expectedDigest)) throw fileError('INTEGRITY');

    await checkFile(file, expectedBytes, signal);
    const secondTag = await readTag();
    if (!secondTag.equals(firstTag)) throw fileError('INTEGRITY');
    const second = start();
    second.setAuthTag(secondTag);
    for (let offset = 0, block = 0; offset < plaintextBytes; offset += blockBytes, block++) {
      const length = Math.min(blockBytes, plaintextBytes - offset);
      const bytes = await readExactly(file, scratch, length, offset, signal);
      // Check the same copy that enters GCM, without another read or await.
      if (!createHash('sha256').update(bytes).digest().equals(blockHashes[block])) throw fileError('INTEGRITY');
      const output = second.update(bytes);
      try {
        if (output.length !== length) throw fileError('INTEGRITY');
        signal?.throwIfAborted();
        await consume(output, { offset, signal });
        signal?.throwIfAborted();
      } finally {
        output.fill(0);
      }
    }
    if (!(await readTag()).equals(firstTag)) throw fileError('INTEGRITY');
    await checkFile(file, expectedBytes, signal);
    finish(second);
    return { plaintextBytes };
  } finally {
    localKey.fill(0);
    context.fill(0);
    scratch.fill(0);
  }
}

module.exports = { maxFileBytes, fileTagBytes, sealFriendsFile, readVerifiedFriendsFile };
