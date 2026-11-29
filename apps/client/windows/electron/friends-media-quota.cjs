'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { maxFileBytes, fileTagBytes } = require('./friends-file-crypto.cjs');

const defaultMediaBytes = BigInt(maxFileBytes + fileTagBytes) * 128n;
const directoryTails = new Map();

function mediaError(message, code = 'DM_FILE_STORAGE_UNAVAILABLE') {
  return Object.assign(new Error(message), { code });
}

function byteCount(bytes) {
  if ((typeof bytes !== 'bigint' && !Number.isSafeInteger(bytes)) || bytes < 0) {
    throw new TypeError('Friends media byte count must be a nonnegative integer');
  }
  return BigInt(bytes);
}

async function waitForDirectory(previous, signal) {
  if (!signal) return previous;
  signal.throwIfAborted();
  let abort;
  const cancelled = new Promise((resolve, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
  });
  try {
    await Promise.race([previous, cancelled]);
  } finally {
    signal.removeEventListener('abort', abort);
  }
}

async function withFriendsMediaDirectory(directory, operation, { requireCurrent, signal, maxBytes = defaultMediaBytes } = {}) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || typeof operation !== 'function') {
    throw new TypeError('Friends media operations require an absolute private directory and callback');
  }
  const limit = byteCount(maxBytes);
  const absolute = path.resolve(directory);
  const key = process.platform === 'win32' ? absolute.toLowerCase() : absolute;
  let active = false;

  function checkCurrent() {
    signal?.throwIfAborted();
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true) {
      throw mediaError('Friends media storage authorization expired');
    }
  }

  function checkScan() {
    if (!active) throw mediaError('Friends media directory lock is not held');
    checkCurrent();
  }

  async function requireCapacity(additionalCiphertextBytes) {
    checkScan();
    let reserved = byteCount(additionalCiphertextBytes);
    if (reserved > limit) throw mediaError('Friends media storage quota exceeded', 'DM_FILE_STORAGE_QUOTA');
    const directoryEntries = await fs.opendir(absolute);
    for await (const entry of directoryEntries) {
      checkScan();
      const stat = await fs.lstat(path.join(absolute, entry.name), { bigint: true });
      checkScan();
      if (!stat.isFile()) throw mediaError('Unexpected entry in Friends media directory');
      reserved += stat.size;
      if (reserved > limit) throw mediaError('Friends media storage quota exceeded', 'DM_FILE_STORAGE_QUOTA');
    }
    checkScan();
  }

  checkCurrent();
  const previous = directoryTails.get(key) ?? Promise.resolve();
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const tail = previous.then(() => held);
  directoryTails.set(key, tail);
  try {
    await waitForDirectory(previous, signal);
    checkCurrent();
    // The caller owns the directory and ancestors. Never traverse a final link.
    const stat = await fs.lstat(absolute);
    checkCurrent();
    if (!stat.isDirectory()) throw mediaError('Friends media path is not a private directory');
    active = true;
    return await operation({ requireCapacity });
  } finally {
    active = false;
    release();
    // An aborted waiter must leave its predecessor in the queue until it releases.
    void tail.then(() => {
      if (directoryTails.get(key) === tail) directoryTails.delete(key);
    });
  }
}

module.exports = { withFriendsMediaDirectory };
