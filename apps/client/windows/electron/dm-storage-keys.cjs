'use strict';

const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout: wait } = require('node:timers/promises');

const pending = new Map();
const keyBytes = 32;
const maxContainerSize = 4096;
const sharingRetryDelaysMs = [15, 35, 75];
const databaseName = 'messenger.db';
const databaseFiles = [databaseName, databaseName + '-wal', databaseName + '-shm', databaseName + '-journal'];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);

function reauthorizedDMStorageId(profileId, deviceId) {
  if (!isId(profileId) || !isId(deviceId)) throw new TypeError('Invalid reauthorized device storage identity');
  return createHash('sha256').update('pawtalk-reauthorized-dm-storage-v1\0').update(profileId).update(deviceId).digest('hex');
}

function failure(code, message, cause) {
  return Object.assign(new Error(message, { cause }), { code });
}

const recovery = cause => failure('DM_STORAGE_RECOVERY_REQUIRED', 'Messenger storage requires recovery', cause);
const unavailable = cause => failure('DM_STORAGE_UNAVAILABLE', 'Messenger secure storage is unavailable', cause);

async function inspect(file, directory = false) {
  let stat;
  try {
    stat = await fs.lstat(file);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  if (directory ? !stat.isDirectory() : !stat.isFile()) throw recovery();
  return stat;
}

async function createDirectory(directory, recursive) {
  try {
    await fs.mkdir(directory, { recursive, mode: 0o700 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  await inspect(directory, true);
}

function encode(profileId, key, phase = null) {
  return JSON.stringify(phase === null ? { version: 1, profileId, key: key.toString('base64url') }
    : { version: 2, profileId, key: key.toString('base64url'), phase });
}

function decode(profileId, plaintext) {
  if (typeof plaintext !== 'string' || plaintext.length > 256) throw recovery();
  let record;
  try {
    record = JSON.parse(plaintext);
  } catch (error) {
    throw recovery(error);
  }
  if (![1, 2].includes(record?.version) || record.profileId !== profileId || typeof record.key !== 'string' ||
    (record.version === 2 && !['initializing', 'ready'].includes(record.phase)) ||
    !/^[A-Za-z0-9_-]{43}$/.test(record.key)) throw recovery();
  const key = Buffer.from(record.key, 'base64url');
  if (key.length !== keyBytes || encode(profileId, key, record.version === 2 ? record.phase : null) !== plaintext) {
    key.fill(0);
    throw recovery();
  }
  return { key, phase: record.version === 2 ? record.phase : 'ready', version: record.version };
}

function validateProtected(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxContainerSize) throw unavailable();
  return bytes;
}

async function replaceContainer(staged, file, expected) {
  for (let attempt = 0; ; attempt++) {
    const info = await inspect(file);
    if (!info || info.size !== expected.length || !(await fs.readFile(file)).equals(expected)) throw recovery();
    try {
      await fs.rename(staged, file);
      return;
    } catch (error) {
      if (process.platform !== 'win32' || !['EPERM', 'EBUSY'].includes(error.code) ||
          attempt >= sharingRetryDelaysMs.length) throw error;
      // Another Windows handle may briefly deny replacement. Recheck the
      // original container before retrying the same atomic rename.
      await wait(sharingRetryDelaysMs[attempt]);
    }
  }
}

// The complete encrypted bytes are flushed before they can be observed at the
// final path. Initial provisioning cannot overwrite an existing container.
async function publishContainer(file, bytes, expected) {
  const staged = file + '.' + randomBytes(16).toString('hex') + '.pending';
  const handle = await fs.open(staged, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (expected) await replaceContainer(staged, file, expected);
    else await fs.link(staged, file);
  } finally {
    // A protected staging file left by a sharing violation does not make
    // successful publication fail. Only the final name is authoritative.
    await fs.rm(staged, { force: true }).catch(() => {});
  }
}

// The caller is the trusted Electron main process. The callbacks must open or
// create SQLCipher with the borrowed raw key and verify the database before
// returning. Only an explicit initialization may create a key or database.
class DMStorageKeyProvider {
  #root;
  #safeStorage;
  #directoryId;
  #newProtection;

  constructor({ root, safeStorage, directoryId = null, newProtection = false }) {
    if (!path.isAbsolute(root)) throw new TypeError('Messenger storage root must be absolute');
    if (directoryId !== null && !isId(directoryId)) throw new TypeError('Invalid messenger storage directory identity');
    if (typeof newProtection !== 'boolean') throw new TypeError('Invalid messenger protection policy');
    this.#root = path.resolve(root);
    this.#safeStorage = safeStorage;
    this.#directoryId = directoryId;
    this.#newProtection = newProtection;
  }

  initialize(profileId, initializeDatabase, { verifyDatabase, resumeDatabase } = {}) {
    if (typeof initializeDatabase !== 'function') throw new TypeError('Messenger database initializer is required');
    return this.#run(profileId, async scope => {
      await createDirectory(this.#root, true);
      await createDirectory(scope.directory, false);
      const state = await this.#state(scope);
      if (state === 'ready') {
        if (this.#newProtection && typeof verifyDatabase === 'function' && typeof resumeDatabase === 'function') {
          const previous = await fs.readFile(scope.container);
          const decrypted = await this.#decrypt(previous);
          const pending = decode(profileId, decrypted.result);
          try {
            if (pending.version === 2 && pending.phase === 'initializing') {
              const verificationKey = Buffer.from(pending.key);
              try { await verifyDatabase({ databasePath: scope.database, key: verificationKey }); }
              finally { verificationKey.fill(0); }
              const ready = encode(profileId, pending.key, 'ready');
              const protectedReady = await this.#protect(ready);
              await this.#verifyProtected(protectedReady, ready);
              await publishContainer(scope.container, protectedReady, previous);
              return await resumeDatabase({ databasePath: scope.database, key: pending.key });
            }
          } finally { pending.key.fill(0); }
        }
        throw failure('DM_STORAGE_ALREADY_INITIALIZED', 'Messenger storage is already initialized');
      }
      await this.#requireSafeStorage();
      const existing = state === 'partial' ? await this.#decrypt(await fs.readFile(scope.container)) : null;
      const resumed = existing ? decode(profileId, existing.result) : null;
      if (resumed && (resumed.version !== 2 || resumed.phase !== 'initializing')) {
        resumed.key.fill(0);
        throw recovery();
      }
      const key = resumed?.key ?? randomBytes(keyBytes);
      try {
        if (!resumed) {
          const plaintext = encode(profileId, key, this.#newProtection ? 'initializing' : null);
          const bytes = await this.#protect(plaintext);
          await this.#verifyProtected(bytes, plaintext);
          await publishContainer(scope.container, bytes);
        }
        const result = await initializeDatabase({ databasePath: scope.database, key });
        if (!await inspect(scope.database)) throw recovery();
        if (this.#newProtection || resumed) {
          const previous = await fs.readFile(scope.container);
          const ready = encode(profileId, key, 'ready');
          const protectedReady = await this.#protect(ready);
          await this.#verifyProtected(protectedReady, ready);
          await publishContainer(scope.container, protectedReady, previous);
        }
        return result;
      } finally {
        key.fill(0);
      }
    });
  }

  open(profileId, openDatabase, { verifyDatabase } = {}) {
    if (typeof openDatabase !== 'function') throw new TypeError('Messenger database opener is required');
    return this.#run(profileId, async scope => {
      if (!await inspect(this.#root, true) || !await inspect(scope.directory, true)) {
        throw failure('DM_STORAGE_UNINITIALIZED', 'Messenger storage is not initialized');
      }
      const state = await this.#state(scope);
      if (state === 'empty') throw failure('DM_STORAGE_UNINITIALIZED', 'Messenger storage is not initialized');
      if (state === 'partial') {
        const partial = decode(profileId, (await this.#decrypt(await fs.readFile(scope.container))).result);
        const mayResume = partial.version === 2 && partial.phase === 'initializing';
        partial.key.fill(0);
        if (mayResume) throw failure('DM_STORAGE_UNINITIALIZED', 'Messenger initialization can resume');
        throw recovery();
      }
      await this.#requireSafeStorage();
      const bytes = await fs.readFile(scope.container);
      if (bytes.length === 0 || bytes.length > maxContainerSize) throw recovery();
      const decrypted = await this.#decrypt(bytes);
      const { key, phase } = decode(profileId, decrypted.result);
      try {
        if (phase === 'initializing') {
          if (typeof verifyDatabase !== 'function') throw unavailable();
          const verificationKey = Buffer.from(key);
          try { await verifyDatabase({ databasePath: scope.database, key: verificationKey }); }
          finally { verificationKey.fill(0); }
          const ready = encode(profileId, key, 'ready');
          const protectedReady = await this.#protect(ready);
          await this.#verifyProtected(protectedReady, ready);
          await publishContainer(scope.container, protectedReady, bytes);
        } else if (decrypted.shouldReEncrypt && !this.#newProtection) {
          // A rewrap cannot make the protected file pair authoritative.
          // The native verifier checks the existing SQLCipher DB read-only
          // and closes its handle before this function changes the container.
          if (typeof verifyDatabase !== 'function') throw unavailable();
          const verificationKey = Buffer.from(key);
          try {
            await verifyDatabase({ databasePath: scope.database, key: verificationKey });
          } finally {
            verificationKey.fill(0);
          }
          const confirmed = await this.#decrypt(bytes);
          if (confirmed.result !== decrypted.result) throw recovery();
          const replacement = await this.#protect(confirmed.result);
          await this.#verifyProtected(replacement, confirmed.result);
          await publishContainer(scope.container, replacement, bytes);
        }
        return await openDatabase({ databasePath: scope.database, key });
      } finally {
        key.fill(0);
      }
    });
  }

  #run(profileId, operation) {
    if (!isId(profileId)) {
      throw new TypeError('Invalid Friends profile ID');
    }
    const directory = path.join(this.#root, this.#directoryId ?? profileId);
    const scope = { directory, database: path.join(directory, databaseName), container: path.join(directory, 'storage.key') };
    const lock = process.platform === 'win32' ? directory.toLowerCase() : directory;
    const current = (pending.get(lock) ?? Promise.resolve()).catch(() => {}).then(() => operation(scope));
    pending.set(lock, current);
    return current.finally(() => {
      if (pending.get(lock) === current) pending.delete(lock);
    });
  }

  async #state(scope) {
    const key = await inspect(scope.container);
    const database = await inspect(scope.database);
    if ((key && (key.size <= 0 || key.size > maxContainerSize)) || (database && !key)) throw recovery();
    for (const file of databaseFiles.slice(1)) {
      if (await inspect(path.join(scope.directory, file)) && !database) throw recovery();
    }
    return key && !database ? 'partial' : key ? 'ready' : 'empty';
  }

  async #requireSafeStorage() {
    try {
      if (await this.#safeStorage.isAsyncEncryptionAvailable()) return;
    } catch (error) {
      throw unavailable(error);
    }
    throw unavailable();
  }

  async #protect(plaintext) {
    try {
      return validateProtected(await this.#safeStorage.encryptStringAsync(plaintext));
    } catch (error) {
      throw unavailable(error);
    }
  }

  async #verifyProtected(bytes, plaintext) {
    const verified = await this.#decrypt(bytes);
    if (verified.result !== plaintext || verified.shouldReEncrypt) throw unavailable();
  }

  async #decrypt(bytes) {
    try {
      const value = await this.#safeStorage.decryptStringAsync(bytes);
      if (typeof value?.result === 'string' && typeof value.shouldReEncrypt === 'boolean') return value;
    } catch (error) {
      if (error?.code === 'FRIENDS_DPAPI_UNAVAILABLE' || error?.code === 'FRIENDS_LEGACY_UNAVAILABLE') throw unavailable(error);
      throw recovery(error);
    }
    throw recovery();
  }
}

module.exports = { DMStorageKeyProvider, reauthorizedDMStorageId };
