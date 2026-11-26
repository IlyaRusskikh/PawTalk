'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');

const activeStore = new AsyncLocalStorage();
const ownedConnections = new WeakSet();
const maxTextBytes = 64 * 1024;
const maxEnvelopeBytes = 256 * 1024;
const maxStateBytes = 1024 * 1024;
const hexId = /^[a-f0-9]{64}$/;

function identifier(value) {
  if (typeof value !== 'string' || !hexId.test(value)) throw new Error('Invalid DM storage identifier');
  return value;
}

function blob(value, maximum, minimum = 1) {
  if (!Buffer.isBuffer(value) || value.length < minimum || value.length > maximum) {
    throw new Error('Invalid DM storage record');
  }
  return value;
}

function addressKey(address) {
  return [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
    address.recipientDeviceId, address.envelopeId].map(identifier).join('.');
}

function logicalMessageKey(address, messageId) {
  return 'message.' + [address.senderProfileId, address.recipientProfileId, messageId].map(identifier).join('.');
}

function stateKey(namespace, key) {
  if (typeof namespace !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(namespace) ||
    typeof key !== 'string' || !/^[A-Za-z0-9._:-]{1,400}$/.test(key)) {
    throw new Error('Invalid DM cryptographic state key');
  }
  return 'state.' + namespace + '.' + key;
}

// A native connection owns the encrypted database and exposes fixed record
// operations. Every request is queued within one SQLite writer transaction.
function openTransaction(connection) {
  let accepting = true;
  let commands = Promise.resolve();

  function run(operation, cleanup) {
    let result = commands.then(operation);
    if (cleanup) result = result.finally(cleanup);
    // Keep the failure in the command chain even if the caller catches it.
    // The store cannot commit a later operation after a failed one.
    commands = result;
    commands.catch(() => {});
    return result;
  }

  async function read(key, maximum, minimum = 1) {
    const value = await connection.get(key);
    return value === null ? null : Buffer.from(blob(value, maximum, minimum));
  }

  const operations = {
    getIncoming(address) {
      const key = 'in.' + addressKey(address);
      const scope = { senderProfileId: address.senderProfileId, recipientProfileId: address.recipientProfileId };
      return run(async () => {
        const value = await read(key, 64 + maxEnvelopeBytes, 65);
        if (!value) return null;
        const messageId = value.subarray(0, 32).toString('hex');
        if (!await read(logicalMessageKey(scope, messageId), maxTextBytes)) {
          throw new Error('Orphaned DM receipt');
        }
        return {
          messageId,
          digest: value.subarray(32, 64).toString('hex'),
          receipt: Buffer.from(value.subarray(64)),
        };
      });
    },
    saveIncoming(address, { messageId, text, digest, receipt }) {
      const key = 'in.' + addressKey(address);
      const logical = logicalMessageKey(address, messageId);
      if (typeof text !== 'string' || !text.length || Buffer.byteLength(text) > maxTextBytes) {
        throw new Error('Invalid DM message text');
      }
      const content = blob(Buffer.from(JSON.stringify(text)), maxTextBytes);
      const record = Buffer.concat([Buffer.from(identifier(messageId), 'hex'),
        Buffer.from(identifier(digest), 'hex'), blob(receipt, maxEnvelopeBytes)]);
      return run(async () => {
        const existing = await read(logical, maxTextBytes);
        if (existing === null) await connection.put(logical, content, true);
        else if (!existing.equals(content)) throw new Error('Conflicting DM logical message');
        await connection.put(key, record, true);
      });
    },
    getOutgoing(address) {
      const key = addressKey(address);
      return run(async () => {
        const ciphertext = await read('out.' + key, maxEnvelopeBytes);
        const receiptDigest = await read('delivered.' + key, 32, 32);
        if (ciphertext === null) {
          if (receiptDigest !== null) throw new Error('Orphaned DM delivery state');
          return null;
        }
        return { ciphertext, receiptDigest: receiptDigest?.toString('hex') ?? null };
      });
    },
    saveOutgoing(address, ciphertext) {
      const key = 'out.' + addressKey(address);
      const packet = Buffer.from(blob(ciphertext, maxEnvelopeBytes));
      return run(() => connection.put(key, packet, true));
    },
    markDelivered(address, digest) {
      const key = addressKey(address);
      const receipt = Buffer.from(identifier(digest), 'hex');
      return run(async () => {
        if (await read('out.' + key, maxEnvelopeBytes) === null) throw new Error('DM outbox envelope is missing');
        const existing = await read('delivered.' + key, 32, 32);
        if (existing === null) await connection.put('delivered.' + key, receipt, true);
        else if (!existing.equals(receipt)) throw new Error('Conflicting DM delivery state');
      });
    },
    getState(namespace, key) {
      const record = stateKey(namespace, key);
      return run(async () => {
        // The native driver returns an owned Buffer for the ratchet caller.
        const value = await connection.get(record);
        return value === null ? null : blob(value, maxStateBytes);
      });
    },
    putState(namespace, key, value) {
      const record = stateKey(namespace, key);
      const bytes = Buffer.from(blob(value, maxStateBytes));
      return run(() => connection.put(record, bytes, false), () => bytes.fill(0));
    },
    insertState(namespace, key, value) {
      const record = stateKey(namespace, key);
      const bytes = Buffer.from(blob(value, maxStateBytes));
      return run(() => connection.put(record, bytes, true), () => bytes.fill(0));
    },
    removeState(namespace, key) {
      const record = stateKey(namespace, key);
      return run(() => connection.remove(record));
    },
  };
  const api = Object.fromEntries(Object.entries(operations).map(([name, operation]) => [name, (...args) => {
    if (!accepting) return Promise.reject(new Error('DM transaction is closed'));
    try {
      return operation(...args);
    } catch (error) {
      // Validation runs synchronously so callers cannot mutate queued inputs.
      // It still poisons this transaction if the caller catches the rejection.
      return run(() => { throw error; });
    }
  }]));
  return {
    seal() {
      accepting = false;
      return commands;
    },
    api: Object.freeze(api),
  };
}

class DMTransactionalState {
  #connection;
  #tail = Promise.resolve();
  #closing;
  #failed = false;

  constructor(connection) {
    if (!connection || !['begin', 'commit', 'rollback', 'get', 'put', 'remove', 'close']
      .every(method => typeof connection[method] === 'function')) {
      throw new TypeError('Invalid Messenger native database connection');
    }
    if (ownedConnections.has(connection)) throw new Error('Messenger database connection already owned');
    ownedConnections.add(connection);
    this.#connection = connection;
  }

  transaction(callback) {
    if (activeStore.getStore()) return Promise.reject(new Error('Nested DM transaction'));
    if (this.#closing || this.#failed) return Promise.reject(new Error('DM store is closed'));
    if (typeof callback !== 'function') return Promise.reject(new TypeError('DM transaction callback required'));
    const current = this.#tail.then(() => this.#transact(callback));
    this.#tail = current.catch(() => {});
    return current;
  }

  // The existing libsignal adapter receives this exact transaction's state
  // operations. No cryptographic callback holds a separate DB connection.
  delivery(bindCrypto) {
    return Object.freeze({
      transaction: callback => this.transaction(tx => {
        const { decryptMessage, encryptReceipt, decryptReceipt } = bindCrypto(tx);
        return callback(Object.freeze({ ...tx, decryptMessage, encryptReceipt, decryptReceipt }));
      }),
    });
  }

  close() {
    if (activeStore.getStore()) return Promise.reject(new Error('Cannot close within a DM transaction'));
    this.#closing ??= this.#tail.then(() => this.#connection.close());
    return this.#closing;
  }

  async #transact(callback) {
    if (this.#failed) throw new Error('DM store is closed');
    const connection = this.#connection;
    try {
      await connection.begin();
    } catch (error) {
      this.#failed = true;
      throw error;
    }
    const scoped = openTransaction(connection);
    let committing = false;
    try {
      const result = await activeStore.run(this, () => callback(scoped.api));
      await scoped.seal();
      committing = true;
      await connection.commit();
      return result;
    } catch (error) {
      await scoped.seal().catch(() => {});
      try {
        await connection.rollback();
      } catch (rollbackError) {
        this.#failed = true;
        throw new AggregateError([error, rollbackError], 'DM transaction rollback could not be confirmed');
      }
      if (committing) this.#failed = true;
      throw error;
    }
  }
}

// The native module is selected and qualified by the application bootstrap.
// Key buffers are borrowed from the protected provider only during native open.
async function openDMTransactionalState({ keyProvider, native, profileId, initialize = false }) {
  if (typeof initialize !== 'boolean' || typeof native?.open !== 'function') {
    throw new TypeError('Messenger native storage is unavailable');
  }
  let connection;
  const openDatabase = async ({ databasePath, key }) => {
    connection = await native.open(databasePath, key, initialize ? 'initialize' : 'open');
  };
  try {
    if (initialize) await keyProvider.initialize(profileId, openDatabase);
    else await keyProvider.open(profileId, openDatabase, {
      verifyDatabase: ({ databasePath, key }) => native.open(databasePath, key, 'verify'),
    });
    if (!connection) throw new Error('Messenger native database did not open');
    return new DMTransactionalState(connection);
  } catch (error) {
    if (connection && !ownedConnections.has(connection)) {
      try {
        await connection.close();
      } catch (closeError) {
        throw new AggregateError([error, closeError], 'Messenger native database could not be closed');
      }
    }
    throw error;
  }
}

module.exports = { DMTransactionalState, openDMTransactionalState };
