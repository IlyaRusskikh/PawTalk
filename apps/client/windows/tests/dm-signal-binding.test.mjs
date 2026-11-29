import assert from 'node:assert/strict';
import test from 'node:test';
import signal from '../electron/dm-signal-binding.cjs';
import storage from '../electron/dm-transactional-state.cjs';

const { DMSignalPacketRejected, createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys,
  readDMLocalSignalRegistration } = signal;
const { DMTransactionalState } = storage;
const local = { profileId: '1'.repeat(64), deviceId: '2'.repeat(64), registrationId: 40 };
const remote = { profileId: '3'.repeat(64), deviceId: '4'.repeat(64) };
const address = {
  senderProfileId: remote.profileId, senderDeviceId: remote.deviceId,
  recipientProfileId: local.profileId, recipientDeviceId: local.deviceId,
};
const wire = Buffer.from([3, 9]);
const plaintext = Buffer.from('decoded fixture');

test('Signal registration needs a local key and exact stored bytes which are wiped after use', async () => {
  const name = `${local.profileId}.${local.deviceId}`;
  for (const value of [0, 40, 0x3fff, 0x4000, null]) {
    const key = Buffer.from('fixture private identity');
    const registration = value === null ? Buffer.from([1, 2, 3]) : Buffer.alloc(4);
    if (value !== null) registration.writeUInt32BE(value);
    const seen = [];
    const tx = { async getState(namespace, keyName) {
      assert.equal(keyName, name);
      seen.push(namespace);
      return namespace === 'identity-local' ? key : registration;
    } };
    const read = readDMLocalSignalRegistration(tx, local);
    if (value === null || value > 0x3fff) await assert.rejects(read, /Invalid Signal registration/);
    else assert.equal(await read, value);
    assert.deepEqual(seen, ['identity-local', 'identity-registration']);
    assert.ok(key.every(byte => byte === 0));
    assert.ok(registration.every(byte => byte === 0));
  }
  const missing = { async getState(namespace) { assert.equal(namespace, 'identity-local'); return null; } };
  await assert.rejects(readDMLocalSignalRegistration(missing, local), /Required Signal state is missing/);
});

class Record {
  constructor(value) { this.value = value; }
  id() { return this.value; }
  serialize() { return Buffer.from([this.value]); }
  static deserialize(bytes) { return new this(bytes[0]); }
  equals(other) { return this.value === other.value; }
}
const remotePublicKey = new Record(4);

class NativeFixtureError extends Error {
  constructor(message, operation, code = 0) {
    super(message);
    this.operation = operation;
    this.code = code;
  }
}

function fixture() {
  let committed = new Map();
  let pending;
  const database = new DMTransactionalState({
    begin() { pending = new Map(committed); },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate state');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    commit() { committed = pending; },
    rollback() { pending = undefined; },
    close() {},
  });
  const traces = [];
  let signedInMessage = 6;
  let ecInMessage = 5;
  let parseFailure;
  let decryptFailure;
  let encryptedType = 2;
  const api = {
    ProtocolAddress: { new: (name, id) => ({ name: () => name, deviceId: () => id }) },
    PrivateKey: Record, PublicKey: Record, SessionRecord: Record, PreKeyBundle: class {},
    PreKeyRecord: Record, SignedPreKeyRecord: Record, KyberPreKeyRecord: Record,
    SessionStore: class {}, IdentityKeyStore: class {},
    PreKeyStore: class {}, SignedPreKeyStore: class {}, KyberPreKeyStore: class {},
    IdentityChange: { NewOrUnchanged: 0 },
    CiphertextMessageType: { Whisper: 2, PreKey: 3 },
    ErrorCode: { Generic: 0, DuplicatedMessage: 1, InvalidSession: 7 }, LibSignalErrorBase: NativeFixtureError,
    PreKeySignalMessage: { deserialize() {
      if (parseFailure) throw parseFailure;
      return { preKeyId: () => ecInMessage };
    } },
    async processPreKeyBundle() { traces.push('prepare'); },
    async signalEncrypt(_, destination, __, sessions) {
      traces.push('encrypt');
      if (encryptedType === 3) await sessions.saveSession(destination, new Record(10));
      return { type: () => encryptedType, serialize: () => Buffer.from([9]) };
    },
    async signalDecryptPreKey(_, source, __, sessions, identities, ec, signed, kyber) {
      traces.push('decrypt');
      if (decryptFailure) {
        await sessions.saveSession(source, new Record(10));
        throw decryptFailure;
      }
      assert.equal(await identities.getLocalRegistrationId(), local.registrationId);
      assert.equal((await identities.getIdentityKey()).id(), 1);
      assert.equal(await identities.isTrustedIdentity(source, remotePublicKey), true);
      assert.equal(await identities.isTrustedIdentity(source, new Record(11)), false);
      await identities.saveIdentity(source, remotePublicKey);
      await sessions.saveSession(source, new Record(10));
      assert.equal((await ec.getPreKey(5)).id(), 5);
      assert.equal((await signed.getSignedPreKey(6)).id(), 6);
      assert.equal((await kyber.getKyberPreKey(7)).id(), 7);
      await ec.removePreKey(5);
      await kyber.markKyberPreKeyUsed(7, signedInMessage);
      return plaintext;
    },
  };
  const bind = createDMSignalBinding({ api, local, peer: { ...remote, publicKey: remotePublicKey } });
  const keys = { ec: new Record(5), signed: new Record(6), kyber: new Record(7) };
  return {
    database, bind, keys, traces, state: () => new Map(committed),
    setEC(id) { ecInMessage = id; },
    setSigned(id) { signedInMessage = id; },
    setParseFailure(error) { parseFailure = error; },
    setDecryptFailure(error) { decryptFailure = error; },
    setEncryptedType(value) { encryptedType = value; },
    bundle(overrides = {}) {
      return Object.assign(new api.PreKeyBundle(), {
        deviceId: () => 1, identityKey: () => remotePublicKey, preKeyId: () => 5,
        preKeyPublic: () => ({}), kyberPreKeyPublic: () => ({}), ...overrides,
      });
    },
  };
}

test('session setup requires the exact pinned Signal key and regular EC/PQ prekeys', async () => {
  const f = fixture();
  for (const bundle of [
    f.bundle({ identityKey: () => new Record(11) }),
    f.bundle({ preKeyId: () => null }),
    f.bundle({ kyberPreKeyPublic: () => null }),
    f.bundle({ deviceId: () => 2 }),
  ]) {
    await assert.rejects(f.database.transaction(tx => f.bind(tx).prepareSession(bundle)), /Verified Signal/);
  }
  assert.deepEqual(f.traces, []);
  await f.database.transaction(tx => f.bind(tx).prepareSession(f.bundle()));
  assert.deepEqual(f.traces, ['prepare']);
});

test('malformed Signal wire is rejected before store work and unknown parse failures propagate', async () => {
  const f = fixture();
  const operation = 'PreKeySignalMessage_Deserialize';
  f.setParseFailure(new NativeFixtureError('protobuf encoding was invalid', operation));
  await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)),
    error => error instanceof DMSignalPacketRejected && error.retryable === false);
  const failures = [new NativeFixtureError('unexpected panic', operation),
    new NativeFixtureError('protobuf encoding was invalid', 'different operation'),
    Object.assign(new Error('protobuf encoding was invalid'), { operation, code: 0 })];
  for (const failure of failures) {
    f.setParseFailure(failure);
    await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)), error => error === failure);
  }
  assert.deepEqual(f.traces, []);
  assert.equal(f.state().size, 0);
});

test('Signal replay and unavailable session roll back while native store errors remain distinct', async () => {
  const f = fixture();
  const operation = 'SessionCipher_DecryptPreKeySignalMessage';
  for (const [failure, retryable] of [
    [new NativeFixtureError('message with old counter 1 / 1', operation, 1), false],
    [new NativeFixtureError('invalid PreKey message: decryption failed', operation), true],
  ]) {
    f.setDecryptFailure(failure);
    await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)),
      error => error instanceof DMSignalPacketRejected && error.retryable === retryable);
    assert.equal(f.state().size, 0);
  }
  for (const failure of [new NativeFixtureError("error in method call 'loadSession': invalid PreKey message: decryption failed", operation),
    new NativeFixtureError('invalid session', operation, 7), new NativeFixtureError('generic internal failure', operation)]) {
    f.setDecryptFailure(failure);
    await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)), error => error === failure);
    assert.equal(f.state().size, 0);
  }
});

test('dispatch binds both Friends devices and the message direction before invoking crypto', async () => {
  const f = fixture();
  await assert.rejects(f.database.transaction(tx => f.bind(tx).encryptMessage(address, plaintext)), /device pair/);
  await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage({
    ...address, senderDeviceId: '9'.repeat(64),
  }, wire)), /device pair/);
  assert.deepEqual(f.traces, []);
  assert.deepEqual(await f.database.transaction(tx => f.bind(tx).encryptReceipt(address, plaintext)),
    Buffer.from([2, 9]));
});

test('outgoing ordinary text refuses PreKey output and rolls back any ratchet write', async () => {
  const f = fixture();
  const sendAddress = { senderProfileId: local.profileId, senderDeviceId: local.deviceId,
    recipientProfileId: remote.profileId, recipientDeviceId: remote.deviceId };
  f.setEncryptedType(3);
  await assert.rejects(f.database.delivery(f.bind).transaction(tx =>
    tx.encryptMessage(sendAddress, plaintext, { requireWhisper: true })), /requires an established Signal session/);
  assert.equal(f.state().size, 0);
  assert.deepEqual(await f.database.transaction(tx => f.bind(tx).encryptMessage(sendAddress, plaintext)), wire);
  f.setEncryptedType(2);
  assert.deepEqual(await f.database.delivery(f.bind).transaction(tx =>
    tx.encryptMessage(sendAddress, plaintext, { requireWhisper: true })), Buffer.of(2, 9));
});

test('EC/PQ consumption rolls back together and successful consumption prevents key ID reuse', async () => {
  const f = fixture();
  await f.database.transaction(async tx => {
    await provisionDMSignalIdentity(tx, local, new Record(1));
    await provisionDMSignalPreKeys(tx, local, f.keys);
  });
  const before = f.state();
  f.setSigned(8);
  await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)), /binding changed/);
  assert.deepEqual(f.state(), before);
  f.setSigned(6);
  f.setEC(8);
  await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)), /binding changed/);
  assert.deepEqual(f.state(), before);
  f.setEC(5);
  assert.deepEqual(await f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)), plaintext);
  await assert.rejects(f.database.transaction(tx => provisionDMSignalPreKeys(tx, local, f.keys)), /already exists/);
  f.setEC(null);
  await assert.rejects(f.database.transaction(tx => f.bind(tx).decryptMessage(address, wire)), /one-time prekey/);
  assert.deepEqual(f.traces, ['decrypt', 'decrypt', 'decrypt']);
});

test('simultaneous provisioning cannot overwrite the same cryptographic state', async () => {
  const f = fixture();
  await assert.rejects(f.database.transaction(tx => Promise.all([
    provisionDMSignalIdentity(tx, local, new Record(1)),
    provisionDMSignalIdentity(tx, local, new Record(2)),
  ])), /duplicate state/);
  assert.equal(f.state().size, 0);
  await f.database.transaction(tx => provisionDMSignalIdentity(tx, local, new Record(1)));
  const before = f.state();
  await assert.rejects(f.database.transaction(tx => Promise.all([
    provisionDMSignalPreKeys(tx, local, f.keys),
    provisionDMSignalPreKeys(tx, local, f.keys),
  ])), /duplicate state/);
  assert.deepEqual(f.state(), before);
});
