import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import test from 'node:test';
import signal from '../electron/dm-signal-binding.cjs';
import storage from '../electron/dm-transactional-state.cjs';
import { buildVerifiedOrdinaryPreKeyBundle } from '../electron/friends-signal-prekey-bundle.cjs';
import { prepareFriendsSignalPreKey } from '../electron/friends-signal-prekey-pool.cjs';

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
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;

test('native Signal continues simultaneous sessions without prekeys and consumes a reissued pair for only one initiator',
  { skip: !signalPath }, async t => {
    const api = createRequire(import.meta.url)(resolve(signalPath));
    const id = digit => digit.repeat(64);
    const now = Date.now();
    const route = { origin: 'https://relay.pawtalk.net', relayId: id('a'), generationId: id('b'), tlsFingerprint: id('c') };
    const { PreKey, Whisper } = api.CiphertextMessageType;

    async function device(identity, key = api.PrivateKey.generate()) {
      let committed = new Map(), pending, watchPrekeys = false;
      const prekeyAccesses = [];
      function observe(operation, name) {
        if (watchPrekeys && name.startsWith('state.prekey-')) prekeyAccesses.push(operation);
      }
      const storage = new DMTransactionalState({
        begin() { pending = new Map(committed); },
        get(name) { observe('read', name); return pending.has(name) ? Buffer.from(pending.get(name)) : null; },
        put(name, value, insertOnly) {
          observe('write', name);
          if (insertOnly) assert.ok(!pending.has(name));
          pending.set(name, Buffer.from(value));
        },
        remove(name) { observe('delete', name); pending.delete(name); },
        commit() { committed = pending; },
        rollback() { pending = undefined; },
        close() {},
      }, identity.profileId);
      t.after(() => storage.close());
      await storage.transaction(tx => provisionDMSignalIdentity(tx, identity, key));
      return { identity, key, storage, prekeyAccesses, state: () => new Map(committed),
        watch() { watchPrekeys = true; }, publicKey: key.getPublicKey() };
    }

    const first = await device(local);
    const second = await device({ ...remote, registrationId: 41 });
    const binding = (device, peer, continueExistingSession = false) => createDMSignalBinding({ api, local: device.identity,
      peer: { ...peer.identity, publicKey: peer.publicKey }, continueExistingSession });
    const oneTime = async (device, slot = 0) => {
      const prepared = await prepareFriendsSignalPreKey({ api, storage: device.storage, ...device.identity, route,
        authorityId: id('d'), rosterHead: id('e'), nowMs: now, expiresAtMs: now + 30_000, requireCurrent: () => true, slot });
      return buildVerifiedOrdinaryPreKeyBundle(api, prepared.fields, device.publicKey).bundle;
    };
    const firstBundle = await oneTime(first);
    const secondBundle = await oneTime(second);
    const unusedBundle = await oneTime(second, 1);
    const pair = (sender, recipient, marker) => ({ senderProfileId: sender.identity.profileId, senderDeviceId: sender.identity.deviceId,
      recipientProfileId: recipient.identity.profileId, recipientDeviceId: recipient.identity.deviceId, envelopeId: id(marker) });
    const synthetic = Buffer.alloc(20, 1);
    async function send(sender, recipient, marker, bundle) {
      const address = pair(sender, recipient, marker);
      const wire = await sender.storage.transaction(async tx => {
        const signal = binding(sender, recipient)(tx);
        if (bundle) await signal.prepareSession(bundle);
        return signal.encryptMessage(address, synthetic);
      });
      return { address, wire };
    }
    const receive = (recipient, sender, packet, options) => recipient.storage.transaction(tx =>
      binding(recipient, sender)(tx).decryptMessage(packet.address, packet.wire, options));
    const initialToSecond = await send(first, second, '5', secondBundle);
    const initialToFirst = await send(second, first, '6', firstBundle);
    assert.deepEqual([initialToSecond.wire[0], initialToFirst.wire[0]], [PreKey, PreKey]);
    assert.ok((await receive(first, second, initialToFirst)).equals(synthetic));
    assert.ok((await receive(second, first, initialToSecond)).equals(synthetic));
    first.watch();
    second.watch();

    const existing = { requireExistingSession: true };
    const nextToSecond = await send(first, second, '7');
    const nextToFirst = await send(second, first, '8');
    assert.deepEqual([nextToSecond.wire[0], nextToFirst.wire[0]].sort(), [Whisper, PreKey]);
    const [preKeySender, whisperSender, continuation, response] = nextToSecond.wire[0] === PreKey
      ? [first, second, nextToSecond, nextToFirst] : [second, first, nextToFirst, nextToSecond];
    assert.ok((await receive(whisperSender, preKeySender, continuation, existing)).equals(synthetic));
    const nextAddress = pair(preKeySender, whisperSender, 'c');
    const sendBeforeConfirmation = allowed => preKeySender.storage.transaction(tx =>
      binding(preKeySender, whisperSender, allowed)(tx).encryptMessage(nextAddress, synthetic, { requireWhisper: true }));
    await assert.rejects(() => sendBeforeConfirmation(false), /requires an established Signal session/);
    assert.equal((await sendBeforeConfirmation(true))[0], PreKey);
    await assert.rejects(() => preKeySender.storage.transaction(tx => binding(preKeySender, whisperSender, true)(tx)
      .prepareSession(unusedBundle)), /cannot prepare a new session/);
    assert.ok((await receive(preKeySender, whisperSender, response, existing)).equals(synthetic));
    assert.deepEqual([(await send(first, second, '9')).wire[0], (await send(second, first, 'a')).wire[0]], [Whisper, Whisper]);

    const freshFirst = await device(first.identity, first.key);
    const freshAttempt = await send(freshFirst, second, 'b', unusedBundle);
    assert.equal(freshAttempt.wire[0], PreKey);
    const before = second.state();
    await assert.rejects(() => receive(second, first, freshAttempt, existing),
      error => error instanceof DMSignalPacketRejected && /cannot provision or consume a prekey/.test(error.message));
    const after = second.state();
    assert.ok(after.size === before.size && [...before].every(([key, value]) => value.equals(after.get(key) ?? Buffer.alloc(0))),
      'denial leaves the session and all protected prekey records unchanged');
    assert.deepEqual(first.prekeyAccesses, []);
    assert.deepEqual(second.prekeyAccesses, []);

    // Two unrelated initiators can be handed the same bundle by a faulty or
    // malicious Relay. The recipient serializes their writes and only one
    // independent session may consume the ordinary EC/PQ pair.
    const raceRecipient = await device({ profileId: id('1'), deviceId: id('a'), registrationId: 44 });
    const raceFirst = await device({ profileId: id('2'), deviceId: id('b'), registrationId: 45 });
    const raceSecond = await device({ profileId: id('3'), deviceId: id('c'), registrationId: 46 });
    const raceThird = await device({ profileId: id('4'), deviceId: id('d'), registrationId: 47 });
    const sharedBundle = await oneTime(raceRecipient);
    const spareBundle = await oneTime(raceRecipient, 1);
    assert.notEqual(sharedBundle.preKeyId(), spareBundle.preKeyId());
    assert.notEqual(sharedBundle.kyberPreKeyId(), spareBundle.kyberPreKeyId());
    const racePackets = await Promise.all([
      send(raceFirst, raceRecipient, 'd', sharedBundle),
      send(raceSecond, raceRecipient, 'e', sharedBundle),
    ]);
    assert.deepEqual(racePackets.map(packet => packet.wire[0]), [PreKey, PreKey]);
    const settled = await Promise.allSettled(racePackets.map((packet, index) =>
      receive(raceRecipient, index === 0 ? raceFirst : raceSecond, packet)));
    assert.equal(settled.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(settled.filter(result => result.status === 'rejected').length, 1);
    const rejection = settled.find(result => result.status === 'rejected').reason;
    assert.match(String(rejection), /prekey|PreKey|decryption/i);
    const sparePacket = await send(raceThird, raceRecipient, 'f', spareBundle);
    assert.equal(sparePacket.wire[0], PreKey);
    assert.ok((await receive(raceRecipient, raceThird, sparePacket)).equals(synthetic));
    const spent = raceRecipient.state();
    for (const [namespace, prekeyId] of [['prekey-ec', sharedBundle.preKeyId()],
      ['prekey-pq', sharedBundle.kyberPreKeyId()]]) {
      const stateKey = `state.${namespace}.${raceRecipient.identity.profileId}.${raceRecipient.identity.deviceId}:${prekeyId}`;
      assert.equal(spent.has(stateKey), false);
      assert.deepEqual(spent.get(stateKey.replace(`.${namespace}.`, `.${namespace}-spent.`)), Buffer.of(1));
    }
  });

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
