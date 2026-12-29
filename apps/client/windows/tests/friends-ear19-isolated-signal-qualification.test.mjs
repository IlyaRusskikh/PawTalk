import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import storageModule from '../electron/dm-transactional-state.cjs';

// Opt-in Gate 1 experiment. This is deliberately separate from PawTalk's
// ordinary Signal binding and does not install a live typing transport.
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const { DMTransactionalState } = storageModule;
const id = digit => digit.repeat(64);
const sessionSpace = 'ear19-typing-session';
const ordinarySpace = 'session';
const text = value => Buffer.from(value).toString('utf8');

function memoryAdapter() {
  let committed = new Map();
  let pending;
  return {
    begin() { assert.equal(pending, undefined); pending = new Map(committed); },
    get(key) { const value = pending.get(key); return value === undefined ? null : Buffer.from(value); },
    put(key, value, insertOnly) {
      if (insertOnly) assert.equal(pending.has(key), false);
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    commit() { committed = pending; pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
  };
}

function makeParty(api, addon, directory, digit, registrationId, cleanup) {
  const profileId = id(digit);
  const deviceId = id(String(registrationId % 10));
  const privateKey = api.PrivateKey.generate();
  const databaseKey = addon ? randomBytes(32) : null;
  const store = new DMTransactionalState(addon
    ? addon.open(join(directory, digit + '.db'), databaseKey, 'initialize') : memoryAdapter(), profileId);
  cleanup.push(async () => { await store.close(); databaseKey?.fill(0); });
  return { profileId, deviceId, registrationId, privateKey, publicKey: privateKey.getPublicKey(),
    name: profileId + '.' + deviceId, store };
}

function makePreKeys(api, recipient, base) {
  const ecPrivate = api.PrivateKey.generate();
  const signedPrivate = api.PrivateKey.generate();
  const pqPrivate = api.KEMKeyPair.generate();
  const signedPublic = signedPrivate.getPublicKey();
  const pqPublic = pqPrivate.getPublicKey();
  const signedSignature = recipient.privateKey.sign(signedPublic.serialize());
  const pqSignature = recipient.privateKey.sign(pqPublic.serialize());
  return {
    ec: api.PreKeyRecord.new(base, ecPrivate.getPublicKey(), ecPrivate),
    signed: api.SignedPreKeyRecord.new(base + 1, Date.now(), signedPublic, signedPrivate, signedSignature),
    pq: api.KyberPreKeyRecord.new(base + 2, Date.now(), pqPrivate, pqSignature),
    bundle: api.PreKeyBundle.new(recipient.registrationId, 1, base, ecPrivate.getPublicKey(),
      base + 1, signedPublic, signedSignature, recipient.publicKey, base + 2, pqPublic, pqSignature),
  };
}

function context(api, tx, local, remote, sessionId, { strict = false, prekeys } = {}) {
  const localAddress = api.ProtocolAddress.new(local.name, 1);
  const remoteAddress = api.ProtocolAddress.new(remote.name, 1);
  const scopeKey = `${local.name}.${remote.name}.${sessionId}`;
  const callbacks = { active: 0, archived: 0 };
  const requireRemote = address => {
    if (address.name() !== remote.name || address.deviceId() !== 1) throw new Error('EAR-19 wrong address');
  };
  class Sessions extends api.SessionStore {
    async saveSession(address, record) {
      requireRemote(address);
      const raw = record.serialize();
      try {
        await tx.putState(sessionSpace, scopeKey, Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength));
      } finally {
        raw.fill(0);
      }
    }
    async getSession(address) {
      requireRemote(address);
      const raw = await tx.getState(sessionSpace, scopeKey);
      if (raw === null) return null;
      try { return api.SessionRecord.deserialize(raw); }
      finally { raw.fill(0); }
    }
    async getExistingSessions(addresses) {
      const sessions = [];
      for (const address of addresses) {
        const record = await this.getSession(address);
        if (record === null) throw new Error('EAR-19 missing scoped session');
        sessions.push(record);
      }
      return sessions;
    }
  }
  class Identity extends api.IdentityKeyStore {
    async getIdentityKey() { return local.privateKey; }
    async getLocalRegistrationId() { return local.registrationId; }
    async getIdentity(address) { requireRemote(address); return remote.publicKey; }
    async isTrustedIdentity(address, key) { requireRemote(address); return key.equals(remote.publicKey); }
    async saveIdentity(address, key) {
      if (!await this.isTrustedIdentity(address, key)) throw new Error('EAR-19 identity changed');
      callbacks.active++;
      return api.IdentityChange.NewOrUnchanged;
    }
    async recordReceivedIdentity(address, key) {
      if (!await this.isTrustedIdentity(address, key)) throw new Error('EAR-19 archived identity changed');
      callbacks.archived++;
      if (strict) throw new Error('EAR-19 archived decrypt denied');
    }
  }
  class PreKeys extends api.PreKeyStore {
    async savePreKey() { throw new Error('EAR-19 prekey provisioning denied'); }
    async getPreKey(id) {
      if (id !== prekeys?.ec.id()) throw new Error('EAR-19 unknown EC prekey');
      return prekeys.ec;
    }
    async removePreKey(id) {
      if (id !== prekeys?.ec.id()) throw new Error('EAR-19 unknown EC prekey');
      await tx.insertState('ear19-typing-ec-spent', scopeKey + '.' + id, Buffer.of(1));
    }
  }
  class Signed extends api.SignedPreKeyStore {
    async saveSignedPreKey() { throw new Error('EAR-19 signed prekey provisioning denied'); }
    async getSignedPreKey(id) {
      if (id !== prekeys?.signed.id()) throw new Error('EAR-19 unknown signed prekey');
      return prekeys.signed;
    }
  }
  class Kyber extends api.KyberPreKeyStore {
    async saveKyberPreKey() { throw new Error('EAR-19 PQ provisioning denied'); }
    async getKyberPreKey(id) {
      if (id !== prekeys?.pq.id()) throw new Error('EAR-19 unknown PQ prekey');
      return prekeys.pq;
    }
    async markKyberPreKeyUsed(id) {
      if (id !== prekeys?.pq.id()) throw new Error('EAR-19 unknown PQ prekey');
      await tx.insertState('ear19-typing-pq-spent', scopeKey + '.' + id, Buffer.of(1));
    }
  }
  return { localAddress, remoteAddress, sessions: new Sessions(), identity: new Identity(),
    prekeys: new PreKeys(), signed: new Signed(), kyber: new Kyber(), callbacks, scopeKey };
}

async function exercise(api, addon, t) {
  const directory = addon ? await mkdtemp(join(tmpdir(), 'pawtalk-ear19-signal-')) : null;
  const cleanup = [];
  t.after(async () => {
    for (const close of cleanup) await close();
    if (directory) await rm(directory, { recursive: true, force: true, maxRetries: 3 });
  });
  const alice = makeParty(api, addon, directory, '1', 42, cleanup);
  const bob = makeParty(api, addon, directory, '3', 43, cleanup);
  const sessionId = id('e');
  const otherSessionId = id('f');
  const firstKeys = makePreKeys(api, bob, 101);
  const secondKeys = makePreKeys(api, bob, 201);
  const transact = (party, peer, work, options) => party.store.transaction(async tx => {
    const binding = context(api, tx, party, peer, sessionId, options);
    return work(binding, tx);
  });
  const encrypt = (binding, text) => api.signalEncrypt(Buffer.from(text), binding.remoteAddress,
    binding.localAddress, binding.sessions, binding.identity);
  const decryptWhisper = (binding, message) => api.signalDecrypt(message, binding.remoteAddress,
    binding.localAddress, binding.sessions, binding.identity);
  const decryptPreKey = (binding, message) => api.signalDecryptPreKey(message, binding.remoteAddress,
    binding.localAddress, binding.sessions, binding.identity, binding.prekeys, binding.signed, binding.kyber);

  await bob.store.transaction(tx => tx.putState(ordinarySpace, 'sentinel', Buffer.from('ordinary untouched')));
  const initial = await transact(alice, bob, async binding => {
    await api.processPreKeyBundle(firstKeys.bundle, binding.remoteAddress, binding.localAddress,
      binding.sessions, binding.identity);
    return encrypt(binding, 'first setup');
  });
  assert.equal(initial.type(), api.CiphertextMessageType.PreKey);
  // The initiating side already has a current session before the peer has
  // received anything. Local session eligibility alone is not bilateral proof.
  assert.equal(await transact(alice, bob, async binding =>
    (await binding.sessions.getSession(binding.remoteAddress))?.hasCurrentState()), true);
  assert.equal(await transact(bob, alice, binding =>
    binding.sessions.getSession(binding.remoteAddress)), null);
  assert.equal(text(await transact(bob, alice, binding => decryptPreKey(binding,
    api.PreKeySignalMessage.deserialize(initial.serialize())), { prekeys: firstKeys })), 'first setup');
  const firstReply = await transact(bob, alice, binding => encrypt(binding, 'first reply'));
  assert.equal(firstReply.type(), api.CiphertextMessageType.Whisper);
  assert.equal(text(await transact(alice, bob, binding => decryptWhisper(binding,
    api.SignalMessage.deserialize(firstReply.serialize())))), 'first reply');
  const delayed = await transact(alice, bob, binding => encrypt(binding, 'delayed old whisper'));
  assert.equal(delayed.type(), api.CiphertextMessageType.Whisper);

  for (const [party, peer] of [[alice, bob], [bob, alice]]) {
    await transact(party, peer, async binding => {
      const record = await binding.sessions.getSession(binding.remoteAddress);
      assert.equal(record.hasCurrentState(), true);
      record.archiveCurrentState();
      assert.equal(record.hasCurrentState(), false);
      await binding.sessions.saveSession(binding.remoteAddress, record);
    });
  }
  const secondInit = await transact(alice, bob, async binding => {
    await api.processPreKeyBundle(secondKeys.bundle, binding.remoteAddress, binding.localAddress,
      binding.sessions, binding.identity);
    return encrypt(binding, 'second setup');
  });
  assert.equal(secondInit.type(), api.CiphertextMessageType.PreKey);
  assert.equal(text(await transact(bob, alice, binding => decryptPreKey(binding,
    api.PreKeySignalMessage.deserialize(secondInit.serialize())), { prekeys: secondKeys })), 'second setup');

  const archived = api.SignalMessage.deserialize(delayed.serialize());
  let permissiveCallbacks;
  await assert.rejects(transact(bob, alice, async binding => {
    permissiveCallbacks = binding.callbacks;
    assert.equal(text(await decryptWhisper(binding, archived)), 'delayed old whisper');
    throw new Error('Rollback permissive control');
  }), /Rollback permissive control/);
  assert.equal(permissiveCallbacks.archived, 1, 'positive control must exercise archived decrypt');
  assert.equal(permissiveCallbacks.active, 0);

  let strictCallbacks;
  const before = await bob.store.transaction(tx => tx.getState(sessionSpace,
    `${bob.name}.${alice.name}.${sessionId}`));
  await assert.rejects(transact(bob, alice, async binding => {
    strictCallbacks = binding.callbacks;
    return decryptWhisper(binding, archived);
  }, { strict: true }), /EAR-19 archived decrypt denied/);
  assert.equal(strictCallbacks.archived, 1);
  assert.deepEqual(await bob.store.transaction(tx => tx.getState(sessionSpace,
    `${bob.name}.${alice.name}.${sessionId}`)), before, 'failed archived decrypt must roll back SessionRecord');
  before.fill(0);

  const secondReply = await transact(bob, alice, binding => encrypt(binding, 'second reply'));
  assert.equal(text(await transact(alice, bob, binding => decryptWhisper(binding,
    api.SignalMessage.deserialize(secondReply.serialize())))), 'second reply');
  const current = await transact(alice, bob, binding => encrypt(binding, 'current whisper'));
  let currentCallbacks;
  assert.equal(text(await transact(bob, alice, async binding => {
    currentCallbacks = binding.callbacks;
    return decryptWhisper(binding, api.SignalMessage.deserialize(current.serialize()));
  }, { strict: true })), 'current whisper');
  assert.equal(currentCallbacks.archived, 0);
  assert.ok(currentCallbacks.active > 0);

  await bob.store.transaction(async tx => {
    assert.equal((await tx.getState(ordinarySpace, 'sentinel')).toString(), 'ordinary untouched');
    const unrelated = context(api, tx, bob, alice, otherSessionId);
    assert.equal(await unrelated.sessions.getSession(unrelated.remoteAddress), null);
    await assert.rejects(unrelated.sessions.getSession(api.ProtocolAddress.new('wrong', 1)), /wrong address/);
  });
}

test('EAR-19 isolated Signal store distinguishes archived and active Whisper with rollback',
  { skip: !signalPath }, async t => exercise(createRequire(import.meta.url)(resolve(signalPath)), null, t));

test('EAR-19 archived-decrypt rejection rolls back the native SQLCipher SessionRecord',
  { skip: !signalPath || !nativePath }, async t => exercise(createRequire(import.meta.url)(resolve(signalPath)),
    createRequire(import.meta.url)(resolve(nativePath)), t));
