import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import test from 'node:test';
import signal from '../electron/dm-signal-binding.cjs';
import storageModule from '../electron/dm-transactional-state.cjs';
import budgetModule from '../electron/dm-typing-isolated-budget.cjs';

const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys,
  DMSignalPacketRejected } = signal;
const { DMTransactionalState } = storageModule;
const { reserveIsolatedTypingPulse } = budgetModule;
const id = digit => digit.repeat(64);
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;

function device(api, digit, registrationId, t) {
  let committed = new Map();
  let pending;
  const identity = { profileId: id(digit), deviceId: id(String(registrationId % 10)), registrationId };
  const privateKey = api.PrivateKey.generate();
  const store = new DMTransactionalState({
    begin() { pending = new Map(committed); },
    get(key) { const value = pending.get(key); return value === undefined ? null : Buffer.from(value); },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('Duplicate protected state');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    commit() { committed = pending; pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
  }, identity.profileId);
  t.after(() => store.close());
  return { identity, privateKey, publicKey: privateKey.getPublicKey(), store,
    snapshot: () => new Map([...committed].map(([key, value]) => [key, Buffer.from(value)])) };
}

function prekeys(api, recipient, base) {
  const ec = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const signedPublic = signed.getPublicKey();
  const pqPublic = pq.getPublicKey();
  const signedSignature = recipient.privateKey.sign(signedPublic.serialize());
  const pqSignature = recipient.privateKey.sign(pqPublic.serialize());
  return {
    records: {
      ec: api.PreKeyRecord.new(base, ec.getPublicKey(), ec),
      signed: api.SignedPreKeyRecord.new(base + 1, Date.now(), signedPublic, signed, signedSignature),
      kyber: api.KyberPreKeyRecord.new(base + 2, Date.now(), pq, pqSignature),
    },
    bundle: api.PreKeyBundle.new(recipient.identity.registrationId, 1, base, ec.getPublicKey(),
      base + 1, signedPublic, signedSignature, recipient.publicKey, base + 2, pqPublic, pqSignature),
  };
}

function address(sender, recipient) {
  return { senderProfileId: sender.identity.profileId, senderDeviceId: sender.identity.deviceId,
    recipientProfileId: recipient.identity.profileId, recipientDeviceId: recipient.identity.deviceId };
}

test('DM04 separate native libsignal namespace cannot advance ordinary DM or receive PreKey as live typing',
  { skip: !signalPath }, async t => {
    const api = createRequire(import.meta.url)(resolve(signalPath));
    const alice = device(api, '1', 42, t);
    const bob = device(api, '3', 43, t);
    const sessionId = id('e');
    const relayId = id('5');
    const generationId = id('6');
    const qualificationDigest = id('7');
    const bind = (local, peer, phase = 'setup', selected = sessionId) => createDMSignalBinding({ api,
      local: local.identity, peer: { ...peer.identity, publicKey: peer.publicKey },
      isolatedTyping: { sessionId: selected, phase, relayId, generationId, qualificationDigest } });
    await alice.store.transaction(tx => provisionDMSignalIdentity(tx, alice.identity, alice.privateKey));
    await bob.store.transaction(tx => provisionDMSignalIdentity(tx, bob.identity, bob.privateKey));
    const keys = prekeys(api, bob, 101);
    await bob.store.transaction(tx => provisionDMSignalPreKeys(tx, bob.identity, keys.records));
    const setup = await alice.store.transaction(async tx => {
      const session = bind(alice, bob)(tx);
      await session.prepareSession(keys.bundle);
      return session.encryptMessage(address(alice, bob), Buffer.from('isolated setup'));
    });
    assert.equal(setup[0], api.CiphertextMessageType.PreKey);
    await assert.rejects(bob.store.transaction(tx => bind(bob, alice, 'live')(tx)
      .decryptMessage(address(alice, bob), setup)), DMSignalPacketRejected);
    assert.equal((await bob.store.transaction(tx => bind(bob, alice)(tx)
      .decryptMessage(address(alice, bob), setup))).toString(), 'isolated setup');
    const reply = await bob.store.transaction(tx => bind(bob, alice)(tx)
      .encryptMessage(address(bob, alice), Buffer.from('mutual setup')));
    assert.equal((await alice.store.transaction(tx => bind(alice, bob)(tx)
      .decryptMessage(address(bob, alice), reply))).toString(), 'mutual setup');
    const qualificationKey = direction => createHash('sha256').update('pawtalk-typing-budget-scope-v1\n')
      .update([sessionId, direction.senderProfileId, direction.senderDeviceId, direction.recipientProfileId,
        direction.recipientDeviceId, relayId, generationId].join('.')).digest('hex');
    const direction = address(alice, bob);
    await assert.rejects(alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptTypingPulse(direction, Buffer.from('not mutually qualified'))), /not authenticated/);
    for (const party of [alice, bob]) {
      await party.store.transaction(tx => tx.putState('typing-mutual-v1', qualificationKey(direction),
        Buffer.from(qualificationDigest, 'hex')));
    }
    await assert.rejects(alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptMessage(direction, Buffer.from('budget bypass'))), /loss-budget reservation/);
    const pulse = await alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptTypingPulse(direction, Buffer.from('prototype only')));
    assert.equal(pulse[0], api.CiphertextMessageType.Whisper);
    assert.equal((await bob.store.transaction(tx => bind(bob, alice, 'live')(tx)
      .decryptMessage(address(alice, bob), pulse))).toString(), 'prototype only');
    const beforeRevocation = alice.snapshot();
    await assert.rejects(alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptTypingPulse(direction, Buffer.from('revoked before commit')),
    () => { throw new Error('authorization revoked'); }), /authorization revoked/);
    const afterRevocation = alice.snapshot();
    assert.equal(afterRevocation.size, beforeRevocation.size);
    for (const [key, value] of beforeRevocation) assert.deepEqual(afterRevocation.get(key), value,
      `pre-commit revoke advanced ${key}`);
    const mutableScope = { sessionId, phase: 'live', relayId, generationId, qualificationDigest };
    const pinnedBinding = createDMSignalBinding({ api, local: alice.identity,
      peer: { ...bob.identity, publicKey: bob.publicKey }, isolatedTyping: mutableScope });
    mutableScope.relayId = id('8');
    assert.equal((await alice.store.transaction(tx => pinnedBinding(tx)
      .encryptTypingPulse(direction, Buffer.from('pinned scope'))))[0], api.CiphertextMessageType.Whisper);
    const other = await alice.store.transaction(tx => bind(alice, bob, 'live', id('f'))(tx).hasCurrentSession());
    assert.equal(other, false);
    const foreignRelay = createDMSignalBinding({ api, local: alice.identity,
      peer: { ...bob.identity, publicKey: bob.publicKey }, isolatedTyping: {
        sessionId, phase: 'live', relayId: id('8'), generationId, qualificationDigest,
      } });
    assert.equal(await alice.store.transaction(tx => foreignRelay(tx).hasCurrentSession()), false,
      'another Relay reused the isolated Signal ratchet');
    await assert.rejects(alice.store.transaction(tx => bind(alice, bob, 'live', id('f'))(tx)
      .encryptTypingPulse(direction, Buffer.from('no session'))), /active Signal session/);
    for (const party of [alice, bob]) {
      const records = party.snapshot();
      assert.equal([...records.keys()].some(key => key.startsWith('state.session.')), false,
        'prototype changed the ordinary DM Signal namespace');
      assert.equal([...records.keys()].some(key => key.startsWith('state.typing-session-v1.')), true);
    }
    const delayed = await alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptTypingPulse(direction, Buffer.from('old delayed pulse')));
    const archive = async (local, peer) => local.store.transaction(async tx => {
      const pairKey = `${local.identity.profileId}.${local.identity.deviceId}:${peer.identity.profileId}.${peer.identity.deviceId}`;
      const key = createHash('sha256').update('pawtalk-typing-signal-session-v1\n')
        .update([pairKey, sessionId, relayId, generationId].join('.')).digest('hex');
      const raw = await tx.getState('typing-session-v1', key);
      const record = api.SessionRecord.deserialize(raw);
      raw.fill(0);
      record.archiveCurrentState();
      const bytes = record.serialize();
      try { await tx.putState('typing-session-v1', key, Buffer.from(bytes)); }
      finally { bytes.fill(0); }
    });
    await archive(bob, alice);
    await assert.rejects(bob.store.transaction(tx => bind(bob, alice)(tx)
      .decryptMessage(address(alice, bob), setup)), DMSignalPacketRejected);
    const before = bob.snapshot();
    await assert.rejects(bob.store.transaction(tx => bind(bob, alice, 'live')(tx)
      .decryptMessage(address(alice, bob), delayed)), /active Whisper session/);
    const after = bob.snapshot();
    assert.equal(after.size, before.size);
    for (const [key, value] of before) assert.deepEqual(after.get(key), value,
      `archived typing rejection changed ${key}`);
  });

test('DM04 loss slots commit with ciphertext and never reset after ambiguous network handoff', async t => {
  let committed = new Map();
  let pending;
  const store = new DMTransactionalState({
    begin() { pending = new Map(committed); },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('Duplicate state');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    commit() { committed = pending; pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
  }, id('1'));
  t.after(() => store.close());
  const scope = { sessionId: id('e'), senderProfileId: id('1'), senderDeviceId: id('2'),
    recipientProfileId: id('3'), recipientDeviceId: id('4'), relayId: id('5'), generationId: id('6') };
  const key = createHash('sha256').update('pawtalk-typing-budget-scope-v1\n')
    .update(Object.values(scope).join('.')).digest('hex');
  const digest = id('7');
  const encrypt = () => Buffer.of(2, 9);
  await assert.rejects(store.transaction(tx => reserveIsolatedTypingPulse(tx, scope, digest, encrypt)),
    /not authenticated/);
  // This fixture simulates the authenticated bilateral control record. The
  // actual control exchange remains a separate, unopened production gate.
  await store.transaction(tx => tx.putState('typing-mutual-v1', key, Buffer.from(digest, 'hex')));
  await assert.rejects(store.transaction(tx => reserveIsolatedTypingPulse(tx, scope, digest,
    () => { throw new Error('Signal encryption failed'); })), /Signal encryption failed/);
  assert.equal(committed.has('state.typing-loss-budget-v1.' + key), false,
    'failed Signal encryption consumed a durable slot');
  for (let index = 0; index < 64; index++) {
    assert.deepEqual(await store.transaction(tx => reserveIsolatedTypingPulse(tx, scope, digest, encrypt)), Buffer.of(2, 9));
  }
  assert.deepEqual(committed.get('state.typing-loss-budget-v1.' + key), Buffer.from([1, 64]));
  await assert.rejects(store.transaction(tx => reserveIsolatedTypingPulse(tx, scope, digest, encrypt)), /exhausted/);
  await assert.rejects(store.transaction(tx => reserveIsolatedTypingPulse(tx,
    { ...scope, generationId: id('8') }, digest, encrypt)), /not authenticated/);
  assert.deepEqual(committed.get('state.typing-loss-budget-v1.' + key), Buffer.from([1, 64]));
});
