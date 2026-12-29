import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import signal from '../electron/dm-signal-binding.cjs';
import storageModule from '../electron/dm-transactional-state.cjs';
import budgetModule from '../electron/dm-typing-isolated-budget.cjs';
import control from '../electron/dm-typing-mutual-control.cjs';
import typingWriter from '../electron/dm-typing-mutual-writer.cjs';

const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys,
  provisionDMSignalTypingPreKeys,
  DMSignalPacketRejected } = signal;
const { DMTransactionalState } = storageModule;
const { reserveIsolatedTypingPulse } = budgetModule;
const { encodeSetup, decodeSetup, encodeResponse, decodeResponse, encodeConfirmation,
  decodeConfirmation, qualificationDigest: verifiedQualificationDigest } = control;
const id = digit => digit.repeat(64);
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;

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
    offer: { registrationId: recipient.identity.registrationId,
      signalPublicKey: Buffer.from(recipient.publicKey.serialize()).toString('base64url'),
      signedPreKeyId: base + 1, signedPreKeyPublic: Buffer.from(signedPublic.serialize()).toString('base64url'),
      signedPreKeySignature: Buffer.from(signedSignature).toString('base64url'),
      ecPreKeyId: base, ecPreKeyPublic: Buffer.from(ec.getPublicKey().serialize()).toString('base64url'),
      pqPreKeyId: base + 2, pqPreKeyPublic: Buffer.from(pqPublic.serialize()).toString('base64url'),
      pqPreKeySignature: Buffer.from(pqSignature).toString('base64url'), expiresAtMs: Date.now() + 60_000 },
  };
}

function address(sender, recipient) {
  return { senderProfileId: sender.identity.profileId, senderDeviceId: sender.identity.deviceId,
    recipientProfileId: recipient.identity.profileId, recipientDeviceId: recipient.identity.deviceId };
}

test('DM04 control transcript rejects foreign conversation, device, Relay and changed setup before qualification', () => {
  const scope = { sessionId: id('e'), conversationId: id('9'), relayId: id('5'), generationId: id('6'),
    senderProfileId: id('1'), senderDeviceId: id('2'), recipientProfileId: id('3'), recipientDeviceId: id('4') };
  const setup = Buffer.of(3, 1, 2), response = Buffer.of(2, 4, 5);
  assert.deepEqual(decodeSetup(scope, encodeSetup(scope, setup)), setup);
  assert.deepEqual(decodeResponse(scope, setup, encodeResponse(scope, setup, response)), response);
  assert.match(decodeConfirmation(scope, setup, response, encodeConfirmation(scope, setup, response)), /^[a-f0-9]{64}$/);
  for (const change of [{ conversationId: id('a') }, { senderDeviceId: id('b') },
    { relayId: id('c') }, { generationId: id('d') }]) {
    assert.throws(() => decodeSetup({ ...scope, ...change }, encodeSetup(scope, setup)), /scope/);
    assert.throws(() => decodeResponse({ ...scope, ...change }, setup,
      encodeResponse(scope, setup, response)), /scope/);
    assert.throws(() => decodeConfirmation({ ...scope, ...change }, setup, response,
      encodeConfirmation(scope, setup, response)), /scope/);
  }
  assert.throws(() => decodeResponse(scope, Buffer.of(3, 9), encodeResponse(scope, setup, response)), /setup/);
  assert.throws(() => decodeConfirmation(scope, setup, Buffer.of(2, 9),
    encodeConfirmation(scope, setup, response)), /transcript/);
  assert.throws(() => decodeSetup(scope, Buffer.from(encodeSetup(scope, setup).toString() + ' ')), /encoding/);
  assert.throws(() => decodeSetup(scope, Buffer.from(JSON.stringify({ kind: 'friends-typing-control', version: 1, type: 'setup', scope,
    packet: setup.toString('base64url'), extra: true }))), /setup/);
});

test('DM04 separate native libsignal namespace cannot advance ordinary DM or receive PreKey as live typing',
  { skip: !signalPath }, async t => {
    const api = createRequire(import.meta.url)(resolve(signalPath));
    const alice = device(api, '1', 42, t);
    const bob = device(api, '3', 43, t);
    const sessionId = id('e');
    const conversationId = id('9');
    const relayId = id('5');
    const generationId = id('6');
    const qualificationDigest = id('7');
    const bind = (local, peer, phase = 'setup', selected = sessionId) => createDMSignalBinding({ api,
      local: local.identity, peer: { ...peer.identity, publicKey: peer.publicKey },
      isolatedTyping: { sessionId: selected, conversationId, phase, relayId, generationId,
        qualificationDigest } });
    await alice.store.transaction(tx => provisionDMSignalIdentity(tx, alice.identity, alice.privateKey));
    await bob.store.transaction(tx => provisionDMSignalIdentity(tx, bob.identity, bob.privateKey));
    const keys = prekeys(api, bob, 101);
    await bob.store.transaction(tx => provisionDMSignalTypingPreKeys(tx, bob.identity, sessionId, keys.records));
    await assert.rejects(bob.store.transaction(tx => provisionDMSignalTypingPreKeys(tx,
      bob.identity, sessionId, keys.records)), /already exists/);
    await assert.rejects(bob.store.transaction(tx => provisionDMSignalTypingPreKeys(tx,
      bob.identity, id('f'), keys.records)), /already exists/);
    await assert.rejects(bob.store.transaction(tx => provisionDMSignalPreKeys(tx,
      bob.identity, keys.records)), /already exists/);
    const setup = await alice.store.transaction(async tx => {
      const session = bind(alice, bob)(tx);
      await session.prepareSession(keys.bundle);
      return session.encryptMessage(address(alice, bob), Buffer.from('isolated setup'));
    });
    assert.equal(setup[0], api.CiphertextMessageType.PreKey);
    const reusedSenderID = createDMSignalBinding({ api, local: alice.identity,
      peer: { ...bob.identity, publicKey: bob.publicKey }, isolatedTyping: {
        sessionId, conversationId: id('a'), phase: 'setup', relayId, generationId, qualificationDigest,
      } });
    await assert.rejects(alice.store.transaction(tx => reusedSenderID(tx).prepareSession(keys.bundle)),
      /already exists/);
    await assert.rejects(bob.store.transaction(tx => createDMSignalBinding({ api, local: bob.identity,
      peer: { ...alice.identity, publicKey: alice.publicKey } })(tx)
      .decryptMessage(address(alice, bob), setup)), /Required Signal state is missing/);
    await assert.rejects(bob.store.transaction(tx => bind(bob, alice, 'setup', id('f'))(tx)
      .decryptMessage(address(alice, bob), setup)), /Required Signal state is missing/);
    await assert.rejects(bob.store.transaction(tx => bind(bob, alice, 'live')(tx)
      .decryptMessage(address(alice, bob), setup)), DMSignalPacketRejected);
    assert.equal((await bob.store.transaction(tx => bind(bob, alice)(tx)
      .decryptMessage(address(alice, bob), setup))).toString(), 'isolated setup');
    await assert.rejects(bob.store.transaction(tx => createDMSignalBinding({ api, local: bob.identity,
      peer: { ...alice.identity, publicKey: alice.publicKey }, isolatedTyping: {
        sessionId, conversationId: id('a'), phase: 'setup', relayId, generationId, qualificationDigest,
      } })(tx).decryptMessage(address(alice, bob), setup)), /already exists/);
    const isolatedKeys = bob.snapshot();
    assert.equal([...isolatedKeys.keys()].some(key => key.startsWith('state.prekey-ec.')), false);
    assert.equal([...isolatedKeys.keys()].some(key => key.startsWith('state.prekey-pq.')), false);
    assert.equal([...isolatedKeys.keys()].some(key => key.startsWith('state.typing-prekey-ec-v1-spent.')), true);
    assert.equal([...isolatedKeys.keys()].some(key => key.startsWith('state.typing-prekey-pq-v1-spent.')), true);
    const reply = await bob.store.transaction(tx => bind(bob, alice)(tx)
      .encryptMessage(address(bob, alice), Buffer.from('mutual setup')));
    assert.equal((await alice.store.transaction(tx => bind(alice, bob)(tx)
      .decryptMessage(address(bob, alice), reply))).toString(), 'mutual setup');
    const qualificationKey = direction => createHash('sha256').update('pawtalk-typing-budget-scope-v1\n')
      .update([sessionId, conversationId, direction.senderProfileId, direction.senderDeviceId, direction.recipientProfileId,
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
    const mutableScope = { sessionId, conversationId, phase: 'live', relayId, generationId, qualificationDigest };
    const pinnedBinding = createDMSignalBinding({ api, local: alice.identity,
      peer: { ...bob.identity, publicKey: bob.publicKey }, isolatedTyping: mutableScope });
    mutableScope.relayId = id('8');
    assert.equal((await alice.store.transaction(tx => pinnedBinding(tx)
      .encryptTypingPulse(direction, Buffer.from('pinned scope'))))[0], api.CiphertextMessageType.Whisper);
    const other = await alice.store.transaction(tx => bind(alice, bob, 'live', id('f'))(tx).hasCurrentSession());
    assert.equal(other, false);
    const foreignRelay = createDMSignalBinding({ api, local: alice.identity,
      peer: { ...bob.identity, publicKey: bob.publicKey }, isolatedTyping: {
        sessionId, conversationId, phase: 'live', relayId: id('8'), generationId, qualificationDigest,
      } });
    assert.equal(await alice.store.transaction(tx => foreignRelay(tx).hasCurrentSession()), false,
      'another Relay reused the isolated Signal ratchet');
    const foreignConversation = createDMSignalBinding({ api, local: alice.identity,
      peer: { ...bob.identity, publicKey: bob.publicKey }, isolatedTyping: {
        sessionId, conversationId: id('a'), phase: 'live', relayId, generationId, qualificationDigest,
      } });
    assert.equal(await alice.store.transaction(tx => foreignConversation(tx).hasCurrentSession()), false,
      'another conversation reused the isolated Signal ratchet');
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
        .update([pairKey, sessionId, conversationId, relayId, generationId].join('.')).digest('hex');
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
  const scope = { sessionId: id('e'), conversationId: id('9'), senderProfileId: id('1'), senderDeviceId: id('2'),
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

test('DM04 isolated Signal setup and loss budget survive real SQLCipher reopen without ordinary ratchet state',
  { skip: !signalPath || !nativePath }, async t => {
    const require = createRequire(import.meta.url);
    const api = require(resolve(signalPath));
    const native = require(resolve(nativePath));
    const directory = mkdtempSync(join(tmpdir(), 'pawtalk-dm04-native-'));
    const parties = ['1', '3'].map((digit, index) => {
      const identity = { profileId: id(digit), deviceId: id(String(index + 2)), registrationId: 42 + index };
      const privateKey = api.PrivateKey.generate();
      const key = randomBytes(32);
      const db = join(directory, digit + '.db');
      const open = mode => new DMTransactionalState(native.open(db, key, mode), identity.profileId);
      return { identity, privateKey, publicKey: privateKey.getPublicKey(), key, db, open, store: open('initialize') };
    });
    const [alice, bob] = parties;
    t.after(async () => { for (const party of parties) {
      await party.store?.close();
      party.key.fill(0);
    } rmSync(directory, { recursive: true, force: true }); });
    const sessionId = id('e'), conversationId = id('9'), relayId = id('5'), generationId = id('6');
    let qualificationDigest = id('7');
    const bind = (local, peer, phase = 'setup') => createDMSignalBinding({ api,
      local: local.identity, peer: { ...peer.identity, publicKey: peer.publicKey },
      isolatedTyping: { sessionId, conversationId, phase, relayId, generationId, qualificationDigest } });
    for (const party of parties) await party.store.transaction(tx =>
      provisionDMSignalIdentity(tx, party.identity, party.privateKey));
    const forward = address(alice, bob), backward = address(bob, alice);
    const ordinary = (local, peer) => createDMSignalBinding({ api, local: local.identity,
      peer: { ...peer.identity, publicKey: peer.publicKey } });
    const ordinaryKeys = prekeys(api, bob, 301);
    await bob.store.transaction(tx => provisionDMSignalPreKeys(tx, bob.identity, ordinaryKeys.records));
    const ordinaryInitial = await alice.store.transaction(async tx => {
      const session = ordinary(alice, bob)(tx);
      await session.prepareSession(ordinaryKeys.bundle);
      return session.encryptMessage(forward, Buffer.from('ordinary authenticated setup'));
    });
    assert.equal((await bob.store.transaction(tx => ordinary(bob, alice)(tx)
      .decryptMessage(forward, ordinaryInitial))).toString(), 'ordinary authenticated setup');
    const ordinaryReply = await bob.store.transaction(tx => ordinary(bob, alice)(tx)
      .encryptMessage(backward, Buffer.from('ordinary authenticated response'), { requireWhisper: true }));
    assert.equal((await alice.store.transaction(tx => ordinary(alice, bob)(tx)
      .decryptMessage(backward, ordinaryReply))).toString(), 'ordinary authenticated response');
    const delayedOrdinaryForward = await alice.store.transaction(tx => ordinary(alice, bob)(tx)
      .encryptMessage(forward, Buffer.from('delayed ordinary forward'), { requireWhisper: true }));
    const scope = { sessionId, conversationId, relayId, generationId, ...forward };
    let active = true;
    const writerInput = (local, peer) => ({ api, storage: local.store, scope,
      bindOrdinary: tx => ordinary(local, peer)(tx), bindTyping: tx => bind(local, peer)(tx),
      pinnedIdentity: peer.publicKey, nowMs: Date.now(), controlExpiresAtMs: Date.now() + 60_000,
      requireCurrent: () => active });
    await assert.rejects(typingWriter.prepareOffer(writerInput(bob, alice),
      alice.identity, Date.now()), /authority/);
    const offerRecord = await typingWriter.prepareOffer(writerInput(bob, alice), bob.identity, Date.now());
    assert.deepEqual((await typingWriter.prepareOffer(writerInput(bob, alice),
      bob.identity, Date.now())).ciphertext, offerRecord.ciphertext);
    const acceptedOffer = await typingWriter.acceptOffer(writerInput(alice, bob),
      offerRecord.address, offerRecord.ciphertext, bob.publicKey, Date.now());
    await assert.rejects(typingWriter.acceptOffer({ ...writerInput(alice, bob),
      controlExpiresAtMs: offerRecord.offer.expiresAtMs - 1 },
    offerRecord.address, offerRecord.ciphertext, bob.publicKey, Date.now()), /exceeds route/);
    await assert.rejects(typingWriter.acceptOffer(writerInput(alice, bob),
      { ...offerRecord.address, envelopeId: id('0') }, offerRecord.ciphertext,
      bob.publicKey, Date.now()), /Conflicting/);
    assert.equal(acceptedOffer.offer.signalPublicKey, offerRecord.offer.signalPublicKey);
    assert.throws(() => control.buildVerifiedTypingBundle(api, acceptedOffer.offer, alice.publicKey, Date.now()));
    assert.throws(() => control.buildVerifiedTypingBundle(api, acceptedOffer.offer, bob.publicKey,
      acceptedOffer.offer.expiresAtMs), /Expired/);
    const setupRecord = await typingWriter.prepareSetup(writerInput(alice, bob));
    await assert.rejects(typingWriter.prepared({ ...writerInput(alice, bob),
      controlExpiresAtMs: offerRecord.offer.expiresAtMs - 1 }, 'setup'), /offer/);
    await assert.rejects(typingWriter.prepared({ ...writerInput(alice, bob),
      nowMs: offerRecord.offer.expiresAtMs }, 'setup'), /offer/);
    await assert.rejects(typingWriter.acceptSetup({ ...writerInput(bob, alice),
      nowMs: offerRecord.offer.expiresAtMs }, setupRecord.outgoingAddress, setupRecord.ciphertext), /offer/);
    assert.deepEqual((await typingWriter.prepareSetup(writerInput(alice, bob))).ciphertext,
      setupRecord.ciphertext, 'lost setup response reuses the saved ciphertext');
    active = false;
    await assert.rejects(typingWriter.acceptSetup(writerInput(bob, alice),
      setupRecord.outgoingAddress, setupRecord.ciphertext), /authority/);
    active = true;
    const responseRecord = await typingWriter.acceptSetup(writerInput(bob, alice),
      setupRecord.outgoingAddress, setupRecord.ciphertext);
    assert.deepEqual((await typingWriter.acceptSetup(writerInput(bob, alice),
      setupRecord.outgoingAddress, setupRecord.ciphertext)).ciphertext,
    responseRecord.ciphertext, 'lost response reuses the saved ciphertext');
    await assert.rejects(typingWriter.acceptSetup({ ...writerInput(bob, alice),
      scope: { ...scope, recipientDeviceId: id('a') } }, setupRecord.outgoingAddress,
    setupRecord.ciphertext), /address/);
    await assert.rejects(typingWriter.acceptSetup(writerInput(bob, alice),
      { ...setupRecord.outgoingAddress, envelopeId: id('0') }, setupRecord.ciphertext), /Conflicting/);
    const delayedOrdinaryBackward = await bob.store.transaction(tx => ordinary(bob, alice)(tx)
      .encryptMessage(backward, Buffer.from('delayed ordinary backward'), { requireWhisper: true }));
    const confirmRecord = await typingWriter.acceptResponse(writerInput(alice, bob),
      responseRecord.outgoingAddress, responseRecord.ciphertext);
    assert.deepEqual((await typingWriter.acceptResponse(writerInput(alice, bob),
      responseRecord.outgoingAddress, responseRecord.ciphertext)).ciphertext,
    confirmRecord.ciphertext, 'lost confirmation reuses the saved ciphertext');
    const confirmed = await typingWriter.acceptConfirmation(writerInput(bob, alice),
      confirmRecord.outgoingAddress, confirmRecord.ciphertext);
    assert.equal((await typingWriter.acceptConfirmation(writerInput(bob, alice),
      confirmRecord.outgoingAddress, confirmRecord.ciphertext)).duplicate, true);
    qualificationDigest = confirmed.digest;
    assert.equal(qualificationDigest,
      verifiedQualificationDigest(scope, setupRecord.setup, responseRecord.response));
    const budgetKey = createHash('sha256').update('pawtalk-typing-budget-scope-v1\n')
      .update([sessionId, conversationId, forward.senderProfileId, forward.senderDeviceId, forward.recipientProfileId,
        forward.recipientDeviceId, relayId, generationId].join('.')).digest('hex');
    assert.deepEqual(await alice.store.transaction(tx => tx.getState('typing-mutual-v1', budgetKey)),
      Buffer.from(qualificationDigest, 'hex'));
    assert.deepEqual(await bob.store.transaction(tx => tx.getState('typing-mutual-v1', budgetKey)),
      Buffer.from(qualificationDigest, 'hex'));
    const pulse = await alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptTypingPulse(forward, Buffer.from('live pulse')));
    for (const party of parties) {
      await party.store.close();
      party.store = party.open('open');
    }
    assert.deepEqual((await typingWriter.prepareOffer(writerInput(bob, alice),
      bob.identity, Date.now())).ciphertext, offerRecord.ciphertext,
    'restart preserves exact prekey offer ciphertext');
    assert.equal((await typingWriter.acceptOffer(writerInput(alice, bob),
      offerRecord.address, offerRecord.ciphertext, bob.publicKey, Date.now())).offer.signalPublicKey,
    offerRecord.offer.signalPublicKey);
    assert.deepEqual((await typingWriter.prepared(writerInput(alice, bob), 'confirm')).ciphertext,
      confirmRecord.ciphertext, 'restart preserves exact confirmation ciphertext');
    assert.equal((await typingWriter.acceptConfirmation(writerInput(bob, alice),
      confirmRecord.outgoingAddress, confirmRecord.ciphertext)).duplicate, true);
    active = false;
    await assert.rejects(typingWriter.prepared(writerInput(alice, bob), 'confirm'), /authority/);
    active = true;
    assert.equal((await bob.store.transaction(tx => bind(bob, alice, 'live')(tx)
      .decryptMessage(forward, pulse))).toString(), 'live pulse');
    assert.equal((await bob.store.transaction(tx => ordinary(bob, alice)(tx)
      .decryptMessage(forward, delayedOrdinaryForward))).toString(), 'delayed ordinary forward');
    assert.equal((await alice.store.transaction(tx => ordinary(alice, bob)(tx)
      .decryptMessage(backward, delayedOrdinaryBackward))).toString(), 'delayed ordinary backward');
    assert.deepEqual(await alice.store.transaction(tx => tx.getState('typing-loss-budget-v1', budgetKey)),
      Buffer.from([1, 1]));
    assert.equal(await alice.store.transaction(tx => ordinary(alice, bob)(tx).hasCurrentSession()), true);
    const laterOrdinary = await alice.store.transaction(tx => ordinary(alice, bob)(tx)
      .encryptMessage(forward, Buffer.from('ordinary still works'), { requireWhisper: true }));
    assert.equal((await bob.store.transaction(tx => ordinary(bob, alice)(tx)
      .decryptMessage(forward, laterOrdinary))).toString(), 'ordinary still works');
    const revokedScope = { ...scope, sessionId: id('f') };
    let checks = 0;
    const revokedInput = { api, storage: bob.store, scope: revokedScope,
      bindOrdinary: tx => ordinary(bob, alice)(tx),
      bindTyping: tx => createDMSignalBinding({ api, local: bob.identity,
        peer: { ...alice.identity, publicKey: alice.publicKey }, isolatedTyping: {
          sessionId: revokedScope.sessionId, conversationId, phase: 'setup', relayId,
          generationId, qualificationDigest,
        } })(tx),
      controlExpiresAtMs: Date.now() + 60_000, requireCurrent: () => ++checks < 4 };
    await assert.rejects(typingWriter.prepareOffer(revokedInput, bob.identity, Date.now()), /authority/);
    assert.equal(checks, 4, 'authority is checked again before the protected commit');
    const offerKey = createHash('sha256').update('pawtalk-typing-control-state-v1\n')
      .update(JSON.stringify(control.exactScope(revokedScope))).update('\n').update('offer-outbox').digest('hex');
    assert.equal(await bob.store.transaction(tx => tx.getState('typing-control-offer-v1', offerKey)), null,
      'revocation rolled back the exact offer outbox');
    for (const name of readdirSync(directory)) {
      const disk = readFileSync(join(directory, name));
      assert.equal(disk.includes(Buffer.from('typing-mutual-v1')), false, 'typing state appears on disk');
      assert.equal(disk.includes(Buffer.from('live pulse')), false, 'typing plaintext appears on disk');
    }
    await bob.store.transaction(async tx => {
      const peerRecord = `${bob.identity.profileId}.${bob.identity.deviceId}:${alice.identity.profileId}.${alice.identity.deviceId}`;
      const key = createHash('sha256').update('pawtalk-typing-signal-session-v1\n')
        .update([peerRecord, sessionId, conversationId, relayId, generationId].join('.')).digest('hex');
      const raw = await tx.getState('typing-session-v1', key);
      const archived = api.SessionRecord.deserialize(raw);
      raw.fill(0);
      archived.archiveCurrentState();
      await tx.putState('typing-session-v1', key, Buffer.from(archived.serialize()));
    });
    await assert.rejects(typingWriter.prepared(writerInput(bob, alice), 'response'), /retired/);
    await assert.rejects(typingWriter.acceptConfirmation(writerInput(bob, alice),
      confirmRecord.outgoingAddress, confirmRecord.ciphertext), /retired/);
  });
