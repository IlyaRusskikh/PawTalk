import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import https from 'node:https';
import tls from 'node:tls';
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
import typingInitiation from '../electron/dm-typing-initiation.cjs';
import typingTransport from '../electron/dm-typing-control-transport.cjs';
import livePulse from '../electron/dm-typing-live-pulse.cjs';
import liveHTTPS from '../electron/dm-typing-live-https.cjs';
import qualifiedTyping from '../electron/dm-typing-qualified-provider.cjs';
import stockSender from '../electron/dm-typing-stock-sender.cjs';
import relayMailbox from '../electron/dm-relay-mailbox.cjs';
import stockDelivery from '../electron/dm-message-delivery.cjs';
import stockTyping from '../electron/dm-typing-stock-receiver.cjs';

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

test('DM04 never reports Relay acceptance without a valid mailbox sequence', () => {
  for (const response of [undefined, null, '', '0', '01', '-1', '9223372036854775808']) {
    assert.throws(() => typingTransport.requireRelaySequence(response), /acceptance unavailable/);
  }
  assert.equal(typingTransport.requireRelaySequence('9223372036854775807'), '9223372036854775807');
});

function fixtureCertificate() {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length]
      : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const seq = (...parts) => der(0x30, ...parts);
  const cn = seq(der(0x31, seq(der(6, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from('dm04 relay')))));
  const algorithm = seq(der(6, Buffer.from('2a8648ce3d040302', 'hex')));
  const validity = seq(der(0x18, Buffer.from('20200101000000Z')), der(0x18, Buffer.from('20990101000000Z')));
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tbs = seq(der(0xa0, der(2, Buffer.of(2))), der(2, Buffer.of(1)), algorithm, cn, validity, cn,
    publicKey.export({ type: 'spki', format: 'der' }));
  const certificate = seq(tbs, algorithm, der(3, Buffer.of(0), sign('sha256', tbs, privateKey)));
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: '-----BEGIN CERTIFICATE-----\n' + certificate.toString('base64').match(/.{1,64}/g).join('\n')
      + '\n-----END CERTIFICATE-----\n',
    fingerprint: createHash('sha256').update(certificate).digest('hex') };
}

async function typingMailboxFixture(t, parties, relayId, generationId) {
  const { key, cert, fingerprint } = fixtureCertificate();
  const queue = new Map();
  const typingWaiters = new Map();
  const observed = [];
  const sockets = new Set();
  const principal = new WeakMap();
  let sequence = 0;
  let withholdNextAck = false;
  let serverError;
  const token = 'ptrel1.' + Buffer.alloc(32, 7).toString('base64url');
  const nonce = id('8');
  const signature = Buffer.alloc(64, 2).toString('base64url');
  const reply = (response, body) => {
    const bytes = Buffer.from(JSON.stringify(body));
    response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': bytes.length });
    response.end(bytes);
  };
  const deny = response => {
    const bytes = Buffer.from('{"error":"denied"}');
    response.writeHead(403, { 'Content-Type': 'application/json', 'Content-Length': bytes.length });
    response.end(bytes);
  };
  const server = https.createServer({ key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, async (request, response) => {
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks).toString());
      observed.push(input);
      if (input.op === 'begin') {
        principal.set(request.socket, { profileId: input.profileId, deviceId: input.deviceId });
        reply(response, { challenge: { relayId, generationId, profileId: input.profileId,
          deviceId: input.deviceId, rosterHead: input.rosterHead, scopes: input.scopes,
          runtimeId: '1'.repeat(32), nonce, issuedMs: Date.now(), expiresMs: Date.now() + 5000 } });
      } else if (input.op === 'finish') {
        assert.deepEqual(input, { op: 'finish', nonce, signature });
        reply(response, { credential: token });
      } else {
        assert.equal(request.headers.authorization, 'Bearer ' + token);
        const owner = principal.get(request.socket);
        assert.ok(owner);
        if (['wait', 'challenge', 'pulse'].includes(input.op)) {
          assert.equal(request.url, '/api/dm/v1/typing');
          const index = [input.conversationId, input.senderId, input.senderDeviceId,
            input.receiverId, input.receiverDeviceId, input.routeRevision].join('.');
          const receiver = input.op === 'wait';
          if (input.routeRevision !== 1 || owner.profileId !== (receiver ? input.receiverId : input.senderId) ||
              owner.deviceId !== (receiver ? input.receiverDeviceId : input.senderDeviceId)) {
            deny(response);
          } else if (receiver) {
            if (typingWaiters.has(index)) deny(response);
            else {
              const entry = { challenge: input.challenge, response };
              typingWaiters.set(index, entry);
              response.once('close', () => {
                if (typingWaiters.get(index) === entry) typingWaiters.delete(index);
              });
            }
          } else {
            const entry = typingWaiters.get(index);
            if (!entry || (input.op === 'pulse' && input.challenge !== entry.challenge)) deny(response);
            else if (input.op === 'challenge') reply(response, { challenge: entry.challenge });
            else {
              typingWaiters.delete(index);
              reply(entry.response, { envelopeId: input.envelopeId, ciphertext: input.ciphertext });
              reply(response, { accepted: true });
            }
          }
        } else if (input.op === 'submit') {
          const index = [input.recipientId, input.recipientDeviceId, owner.profileId,
            owner.deviceId, input.envelopeId].join('.');
          const previous = queue.get(index);
          if (previous) assert.deepEqual(previous, { ciphertext: input.ciphertext, expiresAtMs: input.expiresAtMs });
          else queue.set(index, { ciphertext: input.ciphertext, expiresAtMs: input.expiresAtMs });
          reply(response, { sequence: String(++sequence) });
        } else {
          const index = [owner.profileId, owner.deviceId, input.senderId,
            input.senderDeviceId, input.envelopeId].join('.');
          const saved = queue.get(index);
          assert.ok(saved);
          if (input.op === 'fetch') reply(response, saved);
          else {
            assert.equal(input.op, 'acknowledge');
            assert.equal(input.digest, createHash('sha256').update(Buffer.from(saved.ciphertext, 'base64')).digest('hex'));
            if (!withholdNextAck) queue.delete(index);
            else withholdNextAck = false;
            reply(response, { ok: true });
          }
        }
      }
    } catch (error) { serverError = error; response.destroy(); }
  });
  server.on('secureConnection', socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'https://127.0.0.1:' + server.address().port;
  const route = { origin, relayId, generationId, tlsFingerprint: fingerprint };
  const openTLS = async (_origin, _pin, { signal }) => {
    const socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
      rejectUnauthorized: false, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', signal });
    await once(socket, 'secureConnect');
    return { socket, origin };
  };
  const mailboxes = new Map();
  for (const party of parties) {
    const expected = { fingerprint, relayId, generationId, profileId: party.identity.profileId,
      deviceId: party.identity.deviceId, rosterHead: id('7'), scopes: 12 };
    const mailbox = await relayMailbox.openRelayMailbox({ origin, expected,
      signChallenge: async () => ({ nonce, signature }),
      openTLS });
    mailboxes.set(party.identity.profileId, mailbox);
  }
  t.after(async () => {
    for (const mailbox of mailboxes.values()) mailbox.close();
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
    assert.equal(serverError, undefined);
  });
  return { route, observed, queue, mailboxes, openTLS, fingerprint,
    signChallenge: async () => ({ nonce, signature }),
    withholdAck() { withholdNextAck = true; },
    replaceQueued(reference, receiver, replacement) {
      queue.set([receiver.identity.profileId, receiver.identity.deviceId,
        reference.senderProfileId, reference.senderDeviceId, reference.envelopeId].join('.'), replacement);
    },
    queued(reference, receiver) { return queue.get([receiver.identity.profileId, receiver.identity.deviceId,
      reference.senderProfileId, reference.senderDeviceId, reference.envelopeId].join('.')); } };
}

test('DM04 control transcript rejects foreign conversation, device, Relay and changed setup before qualification', () => {
  const scope = { sessionId: id('e'), conversationId: id('9'), relayId: id('5'), generationId: id('6'),
    senderProfileId: id('1'), senderDeviceId: id('2'), recipientProfileId: id('3'), recipientDeviceId: id('4') };
  const setup = Buffer.of(3, 1, 2), response = Buffer.of(2, 4, 5);
  const initiationBase = { conversationId: scope.conversationId, relayId: scope.relayId,
    generationId: scope.generationId, senderProfileId: scope.senderProfileId,
    senderDeviceId: scope.senderDeviceId, recipientProfileId: scope.recipientProfileId,
    recipientDeviceId: scope.recipientDeviceId };
  const initiationBytes = control.encodeInitiation(scope, Date.now() + 60_000);
  assert.deepEqual(control.decodeInitiation(initiationBytes, initiationBase).scope, scope);
  assert.throws(() => control.decodeInitiation(initiationBytes,
    { ...initiationBase, relayId: id('a') }), /scope/);
  assert.throws(() => control.decodeInitiation(Buffer.from(initiationBytes.toString() + ' '),
    initiationBase), /encoding/);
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
    const pulseScope = { sessionId, conversationId, relayId, generationId,
      senderProfileId: alice.identity.profileId, senderDeviceId: alice.identity.deviceId,
      recipientProfileId: bob.identity.profileId, recipientDeviceId: bob.identity.deviceId };
    const challenge = 'a'.repeat(32);
    let captured;
    let submittedWire;
    const sender = livePulse.createLiveTypingPulse({ storage: alice.store,
      bindTyping: tx => bind(alice, bob, 'live')(tx), requireCurrent: () => true,
      submit: async packet => { captured = { ...packet, ciphertext: Buffer.from(packet.ciphertext) };
        submittedWire = packet.ciphertext; } });
    const recipient = livePulse.createLiveTypingPulse({ storage: bob.store,
      bindTyping: tx => bind(bob, alice, 'live')(tx), requireCurrent: () => true,
      submit: async () => { throw new Error('recipient cannot send this direction'); } });
    assert.deepEqual(await sender.send(pulseScope, challenge), { attempted: true });
    assert.equal(submittedWire.every(byte => byte === 0), true, 'handoff buffer survives only until submit completes');
    await assert.rejects(recipient.receive(pulseScope, captured.address, 'b'.repeat(32),
      captured.ciphertext), /challenge/);
    const observed = await recipient.receive(pulseScope, captured.address, challenge,
      captured.ciphertext);
    assert.ok(observed.expiresAtMs > Date.now() && observed.expiresAtMs <= Date.now() + 5_000);
    captured.ciphertext.fill(0);
    await assert.rejects(sender.send(pulseScope, challenge), /busy/);
    const budgetBeforeHandoffFailure = await alice.store.transaction(tx =>
      tx.getState('typing-loss-budget-v1', qualificationKey(direction)));
    let handoffs = 0;
    const failingSender = livePulse.createLiveTypingPulse({ storage: alice.store,
      bindTyping: tx => bind(alice, bob, 'live')(tx), requireCurrent: () => true,
      submit: async () => { handoffs++; throw new Error('network result ambiguous'); } });
    await assert.rejects(failingSender.send(pulseScope, challenge), /network result ambiguous/);
    const budgetAfterHandoffFailure = await alice.store.transaction(tx =>
      tx.getState('typing-loss-budget-v1', qualificationKey(direction)));
    assert.equal(handoffs, 1, 'a failed handoff never retransmits the typing pulse');
    assert.equal(budgetAfterHandoffFailure[1], budgetBeforeHandoffFailure[1] + 1,
      'an ambiguous handoff retains the protected lost-pulse slot');
    budgetBeforeHandoffFailure.fill(0);
    budgetAfterHandoffFailure.fill(0);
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
    let sessionId;
    const conversationId = id('9'), relayId = id('5'), generationId = id('6');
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
    const baseScope = { conversationId, relayId, generationId, ...forward };
    let active = true;
    const ordinaryInitiation = (local, peer) => ({ api, storage: local.store, baseScope,
      bindOrdinary: tx => ordinary(local, peer)(tx), controlExpiresAtMs: Date.now() + 60_000,
      requireCurrent: () => active });
    const intentId = id('a');
    const initiation = await typingInitiation.prepareInitiation(ordinaryInitiation(alice, bob),
      alice.identity, intentId, Date.now());
    assert.deepEqual((await typingInitiation.prepareInitiation(ordinaryInitiation(alice, bob),
      alice.identity, intentId, Date.now())).ciphertext, initiation.ciphertext);
    await assert.rejects(typingInitiation.prepareInitiation(ordinaryInitiation(alice, bob),
      alice.identity, id('f'), Date.now()), /Another typing initiation is active/);
    await assert.rejects(typingInitiation.prepareInitiation({ ...ordinaryInitiation(alice, bob),
      baseScope: { ...baseScope, conversationId: id('b') } }, alice.identity, intentId, Date.now()), /scope|Changed/);
    sessionId = initiation.scope.sessionId;
    const scope = initiation.scope;
    const writerInput = (local, peer) => ({ api, storage: local.store, scope,
      bindOrdinary: tx => ordinary(local, peer)(tx), bindTyping: tx => bind(local, peer)(tx),
      pinnedIdentity: peer.publicKey, nowMs: Date.now(), controlExpiresAtMs: Date.now() + 60_000,
      requireCurrent: () => active });
    const relay = await typingMailboxFixture(t, parties, relayId, generationId);
    const initiationTransport = (local, peer) => ({ input: ordinaryInitiation(local, peer),
      mailbox: relay.mailboxes.get(local.identity.profileId), route: relay.route,
      withCurrent: work => work(() => active), requireAuthority: () => active });
    assert.equal((await typingTransport.submitPreparedTypingInitiation({ ...initiationTransport(alice, bob),
      intentId })).relaySubmitted, true);
    const initiationQueued = relay.queued(initiation.address, bob);
    assert.ok(initiationQueued);
    const initiationReference = { senderId: alice.identity.profileId, senderDeviceId: alice.identity.deviceId,
      envelopeId: initiation.address.envelopeId };
    relay.replaceQueued(initiation.address, bob,
      { ...initiationQueued, expiresAtMs: initiationQueued.expiresAtMs - 1 });
    await assert.rejects(typingTransport.receiveTypingInitiation({
      ...initiationTransport(bob, alice), reference: initiationReference,
      expiresAtMs: initiationQueued.expiresAtMs - 1 }), /envelope expiry changed/);
    relay.replaceQueued(initiation.address, bob, initiationQueued);
    relay.replaceQueued(initiation.address, bob,
      { ...initiationQueued, ciphertext: Buffer.of(2, 0).toString('base64') });
    await assert.rejects(typingTransport.receiveTypingInitiation({
      ...initiationTransport(bob, alice), reference: initiationReference,
      expiresAtMs: initiationQueued.expiresAtMs }));
    relay.replaceQueued(initiation.address, bob, initiationQueued);
    relay.withholdAck();
    const acceptedInitiation = await typingTransport.receiveTypingInitiation({
      ...initiationTransport(bob, alice), reference: initiationReference,
      expiresAtMs: initiationQueued.expiresAtMs });
    assert.deepEqual(acceptedInitiation.scope, scope);
    assert.equal(acceptedInitiation.relayAcknowledged, true);
    assert.deepEqual(await bob.store.transaction(tx =>
      typingInitiation.readActiveInitiationFromTransaction(tx, baseScope, Date.now())), scope);
    assert.deepEqual((await typingTransport.receiveTypingInitiation({
      ...initiationTransport(bob, alice), reference: initiationReference,
      expiresAtMs: initiationQueued.expiresAtMs })).scope, scope);
    const forgedExpiry = Date.now() + 120_000;
    const forgedAddress = { ...forward, envelopeId: id('c') };
    const forgedPlaintext = control.encodeInitiation({ ...scope, sessionId: id('c') }, forgedExpiry);
    const forgedCiphertext = await alice.store.transaction(tx => ordinary(alice, bob)(tx)
      .encryptMessage(forgedAddress, forgedPlaintext, { requireWhisper: true }));
    forgedPlaintext.fill(0);
    await assert.rejects(typingInitiation.acceptInitiation({ ...ordinaryInitiation(bob, alice),
      controlExpiresAtMs: forgedExpiry + 1000 }, forgedAddress, forgedCiphertext,
    forgedExpiry, Date.now()), /lifetime/);
    forgedCiphertext.fill(0);
    await assert.rejects(typingInitiation.acceptInitiation(ordinaryInitiation(bob, alice),
      { ...forward, envelopeId: id('d') }, delayedOrdinaryForward, Date.now() + 1000,
      Date.now()), /initiation/);
    const transportInput = (local, peer) => ({ input: writerInput(local, peer),
      mailbox: relay.mailboxes.get(local.identity.profileId), route: relay.route,
      withCurrent: work => work(() => active), requireAuthority: () => active });
    const receiveControl = (phase, local, peer, record, overrides = {}) => {
      const sent = record.address ?? record.outgoingAddress;
      const saved = relay.queued(sent, local);
      assert.ok(saved, 'control entered the pinned HTTPS queue');
      return typingTransport.receiveTypingControl({ ...transportInput(local, peer), phase,
        reference: { senderId: sent.senderProfileId, senderDeviceId: sent.senderDeviceId,
          envelopeId: sent.envelopeId }, expiresAtMs: saved.expiresAtMs,
        pinnedIdentity: peer.publicKey, ...overrides });
    };
    await assert.rejects(typingWriter.prepareOffer(writerInput(bob, alice),
      alice.identity, Date.now()), /authority/);
    const offerRecord = await typingWriter.prepareOffer(writerInput(bob, alice), bob.identity, Date.now());
    assert.deepEqual((await typingWriter.prepareOffer(writerInput(bob, alice),
      bob.identity, Date.now())).ciphertext, offerRecord.ciphertext);
    assert.equal((await typingTransport.submitPreparedTypingControl({ ...transportInput(bob, alice),
      phase: 'offer' })).relaySubmitted, true);
    await assert.rejects(typingTransport.submitPreparedTypingControl({ ...transportInput(bob, alice),
      route: { ...relay.route, tlsFingerprint: id('f') }, phase: 'offer' }), /route/);
    await assert.rejects(receiveControl('offer', alice, bob, offerRecord,
      { expiresAtMs: offerRecord.offer.expiresAtMs - 1 }), /envelope changed/);
    const savedOfferEnvelope = relay.queued(offerRecord.address, alice);
    relay.replaceQueued(offerRecord.address, alice,
      { ...savedOfferEnvelope, expiresAtMs: savedOfferEnvelope.expiresAtMs - 1 });
    await assert.rejects(receiveControl('offer', alice, bob, offerRecord), /envelope expiry changed/);
    relay.replaceQueued(offerRecord.address, alice, savedOfferEnvelope);
    await assert.rejects(receiveControl('offer', alice, bob, offerRecord,
      { pinnedIdentity: alice.publicKey }), /identity|bundle|signature|Expired|public key/);
    await assert.rejects(alice.store.transaction(async tx => {
      const plaintext = await ordinary(alice, bob)(tx).decryptMessage(offerRecord.address,
        offerRecord.ciphertext);
      try { return await typingWriter.stageDecryptedOfferFromTransaction(tx,
        writerInput(alice, bob), offerRecord.address, offerRecord.ciphertext, plaintext,
        bob.publicKey, Date.now(), offerRecord.offer.expiresAtMs - 1); }
      finally { plaintext.fill(0); }
    }), /envelope expiry changed/, 'invalid offer stage rolls back ordinary Signal state');
    const stagedOffer = await alice.store.transaction(async tx => {
      const plaintext = await ordinary(alice, bob)(tx).decryptMessage(offerRecord.address,
        offerRecord.ciphertext);
      try { return await typingWriter.stageDecryptedOfferFromTransaction(tx,
        writerInput(alice, bob), offerRecord.address, offerRecord.ciphertext, plaintext,
        bob.publicKey, Date.now(), offerRecord.offer.expiresAtMs); }
      finally { plaintext.fill(0); }
    });
    assert.equal(Object.hasOwn(stagedOffer, 'ciphertext'), false);
    assert.equal((await alice.store.transaction(tx =>
      typingWriter.readOfferEnvelopeFromTransaction(tx, scope, offerRecord.address))).packetDigest,
    stagedOffer.packetDigest);
    relay.withholdAck();
    const acceptedOffer = (await receiveControl('offer', alice, bob, offerRecord)).outcome;
    assert.equal((await receiveControl('offer', alice, bob, offerRecord)).outcome.packetDigest,
      acceptedOffer.packetDigest, 'a repeated fetched offer uses the protected receipt state');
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
    assert.equal((await typingTransport.submitPreparedTypingControl({ ...transportInput(alice, bob),
      phase: 'setup' })).relaySubmitted, true);
    await assert.rejects(typingWriter.prepared({ ...writerInput(alice, bob),
      controlExpiresAtMs: offerRecord.offer.expiresAtMs - 1 }, 'setup'), /offer/);
    await assert.rejects(typingWriter.prepared({ ...writerInput(alice, bob),
      nowMs: offerRecord.offer.expiresAtMs }, 'setup'), /offer/);
    await assert.rejects(typingWriter.acceptSetup({ ...writerInput(bob, alice),
      nowMs: offerRecord.offer.expiresAtMs }, setupRecord.outgoingAddress, setupRecord.ciphertext), /offer/);
    assert.deepEqual((await typingWriter.prepareSetup(writerInput(alice, bob))).ciphertext,
      setupRecord.ciphertext, 'lost setup response reuses the saved ciphertext');
    active = false;
    const submittedBeforeRevoke = relay.observed.filter(item => item.op === 'submit').length;
    await assert.rejects(typingTransport.submitPreparedTypingControl({ ...transportInput(alice, bob),
      phase: 'setup' }), /authority/);
    assert.equal(relay.observed.filter(item => item.op === 'submit').length, submittedBeforeRevoke);
    await assert.rejects(typingWriter.acceptSetup(writerInput(bob, alice),
      setupRecord.outgoingAddress, setupRecord.ciphertext), /authority/);
    active = true;
    const stagedSetup = await bob.store.transaction(async tx => {
      const plaintext = await ordinary(bob, alice)(tx).decryptMessage(setupRecord.outgoingAddress,
        setupRecord.ciphertext);
      try { return await typingWriter.stageDecryptedSetupFromTransaction(tx,
        writerInput(bob, alice), setupRecord.outgoingAddress, setupRecord.ciphertext, plaintext); }
      finally { plaintext.fill(0); }
    });
    assert.equal(Object.hasOwn(stagedSetup, 'ciphertext'), false);
    const responseRecord = (await receiveControl('setup', bob, alice, setupRecord)).outcome;
    assert.equal(stagedSetup.responseDigest, responseRecord.responseDigest,
      'the generic inbox setup stage must survive a fetched duplicate');
    assert.equal((await bob.store.transaction(tx =>
      typingWriter.readReceivedControlEnvelopeFromTransaction(tx, scope,
        setupRecord.outgoingAddress, setupRecord.ciphertext))).phase, 'response');
    await assert.rejects(bob.store.transaction(tx =>
      typingWriter.readReceivedControlEnvelopeFromTransaction(tx, scope,
        setupRecord.outgoingAddress, Buffer.of(2, 0))), /Conflicting/);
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
    assert.equal((await typingTransport.submitPreparedTypingControl({ ...transportInput(bob, alice),
      phase: 'response' })).relaySubmitted, true);
    const responseSaved = relay.queued(responseRecord.outgoingAddress, alice);
    relay.replaceQueued(responseRecord.outgoingAddress, alice,
      { ...responseSaved, ciphertext: Buffer.of(2, 0).toString('base64') });
    await assert.rejects(receiveControl('response', alice, bob, responseRecord));
    relay.replaceQueued(responseRecord.outgoingAddress, alice, responseSaved);
    const stagedResponse = await alice.store.transaction(async tx => {
      const plaintext = await ordinary(alice, bob)(tx).decryptMessage(responseRecord.outgoingAddress,
        responseRecord.ciphertext);
      try { return await typingWriter.stageDecryptedResponseFromTransaction(tx,
        writerInput(alice, bob), responseRecord.outgoingAddress, responseRecord.ciphertext, plaintext); }
      finally { plaintext.fill(0); }
    });
    assert.equal(Object.hasOwn(stagedResponse, 'ciphertext'), false);
    const confirmRecord = (await receiveControl('response', alice, bob, responseRecord)).outcome;
    assert.equal(stagedResponse.responseDigest, confirmRecord.responseDigest,
      'the generic inbox response stage must survive a fetched duplicate');
    assert.equal((await alice.store.transaction(tx =>
      typingWriter.readReceivedControlEnvelopeFromTransaction(tx, scope,
        responseRecord.outgoingAddress, responseRecord.ciphertext))).phase, 'confirm');
    assert.deepEqual((await typingWriter.acceptResponse(writerInput(alice, bob),
      responseRecord.outgoingAddress, responseRecord.ciphertext)).ciphertext,
    confirmRecord.ciphertext, 'lost confirmation reuses the saved ciphertext');
    const stockConsent = { storage: alice.store,
      profileId: alice.identity.profileId, peerId: bob.identity.profileId,
      friendSinceMs: 100, pairRevision: 1, episodeId: conversationId,
      requireCurrent: () => active, verifyPair: async () => active };
    const stockLease = { context: { localProfileId: alice.identity.profileId,
      localDeviceId: alice.identity.deviceId, peerProfileId: bob.identity.profileId,
      peerDeviceId: bob.identity.deviceId, friendSinceMs: 100, pairRevision: 1,
      route: relay.route }, pin: Buffer.from(bob.publicKey.serialize()).toString('base64url'),
    mailbox: relay.mailboxes.get(alice.identity.profileId), expiresAtMs: Date.now() + 60_000,
    requireCurrent: () => active, verifyPair: async () => active,
    withCurrent: work => active ? work() : null };
    const stockOutbound = stockSender.createTypingStockSender({ api, storage: alice.store,
      audience: stockConsent, lease: stockLease, local: alice.identity, peer: bob.identity,
      pinnedIdentity: bob.publicKey, scope, signal: new AbortController().signal,
      ordinaryIdle: () => active, clock: Date.now });
    assert.equal((await stockOutbound.advance('confirm')).relaySubmitted, true);
    await assert.rejects(stockOutbound.advance('offer'), /phase unavailable/);
    const stagedConfirmation = await bob.store.transaction(async tx => {
      const plaintext = await ordinary(bob, alice)(tx).decryptMessage(confirmRecord.outgoingAddress,
        confirmRecord.ciphertext);
      try { return await typingWriter.stageDecryptedConfirmationFromTransaction(tx,
        writerInput(bob, alice), confirmRecord.outgoingAddress, confirmRecord.ciphertext, plaintext); }
      finally { plaintext.fill(0); }
    });
    assert.equal(stagedConfirmation.duplicate, false);
    const confirmed = (await receiveControl('confirm', bob, alice, confirmRecord)).outcome;
    assert.equal(stagedConfirmation.digest, confirmed.digest);
    const senderProgress = await alice.store.transaction(tx =>
      typingWriter.readTypingControlProgressFromTransaction(tx, scope, Date.now()));
    const receiverProgress = await bob.store.transaction(tx =>
      typingWriter.readTypingControlProgressFromTransaction(tx, scope, Date.now()));
    assert.equal(senderProgress.confirm, true);
    assert.equal(receiverProgress.confirmed, true);
    assert.equal(senderProgress.mutualDigest, confirmed.digest);
    assert.equal(receiverProgress.mutualDigest, confirmed.digest);
    await alice.store.transaction(tx => tx.putState('typing-mutual-v1', budgetModule.scopeKey(scope), Buffer.alloc(32)));
    await assert.rejects(alice.store.transaction(tx =>
      typingWriter.readTypingControlProgressFromTransaction(tx, scope, Date.now())), /Changed typing control progress/);
    await alice.store.transaction(tx => tx.putState('typing-mutual-v1', budgetModule.scopeKey(scope),
      Buffer.from(confirmed.digest, 'hex')));
    assert.equal((await bob.store.transaction(tx =>
      typingWriter.readReceivedControlEnvelopeFromTransaction(tx, scope,
        confirmRecord.outgoingAddress, confirmRecord.ciphertext))).phase, 'confirmed');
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
    const audience = (local, peer) => ({ storage: local.store,
      profileId: local.identity.profileId, peerId: peer.identity.profileId,
      friendSinceMs: 100, pairRevision: 1, episodeId: conversationId,
      verifyPair: async () => active, requireCurrent: () => active });
    const lease = (local, peer) => ({ context: { localProfileId: local.identity.profileId,
      localDeviceId: local.identity.deviceId, peerProfileId: peer.identity.profileId,
      peerDeviceId: peer.identity.deviceId, friendSinceMs: 100, pairRevision: 1,
      route: relay.route },
    transferOptions: { origin: relay.route.origin, openTLS: relay.openTLS,
      expected: { fingerprint: relay.fingerprint, relayId, generationId,
        profileId: local.identity.profileId, deviceId: local.identity.deviceId,
        rosterHead: id('7'), scopes: 12 }, signChallenge: relay.signChallenge },
    mailbox: relay.mailboxes.get(local.identity.profileId),
    pin: Buffer.from(peer.publicKey.serialize()).toString('base64url'),
    routeBinding: { sendRevision: 1, receiveRevision: 1 },
    expiresAtMs: Date.now() + 60_000, requireCurrent: () => active,
    withCurrent: work => active ? work() : null,
    verifyPair: async () => active });
    const liveAbort = new AbortController();
    let ordinaryReady = true;
    const openQualified = (local, peer, overrides = {}) => qualifiedTyping.openQualifiedTypingPair({
      api, storage: local.store, audience: audience(local, peer), lease: lease(local, peer),
      local: local.identity, peer: peer.identity, pinnedIdentity: peer.publicKey,
      scope, qualificationDigest, signal: liveAbort.signal, ordinaryIdle: () => ordinaryReady, ...overrides });
    const qualifiedSender = await openQualified(alice, bob);
    const qualifiedReceiver = await openQualified(bob, alice);
    t.after(() => { liveAbort.abort(); qualifiedSender.close(); qualifiedReceiver.close(); });
    await assert.rejects(openQualified(alice, bob, { scope: { ...scope, conversationId: id('f') } }),
      /Unqualified live typing route/);
    await assert.rejects(openQualified(alice, bob, { pinnedIdentity: alice.publicKey }),
      /Unqualified live typing route/);
    await assert.rejects(openQualified(alice, bob, { ordinaryIdle: undefined }),
      /Unqualified live typing route/);
    await assert.rejects(openQualified(alice, bob, { audience: {
      ...audience(alice, bob), storage: bob.store,
    } }), /Unqualified live typing route/);
    await assert.rejects(openQualified(alice, bob, { lease: {
      ...lease(alice, bob), standby: true,
    } }), /Unqualified live typing route/);
    await assert.rejects(openQualified(alice, bob, { audience: {
      ...audience(alice, bob), verifyPair: async () => false,
    } }), /qualification unavailable/);
    await assert.rejects(openQualified(alice, bob, { qualificationDigest: id('f') }),
      /qualification unavailable/);
    const qualifiedWait = qualifiedReceiver.receiveOnce();
    const qualifiedPublished = await qualifiedSender.publish();
    assert.deepEqual(qualifiedPublished, { attempted: true });
    assert.ok((await qualifiedWait).expiresAtMs > Date.now());
    const beforePriority = relay.observed.length;
    ordinaryReady = false;
    await assert.rejects(qualifiedSender.publish(), /authority expired/);
    await assert.rejects(qualifiedReceiver.receiveOnce(), /authority expired/);
    assert.equal(relay.observed.length, beforePriority,
      'ordinary work preempts typing before requesting a receiver challenge');
    ordinaryReady = true;
    let interruptedHandoffs = 0;
    const preempted = await openQualified(alice, bob, { openHTTPS: async () => ({
      challenge: async () => { ordinaryReady = false; return 'a'.repeat(32); },
      send: async () => { interruptedHandoffs++; }, close() {},
    }) });
    const beforePreemption = await alice.store.transaction(tx => tx.getState('typing-loss-budget-v1', budgetKey));
    await assert.rejects(preempted.publish(), /authority expired/);
    assert.equal(interruptedHandoffs, 0);
    assert.deepEqual(await alice.store.transaction(tx => tx.getState('typing-loss-budget-v1', budgetKey)),
      beforePreemption, 'ordinary preemption before encryption does not consume a loss slot');
    preempted.close();
    ordinaryReady = true;
    let challengeAttempts = 0;
    let prematureHandoffs = 0;
    const lateWaiter = await openQualified(alice, bob, { openHTTPS: async () => ({
      challenge: async () => {
        challengeAttempts++;
        if (challengeAttempts < 3) {
          throw Object.assign(new Error('waiter not registered'), { code: 'DM_RELAY_MAILBOX_DENIED' });
        }
        ordinaryReady = false;
        return 'c'.repeat(32);
      },
      send: async () => { prematureHandoffs++; }, close() {},
    }) });
    await assert.rejects(lateWaiter.publish(), /authority expired/);
    assert.equal(challengeAttempts, 3, 'only a denied challenge lookup may be retried');
    assert.equal(prematureHandoffs, 0);
    assert.deepEqual(await alice.store.transaction(tx => tx.getState('typing-loss-budget-v1', budgetKey)),
      beforePreemption, 'waiter registration cannot spend the Signal loss budget');
    lateWaiter.close();
    ordinaryReady = true;
    let lostHandoffs = 0;
    const lost = await openQualified(alice, bob, { openHTTPS: async () => ({
      challenge: async () => 'b'.repeat(32),
      send: async () => { lostHandoffs++; throw new Error('ambiguous Relay handoff'); }, close() {},
    }) });
    await assert.rejects(lost.publish(), /ambiguous Relay handoff/);
    assert.equal(lostHandoffs, 1, 'a failed handoff never retransmits the typing pulse');
    lost.close();
    active = false;
    await assert.rejects(qualifiedSender.publish(), /authority expired/);
    active = true;
    qualifiedSender.close();
    qualifiedReceiver.close();
    const liveRoute = { ...relay.route, revision: 1 };
    const openLive = party => liveHTTPS.openRelayTypingHTTPS({ origin: relay.route.origin,
      expected: { fingerprint: relay.fingerprint, relayId, generationId,
        profileId: party.identity.profileId, deviceId: party.identity.deviceId,
        rosterHead: id('7'), scopes: 12 }, route: liveRoute,
      signChallenge: relay.signChallenge, withSend: async start => { start(); }, openTLS: relay.openTLS });
    const senderHTTPS = await openLive(alice);
    const receiverHTTPS = await openLive(bob);
    t.after(() => { senderHTTPS.close(); receiverHTTPS.close(); });
    const beforeWrongScope = relay.observed.length;
    await assert.rejects(senderHTTPS.challenge({ ...scope, relayId: id('f') }), /denied/);
    assert.equal(relay.observed.length, beforeWrongScope, 'foreign Relay scope never reaches HTTPS');
    await assert.rejects(liveHTTPS.openRelayTypingHTTPS({ origin: relay.route.origin,
      expected: { fingerprint: id('f'), relayId, generationId, profileId: alice.identity.profileId,
        deviceId: alice.identity.deviceId, rosterHead: id('7'), scopes: 12 },
      route: { ...liveRoute, tlsFingerprint: id('f') }, signChallenge: relay.signChallenge,
      withSend: async start => { start(); }, openTLS: relay.openTLS }), /closed/);
    const waiting = receiverHTTPS.wait(scope);
    let liveChallenge;
    const challengeDeadline = Date.now() + 2000;
    while (!liveChallenge) {
      try { liveChallenge = await senderHTTPS.challenge(scope); }
      catch (error) {
        if (error.code !== 'DM_RELAY_MAILBOX_DENIED' || Date.now() >= challengeDeadline) throw error;
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
    const senderPulse = livePulse.createLiveTypingPulse({ storage: alice.store,
      bindTyping: tx => bind(alice, bob, 'live')(tx), requireCurrent: () => active,
      submit: input => senderHTTPS.send(scope, input) });
    const receiverPulse = livePulse.createLiveTypingPulse({ storage: bob.store,
      bindTyping: tx => bind(bob, alice, 'live')(tx), requireCurrent: () => active,
      submit: async () => { throw new Error('recipient cannot send this direction'); } });
    assert.deepEqual(await senderPulse.send(scope, liveChallenge), { attempted: true });
    const receivedLive = await waiting;
    assert.equal(receivedLive.challenge, liveChallenge);
    try { assert.ok((await receiverPulse.receive(scope, receivedLive.address,
      receivedLive.challenge, receivedLive.ciphertext)).expiresAtMs > Date.now()); }
    finally { receivedLive.ciphertext.fill(0); }
    const pulse = await alice.store.transaction(tx => bind(alice, bob, 'live')(tx)
      .encryptTypingPulse(forward, Buffer.from('live pulse')));
    for (const party of parties) {
      await party.store.close();
      party.store = party.open('open');
    }
    assert.deepEqual((await typingWriter.prepareOffer(writerInput(bob, alice),
      bob.identity, Date.now())).ciphertext, offerRecord.ciphertext,
    'restart preserves exact prekey offer ciphertext');
    assert.deepEqual((await typingInitiation.preparedInitiation(ordinaryInitiation(alice, bob),
      intentId, Date.now())).ciphertext, initiation.ciphertext,
    'restart preserves exact first control ciphertext');
    await assert.rejects(typingInitiation.preparedInitiation(ordinaryInitiation(alice, bob),
      intentId, initiation.expiresAtMs), /expired/);
    await assert.rejects(typingInitiation.prepareInitiation(ordinaryInitiation(alice, bob),
      alice.identity, intentId, initiation.expiresAtMs), /expired/);
    const retiredOrdinary = { ...ordinaryInitiation(alice, bob),
      bindOrdinary: () => ({ hasCurrentSession: async () => false }) };
    await assert.rejects(typingInitiation.preparedInitiation(retiredOrdinary,
      intentId, Date.now()), /retired/);
    await assert.rejects(typingInitiation.prepareInitiation(retiredOrdinary,
      alice.identity, intentId, Date.now()), /retired/);
    await assert.rejects(typingInitiation.acceptInitiation({ ...ordinaryInitiation(bob, alice),
      bindOrdinary: () => ({ hasCurrentSession: async () => false }) }, initiation.address,
    initiation.ciphertext, initiation.expiresAtMs, Date.now()), /retired/);
    assert.equal((await typingTransport.submitPreparedTypingControl({ ...transportInput(bob, alice),
      phase: 'offer' })).relaySubmitted, true);
    assert.equal(relay.queued(offerRecord.address, alice)?.ciphertext,
      offerRecord.ciphertext.toString('base64'), 'postrestart network retry uses the exact encrypted offer');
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
      Buffer.from([1, 4]), 'qualified, lost handoff, direct HTTPS and postrestart pulses each consume a durable loss slot');
    assert.equal(await alice.store.transaction(tx => ordinary(alice, bob)(tx).hasCurrentSession()), true);
    const laterOrdinary = await alice.store.transaction(tx => ordinary(alice, bob)(tx)
      .encryptMessage(forward, Buffer.from('ordinary still works'), { requireWhisper: true }));
    assert.equal((await bob.store.transaction(tx => ordinary(bob, alice)(tx)
      .decryptMessage(forward, laterOrdinary))).toString(), 'ordinary still works');
    const alternateBase = { ...baseScope, conversationId: id('f') };
    const alternateInput = (local, peer) => ({ ...ordinaryInitiation(local, peer), baseScope: alternateBase });
    const alternate = await typingInitiation.prepareInitiation(alternateInput(alice, bob),
      alice.identity, id('b'), Date.now());
    await assert.rejects(bob.store.transaction(async tx => {
      const plaintext = await ordinary(bob, alice)(tx).decryptMessage(alternate.address, alternate.ciphertext);
      try { return await typingInitiation.stageDecryptedInitiationFromTransaction(tx,
        alternateInput(bob, alice), alternate.address, alternate.ciphertext, plaintext,
        alternate.expiresAtMs - 1, Date.now()); }
      finally { plaintext.fill(0); }
    }), /expiry changed/, 'a failed in-transaction stage rolls back the ordinary ratchet');
    const stockReceiver = episodeId => stockTyping.createStockTypingReceiver({ api, storage: bob.store,
      local: bob.identity, peer: alice.identity, pinnedIdentity: alice.publicKey,
      episodeId, route: { relayId, generationId }, expiresAtMs: alternate.expiresAtMs + 1000,
      verifyPair: async () => active, requireCurrent: () => active });
    const stockStorage = bob.store.delivery(tx => ordinary(bob, alice)(tx));
    const stockReceive = (typing, ciphertext = alternate.ciphertext) => stockDelivery.acceptDiscoveredDMEnvelope({
      address: alternate.address, ciphertext, storage: stockStorage,
      typing: { ...typing, stage: (tx, address, plaintext, packet, digest) =>
        typing.stage(tx, address, plaintext, packet, digest, alternate.expiresAtMs) },
    });
    await assert.rejects(stockReceive(stockReceiver(id('e'))), /episode or Relay changed/);
    const stock = stockReceiver(alternateBase.conversationId);
    assert.deepEqual(await stockReceive(stock), { kind: 'friends-typing-control', duplicate: false });
    assert.deepEqual(await stockReceive(stock), { kind: 'friends-typing-control', duplicate: true });
    await assert.rejects(stockReceive(stock, Buffer.of(2, 0)), /Conflicting or unavailable typing control/);
    active = false;
    await assert.rejects(stockReceive(stock), /authority expired/);
    active = true;
    const alternateReceipt = await bob.store.transaction(tx =>
      typingInitiation.readInitiationEnvelopeFromTransaction(tx, alternateBase, alternate.address));
    assert.equal(alternateReceipt.packetDigest,
      createHash('sha256').update(alternate.ciphertext).digest('hex'));
    assert.deepEqual((await typingInitiation.acceptInitiation(alternateInput(bob, alice),
      alternate.address, alternate.ciphertext, alternate.expiresAtMs, Date.now())).scope,
    alternate.scope, 'the generic inbox duplicate resolves before a second Signal decrypt');
    const altScope = alternate.scope;
    const altExpiry = alternate.expiresAtMs + 1000;
    const altWriterInput = (local, peer) => ({ api, storage: local.store, scope: altScope,
      bindOrdinary: tx => ordinary(local, peer)(tx),
      bindTyping: tx => createDMSignalBinding({ api, local: local.identity,
        peer: { ...peer.identity, publicKey: peer.publicKey }, isolatedTyping: {
          sessionId: altScope.sessionId, conversationId: altScope.conversationId, phase: 'setup',
          relayId, generationId, qualificationDigest: id('0'),
        } })(tx),
      pinnedIdentity: peer.publicKey, nowMs: Date.now(), controlExpiresAtMs: altExpiry,
      requireCurrent: () => active });
    const stockControl = (recipient, sender, record, envelopeExpiresAtMs) => {
      const receiver = stockTyping.createStockTypingReceiver({ api, storage: recipient.store,
        local: recipient.identity, peer: sender.identity, pinnedIdentity: sender.publicKey,
        episodeId: altScope.conversationId, route: { relayId, generationId }, expiresAtMs: altExpiry,
        verifyPair: async () => active, requireCurrent: () => active });
      const address = record.address ?? record.outgoingAddress;
      return stockDelivery.acceptDiscoveredDMEnvelope({ address, ciphertext: record.ciphertext,
        storage: recipient.store.delivery(tx => ordinary(recipient, sender)(tx)),
        typing: { ...receiver, stage: (tx, target, plaintext, packet, digest) =>
          receiver.stage(tx, target, plaintext, packet, digest, envelopeExpiresAtMs) } });
    };
    const altOffer = await typingWriter.prepareOffer(altWriterInput(bob, alice), bob.identity, Date.now());
    assert.deepEqual(await stockControl(alice, bob, altOffer, altOffer.offer.expiresAtMs),
      { kind: 'friends-typing-control', duplicate: false });
    assert.deepEqual(await stockControl(alice, bob, altOffer, altOffer.offer.expiresAtMs),
      { kind: 'friends-typing-control', duplicate: true });
    const altSetup = await typingWriter.prepareSetup(altWriterInput(alice, bob));
    await assert.rejects(stockControl(bob, alice, altSetup, altOffer.offer.expiresAtMs - 1), /expiry changed/);
    assert.equal((await stockControl(bob, alice, altSetup, altOffer.offer.expiresAtMs)).duplicate, false);
    const altResponse = await typingWriter.prepared(altWriterInput(bob, alice), 'response');
    assert.equal((await stockControl(alice, bob, altResponse, altOffer.offer.expiresAtMs)).duplicate, false);
    const altConfirmation = await typingWriter.prepared(altWriterInput(alice, bob), 'confirm');
    assert.equal((await stockControl(bob, alice, altConfirmation, altOffer.offer.expiresAtMs)).duplicate, false);
    assert.equal((await stockControl(bob, alice, altConfirmation, altOffer.offer.expiresAtMs)).duplicate, true);
    assert.equal((await typingWriter.acceptConfirmation(altWriterInput(bob, alice),
      altConfirmation.outgoingAddress, altConfirmation.ciphertext)).duplicate, true);
    for (const record of [altOffer, altSetup, altResponse, altConfirmation]) {
      record.ciphertext.fill(0);
      record.setup?.fill(0);
      record.response?.fill(0);
    }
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
    let initiationChecks = 0;
    await assert.rejects(typingInitiation.prepareInitiation({ ...ordinaryInitiation(alice, bob),
      baseScope: { ...baseScope, conversationId: id('d') },
      requireCurrent: () => ++initiationChecks < 4 }, alice.identity, id('f'), Date.now()), /authority/);
    assert.equal(initiationChecks, 4, 'initiation rechecks authority before protected commit');
    await assert.rejects(typingInitiation.preparedInitiation({ ...ordinaryInitiation(alice, bob),
      baseScope: { ...baseScope, conversationId: id('d') } },
      id('f'), Date.now()), /expired|changed/);
    const freshBase = { ...baseScope, conversationId: id('d') };
    const freshStock = { api, storage: alice.store,
      audience: { ...stockConsent, storage: alice.store, episodeId: freshBase.conversationId }, lease: stockLease,
      local: alice.identity, peer: bob.identity, pinnedIdentity: bob.publicKey,
      baseScope: freshBase, signal: new AbortController().signal,
      ordinaryIdle: () => active, clock: Date.now };
    const firstStockStart = await stockSender.startTypingStockInitiation(freshStock);
    await alice.store.close();
    alice.store = alice.open('open');
    const repeatedStockStart = await stockSender.startTypingStockInitiation({ ...freshStock,
      storage: alice.store, audience: { ...freshStock.audience, storage: alice.store } });
    assert.equal(repeatedStockStart.scope.sessionId, firstStockStart.scope.sessionId);
    assert.equal(repeatedStockStart.envelopeId, firstStockStart.envelopeId,
      'a SQLCipher reopen uses the protected intent and the original Signal envelope');
    assert.ok(relay.queued({ ...forward, envelopeId: firstStockStart.envelopeId }, bob));
    await assert.rejects(stockSender.startTypingStockInitiation({ ...freshStock,
      storage: alice.store, audience: { ...freshStock.audience, storage: alice.store,
        episodeId: conversationId } }), /Unqualified typing stock sender/);
    active = false;
    await assert.rejects(stockSender.startTypingStockInitiation({ ...freshStock,
      storage: alice.store, audience: { ...freshStock.audience, storage: alice.store } }),
    /authority expired/);
    active = true;
    for (const name of readdirSync(directory)) {
      const disk = readFileSync(join(directory, name));
      assert.equal(disk.includes(Buffer.from('typing-mutual-v1')), false, 'typing state appears on disk');
      assert.equal(disk.includes(Buffer.from('typing-initiation-outbox-v1')), false,
        'typing initiation state appears on disk');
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
