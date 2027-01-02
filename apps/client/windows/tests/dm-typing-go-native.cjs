'use strict';

// Qualified test fixture only: two independent SQLCipher/Signal profiles use
// the real pinned Go HTTPS mailbox and its RAM-only typing handler.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, createPrivateKey, randomBytes, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync, readdirSync } = require('node:fs');
const path = require('node:path');
const { connect } = require('node:tls');
const { app } = require('electron');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { createDMSignalBinding, provisionDMSignalIdentity,
  provisionDMSignalPreKeys } = require('../electron/dm-signal-binding.cjs');
const { scopeKey } = require('../electron/dm-typing-isolated-budget.cjs');
const { createLiveTypingPulse } = require('../electron/dm-typing-live-pulse.cjs');
const { openRelayTypingHTTPS } = require('../electron/dm-typing-live-https.cjs');
const typingInitiation = require('../electron/dm-typing-initiation.cjs');
const typingWriter = require('../electron/dm-typing-mutual-writer.cjs');
const typingTransport = require('../electron/dm-typing-control-transport.cjs');
const { createFriendsTypingConversationDriver } = require('../electron/friends-typing-conversation-driver.cjs');

const directory = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY);
app.setPath('userData', path.join(directory, 'electron'));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
const digest = value => createHash('sha256').update(value).digest('hex');
const hex = () => randomBytes(32).toString('hex');

function prekeys(api, recipient, base) {
  const ec = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const signedPublic = signed.getPublicKey();
  const pqPublic = pq.getPublicKey();
  const signedSignature = recipient.identityKey.sign(signedPublic.serialize());
  const pqSignature = recipient.identityKey.sign(pqPublic.serialize());
  return { records: {
    ec: api.PreKeyRecord.new(base, ec.getPublicKey(), ec),
    signed: api.SignedPreKeyRecord.new(base + 1, Date.now(), signedPublic, signed, signedSignature),
    kyber: api.KyberPreKeyRecord.new(base + 2, Date.now(), pq, pqSignature),
  }, bundle: api.PreKeyBundle.new(recipient.local.registrationId, 1, base, ec.getPublicKey(),
    base + 1, signedPublic, signedSignature, recipient.publicKey, base + 2, pqPublic, pqSignature) };
}

async function killAfterProtectedRead(database, storageKey, profileId, budgetKey) {
  const script = `
    const { DMTransactionalState } = require(process.argv[1]);
    const native = require(process.argv[2]);
    const key = Buffer.from(process.env.PAWTALK_QA_STORAGE_KEY, 'base64');
    const state = new DMTransactionalState(native.open(process.argv[3], key, 'open'), process.argv[4]);
    state.transaction(tx => tx.getState('typing-loss-budget-v1', process.argv[5]))
      .then(value => {
        if (!Buffer.isBuffer(value) || !value.equals(Buffer.from([1, 2]))) throw Error('lost budget');
        value.fill(0);
        process.stdout.write('protected-read-complete\\n');
        setInterval(() => {}, 1000);
      }).catch(error => { console.error(error); process.exitCode = 1; });
  `;
  const child = spawn(process.execPath, ['-e', script,
    require.resolve('../electron/dm-transactional-state.cjs'),
    path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE), database, profileId, budgetKey], {
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1',
      PAWTALK_QA_STORAGE_KEY: storageKey.toString('base64') },
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    const [output] = await once(child.stdout, 'data', { signal: AbortSignal.timeout(15_000) });
    assert.equal(output.toString(), 'protected-read-complete\n');
    assert.equal(child.kill('SIGKILL'), true);
    await once(child, 'exit', { signal: AbortSignal.timeout(15_000) });
  } finally {
    if (child.exitCode === null) child.kill('SIGKILL');
  }
}

async function exercise(fixture, api, native) {
  const startedAt = performance.now();
  const rssBeforeBytes = process.memoryUsage().rss;
  let activeTLS = 0;
  let peakTLS = 0;
  const { origin, certPem } = fixture;
  const endpoint = new URL(origin);
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert.equal(endpoint.protocol, 'https:');
  const pin = digest(new X509Certificate(certPem).raw);
  const parties = [];
  const sessions = [];
  async function openTLS(requested, fingerprint, { signal }) {
    assert.equal(requested, origin);
    assert.equal(fingerprint, pin);
    const socket = connect({ host: '127.0.0.1', port: Number(endpoint.port), rejectUnauthorized: false,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal });
    let tracked = false;
    socket.once('close', () => { if (tracked) activeTLS--; });
    try {
      await once(socket, 'secureConnect', { signal });
      tracked = true;
      activeTLS++;
      peakTLS = Math.max(peakTLS, activeTLS);
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(digest(socket.getPeerCertificate().raw), pin);
      return { socket, origin };
    } catch (error) { socket.destroy(); throw error; }
  }
  function party(name, source, encodedKey) {
    const deviceBytes = Buffer.from(source.deviceKey, 'base64');
    let deviceKey;
    try { deviceKey = createPrivateKey({ key: deviceBytes, type: 'pkcs8', format: 'der' }); }
    finally { deviceBytes.fill(0); }
    const storageKey = Buffer.from(encodedKey, 'base64');
    assert.equal(storageKey.length, 32);
    assert.equal(source.expected.fingerprint, pin);
    const local = { profileId: source.expected.profileId, deviceId: source.expected.deviceId,
      registrationId: name === 'sender' ? 42 : 43 };
    const database = path.join(directory, `${name}.db`);
    const open = mode => new DMTransactionalState(native.open(database, storageKey, mode), local.profileId);
    const value = { name, source, local, deviceKey, storageKey, open, store: open('initialize'),
      identityKey: api.PrivateKey.generate() };
    value.publicKey = value.identityKey.getPublicKey();
    parties.push(value);
    return value;
  }
  const sender = party('sender', fixture.sender, fixture.senderStorageKey);
  const receiver = party('receiver', fixture.recipient, fixture.recipientStorageKey);
  const signal = AbortSignal.timeout(60_000);
  let scope = { sessionId: hex(), conversationId: hex(),
    relayId: sender.source.expected.relayId, generationId: sender.source.expected.generationId,
    senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: receiver.local.profileId, recipientDeviceId: receiver.local.deviceId };
  const forward = { senderProfileId: scope.senderProfileId, senderDeviceId: scope.senderDeviceId,
    recipientProfileId: scope.recipientProfileId, recipientDeviceId: scope.recipientDeviceId };
  const backward = { senderProfileId: scope.recipientProfileId, senderDeviceId: scope.recipientDeviceId,
    recipientProfileId: scope.senderProfileId, recipientDeviceId: scope.senderDeviceId };
  let qualificationDigest = hex();
  const ordinary = (local, peer) => createDMSignalBinding({ api, local: local.local,
    peer: { ...peer.local, publicKey: peer.publicKey } });
  const typing = (local, peer, phase = 'setup') => createDMSignalBinding({ api, local: local.local,
    peer: { ...peer.local, publicKey: peer.publicKey }, isolatedTyping: {
      sessionId: scope.sessionId, conversationId: scope.conversationId, phase,
      relayId: scope.relayId, generationId: scope.generationId, qualificationDigest } });
  let controlStage = 'identity and ordinary setup';
  try {
    for (const local of parties) {
      await local.store.transaction(tx => provisionDMSignalIdentity(tx, local.local, local.identityKey));
      const expected = local.source.expected;
      const mailbox = await openRelayMailbox({ origin, expected, signal, openTLS,
        signChallenge: fields => signRelayDeviceChallenge({ ...fields, deviceKey: local.deviceKey, clock: Date.now }) });
      local.mailbox = mailbox;
      sessions.push(mailbox);
    }
    const ordinaryKeys = prekeys(api, receiver, 301);
    await receiver.store.transaction(tx => provisionDMSignalPreKeys(tx, receiver.local, ordinaryKeys.records));
    const ordinarySetup = await sender.store.transaction(async tx => {
      const binding = ordinary(sender, receiver)(tx);
      await binding.prepareSession(ordinaryKeys.bundle);
      return binding.encryptMessage(forward, Buffer.from('ordinary setup'));
    });
    assert.equal((await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .decryptMessage(forward, ordinarySetup))).toString(), 'ordinary setup');
    const ordinaryResponse = await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .encryptMessage(backward, Buffer.from('ordinary response'), { requireWhisper: true }));
    assert.equal((await sender.store.transaction(tx => ordinary(sender, receiver)(tx)
      .decryptMessage(backward, ordinaryResponse))).toString(), 'ordinary response');
    const delayedOrdinary = await sender.store.transaction(tx => ordinary(sender, receiver)(tx)
      .encryptMessage(forward, Buffer.from('delayed ordinary'), { requireWhisper: true }));
    const delayedOrdinaryReverse = await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .encryptMessage(backward, Buffer.from('delayed ordinary reverse'), { requireWhisper: true }));

    const route = { origin, relayId: scope.relayId, generationId: scope.generationId,
      tlsFingerprint: pin, revision: 1 };
    const controlExpiresAtMs = Date.now() + 60_000;
    const baseScope = { conversationId: scope.conversationId, relayId: scope.relayId,
      generationId: scope.generationId, ...forward };
    let routeAuthorized = true;
    const current = () => routeAuthorized;
    const withCurrent = work => work(current);
    const initiationInput = (local, peer) => ({ api, storage: local.store, baseScope,
      bindOrdinary: tx => ordinary(local, peer)(tx), controlExpiresAtMs, requireCurrent: current });
    const writerInput = (local, peer) => ({ api, storage: local.store, scope,
      bindOrdinary: tx => ordinary(local, peer)(tx), bindTyping: tx => typing(local, peer)(tx),
      pinnedIdentity: peer.publicKey, nowMs: Date.now(), controlExpiresAtMs, requireCurrent: current });
    const controlTransport = (local, peer) => ({ input: writerInput(local, peer), mailbox: local.mailbox,
      route, withCurrent, requireAuthority: current });
    const reference = record => {
      const address = record.address ?? record.outgoingAddress;
      return { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId,
        envelopeId: address.envelopeId };
    };
    const intentId = hex();
    controlStage = 'prepare initiation';
    const initiated = await typingInitiation.prepareInitiation(initiationInput(sender, receiver),
      sender.local, intentId, Date.now());
    scope = initiated.scope;
    controlStage = 'submit initiation';
    await typingTransport.submitPreparedTypingInitiation({ input: initiationInput(sender, receiver),
      intentId, mailbox: sender.mailbox, route, withCurrent, requireAuthority: current });
    controlStage = 'receive initiation';
    assert.deepEqual((await typingTransport.receiveTypingInitiation({
      input: initiationInput(receiver, sender), mailbox: receiver.mailbox, route, withCurrent,
      requireAuthority: current, reference: reference(initiated), expiresAtMs: initiated.expiresAtMs,
    })).scope, scope);
    const phases = [
      { phase: 'offer', origin: receiver, peer: sender, target: sender, opposite: receiver,
        prepare: () => typingWriter.prepareOffer(writerInput(receiver, sender), receiver.local, Date.now()) },
      { phase: 'setup', origin: sender, peer: receiver, target: receiver, opposite: sender,
        prepare: () => typingWriter.prepareSetup(writerInput(sender, receiver)) },
    ];
    let responseRecord;
    let offerExpiry;
    for (const step of phases) {
      controlStage = `prepare ${step.phase}`;
      const prepared = await step.prepare();
      if (step.phase === 'offer') offerExpiry = prepared.offer.expiresAtMs;
      if (step.phase === 'setup') {
        routeAuthorized = false;
        await assert.rejects(typingTransport.submitPreparedTypingControl({
          ...controlTransport(step.origin, step.peer), phase: step.phase }), /authority/,
        'revoked route must not dispatch the prepared setup');
        routeAuthorized = true;
        assert.deepEqual((await typingWriter.prepareSetup(writerInput(sender, receiver))).ciphertext,
          prepared.ciphertext, 'restored authority must retry the exact protected setup');
      }
      controlStage = `submit ${step.phase}`;
      await typingTransport.submitPreparedTypingControl({ ...controlTransport(step.origin, step.peer),
        phase: step.phase });
      controlStage = `receive ${step.phase}`;
      const received = await typingTransport.receiveTypingControl({
        ...controlTransport(step.target, step.opposite), phase: step.phase,
        reference: reference(prepared), expiresAtMs: offerExpiry,
        pinnedIdentity: step.origin.publicKey });
      if (step.phase === 'setup') responseRecord = received.outcome;
    }
    // The setup recipient must resume the exact saved response after the
    // protected writer is reopened, without a second Signal encryption.
    for (const local of parties) {
      await local.store.close();
      local.store = local.open('open');
    }
    const restoredResponse = await typingWriter.prepared(writerInput(receiver, sender), 'response');
    assert.deepEqual({ incomingDigest: restoredResponse.incomingDigest,
      incomingAddress: restoredResponse.incomingAddress,
      outgoingAddress: restoredResponse.outgoingAddress,
      ciphertext: restoredResponse.ciphertext },
    { incomingDigest: responseRecord.incomingDigest,
      incomingAddress: responseRecord.incomingAddress,
      outgoingAddress: responseRecord.outgoingAddress,
      ciphertext: responseRecord.ciphertext },
    'reopened response must preserve exact protected bytes and envelope identity');
    controlStage = 'submit response';
    await typingTransport.submitPreparedTypingControl({ ...controlTransport(receiver, sender),
      phase: 'response' });
    controlStage = 'receive response';
    const confirmedRecord = await typingTransport.receiveTypingControl({
      ...controlTransport(sender, receiver), phase: 'response', reference: reference(responseRecord),
      expiresAtMs: offerExpiry, pinnedIdentity: receiver.publicKey });
    controlStage = 'submit confirm';
    await typingTransport.submitPreparedTypingControl({ ...controlTransport(sender, receiver),
      phase: 'confirm' });
    controlStage = 'receive confirm';
    const confirmed = await typingTransport.receiveTypingControl({
      ...controlTransport(receiver, sender), phase: 'confirm', reference: reference(confirmedRecord.outcome),
      expiresAtMs: offerExpiry, pinnedIdentity: sender.publicKey });
    qualificationDigest = confirmed.outcome.digest;
    for (const local of parties) assert.equal((await local.store.transaction(tx =>
      typingWriter.readTypingControlProgressFromTransaction(tx, scope, Date.now()))).mutualDigest,
    qualificationDigest);
    controlStage = 'live pulse';
    const openLive = async local => {
      const live = await openRelayTypingHTTPS({ origin, expected: local.source.expected, route,
        signChallenge: fields => signRelayDeviceChallenge({ ...fields, deviceKey: local.deviceKey, clock: Date.now }),
        withSend: async start => { start(); }, signal, openTLS });
      sessions.push(live);
      return live;
    };
    const senderLive = await openLive(sender);
    const receiverLive = await openLive(receiver);
    await assert.rejects(senderLive.challenge({ ...scope, relayId: hex() }), /denied/);
    const waiting = receiverLive.wait(scope);
    let challenge;
    for (let attempt = 0; attempt < 100 && !challenge; attempt++) {
      try { challenge = await senderLive.challenge(scope); }
      catch (error) {
        if (error.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
    assert.ok(challenge, 'Go Relay did not expose the exact waiter');
    const senderPulse = createLiveTypingPulse({ storage: sender.store,
      bindTyping: tx => typing(sender, receiver, 'live')(tx), requireCurrent: () => true,
      submit: input => senderLive.send(scope, input) });
    const receiverPulse = createLiveTypingPulse({ storage: receiver.store,
      bindTyping: tx => typing(receiver, sender, 'live')(tx), requireCurrent: () => true,
      submit: async () => { throw new Error('recipient cannot send this direction'); } });
    assert.deepEqual(await senderPulse.send(scope, challenge), { attempted: true });
    const delivered = await waiting;
    try {
      assert.equal(delivered.challenge, challenge);
      await assert.rejects(receiverPulse.receive(scope, delivered.address, randomBytes(16).toString('hex'),
        delivered.ciphertext), 'a hostile Relay cannot substitute a receiver challenge');
      const tampered = Buffer.from(delivered.ciphertext);
      tampered[tampered.length - 1] ^= 1;
      try {
        await assert.rejects(receiverPulse.receive(scope, delivered.address, challenge, tampered),
          'a hostile Relay cannot alter the Signal packet');
      } finally { tampered.fill(0); }
      assert.ok((await receiverPulse.receive(scope, delivered.address, challenge,
        delivered.ciphertext)).expiresAtMs > Date.now());
      await assert.rejects(receiverPulse.receive(scope, delivered.address, challenge, delivered.ciphertext),
        'the same live ciphertext cannot be applied twice');
    } finally { delivered.ciphertext.fill(0); }
    assert.equal((await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .decryptMessage(forward, delayedOrdinary))).toString(), 'delayed ordinary');
    assert.equal((await sender.store.transaction(tx => ordinary(sender, receiver)(tx)
      .decryptMessage(backward, delayedOrdinaryReverse))).toString(), 'delayed ordinary reverse');

    const ordinaryEnvelope = hex();
    const ordinaryAddress = { ...forward, envelopeId: ordinaryEnvelope };
    const ordinaryCiphertext = await sender.store.transaction(tx => ordinary(sender, receiver)(tx)
      .encryptMessage(ordinaryAddress, Buffer.from('ordinary while typing wait'), { requireWhisper: true }));
    const secondWait = receiverLive.wait(scope);
	challenge = undefined;
    for (let attempt = 0; attempt < 100; attempt++) {
      try { challenge = await senderLive.challenge(scope); break; }
      catch (error) {
        if (error.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
	assert.ok(challenge, 'Go Relay lost the second waiter');
	await assert.rejects(senderLive.challenge({ ...scope, recipientDeviceId: hex() }),
	  { code: 'DM_RELAY_MAILBOX_DENIED' });
    await sender.mailbox.submit({ recipientId: receiver.local.profileId,
      recipientDeviceId: receiver.local.deviceId, envelopeId: ordinaryEnvelope,
      expiresAtMs: Date.now() + 45_000, ciphertext: ordinaryCiphertext });
    const fetched = await receiver.mailbox.fetch({ senderId: sender.local.profileId,
      senderDeviceId: sender.local.deviceId, envelopeId: ordinaryEnvelope });
    assert.equal((await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .decryptMessage(ordinaryAddress, fetched.ciphertext))).toString(), 'ordinary while typing wait');
    const invalid = Buffer.of(2, 0);
	await assert.rejects(senderLive.send(scope, { challenge: randomBytes(16).toString('hex'),
	  address: { ...forward, envelopeId: hex() }, ciphertext: invalid }),
	  { code: 'DM_RELAY_MAILBOX_DENIED' });
    await senderLive.send(scope, { challenge, address: { ...forward, envelopeId: hex() }, ciphertext: invalid });
    const wrong = await secondWait;
    try { await assert.rejects(receiverPulse.receive(scope, wrong.address, challenge, wrong.ciphertext)); }
    finally { wrong.ciphertext.fill(0); invalid.fill(0); }

    // A hostile Relay can lose its reply after the protected Signal writer
    // commits. There is no retry: the durable slot stays spent and the next
    // pulse must use a fresh challenge and fresh Signal ciphertext.
    const budgetKey = scopeKey(scope);
    const budget = () => sender.store.transaction(tx => tx.getState('typing-loss-budget-v1', budgetKey));
    assert.deepEqual(await budget(), Buffer.from([1, 1]));
    await new Promise(resolve => setTimeout(resolve, 2_050));
    const lostChallenge = randomBytes(16).toString('hex');
    const lost = [];
    const hostilePulse = createLiveTypingPulse({ storage: sender.store,
      bindTyping: tx => typing(sender, receiver, 'live')(tx), requireCurrent: () => true,
      submit: async input => {
        lost.push({ challenge: input.challenge, envelopeId: input.address.envelopeId,
          digest: digest(input.ciphertext) });
        throw new Error('hostile Relay dropped the response');
      } });
    await assert.rejects(hostilePulse.send(scope, lostChallenge), /hostile Relay dropped/);
    assert.equal(lost.length, 1);
    assert.equal(lost[0].challenge, lostChallenge);
    assert.deepEqual(await budget(), Buffer.from([1, 2]));

    await sender.store.close();
    sender.store = null;
    await killAfterProtectedRead(path.join(directory, 'sender.db'), sender.storageKey,
      sender.local.profileId, budgetKey);
    for (const local of parties) {
      if (local.store) await local.store.close();
      local.store = local.open('open');
      assert.deepEqual(await local.store.transaction(tx => tx.getState('typing-mutual-v1', scopeKey(scope))),
        Buffer.from(qualificationDigest, 'hex'));
    }

    assert.deepEqual(await budget(), Buffer.from([1, 2]));
    await new Promise(resolve => setTimeout(resolve, 2_050));
    const recoveredWait = receiverLive.wait(scope);
    let recoveredChallenge;
    for (let attempt = 0; attempt < 100 && !recoveredChallenge; attempt++) {
      try { recoveredChallenge = await senderLive.challenge(scope); }
      catch (error) {
        if (error.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
    assert.ok(recoveredChallenge, 'Go Relay lost the post-restart waiter');
    assert.notEqual(recoveredChallenge, lostChallenge);
    const recoveredPulse = createLiveTypingPulse({ storage: sender.store,
      bindTyping: tx => typing(sender, receiver, 'live')(tx), requireCurrent: () => true,
      submit: input => senderLive.send(scope, input) });
    assert.deepEqual(await recoveredPulse.send(scope, recoveredChallenge), { attempted: true });
    const recovered = await recoveredWait;
    try {
      assert.equal(recovered.challenge, recoveredChallenge);
      assert.notEqual(recovered.address.envelopeId, lost[0].envelopeId);
      assert.notEqual(digest(recovered.ciphertext), lost[0].digest);
      assert.ok((await createLiveTypingPulse({ storage: receiver.store,
        bindTyping: tx => typing(receiver, sender, 'live')(tx), requireCurrent: () => true,
        submit: async () => { throw new Error('recipient cannot send this direction'); },
      }).receive(scope, recovered.address, recoveredChallenge, recovered.ciphertext)).expiresAtMs > Date.now());
    } finally { recovered.ciphertext.fill(0); }
    assert.deepEqual(await budget(), Buffer.from([1, 3]));

    const afterCrash = { ...forward, envelopeId: hex() };
    const afterCrashCiphertext = await sender.store.transaction(tx => ordinary(sender, receiver)(tx)
      .encryptMessage(afterCrash, Buffer.from('ordinary after ambiguous typing'), { requireWhisper: true }));
    assert.equal((await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .decryptMessage(afterCrash, afterCrashCiphertext))).toString(), 'ordinary after ambiguous typing');
    senderLive.close();
    receiverLive.close();
    const stockPair = (local, peer, requested) => {
      const audience = { storage: local.store, profileId: local.local.profileId,
        peerId: peer.local.profileId, episodeId: scope.conversationId,
        friendSinceMs: 100, pairRevision: 1, requireCurrent: current,
        verifyPair: async () => current() };
      const lease = { context: { route, localProfileId: local.local.profileId,
        localDeviceId: local.local.deviceId, peerProfileId: peer.local.profileId,
        peerDeviceId: peer.local.deviceId, friendSinceMs: 100, pairRevision: 1 },
      pin: Buffer.from(peer.publicKey.serialize()).toString('base64url'), mailbox: local.mailbox,
      expiresAtMs: Date.now() + 40_000, routeBinding: { sendRevision: 1, receiveRevision: 1 },
      transferOptions: { origin, expected: local.source.expected, openTLS,
        signChallenge: fields => signRelayDeviceChallenge({ ...fields, deviceKey: local.deviceKey, clock: Date.now }) },
      requireCurrent: current, verifyPair: async () => current(), withCurrent: work => work() };
      const direct = { typingRoutes: { list: () => [{ route, localDeviceId: local.local.deviceId,
        peerDeviceId: peer.local.deviceId }], acquire: async () => lease } };
      const driver = createFriendsTypingConversationDriver({ api, direct,
        ordinaryIdle: current, qualifyOrdinaryIdle: async () => current() });
      return driver.openCurrent({ audience, signal, requested });
    };
    controlStage = 'stock receiver open';
    let stockReceiver = await stockPair(receiver, sender, false);
    controlStage = 'stock sender open';
    let stockSender = await stockPair(sender, receiver, true);
    assert.ok(stockReceiver?.canReceive && stockSender?.canSend,
      'stock driver did not qualify the exact two-profile control exchange');
    try {
      routeAuthorized = false;
      controlStage = 'stock revoked publish';
      await assert.rejects(stockSender.publish(), /authority|expired/,
        'stock driver must close immediately when the route is revoked');
      assert.deepEqual(await budget(), Buffer.from([1, 3]));
    } finally { stockSender.close(); stockReceiver.close(); }
    routeAuthorized = true;
    controlStage = 'stock restored receiver open';
    stockReceiver = await stockPair(receiver, sender, false);
    controlStage = 'stock restored sender open';
    stockSender = await stockPair(sender, receiver, true);
    assert.ok(stockReceiver?.canReceive && stockSender?.canSend,
      'restored route requires a fresh qualified foreground pair');
    try {
      controlStage = 'stock receiver wait';
      const stockWaiting = stockReceiver.receiveOnce();
      try {
        controlStage = 'stock sender publish';
        await stockSender.publish();
        controlStage = 'stock receiver receipt';
        assert.ok((await stockWaiting).expiresAtMs > Date.now());
      } catch (error) {
        await stockWaiting.catch(() => {});
        throw error;
      }
    } finally { stockSender.close(); stockReceiver.close(); }
    assert.deepEqual(await budget(), Buffer.from([1, 4]));
    // Exhaust the protected lifetime limit without network handoff. The
    // recipient cannot prove progress for any lost pulse, so this exact
    // isolated session must stay closed across another SQLCipher reopen.
    for (let index = 4; index < 64; index++) {
      const wire = await sender.store.transaction(tx => typing(sender, receiver, 'live')(tx)
        .encryptTypingPulse({ ...forward, envelopeId: hex() }, Buffer.from('budget slot')));
      wire.fill(0);
    }
    assert.deepEqual(await budget(), Buffer.from([1, 64]));
    const exhausted = () => sender.store.transaction(tx => typing(sender, receiver, 'live')(tx)
      .encryptTypingPulse({ ...forward, envelopeId: hex() }, Buffer.from('budget slot')));
    await assert.rejects(exhausted(), /budget exhausted/);
    await sender.store.close();
    sender.store = sender.open('open');
    assert.deepEqual(await budget(), Buffer.from([1, 64]));
    await assert.rejects(exhausted(), /budget exhausted/);
    const ordinaryAfterBudget = { ...forward, envelopeId: hex() };
    const ordinaryAfterBudgetWire = await sender.store.transaction(tx => ordinary(sender, receiver)(tx)
      .encryptMessage(ordinaryAfterBudget, Buffer.from('ordinary after typing budget'), { requireWhisper: true }));
    assert.equal((await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .decryptMessage(ordinaryAfterBudget, ordinaryAfterBudgetWire))).toString(), 'ordinary after typing budget');
	for (const local of parties) {
	  await local.store.close();
	  local.store = null;
	  for (const file of readdirSync(directory).filter(name => name.startsWith(`${local.name}.db`))) {
	    const disk = readFileSync(path.join(directory, file));
	    for (const marker of ['typing-mutual-v1', 'typing-loss-budget-v1',
        'ordinary while typing wait', 'ordinary after ambiguous typing', 'ordinary after typing budget',
        'delayed ordinary reverse', 'budget slot', 'friends-live-typing', lostChallenge]) {
	      assert.equal(disk.includes(Buffer.from(marker)), false, `SQLCipher exposed ${marker} in ${file}`);
	    }
	  }
	}
    return { profiles: 2, pulseDelivered: true, ordinaryIntact: true, reopened: true,
      hostileReplyLost: true, durableBudget: true, processKilled: true,
      postRestartPulse: true, physicalStorageOpaque: true, budgetExhaustionDurable: true,
      hostilePacketRejected: true, bidirectionalOrdinaryIntact: true, stockDriverQualified: true,
      peakTlsConnections: peakTLS, rssBeforeBytes, rssAfterBytes: process.memoryUsage().rss,
      elapsedMs: Math.round(performance.now() - startedAt) };
  } catch (error) {
    error.message = `${controlStage}: ${error.message}`;
    throw error;
  } finally {
    for (const session of sessions) await session.close();
    for (const local of parties) {
	  if (local.store) await local.store.close();
      local.storageKey.fill(0);
    }
  }
}

app.whenReady().then(async () => {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  const api = require(path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE));
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const result = await exercise(JSON.parse(readFileSync(0, 'utf8')), api, native);
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}).catch(error => process.stderr.write(`${error.stack}\n`, () => app.exit(1)));
