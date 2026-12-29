'use strict';

// Qualified test fixture only: two independent SQLCipher/Signal profiles use
// the real pinned Go HTTPS mailbox and its RAM-only typing handler.
const assert = require('node:assert/strict');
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
  provisionDMSignalPreKeys, provisionDMSignalTypingPreKeys } = require('../electron/dm-signal-binding.cjs');
const { scopeKey } = require('../electron/dm-typing-isolated-budget.cjs');
const { createLiveTypingPulse } = require('../electron/dm-typing-live-pulse.cjs');
const { openRelayTypingHTTPS } = require('../electron/dm-typing-live-https.cjs');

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

async function exercise(fixture, api, native) {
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
    try {
      await once(socket, 'secureConnect', { signal });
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
  const scope = { sessionId: hex(), conversationId: hex(),
    relayId: sender.source.expected.relayId, generationId: sender.source.expected.generationId,
    senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: receiver.local.profileId, recipientDeviceId: receiver.local.deviceId };
  const forward = { senderProfileId: scope.senderProfileId, senderDeviceId: scope.senderDeviceId,
    recipientProfileId: scope.recipientProfileId, recipientDeviceId: scope.recipientDeviceId };
  const backward = { senderProfileId: scope.recipientProfileId, senderDeviceId: scope.recipientDeviceId,
    recipientProfileId: scope.senderProfileId, recipientDeviceId: scope.senderDeviceId };
  const qualificationDigest = hex();
  const ordinary = (local, peer) => createDMSignalBinding({ api, local: local.local,
    peer: { ...peer.local, publicKey: peer.publicKey } });
  const typing = (local, peer, phase = 'setup') => createDMSignalBinding({ api, local: local.local,
    peer: { ...peer.local, publicKey: peer.publicKey }, isolatedTyping: {
      sessionId: scope.sessionId, conversationId: scope.conversationId, phase,
      relayId: scope.relayId, generationId: scope.generationId, qualificationDigest } });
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

    const typingKeys = prekeys(api, receiver, 501);
    await receiver.store.transaction(tx => provisionDMSignalTypingPreKeys(tx, receiver.local, scope.sessionId, typingKeys.records));
    const setup = await sender.store.transaction(async tx => {
      const binding = typing(sender, receiver)(tx);
      await binding.prepareSession(typingKeys.bundle);
      return binding.encryptMessage(forward, Buffer.from('isolated setup'));
    });
    assert.equal((await receiver.store.transaction(tx => typing(receiver, sender)(tx)
      .decryptMessage(forward, setup))).toString(), 'isolated setup');
    const response = await receiver.store.transaction(tx => typing(receiver, sender)(tx)
      .encryptMessage(backward, Buffer.from('isolated response'), { requireWhisper: true }));
    assert.equal((await sender.store.transaction(tx => typing(sender, receiver)(tx)
      .decryptMessage(backward, response))).toString(), 'isolated response');
    // The full authenticated control exchange is covered by the separate
    // two-profile native control test. This fixture isolates Go live transport.
    for (const local of parties) await local.store.transaction(tx =>
      tx.putState('typing-mutual-v1', scopeKey(scope), Buffer.from(qualificationDigest, 'hex')));
    const route = { origin, relayId: scope.relayId, generationId: scope.generationId,
      tlsFingerprint: pin, revision: 1 };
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
      assert.ok((await receiverPulse.receive(scope, delivered.address, challenge,
        delivered.ciphertext)).expiresAtMs > Date.now());
    } finally { delivered.ciphertext.fill(0); }
    assert.equal((await receiver.store.transaction(tx => ordinary(receiver, sender)(tx)
      .decryptMessage(forward, delayedOrdinary))).toString(), 'delayed ordinary');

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

    for (const local of parties) {
      await local.store.close();
      local.store = local.open('open');
      assert.deepEqual(await local.store.transaction(tx => tx.getState('typing-mutual-v1', scopeKey(scope))),
        Buffer.from(qualificationDigest, 'hex'));
    }
	for (const local of parties) {
	  await local.store.close();
	  local.store = null;
	  for (const file of readdirSync(directory).filter(name => name.startsWith(`${local.name}.db`))) {
	    const disk = readFileSync(path.join(directory, file));
	    for (const marker of ['typing-mutual-v1', 'ordinary while typing wait', 'friends-live-typing']) {
	      assert.equal(disk.includes(Buffer.from(marker)), false, `SQLCipher exposed ${marker} in ${file}`);
	    }
	  }
	}
    return { profiles: 2, pulseDelivered: true, ordinaryIntact: true, reopened: true };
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
