'use strict';

// Opt-in Windows Electron harness driven by a disposable pinned Go Relay.
// The fixture supplies only synthetic profiles, admitted routes and Ed25519 keys.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, randomBytes, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { connect } = require('node:tls');
const { app } = require('electron');
const { openRelayMailbox, readAuthenticatedDirectMailboxRoute } = require('../electron/dm-relay-mailbox.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { createDMSignalBinding, createVerifiedFriendsSignalDelivery, provisionDMSignalIdentity,
  provisionDMSignalPreKeys } = require('../electron/dm-signal-binding.cjs');
const { encodeDMText } = require('../electron/dm-message-delivery.cjs');
const { stageOutgoingDMText } = require('../electron/dm-outgoing-text.cjs');
const { processRelayInboxPage, submitStagedRelayDMText } = require('../electron/dm-relay-delivery.cjs');

const temporary = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY);
app.setPath('userData', path.join(temporary, 'electron'));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const newId = () => randomBytes(32).toString('hex');
const same = (left, right, fields) => fields.every(field => left[field] === right[field]);

function fixtureParty(name, source, peerRoot, api, native) {
  const deviceKey = fixtureDeviceKey(source);
  const publicKey = createPublicKey(deviceKey).export({ type: 'spki', format: 'der' }).subarray(-32);
  const { profileId, deviceId } = source.expected;
  assert.equal(digest(publicKey), deviceId);
  const identity = api.PrivateKey.generate();
  const database = path.join(temporary, `${name}.db`);
  const storageKey = randomBytes(32);
  const open = mode => new DMTransactionalState(native.open(database, storageKey, mode), profileId);
  const party = { name, source, peerRoot, identity, deviceKey, local: { profileId, deviceId, registrationId: name === 'sender' ? 42 : 43 },
    devicePublicKey: publicKey.toString('base64url'), storage: open('initialize'), storageKey };
  party.reopen = async () => { await party.storage.close(); party.storage = open('open'); };
  party.pin = peer => createDMSignalBinding({ api, local: party.local, peer: { ...peer.local, publicKey: peer.identity.getPublicKey() } });
  return party;
}

function fixtureDeviceKey(source) {
  const key = Buffer.from(source.deviceKey, 'base64');
  try { return createPrivateKey({ key, type: 'pkcs8', format: 'der' }); }
  finally { key.fill(0); }
}

function preKeys(api, recipient, now) {
  const ecKey = api.PrivateKey.generate();
  const signedKey = api.PrivateKey.generate();
  const kyberKey = api.KEMKeyPair.generate();
  const signedPublic = signedKey.getPublicKey();
  const pqPublic = kyberKey.getPublicKey();
  const signedSignature = recipient.identity.sign(signedPublic.serialize());
  const pqSignature = recipient.identity.sign(pqPublic.serialize());
  const ec = api.PreKeyRecord.new(21, ecKey.getPublicKey(), ecKey);
  const signed = api.SignedPreKeyRecord.new(22, now, signedPublic, signedKey, signedSignature);
  const kyber = api.KyberPreKeyRecord.new(23, now, kyberKey, pqSignature);
  const bundle = api.PreKeyBundle.new(recipient.local.registrationId, 1, 21, ecKey.getPublicKey(), 22, signedPublic,
    signedSignature, recipient.identity.getPublicKey(), 23, pqPublic, pqSignature);
  return { ec, signed, kyber, bundle };
}

async function stageFixturePair(local, remote) {
  const changedAtMs = Date.now() - 10;
  const { profileId } = local.local;
  const peerId = remote.local.profileId;
  const pairs = new FriendsPairStore({ storage: local.storage, localProfileId: profileId });
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot: local.peerRoot, peerTrust: 'tofu', pair: {
    localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs, friendSinceMs: changedAtMs,
    requests: [{ requestId: newId(), requestDigest: newId(), senderProfileId: profileId, recipientProfileId: peerId,
      issuedAtMs: changedAtMs - 1, expiresAtMs: changedAtMs + 60_000, status: 'accepted' }],
  } }), true);
}

async function verifyFixturePair(local, remote) {
  const pairs = new FriendsPairStore({ storage: local.storage, localProfileId: local.local.profileId });
  await local.storage.transaction(async tx => {
    const current = await pairs.readPairFromTransaction(tx, local.local.profileId, remote.local.profileId);
    assert.equal(current.peerRoot, local.peerRoot);
    assert.equal(current.pair.blocked, false);
    assert.equal(current.pair.revision, 1);
  });
}

async function exercise(fixture, api, native) {
  const { origin, certPem, expiresAtMs } = fixture;
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  const signal = AbortSignal.timeout(20_000);
  const sessions = [];
  const parties = [];

  async function openTLS(requestedOrigin, fingerprint, { signal }) {
    assert.equal(requestedOrigin, origin);
    let socket;
    try {
      // Production accepts PawTalk's self-signed certificates by pin. Only
      // the local fixture endpoint bypasses the public-target DNS policy.
      assert.equal(digest(new X509Certificate(certPem).raw), fingerprint);
      socket = connect({ host: endpoint.hostname, port: Number(endpoint.port), rejectUnauthorized: false,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal });
      await once(socket, 'secureConnect', { signal });
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(digest(socket.getPeerCertificate().raw), fingerprint);
      return { socket, origin };
    } catch (error) {
      socket?.destroy();
      console.error('Pinned qualification TLS failed:', error);
      throw error;
    }
  }

  async function openMailbox(party) {
    await party.mailbox?.close();
    const mailbox = await openRelayMailbox({ origin, expected: party.source.expected, signal, openTLS,
      signChallenge: fields => signRelayDeviceChallenge({ ...fields, deviceKey: party.deviceKey, clock: Date.now }) });
    sessions.push(mailbox);
    party.mailbox = mailbox;
  }

  function current(party, operation) {
    signal.throwIfAborted();
    const route = readAuthenticatedDirectMailboxRoute(party.mailbox, party.local.profileId, party.local.deviceId, operation);
    assert.equal(route.origin, origin);
    return same(route, party.source.expected, ['relayId', 'generationId']) && route.tlsFingerprint === party.source.expected.fingerprint;
  }

  function processInbox(party, remote, { publishReceipt = true, onTextCommitted } = {}) {
    return processRelayInboxPage({ local: party.local, inbox: party.mailbox, signal, onTextCommitted,
      mayProceed: () => current(party, 'receive'),
      async resolvePeer(scope, peerSignal, readProof) {
        if (!same(scope, { senderProfileId: remote.local.profileId, senderDeviceId: remote.local.deviceId,
          recipientProfileId: party.local.profileId, recipientDeviceId: party.local.deviceId },
        ['senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId'])) return null;
        await verifyFixturePair(party, remote);
        const withCurrent = callback => {
          assert.equal(current(party, 'receive'), true);
          return callback();
        };
        const proof = await readProof(undefined, withCurrent);
        const storage = await createVerifiedFriendsSignalDelivery({ api, local: party.local, storage: party.storage, proof,
          device: { peerProfileId: remote.local.profileId, deviceId: remote.local.deviceId, deviceKey: remote.devicePublicKey,
            rosterHead: remote.source.expected.rosterHead, expiresAtMs }, nowMs: Date.now(), signal: peerSignal });
        assert.ok(storage, 'native Signal public key is bound by the admitted device proof');
        return { storage, withCurrent, receiptRoute: publishReceipt ? party.mailbox : null };
      } });
  }

  const outgoing = (party, address) => party.storage.transaction(tx => tx.getOutgoing(address));
  const incoming = (party, address) => party.storage.transaction(tx => tx.getIncoming(address));
  const inboxSummary = ({ processed = 0, deferred = 0, skipped = 0 } = {}) => ({ processed, deferred, skipped, failed: 0, nextCursor: null });

  try {
    const sender = fixtureParty('sender', fixture.sender, fixture.recipientRoot, api, native);
    parties.push(sender);
    const recipient = fixtureParty('recipient', fixture.recipient, fixture.senderRoot, api, native);
    parties.push(recipient);
    const outsider = { source: fixture.sibling, local: fixture.sibling.expected,
      deviceKey: fixtureDeviceKey(fixture.sibling) };
    const keys = preKeys(api, recipient, Date.now());
    for (const [party, remote] of [[sender, recipient], [recipient, sender]]) {
      await stageFixturePair(party, remote);
      await party.storage.transaction(async tx => {
        await provisionDMSignalIdentity(tx, party.local, party.identity);
        if (party === recipient) await provisionDMSignalPreKeys(tx, party.local, keys);
      });
      await openMailbox(party);
      await party.mailbox.publishSignalIdentity(signFriendsSignalIdentityProof({ ...party.local,
        rosterHead: party.source.expected.rosterHead, devicePrivateKey: party.deviceKey,
        signalPublicKey: Buffer.from(party.identity.getPublicKey().serialize()).toString('base64url') }));
    }
    await openMailbox(outsider);

    const address = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
      recipientProfileId: recipient.local.profileId, recipientDeviceId: recipient.local.deviceId, envelopeId: fixture.envelopeId };
    const reference = { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
    const reverse = { envelopeId: address.envelopeId, senderId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId };
    const messageId = newId();
    const boot = { ...address, envelopeId: newId() };
    const bootMessageId = newId();
    const bootPacket = await sender.storage.transaction(async tx => {
      const crypto = sender.pin(recipient)(tx);
      await crypto.prepareSession(keys.bundle);
      const bytes = await crypto.encryptMessage(boot, encodeDMText(boot, bootMessageId, 'Qualification prekey exchange'));
      await tx.saveOutgoing(boot, bytes);
      return bytes;
    });
    assert.equal(bootPacket[0], api.CiphertextMessageType.PreKey);
    await sender.mailbox.submit({ recipientId: boot.recipientProfileId, recipientDeviceId: boot.recipientDeviceId,
      envelopeId: boot.envelopeId, expiresAtMs, ciphertext: bootPacket });
    assert.deepEqual(await processInbox(recipient, sender), inboxSummary({ processed: 1 }));
    assert.deepEqual(await processInbox(sender, recipient), inboxSummary({ processed: 1 }));
    assert.ok((await outgoing(sender, boot)).receiptDigest);
    for (const [namespace, id] of [['prekey-ec', 21], ['prekey-pq', 23]]) {
      const lookup = `${recipient.local.profileId}.${recipient.local.deviceId}:${id}`;
      assert.equal(await recipient.storage.transaction(tx => tx.getState(namespace, lookup)), null);
      assert.deepEqual(await recipient.storage.transaction(tx => tx.getState(`${namespace}-spent`, lookup)), Buffer.of(1));
    }
    await sender.reopen();
    await recipient.reopen();

    const text = 'Qualification established Whisper';
    let delivery = sender.storage.delivery(sender.pin(recipient));
    const send = () => submitStagedRelayDMText({ storage: delivery, mailbox: sender.mailbox, address,
      requireCurrent: () => current(sender, 'send'), withCurrent: callback => callback(), signal });
    assert.deepEqual(await stageOutgoingDMText({ storage: delivery, address, messageId, text, expiresAtMs,
      requireCurrent: () => current(sender, 'send') }), { status: 'staged' });
    const original = (await outgoing(sender, address)).ciphertext;
    assert.equal(original[0], api.CiphertextMessageType.Whisper);
    const first = await send();
    assert.equal(first.status, 'relay-accepted');
    assert.equal((await outgoing(sender, address)).receiptDigest, null);
    await sender.reopen();
    await openMailbox(sender);
    delivery = sender.storage.delivery(sender.pin(recipient));
    assert.deepEqual(await send(), first);
    assert.deepEqual((await outgoing(sender, address)).ciphertext, original);
    assert.deepEqual(await outsider.mailbox.pending(), { items: [], nextCursor: null });
    await assert.rejects(outsider.mailbox.fetch(reference), { code: 'DM_RELAY_MAILBOX_DENIED' });
    assert.deepEqual((await recipient.mailbox.fetch(reference)).ciphertext, original);

    let committed = 0;
    const onTextCommitted = () => { committed++; };
    assert.deepEqual(await processInbox(recipient, sender, { publishReceipt: false, onTextCommitted }), inboxSummary({ deferred: 1 }));
    const saved = await incoming(recipient, address);
    assert.equal(saved.digest, digest(original));
    assert.ok(saved.receipt.length > 1);
    assert.equal(committed, 1);
    await recipient.reopen();
    await openMailbox(recipient);
    assert.deepEqual(await processInbox(recipient, sender, { onTextCommitted }), inboxSummary({ processed: 1 }));
    assert.deepEqual(await incoming(recipient, address), saved);
    assert.equal(committed, 1);
    const history = await recipient.storage.readIncomingHistory({ profileId: recipient.local.profileId,
      peerId: sender.local.profileId, limit: 20 });
    assert.deepEqual(history.items.filter(item => item.messageId === messageId).map(item => item.text), [text]);
    const encryptedReceipt = (await sender.mailbox.fetch(reverse)).ciphertext;
    assert.deepEqual(encryptedReceipt, saved.receipt);
    assert.deepEqual(await processInbox(sender, recipient), inboxSummary({ processed: 1 }));
    await sender.reopen();
    assert.deepEqual(await outgoing(sender, address), { ciphertext: original, receiptDigest: digest(encryptedReceipt) });
    assert.deepEqual(await sender.mailbox.pending(), { items: [], nextCursor: null });
    assert.deepEqual(await recipient.mailbox.pending(), { items: [], nextCursor: null });
    return { ciphertextDigest: digest(original), encryptedReceiptDigest: digest(encryptedReceipt) };
  } finally {
    await Promise.allSettled(sessions.map(mailbox => mailbox.close()));
    await Promise.allSettled(parties.map(async party => { await party.storage.close(); party.storageKey.fill(0); }));
  }
}

app.whenReady().then(async () => {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const result = await exercise(JSON.parse(readFileSync(0, 'utf8')), api, native);
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}).catch(error => {
  process.stderr.write(`${error.stack}\n`, () => app.exit(1));
});
