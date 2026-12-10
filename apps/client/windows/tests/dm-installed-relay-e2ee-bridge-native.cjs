'use strict';

// Test-only Windows Electron/SQLCipher client of the disposable installed Linux Relay.
// The signed enrollment and bilateral consent are prepared by the Linux bridge.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, randomBytes, X509Certificate } = require('node:crypto');
const { mkdirSync, readFileSync, realpathSync } = require('node:fs');
const path = require('node:path');
const { app } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
const { ensureFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');
const { encodeDMText, receiveDMText, acceptDMReceipt } = require('../electron/dm-message-delivery.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { exchangeFixturePreKeys } = require('./dm-friends-fanout-relay-native.cjs');
const { fixtureProtector, fixtureAdmissionStorage, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

const digest = value => createHash('sha256').update(value).digest('hex');
const id = () => randomBytes(32).toString('hex');
const input = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const bridgeRoot = path.resolve(path.dirname(process.argv[2]));
mkdirSync(bridgeRoot, { recursive: true });
const electronHome = path.join(bridgeRoot, 'electron-native-e2ee');
mkdirSync(electronHome, { recursive: true });
app.setPath('userData', electronHome);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');

async function party(name, installation, native, api) {
  const expected = path.join(bridgeRoot, name === 'sender' ? 'client-1' : 'client-3');
  assert.equal(path.resolve(installation.directory), expected, 'Unexpected bridge credential directory');
  assert.equal(realpathSync(installation.directory), realpathSync(expected), 'Redirected bridge credential directory');
  const protectorKey = Buffer.from(installation.fixtureKey, 'base64');
  assert.equal(protectorKey.length, 32);
  const credentials = new CredentialStore(expected, fixtureProtector(protectorKey));
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const root = await identity.get();
  const device = await devices.get(root.profileId);
  assert.equal(root.profileId, installation.profileId);
  assert.equal(device.deviceId, installation.deviceId);
  const admissions = new FriendsRelayAdmissions({ storage: fixtureAdmissionStorage(credentials), profileId: root.profileId, clock: Date.now });
  const grant = await admissions.read({ relayId: input.relayId, deviceId: device.deviceId });
  assert.equal(grant.result?.grantId, installation.grantId);
  assert.equal(grant.result?.generationId, input.generationId);
  const stored = JSON.parse(await credentials.load('pawtalk:friends:device:v1:' + root.profileId, { required: true }));
  const der = Buffer.from(stored.privateKey, 'base64url');
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  der.fill(0);
  const database = path.join(expected, 'native-e2ee-' + id() + '.db');
  const key = randomBytes(32);
  const local = { profileId: root.profileId, deviceId: device.deviceId };
  const open = mode => new DMTransactionalState(native.open(database, key, mode), root.profileId);
  const storage = open('initialize');
  const signal = await ensureFriendsSignalIdentity({ api, storage, ...local, requireCurrent: () => true, allowCreate: true });
  assert.equal(signal.status, 'ready');
  local.registrationId = signal.registrationId;
  return { name, local, root, devices, privateKey, protectorKey, key, storage, open, signal };
}

async function main() {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.match(input.bridgeNonce, /^[a-f0-9]{32,64}$/);
  assert.match(input.consentDigest, /^[a-f0-9]{64}$/);
  assert.ok(Date.now() < input.expiresAtMs, 'Bridge handoff expired');
  const fingerprint = new X509Certificate(input.certPem).fingerprint256.replaceAll(':', '').toLowerCase();
  assert.equal(fingerprint, input.fingerprint);
  const api = require(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(require(path.join(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE, 'package.json')).version, '0.108.7');
  const native = require(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE);
  const parties = [];
  const mailboxes = [];
  try {
    const sender = await party('sender', input.sender, native, api); parties.push(sender);
    const recipient = await party('recipient', input.recipient, native, api); parties.push(recipient);
    const signal = AbortSignal.timeout(90_000);
    const clock = () => Date.now();
    await exchangeFixturePreKeys({ api, sender, recipient,
      senderPin: sender.signal.signalPublicKey, recipientPin: recipient.signal.signalPublicKey, clock });
    const approvedOrigin = 'https://relay.pawtalk.net:' + new URL(input.origin).port;
    const openTLS = fixtureTLS(input, approvedOrigin, input.fingerprint, { pinOnly: true, allowNoALPN: true });
    const tlsProbe = await openTLS(approvedOrigin, input.fingerprint, { signal });
    console.error(JSON.stringify({ event: 'tls-ready', protocol: tlsProbe.socket.getProtocol(),
      alpn: tlsProbe.socket.alpnProtocol || 'none' }));
    tlsProbe.socket.destroy();
    for (const [partyName, participant] of [['sender', sender], ['recipient', recipient]]) {
      const source = input[partyName];
      const mailbox = await openRelayMailbox({ origin: approvedOrigin,
        expected: { profileId: participant.local.profileId, deviceId: participant.local.deviceId,
          rosterHead: source.rosterHead, relayId: input.relayId, generationId: input.generationId,
          fingerprint: input.fingerprint, scopes: 15 }, signal, openTLS,
        signChallenge: challenge => participant.devices.signRelayChallenge(challenge) });
      mailboxes.push(mailbox);
    }
    const [outgoing, incoming] = mailboxes;
    const guard = { signal, withSend: start => start() };
    const senderConsent = await outgoing.lookupDirectConsent({ digest: input.consentDigest }, guard);
    const recipientConsent = await incoming.lookupDirectConsent({ digest: input.consentDigest }, guard);
    assert.equal(senderConsent.active, true);
    assert.equal(recipientConsent.active, true);
    assert.equal(senderConsent.sendRevision, recipientConsent.receiveRevision);
    assert.equal(recipientConsent.sendRevision, senderConsent.receiveRevision);
    const expiresAtMs = Math.min(Date.now() + 60_000, input.expiresAtMs,
      senderConsent.expiresAtMs, recipientConsent.expiresAtMs);
    assert.ok(expiresAtMs > Date.now() + 10_000, 'Insufficient live route time');
    const address = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
      recipientProfileId: recipient.local.profileId, recipientDeviceId: recipient.local.deviceId, envelopeId: id() };
    const bind = (local, peer) => createDMSignalBinding({ api, local: local.local,
      peer: { ...peer.local, publicKey: api.PublicKey.deserialize(Buffer.from(peer.signal.signalPublicKey, 'base64url')) } });
    const senderDelivery = sender.storage.delivery(bind(sender, recipient));
    const recipientDelivery = recipient.storage.delivery(bind(recipient, sender));
    const messageId = id();
    const text = 'Installed post-reset Relay E2EE device delivery';
    const plaintext = encodeDMText(address, messageId, text);
    await senderDelivery.transaction(async tx => {
      const ciphertext = await tx.encryptMessage(address, plaintext, { requireWhisper: true });
      await tx.saveOutgoing(address, ciphertext);
    });
    plaintext.fill(0);
    const prepared = await sender.storage.transaction(tx => tx.getOutgoing(address));
    assert.ok(Buffer.isBuffer(prepared?.ciphertext));
    assert.equal(prepared.ciphertext[0], api.CiphertextMessageType.Whisper);
    const submission = { recipientId: recipient.local.profileId, recipientDeviceId: recipient.local.deviceId,
      envelopeId: address.envelopeId, expiresAtMs, ciphertext: prepared.ciphertext,
      routeRevision: senderConsent.sendRevision };
    const sequence = await outgoing.submit(submission);
    assert.ok(BigInt(sequence) > 0n);
    const reference = { senderId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
      envelopeId: address.envelopeId };
    const fetched = await incoming.fetch(reference);
    assert.deepEqual(fetched.ciphertext, prepared.ciphertext);
    const result = await receiveDMText({ address, ciphertext: fetched.ciphertext, storage: recipientDelivery,
      relay: { publishReceipt: (_address, ciphertext) => incoming.submit({
        recipientId: sender.local.profileId, recipientDeviceId: sender.local.deviceId,
        envelopeId: address.envelopeId, expiresAtMs, ciphertext, routeRevision: recipientConsent.sendRevision }),
      acknowledge: (_address, packetDigest) => incoming.acknowledge(reference, packetDigest) } });
    assert.deepEqual(result, { duplicate: false });
    const saved = await recipient.storage.transaction(tx => tx.getIncoming(address));
    assert.equal(saved.messageId, messageId);
    assert.equal(saved.digest, digest(prepared.ciphertext));
    const history = await recipient.storage.transaction(tx => tx.readIncomingHistory({
      profileId: recipient.local.profileId, peerId: sender.local.profileId }));
    assert.equal(history.items.find(item => item.messageId === messageId)?.text, text);
    const receiptReference = { senderId: recipient.local.profileId, senderDeviceId: recipient.local.deviceId,
      envelopeId: address.envelopeId };
    const receipt = await outgoing.fetch(receiptReference);
    assert.deepEqual(receipt.ciphertext, saved.receipt);
    assert.deepEqual(await acceptDMReceipt({ address, ciphertext: receipt.ciphertext, storage: senderDelivery }),
      { duplicate: false });
    await outgoing.acknowledge(receiptReference, digest(receipt.ciphertext));
    const delivered = await sender.storage.transaction(tx => tx.getOutgoing(address));
    assert.equal(delivered.receiptDigest, digest(receipt.ciphertext));
    for (const participant of parties) { await participant.storage.close(); participant.storage = participant.open('open'); }
    assert.equal((await recipient.storage.transaction(tx => tx.readIncomingHistory({
      profileId: recipient.local.profileId, peerId: sender.local.profileId }))).items.find(item => item.messageId === messageId)?.text, text);
    assert.equal((await sender.storage.transaction(tx => tx.getOutgoing(address))).receiptDigest, digest(receipt.ciphertext));
    process.stdout.write(JSON.stringify({ status: 'pass', bridgeNonce: input.bridgeNonce,
      relayId: input.relayId, generationId: input.generationId, messageId,
      ciphertextDigest: digest(prepared.ciphertext), receiptDigest: digest(receipt.ciphertext),
      sequence: String(sequence), libsignalVersion: '0.108.7' }) + '\n');
  } finally {
    for (const mailbox of mailboxes) mailbox.close();
    for (const participant of parties) {
      await participant.storage.close();
      participant.key.fill(0);
      participant.protectorKey.fill(0);
    }
  }
}

app.whenReady().then(main).then(() => app.exit(0), error => {
  const code = /^[A-Z][A-Z0-9_]{2,63}$/.test(error?.code) ? error.code : 'E2EE_BRIDGE_FAILED';
  const source = String(error?.stack || '').match(/dm-installed-relay-e2ee-bridge-native\.cjs:\d+:\d+/)?.[0] ?? 'unlocated';
  console.error(JSON.stringify({ event: 'error', code, source }));
  app.exit(1);
});
