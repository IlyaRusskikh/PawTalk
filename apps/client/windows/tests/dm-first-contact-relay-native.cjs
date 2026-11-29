'use strict';

// Opt-in native Windows Electron qualification driven by disposable Go TLS.
const assert = require('node:assert/strict');
const { createPrivateKey, randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { provisionDMSignalIdentity, provisionDMSignalPreKeys } = require('../electron/dm-signal-binding.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { contactCardLifetimeMs, serializeContactCard } = require('../electron/friends-contact-exchange.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { createFriendsFirstContactDispatch } = require('../electron/friends-first-contact-dispatch.cjs');
const { loadFirstContactReceipt } = require('../electron/friends-first-contact-inbox.cjs');
const { listFirstContactIntents } = require('../electron/friends-first-contact-intent.cjs');
const { loadFirstContactReturn } = require('../electron/friends-first-contact-return.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { createNativeFriendsFirstContactReceiver } = require('../electron/friends-native-first-contact-receiver.cjs');
const { createNativeFriendsFirstContactWorker } = require('../electron/friends-native-first-contact-worker.cjs');
const { createNativeFriendsTargetLookup } = require('../electron/friends-native-target-lookup.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

const temporary = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY);
app.setPath('userData', path.join(temporary, 'electron'));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
const clock = Date.now;
const requireCurrent = () => true;
const policy = 'community-members';
const maximumRequests = 8;
const publicOrigin = 'https://relay.pawtalk.net';

async function firstContactParty(fixture, name, registrationId, native) {
  const source = fixture[name];
  const authority = fixture[`${name}Authority`];
  const { profileId, deviceId, relayId, generationId, fingerprint, rosterHead } = source.expected;
  const credentials = new CredentialStore(path.join(temporary, `${name}-credentials`), safeStorage);
  const rootBytes = Buffer.from(authority.rootKey, 'base64');
  const deviceBytes = Buffer.from(source.deviceKey, 'base64');
  let devicePrivateKey;
  try {
    await credentials.save('pawtalk:friends:root:v1', rootBytes.toString('base64url'));
    await credentials.save(`pawtalk:friends:device:v1:${profileId}`, JSON.stringify({
      version: 1, profileId, privateKey: deviceBytes.toString('base64url'),
    }));
    devicePrivateKey = createPrivateKey({ key: deviceBytes, type: 'pkcs8', format: 'der' });
  } finally {
    rootBytes.fill(0);
    deviceBytes.fill(0);
  }
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const root = await identity.get();
  assert.equal(root.profileId, profileId);
  assert.equal(root.profileKey, authority.roster.root);
  assert.equal((await devices.get(profileId)).deviceId, deviceId);
  const observed = await rosters.observe({ localProfileId: profileId, pinnedRoot: root.profileKey,
    proof: authority.roster, nowMs: clock() });
  assert.equal(observed.decision, 'accepted');
  assert.equal(observed.head.digest, rosterHead);
  const database = path.join(temporary, `${name}.db`);
  const storageKey = Buffer.from(fixture[`${name}StorageKey`], 'base64url');
  const open = mode => new DMTransactionalState(native.open(database, storageKey, mode), profileId);
  const storage = open('initialize');
  try {
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const grant = { origin: publicOrigin, relayId, generationId, fingerprint, grantId: authority.grantId,
      profileId, deviceId, expiresAtMs: authority.grantExpiresAtMs };
    assert.equal((await admissions.save({ result: grant, expectedRevision: 0, requireCurrent })).status, 'saved');
    return { identity, devices, rosters, root, devicePrivateKey, storage, open, storageKey, local: { profileId, deviceId, registrationId } };
  } catch (error) {
    await storage.close();
    storageKey.fill(0);
    throw error;
  }
}

async function publishNativeOrdinaryPreKeys({ api, recipient, mailbox, route, rosterHead, expiresAtMs }) {
  const signalIdentity = api.PrivateKey.generate();
  const ecKey = api.PrivateKey.generate();
  const signedKey = api.PrivateKey.generate();
  const kyberKey = api.KEMKeyPair.generate();
  const signedPublic = signedKey.getPublicKey();
  const pqPublic = kyberKey.getPublicKey();
  const signedSignature = signalIdentity.sign(signedPublic.serialize());
  const pqSignature = signalIdentity.sign(pqPublic.serialize());
  const now = clock();
  const ec = api.PreKeyRecord.new(21, ecKey.getPublicKey(), ecKey);
  const signed = api.SignedPreKeyRecord.new(22, now, signedPublic, signedKey, signedSignature);
  const kyber = api.KyberPreKeyRecord.new(23, now, kyberKey, pqSignature);
  await recipient.storage.transaction(async tx => {
    await provisionDMSignalIdentity(tx, recipient.local, signalIdentity);
    await provisionDMSignalPreKeys(tx, recipient.local, { ec, signed, kyber });
  });
  const encoded = bytes => Buffer.from(bytes).toString('base64url');
  await mailbox.publishSignalPreKey(signFriendsSignalPreKeyProof({ relayId: route.relayId, generationId: route.generationId,
    ...recipient.local, rosterHead, expiresAtMs, signalPublicKey: encoded(signalIdentity.getPublicKey().serialize()),
    signedPreKeyId: signed.id(), signedPreKeyPublic: encoded(signedPublic.serialize()), signedPreKeySignature: encoded(signedSignature),
    ecPreKeyId: ec.id(), ecPreKeyPublic: encoded(ecKey.getPublicKey().serialize()),
    pqPreKeyId: kyber.id(), pqPreKeyPublic: encoded(pqPublic.serialize()), pqPreKeySignature: encoded(pqSignature),
    classification: 'ordinary', devicePrivateKey: recipient.devicePrivateKey }));
}

async function exercise(fixture, api, native) {
  const signal = AbortSignal.timeout(20_000);
  const parties = [];
  let mailbox;
  let receiver;
  try {
    const sender = await firstContactParty(fixture, 'sender', 42, native);
    parties.push(sender);
    const recipient = await firstContactParty(fixture, 'recipient', 43, native);
    parties.push(recipient);
    const { relayId, generationId, fingerprint, rosterHead } = fixture.recipient.expected;
    const route = { origin: publicOrigin, relayId, generationId, tlsFingerprint: fingerprint };
    const openTLS = fixtureTLS(fixture, publicOrigin, fingerprint, { pinOnly: true });
    await sender.storage.transaction(tx => provisionDMSignalIdentity(tx, sender.local, api.PrivateKey.generate()));
    mailbox = await openRelayMailbox({ origin: publicOrigin, expected: fixture.recipient.expected, signal, openTLS,
      signChallenge: challenge => recipient.devices.signRelayChallenge({ ...challenge, clock }) });
    await publishNativeOrdinaryPreKeys({ api, recipient, mailbox, route, rosterHead, expiresAtMs: fixture.expiresAtMs });
    const issued = await mailbox.issueFriendCode(randomBytes(32).toString('hex'));
    const expiresAtMs = Math.min(clock() + 5 * 60_000, issued.expiresAtMs);
    assert.ok(expiresAtMs > clock() + fixture.requestTTLMillis, 'the card must outlive the Relay request TTL');
    const card = await recipient.identity.issuePrivateContactCard({ expectedProfileId: recipient.local.profileId, selectedRoutes: [route],
      purpose: 'friend-request', expiresAtMs, maxLifetimeMs: contactCardLifetimeMs, clock,
      readRouteDisclosure: () => ({ profileId: recipient.local.profileId, observedAtMs: clock(),
        routes: [{ route, disclose: true, use: true, validUntilMs: expiresAtMs }] }) });
    assert.equal(card.status, 'issued-card');
    const scope = () => ({ profileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
      storage: sender.storage, signal, requireCurrent });
    const select = new FriendsRelaySelections({ storage: sender.storage, localProfileId: sender.local.profileId });
    const selected = await select.select({ localDeviceId: sender.local.deviceId, peerProfileId: recipient.local.profileId,
      route, expectedRevision: 0, requireCurrent });
    assert.equal(selected.status, 'selected');
    const dependencies = { identity: sender.identity, devices: sender.devices, rosters: sender.rosters, clock, openTLS };
    const dispatch = createFriendsFirstContactDispatch({ identity: sender.identity,
      resolveAdmission: createNativeFriendsTargetLookup(dependencies), readOwnDevice: profileId => sender.devices.get(profileId), now: clock });
    const preview = await dispatch.preview({ scope: scope(), text: serializeContactCard(card.card), friendCode: issued.friendCode, requireCurrent });
    assert.equal(preview.status, 'ready');
    const queued = await dispatch.queue({ scope: scope(), draft: preview.draft, requireCurrent, signal });
    assert.equal(queued.status, 'queued');
    const { requestId } = queued;
    const [intent] = await listFirstContactIntents({ storage: sender.storage, localProfileId: sender.local.profileId });
    assert.equal(intent.requestId, requestId);
    assert.ok(intent.expiresAtMs <= clock() + fixture.requestTTLMillis);
    assert.ok(intent.expiresAtMs < expiresAtMs, 'the durable request expires before its card');
    const worker = async () => {
      const current = await createNativeFriendsFirstContactWorker({ ...dependencies, api, storage: sender.storage,
        profileId: sender.local.profileId, signal, requireCurrent, policy, maximumRequests });
      assert.ok(current, 'native sender needs its original protected Signal registration');
      return current;
    };
    await assert.rejects((await worker()).resume({ requestId, signal }), error => typeof error?.code === 'string');
    assert.equal((await listFirstContactIntents({ storage: sender.storage, localProfileId: sender.local.profileId })).length, 1);
    const locator = { direction: 'outgoing', localProfileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
      peerProfileId: recipient.local.profileId, requestId };
    const prepared = await loadFirstContactReturn({ storage: sender.storage, nowMs: clock(), ...locator });
    assert.ok(prepared, 'sender needs the protected return context committed before the lost response');
    await sender.storage.close();
    sender.storage = sender.open('open');
    assert.deepEqual(await loadFirstContactReturn({ storage: sender.storage, nowMs: clock(), ...locator }), prepared);
    const resend = await (await worker()).resume({ requestId, signal });
    assert.equal(resend.status, 'relay-accepted');
    assert.deepEqual(await listFirstContactIntents({ storage: sender.storage, localProfileId: sender.local.profileId }), []);
    const address = { senderId: sender.local.profileId, requestId };
    const pending = { items: [{ ...address, expiresAtMs: resend.expiresAtMs }], nextCursor: null };
    assert.deepEqual(await mailbox.pendingFriendRequests(), pending);
    const createReceiver = () => createNativeFriendsFirstContactReceiver({
      identity: recipient.identity, devices: recipient.devices, rosters: recipient.rosters,
      storage: recipient.storage, profileId: recipient.local.profileId, api, signal, requireCurrent, policy, maximumRequests,
      authorizePending: () => true, clock, openTLS,
    });
    receiver = await createReceiver();
    assert.ok(receiver);
    assert.equal((await receiver.poll()).committed, 1);
    // The fixture dropped the first acknowledgement before the server saw it.
    assert.deepEqual(await mailbox.pendingFriendRequests(), pending);
    const readReceipt = () => loadFirstContactReceipt({ storage: recipient.storage, localProfileId: recipient.local.profileId,
      localDeviceId: recipient.local.deviceId, senderProfileId: sender.local.profileId, requestId });
    const receipt = await readReceipt();
    assert.match(receipt?.digest ?? '', /^[a-f0-9]{64}$/);
    await receiver.close();
    receiver = undefined;
    await recipient.storage.close();
    recipient.storage = recipient.open('open');
    assert.deepEqual(await readReceipt(), receipt);
    receiver = await createReceiver();
    assert.ok(receiver);
    assert.equal((await receiver.poll()).committed, 0);
    assert.deepEqual(await readReceipt(), receipt);
    const pairs = new FriendsPairStore({ storage: recipient.storage, localProfileId: recipient.local.profileId });
    const accepted = await pairs.readPair(recipient.local.profileId, sender.local.profileId);
    assert.equal(accepted.peerRoot, sender.root.profileKey);
    assert.equal(accepted.pair.requests.length, 1);
    assert.equal(accepted.pair.requests[0].requestId, requestId);
    assert.equal(accepted.pair.requests[0].status, 'pending');
    assert.deepEqual(await mailbox.pendingFriendRequests(), { items: [], nextCursor: null });
    return { requestId, receiptDigest: receipt.digest };
  } finally {
    mailbox?.close();
    try { await receiver?.close(); } finally {
      await Promise.allSettled(parties.map(async party => {
        try { await party.storage.close(); } finally { party.storageKey.fill(0); }
      }));
    }
  }
}

app.whenReady().then(async () => {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  assert.equal(safeStorage.isEncryptionAvailable(), true);
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const result = await exercise(JSON.parse(readFileSync(0, 'utf8')), api, native);
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}).catch(error => {
  process.stderr.write(`${error.stack}\n`, () => app.exit(1));
});
