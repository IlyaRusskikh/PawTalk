'use strict';

// Test-only independent-process direct-consent bootstrap. Each child owns
// exactly one SQLCipher database; the Go parent supplies one disposable HTTPS Relay.
const assert = require('node:assert/strict');
const { createPrivateKey, randomBytes } = require('node:crypto');
const { existsSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { setTimeout: delay } = require('node:timers/promises');
const path = require('node:path');
const { app } = require('electron');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { createFriendsNativeConsentProvider } = require('../electron/friends-native-consent-provider.cjs');
const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
const { createDMSignalBinding, provisionDMSignalPreKeys } = require('../electron/dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');
const { readPrivateContactCardRoutes } = require('../electron/friends-contact-card.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
const { firstContactParty } = require('./dm-first-contact-relay-native.cjs');
const { seedPair, seedConsent, fixturePin } = require('./dm-friends-fanout-relay-native.cjs');
const id = () => randomBytes(32).toString('hex');
const ownUserData = path.join(path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY),
  'electron-independent-' + process.env.PAWTALK_TEST_FANOUT_ROLE);
mkdirSync(ownUserData, { recursive: true });
app.setPath('userData', ownUserData);

async function exercise(fixture, api, native) {
  const name = process.env.PAWTALK_TEST_FANOUT_ROLE;
  assert.ok(['sender', 'recipient', 'sibling'].includes(name));
  const peerNames = name === 'sender' ? ['recipient', 'sibling'] : ['sender'];
  const directory = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY);
  const signal = AbortSignal.timeout(35_000);
  const clock = Date.now;
  const party = await firstContactParty(fixture, name, api, native);
  const [route] = readPrivateContactCardRoutes([{ origin: 'https://relay.pawtalk.net',
    relayId: party.expected.relayId, generationId: party.expected.generationId,
    tlsFingerprint: party.expected.fingerprint }]);
  const openTLS = fixtureTLS(fixture, route.origin, route.tlsFingerprint, { pinOnly: true });
  let mailbox;
  try {
    if (name !== 'sender') {
      const identity = await party.storage.transaction(tx => readFriendsSignalIdentity(api, tx, party.local));
      assert.ok(identity?.privateKey);
      const oneTime = api.PrivateKey.generate();
      const signed = api.PrivateKey.generate();
      const pq = api.KEMKeyPair.generate();
      const signedPublic = signed.getPublicKey();
      const pqPublic = pq.getPublicKey();
      const signedSignature = identity.privateKey.sign(signedPublic.serialize());
      const pqSignature = identity.privateKey.sign(pqPublic.serialize());
      await party.storage.transaction(tx => provisionDMSignalPreKeys(tx, party.local, {
        ec: api.PreKeyRecord.new(21, oneTime.getPublicKey(), oneTime),
        signed: api.SignedPreKeyRecord.new(22, clock(), signedPublic, signed, signedSignature),
        kyber: api.KyberPreKeyRecord.new(23, clock(), pq, pqSignature),
      }));
      writeFileSync(path.join(directory, `independent-prekeys-${name}.json`), JSON.stringify({
        registrationId: identity.registrationId,
        ec: Buffer.from(oneTime.getPublicKey().serialize()).toString('base64url'),
        signed: Buffer.from(signedPublic.serialize()).toString('base64url'),
        signedSignature: Buffer.from(signedSignature).toString('base64url'),
        pq: Buffer.from(pqPublic.serialize()).toString('base64url'),
        pqSignature: Buffer.from(pqSignature).toString('base64url'),
        identity: Buffer.from(identity.privateKey.getPublicKey().serialize()).toString('base64url'),
      }), { flag: 'wx' });
    }
    mailbox = await openRelayMailbox({ origin: route.origin, expected: party.expected, signal, openTLS,
      signChallenge: fields => party.devices.signRelayChallenge({ ...fields, clock }) });
    const raw = Buffer.from(fixture[name].deviceKey, 'base64');
    let proof;
    try {
      proof = signFriendsSignalIdentityProof({ ...party.local,
        rosterHead: party.expected.rosterHead, signalPublicKey: party.signal.signalPublicKey,
        devicePrivateKey: createPrivateKey({ key: raw, type: 'pkcs8', format: 'der' }) });
    } finally { raw.fill(0); }
    await mailbox.publishSignalIdentity(proof);
    const marker = path.join(directory, `independent-process-${name}.json`);
    writeFileSync(marker, JSON.stringify({ proof, profileId: party.local.profileId,
      deviceId: party.local.deviceId }), { flag: 'wx' });
    const friendSinceMs = clock() - 10;
    const peers = [];
    for (const peerName of peerNames) {
      const peerMarker = path.join(directory, `independent-process-${peerName}.json`);
      while (!existsSync(peerMarker)) {
        signal.throwIfAborted();
        await delay(25, undefined, { signal });
      }
      const remote = JSON.parse(readFileSync(peerMarker, 'utf8'));
      const source = fixture[peerName];
      assert.equal(remote.profileId, source.expected.profileId);
      assert.equal(remote.deviceId, source.expected.deviceId);
      const peer = { local: { profileId: remote.profileId, deviceId: remote.deviceId },
        root: { profileKey: fixture[`${peerName}Authority`].roster.root },
        expected: source.expected };
      if (name !== 'sender' || peerName === 'recipient') {
        const observed = await party.rosters.observe({ localProfileId: party.local.profileId,
          pinnedRoot: peer.root.profileKey, proof: fixture[`${peerName}Authority`].roster,
          nowMs: clock() });
        assert.equal(observed.decision, 'accepted');
      }
      const consent = fixture.fanoutConsents.find(row => row.deviceId ===
        (name === 'sender' ? peer.local.deviceId : party.local.deviceId));
      assert.ok(consent);
      if (!peers.length) await seedPair({ party, peer, requestId: consent.requestId,
        friendSinceMs, route, clock });
      const peerPin = await fixturePin(api, party, peer, remote.proof, clock);
      const snapshot = await seedConsent({ party, peer, peerPin, mailbox, consent,
        friendSinceMs, route, clock, signal });
      peers.push({ peer, peerPin, snapshot, name: peerName });
    }
    const provider = createFriendsNativeConsentProvider({ credentials: party.credentials,
      friendsIdentity: party.identity, now: clock, openTLS, trackRevocations: true });
    const direct = createNativeFriendsDirectMessaging({ api, devices: party.devices,
      consent: provider, textTTL: 45_000, requireCompleteTextRoster: true, clock });
    const lease = new AbortController();
    try {
      for (const { snapshot } of peers) {
        await direct.acceptedConsent.onActiveSnapshot({ snapshot, storage: party.storage,
          leaseSignal: lease.signal, requireCurrent: () => !lease.signal.aborted });
      }
      let current = false;
      const peer = peers[0].peer;
      const deadline = Date.now() + 5000;
      do {
        current = await direct.textRetryRoutesReady({ storage: party.storage,
          profileId: party.local.profileId, peerId: peer.local.profileId,
          expectedPairRevision: 1, friendSinceMs, signal, requireCurrent: () => !lease.signal.aborted,
          reconcileMissing: false, requireMessageTTL: false });
        if (current || Date.now() >= deadline) break;
        await delay(50, undefined, { signal });
      } while (true);
      assert.equal(current, true, 'all signed roster devices need active direct consent');
      if (name === 'sender') {
        for (const { peer: target, peerPin, name: targetName } of peers) {
          const preKeyMarker = path.join(directory, `independent-prekeys-${targetName}.json`);
          while (!existsSync(preKeyMarker)) {
            signal.throwIfAborted();
            await delay(25, undefined, { signal });
          }
          const keys = JSON.parse(readFileSync(preKeyMarker, 'utf8'));
          const pub = encoded => api.PublicKey.deserialize(Buffer.from(encoded, 'base64url'));
          assert.equal(keys.identity, peerPin);
          const bundle = api.PreKeyBundle.new(keys.registrationId, 1, 21, pub(keys.ec), 22,
            pub(keys.signed), Buffer.from(keys.signedSignature, 'base64url'), pub(keys.identity),
            23, api.KEMPublicKey.deserialize(Buffer.from(keys.pq, 'base64url')),
            Buffer.from(keys.pqSignature, 'base64url'));
          const bind = createDMSignalBinding({ api, local: party.local,
            peer: { ...target.local, publicKey: pub(peerPin) } });
          const address = { senderProfileId: party.local.profileId, senderDeviceId: party.local.deviceId,
            recipientProfileId: target.local.profileId, recipientDeviceId: target.local.deviceId,
            envelopeId: id() };
          const packet = await party.storage.transaction(async tx => {
            const crypto = bind(tx);
            await crypto.prepareSession(bundle);
            return crypto.encryptMessage(address, Buffer.from('Independent native direct consent'));
          });
          assert.equal(packet[0], api.CiphertextMessageType.PreKey);
          await mailbox.submit({ recipientId: target.local.profileId,
            recipientDeviceId: target.local.deviceId, envelopeId: address.envelopeId,
            expiresAtMs: clock() + 30_000, ciphertext: packet });
          writeFileSync(path.join(directory, `independent-sent-${targetName}.json`),
            JSON.stringify({ address }), { flag: 'wx' });
        }
      } else {
        const sentMarker = path.join(directory, `independent-sent-${name}.json`);
        while (!existsSync(sentMarker)) {
          signal.throwIfAborted();
          await delay(25, undefined, { signal });
        }
        const { address } = JSON.parse(readFileSync(sentMarker, 'utf8'));
        const pending = await mailbox.pending();
        const reference = pending.items.find(item => item.senderId === peer.local.profileId &&
          item.senderDeviceId === peer.local.deviceId && item.envelopeId === address.envelopeId);
        assert.ok(reference, 'the independent receiver must observe its exact JetStream packet');
        const { ciphertext } = await mailbox.fetch(reference);
        const bind = createDMSignalBinding({ api, local: party.local,
          peer: { ...peer.local, publicKey: api.PublicKey.deserialize(Buffer.from(peers[0].peerPin, 'base64url')) } });
        const plaintext = await party.storage.transaction(tx => bind(tx).decryptMessage(address, ciphertext));
        assert.equal(plaintext.toString(), 'Independent native direct consent');
      }
      return { status: 'independent-process-direct-consent', role: name, pid: process.pid,
        profileId: party.local.profileId };
    } finally { lease.abort(); }
  } finally {
    mailbox?.close();
    await party.storage.close();
    party.storageKey.fill(0);
  }
}

app.whenReady().then(async () => {
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const result = await exercise(JSON.parse(readFileSync(0, 'utf8')), api, native);
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}).catch(error => process.stderr.write(`${error.stack}\n`, () => app.exit(1)));
