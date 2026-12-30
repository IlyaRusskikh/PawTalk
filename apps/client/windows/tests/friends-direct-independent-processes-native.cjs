'use strict';

// Test-only independent-process direct-consent bootstrap. Each child owns
// exactly one SQLCipher database; the Go parent supplies one disposable HTTPS Relay.
const assert = require('node:assert/strict');
const { createPrivateKey } = require('node:crypto');
const { existsSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { setTimeout: delay } = require('node:timers/promises');
const path = require('node:path');
const { app } = require('electron');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { createFriendsNativeConsentProvider } = require('../electron/friends-native-consent-provider.cjs');
const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
const { readPrivateContactCardRoutes } = require('../electron/friends-contact-card.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
const { firstContactParty } = require('./dm-first-contact-relay-native.cjs');
const { seedPair, seedConsent, fixturePin } = require('./dm-friends-fanout-relay-native.cjs');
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
      peers.push({ peer, snapshot });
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
