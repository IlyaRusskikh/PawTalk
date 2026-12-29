import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import messaging from '../electron/friends-native-direct-messaging.cjs';
import revocations from '../electron/friends-consent-revocations.cjs';
import refreshWorker from '../electron/friends-consent-refresh-worker.cjs';
import capabilities from '../electron/friends-read-receipt-capability.cjs';
import signalIdentity from '../electron/friends-signal-identity.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import rootPublic from '../electron/friends-root-public.cjs';

const { createNativeFriendsDirectMessaging } = messaging;
const { acceptedConsentBinding, listFriendsConsentRevocations, maxFriendsDirectRoutes, noteFriendsDirectRouteFromTransaction,
  queueFriendsConsentRevocationsFromTransaction, retireFriendsDirectRouteFromTransaction,
  settleFriendsConsentRevocationFromTransaction, trackFriendsConsentFromTransaction } = revocations;
const id = digit => digit.repeat(64);

test('fresh protected activity wakes a short contact pulse after an empty sweep and preserves peer fairness', async () => {
  const profileId = id('a'), deviceId = id('b');
  const records = new Map();
  let scannedPublicOutbox = 0;
  const tx = {
    readInboxActivityHead() {},
    getState(namespace, key) {
      if (namespace === 'dm-contact-presence-pending') scannedPublicOutbox++;
      const value = records.get(namespace + key);
      return value ? Buffer.from(value) : null;
    },
    putState(namespace, key, value) { records.set(namespace + key, Buffer.from(value)); },
    insertState(namespace, key, value) { assert.ok(!records.has(namespace + key)); this.putState(namespace, key, value); },
  };
  const storage = { transaction: work => work(tx), delivery() {} };
  const pairs = new pairStore.FriendsPairStore({ storage, localProfileId: profileId });
  let now = 100_000;
  const lease = new AbortController();
  const requireCurrent = () => !lease.signal.aborted;
  const expiresAtMs = now + 120_000;
  const friendSinceMs = now - 100;
  const peers = [];
  for (let index = 1; index <= 6; index++) {
    const root = Buffer.alloc(32, index), peerRoot = root.toString('base64url');
    const peerId = rootPublic.friendsProfileIdForRoot(peerRoot);
    peers.push(peerId);
    const requestId = id(String(index));
    assert.ok(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: {
      localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
      revision: 1, changedAtMs: friendSinceMs, friendSinceMs,
      requests: [{ requestId, requestDigest: id('d'), senderProfileId: profileId, recipientProfileId: peerId,
        issuedAtMs: friendSinceMs - 1, expiresAtMs, status: 'accepted' }],
    } }));
    const route = { relayId: id('c'), generationId: id('d'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('e') };
    const job = { peerProfileId: peerId, localDeviceId: deviceId, peerDeviceId: requestId, requestId,
      requestDigest: id('d'), acceptanceDigest: id('e'), returnBinding: id('f'),
      pairRevision: 1, friendSinceMs, expiresAtMs, direction: 'outgoing', route, selectionRevision: 1 };
    const binding = acceptedConsentBinding(profileId, job);
    assert.ok(await trackFriendsConsentFromTransaction(tx, { localProfileId: profileId, job, digest: requestId,
      routeExpiresAtMs: expiresAtMs, nowMs: now, direct: { context: { localProfileId: profileId, ...job }, binding,
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]).toString('base64url'),
        authority: { grantId: 'test-grant', grantRevision: 1, localRosterHead: id('1'), peerRosterHead: id('2') } } }));
    assert.ok(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: requestId, binding,
      sendRevision: 1, receiveRevision: 1, observedAtMs: now, expiresAtMs }));
  }
  const checked = [];
  let pulseUntil = 0;
  const client = createNativeFriendsDirectMessaging({
    api: { PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 } },
    devices: { get: () => ({ profileId, deviceId }) }, consent: { authorize: () => null }, textTTL: 10_000, clock: () => now,
    profileExchange: { supportsPeer: () => true, ttlMs: 60_000, pageLimit: 4, maxPendingEnvelopes: 8, maxPayloadBytes: 4096,
      contactPresence: { supportsPeer: () => true, ttlMs: 60_000, pageLimit: 4, maxPendingEnvelopes: 8,
        open({ peerId }) {
          checked.push({ peerId, fresh: now < pulseUntil });
          return null;
        } },
    },
  });
  const run = () => client.acceptedConsent.refreshActiveRoutes({ storage, profileId, leaseSignal: lease.signal,
    signal: lease.signal, requireCurrent });
  let wakes = 0;
  const unsubscribe = await client.acceptedConsent.subscribeChanges({ profileId, signal: lease.signal,
    requireCurrent, wake() { wakes++; } });
  await run();
  now += 1_000;
  await run();
  assert.equal(checked.length, 6);
  assert.ok(checked.every(item => !item.fresh));
  assert.equal(scannedPublicOutbox, 2, 'ordinary passes still process the protected outbox');
  checked.length = 0;
  pulseUntil = now + 5_000;
  client.profileExchange.noteContactActivity(profileId);
  assert.equal(wakes, 1);
  const first = await run();
  assert.equal(first.nextRosterCheckAtMs, now + 1_000);
  assert.equal(checked.length, 4);
  // An additional action in the same clock tick must not skip the least
  // recently checked peers, even if its wake starts another immediate pass.
  client.profileExchange.noteContactActivity(profileId);
  await run();
  assert.equal(wakes, 2);
  assert.ok(checked.every(item => item.fresh));
  assert.deepEqual([...new Set(checked.map(item => item.peerId))].sort(), peers.sort());
  assert.equal(scannedPublicOutbox, 2, 'activity-only passes without a new packet do not resubmit pending packets');
  unsubscribe();
  client.profileExchange.noteContactActivity(profileId);
  assert.equal(wakes, 2);
});

test('gallery proofs renew per Relay generation independently of read receipts and respect protected handoff', async t => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const localProfileId = id('a');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const localDeviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const localRosterHead = id('1'), peerRosterHead = id('9');
  const publicPin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]);
  const signalPublicKey = publicPin.toString('base64url');
  const alternatePin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 8)]);
  const state = new Map();
  let protectedPin = publicPin;
  const storage = { transaction: work => work({
    readInboxActivityHead() {},
    getState(namespace, key) {
      if (namespace === 'identity-local') return Buffer.from(protectedPin);
      const saved = state.get(namespace + key);
      return saved ? Buffer.from(saved) : null;
    },
    putState(namespace, key, value) { state.set(namespace + key, Buffer.from(value)); },
  }) };
  let now = 100_000;
  const activeUntil = 250_000;
  const lease = new AbortController();
  const operation = new AbortController();
  t.after(() => { lease.abort(); operation.abort(); });
  const routeA = generationId => ({ relayId: id('a'), generationId, origin: 'https://a.pawtalk.net', tlsFingerprint: id('7') });
  const routeB = { relayId: id('b'), generationId: id('a'), origin: 'https://b.pawtalk.net', tlsFingerprint: id('8') };
  const routeC = { relayId: id('c'), generationId: id('a'), origin: 'https://legacy.pawtalk.net', tlsFingerprint: id('9') };
  const routeD = { relayId: id('d'), generationId: id('a'), origin: 'https://d.pawtalk.net', tlsFingerprint: id('a') };
  const routes = [routeA(id('a')), routeA(id('a')), routeA(id('b')), routeB, routeC, routeD];
  const sent = [], issued = [];
  const registrations = new Map();
  const routeScope = ({ route }) => [route.relayId, route.generationId].join('.');
  let failB = true;
  let interrupt;
  const publish = t.mock.fn(async (context, proof, withSend) => {
    const relay = context.route.relayId;
    if (relay === id('b') && failB) throw Error('unresponsive Relay');
    const registration = registrations.get(routeScope(context));
    assert.equal(registration?.proof.signalPublicKey, proof.signalPublicKey, 'Relay requires the registered local Signal identity');
    assert.equal(registration.at, now, 'renewal registers the scoped identity before its gallery proof');
    if (interrupt === 'signal-key-after-identity' && relay === routeD.relayId) protectedPin = alternatePin;
    try { await withSend(() => { sent.push(proof); }); }
    finally { protectedPin = publicPin; }
    if (interrupt === 'return') operation.abort();
  });
  const consent = { async authorize({ context, binding, requireCurrent, expectedAuthority, fileGalleryCapability }) {
    return { binding, authority: expectedAuthority, expiresAtMs: activeUntil, requireCurrent, withCurrent: work => work(),
      peerDevice: { peerProfileId: context.peerProfileId, deviceId: context.peerDeviceId, rosterHead: peerRosterHead },
      verifyPair: () => true,
      issueReadReceiptCapability: () => assert.fail('gallery publication must not require read receipts'),
      async issueFileGalleryCapability({ requireRoute, routeExpiresAtMs }) {
        assert.equal(fileGalleryCapability, true);
        assert.ok(requireRoute());
        issued.push(context.route);
        return capabilities.signFriendsFileGalleryCapability({ devicePrivateKey: privateKey, profileId: localProfileId,
          deviceId: localDeviceId, rosterHead: localRosterHead, signalPublicKey, relayId: context.route.relayId,
          generationId: context.route.generationId, issuedAtMs: now, expiresAtMs: Math.min(routeExpiresAtMs, now + 20_000) });
      },
      async issueSignalIdentityProof({ requireRoute }) {
        assert.equal(fileGalleryCapability, true);
        assert.ok(requireRoute());
        return signalIdentity.signFriendsSignalIdentityProof({ devicePrivateKey: privateKey, profileId: localProfileId,
          deviceId: localDeviceId, rosterHead: localRosterHead, signalPublicKey });
      },
      mailbox: { supportsFileGalleryCapability: context.route.relayId !== routeC.relayId,
        async lookupDirectConsent(_input, { withSend }) {
          await withSend(() => {});
          return { active: true, sendRevision: 7, receiveRevision: 8, expiresAtMs: activeUntil };
        },
        async publishSignalIdentity(proof, { withSend }) {
          assert.ok(signalIdentity.verifyFriendsSignalIdentityProof({ proof, peerProfileId: localProfileId, nowMs: now,
            device: { peerProfileId: localProfileId, deviceId: localDeviceId, rosterHead: localRosterHead, deviceKey, expiresAtMs: activeUntil },
            api: { PublicKey: { deserialize: bytes => ({ serialize: () => bytes }) } } }));
          if (interrupt === 'signal-key-before-identity') protectedPin = alternatePin;
          try { await withSend(() => { registrations.set(routeScope(context), { proof, at: now }); }); }
          finally { protectedPin = publicPin; }
        },
        publishFileGalleryCapability({ proof }, { withSend }) { return publish(context, proof, withSend); },
      } };
  } };
  for (const [index, route] of routes.entries()) {
    const letter = String(index + 1);
    const job = { peerProfileId: id(letter), localDeviceId, peerDeviceId: id(letter), requestId: id(letter),
      requestDigest: id('5'), acceptanceDigest: id('6'), returnBinding: id('7'), pairRevision: 1, friendSinceMs: 8_000,
      expiresAtMs: activeUntil, direction: 'outgoing', route, selectionRevision: 1 };
    const binding = acceptedConsentBinding(localProfileId, job);
    const digest = id(letter);
    await storage.transaction(async tx => {
      assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest, routeExpiresAtMs: activeUntil,
        nowMs: now, direct: { context: { localProfileId, ...job }, binding, pin: signalPublicKey,
          authority: { grantId: 'test-grant', grantRevision: 1, localRosterHead, peerRosterHead } } }), true);
      if (index !== 2) assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding,
        sendRevision: 7, receiveRevision: 8, observedAtMs: now, expiresAtMs: activeUntil }), true);
    });
  }
  const open = relayGalleryCapability => createNativeFriendsDirectMessaging({ api: {
    PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 },
    PrivateKey: { deserialize(bytes) {
      const saved = Buffer.from(bytes);
      return { getPublicKey: () => ({ serialize: () => saved }) };
    } },
  }, devices: { get() {} }, consent, textTTL: 10_000, clock: () => now, monotonicClock: () => 0,
  attachments: { relayGalleryCapability, fileTTL: 1_000, directory() {}, supportsPeer: () => true } });
  const run = (client, signal = lease.signal) => client.acceptedConsent.refreshActiveRoutes({
    storage, profileId: localProfileId, leaseSignal: lease.signal, signal, requireCurrent: () => !signal.aborted,
  });

  const client = open(true);
  assert.equal(client.acceptedConsent.publishGalleryCapability, true);
  assert.equal((await run(client)).nextRosterCheckAtMs, now + 1_000, 'bounded first batch has a pending Relay');
  assert.ok(issued.length <= 4);
  const first = sent.find(proof => proof.relayId === id('a') && proof.generationId === id('a'));
  assert.ok(first);
  assert.ok(capabilities.verifyFriendsFileGalleryCapability({ proof: first, peerProfileId: localProfileId,
    device: { peerProfileId: localProfileId, deviceId: localDeviceId, deviceKey, rosterHead: localRosterHead, expiresAtMs: activeUntil },
    signalPublicKey, relayId: id('a'), generationId: id('a'), nowMs: now }));
  assert.equal(sent.filter(proof => proof.relayId === id('a') && proof.generationId === id('a')).length, 1);
  assert.ok(sent.some(proof => proof.relayId === id('a') && proof.generationId === id('b')),
    'a just-confirmed route publishes in its first authenticated pass');
  assert.ok(!issued.some(route => route.relayId === routeC.relayId));

  now += 1_000;
  interrupt = 'signal-key-before-identity';
  await run(client);
  assert.ok(!registrations.has(routeScope({ route: routeD })), 'a changed Signal pin fences the identity send');
  interrupt = 'signal-key-after-identity';
  failB = false;
  now += 5_000;
  assert.equal((await run(client)).nextRosterCheckAtMs, first.issuedAtMs + 10_000, 'successful proof schedules the earlier actual renewal');
  assert.ok(sent.some(proof => proof.relayId === routeB.relayId), 'failed Relay retries');
  assert.ok(registrations.has(routeScope({ route: routeD })), 'another Relay registers independently of the failure');
  assert.ok(!sent.some(proof => proof.relayId === routeD.relayId), 'rotation after registration also fences the gallery send');

  now = first.issuedAtMs + 10_000;
  interrupt = 'return';
  const aborted = await run(client, operation.signal);
  assert.equal(aborted.nextRosterCheckAtMs, undefined, 'late completion cannot schedule a renewed publication');
  interrupt = undefined;
  now += 5_000;
  await run(client);
  assert.ok(sent.some(proof => proof.relayId === id('a') && proof.generationId === id('a') && proof.issuedAtMs === now),
    'the next live operation retries after an aborted response instead of claiming publication');
  assert.ok(sent.some(proof => proof.relayId === routeD.relayId), 'the next current operation can publish to the other Relay');
  const before = issued.length;
  const disabled = open(false);
  assert.equal(disabled.acceptedConsent.publishGalleryCapability, undefined);
  await run(disabled);
  assert.equal(issued.length, before);
});

test('a dedicated inbox mailbox closes without lookup handoff if the saved offer was retired', async t => {
  const localProfileId = id('a');
  const localDeviceId = id('b');
  const peerProfileId = id('c');
  const digest = id('f');
  const job = { peerProfileId, localDeviceId, peerDeviceId: id('e'), requestId: id('2'), requestDigest: id('3'),
    acceptanceDigest: id('4'), returnBinding: id('5'), pairRevision: 1, friendSinceMs: 8_000, expiresAtMs: 12_000,
    direction: 'outgoing', route: { relayId: id('6'), generationId: id('7'), origin: 'https://relay.pawtalk.net',
      tlsFingerprint: id('8') }, selectionRevision: 1 };
  const context = { localProfileId, ...job };
  const binding = acceptedConsentBinding(localProfileId, job);
  const active = { sendRevision: 1, receiveRevision: 2, observedAtMs: 9_999, expiresAtMs: 20_000 };
  let raw = null;
  const storage = { transaction: work => work({
    readInboxActivityHead() {},
    getState(namespace) { return namespace === 'friends-consent-revocations' && raw ? Buffer.from(raw) : null; },
    putState(_namespace, _key, data) { raw = Buffer.from(data); },
  }) };
  assert.equal(await storage.transaction(tx => trackFriendsConsentFromTransaction(tx, { localProfileId, job,
    digest, routeExpiresAtMs: 20_000, nowMs: 9_999, direct: { context, binding,
      pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url'),
      authority: { grantId: 'test-grant', grantRevision: 1, localRosterHead: id('1'), peerRosterHead: id('9') } } })), true);
  assert.equal(await storage.transaction(tx => noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding, ...active })), true);
  const close = t.mock.fn();
  const sent = t.mock.fn();
  const authorize = t.mock.fn(async ({ binding: expectedBinding }) => ({
    binding: expectedBinding, mailbox: { close, async lookupDirectConsent(_query, { withSend }) {
      await withSend(sent);
      return { active: true, ...active };
    } }, expiresAtMs: 20_000, requireCurrent: () => true,
    verifyPair: async () => true,
    withCurrent: work => work(),
  }));
  const direct = createNativeFriendsDirectMessaging({
    api: { PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 } },
    devices: { get() {} }, consent: { authorize }, textTTL: 10_000, clock: () => 10_000,
  });
  const lease = new AbortController();
  const subscriber = new AbortController();
  t.after(() => { subscriber.abort(); lease.abort(); });
  const routes = t.mock.fn();
  direct.inbox.subscribeRoutes({ profileId: localProfileId, deviceId: localDeviceId,
    signal: subscriber.signal, replaceRoutes: routes });
  const unrelated = t.mock.fn();
  direct.inbox.subscribeRoutes({ profileId: id('d'), deviceId: localDeviceId,
    signal: subscriber.signal, replaceRoutes: unrelated });
  const observation = {
    snapshot: { status: 'active-snapshot', digest, binding, context, ...active },
    storage, leaseSignal: lease.signal, requireCurrent: () => true,
  };
  assert.equal(await direct.acceptedConsent.onActiveSnapshot(observation), true);
  const typingAudience = { storage, profileId: localProfileId, peerId: peerProfileId,
    friendSinceMs: 8_000, pairRevision: 1, episodeId: id('d'),
    requireCurrent: () => !lease.signal.aborted, verifyPair: async () => true };
  const [typingRoute] = direct.typingRoutes.list(typingAudience);
  assert.equal(typingRoute.episodeId, typingAudience.episodeId,
    'ordinary accepted offers derive the conversation episode from the protected pair');
  assert.deepEqual(direct.typingRoutes.list({ ...typingAudience, episodeId: id('0'),
    friendSinceMs: 8_001 }), []);
  assert.ok(await direct.typingRoutes.acquire(typingAudience, typingRoute, subscriber.signal));
  assert.equal(await direct.acceptedConsent.onActiveSnapshot(observation), false, 'the same route must not trigger another immediate worker pass');
  assert.deepEqual(unrelated.mock.calls.at(-1).arguments, [[]]);
  const [candidate] = routes.mock.calls.at(-1).arguments[0];
  assert.equal(await storage.transaction(tx => retireFriendsDirectRouteFromTransaction(tx, {
    localProfileId, digest, binding, nowMs: 10_000,
  })), true);
  assert.equal(await direct.typingRoutes.acquire(typingAudience, typingRoute, subscriber.signal), null);
  await assert.rejects(candidate.open(subscriber.signal), /route unavailable/);
  assert.equal(authorize.mock.callCount(), 3);
  assert.equal(sent.mock.callCount(), 1);
  assert.equal(close.mock.callCount(), 1);
  lease.abort();
  assert.deepEqual(routes.mock.calls.at(-1).arguments, [[]]);
});

test('all admitted inbox Relays enter the same worker queue and retired routes are removed', async t => {
  const localProfileId = id('a');
  const localDeviceId = id('b');
  const routeId = number => number.toString(16).padStart(64, '0');
  const received = [];
  const subscriber = new AbortController();
  const lease = new AbortController();
  let monotonicNow = 100;
  t.after(() => { subscriber.abort(); lease.abort(); });
  const direct = createNativeFriendsDirectMessaging({
    api: { PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 } }, devices: { get() {} },
    consent: { authorize() { assert.fail('Scheduling a route must not open it'); } }, textTTL: 1000,
    clock: () => 10_000, monotonicClock: () => monotonicNow,
  });
  direct.inbox.subscribeRoutes({ profileId: localProfileId, deviceId: localDeviceId,
    signal: subscriber.signal, replaceRoutes(routes) { received.push(routes); } });
  const active = { observedAtMs: 10_000, expiresAtMs: 22_000, sendRevision: 1, receiveRevision: 2 };
  const records = new Map();
  const storage = { transaction: work => work({ readInboxActivityHead() {},
    getState(namespace, key) {
      const data = records.get(namespace + '.' + key);
      return data ? Buffer.from(data) : null;
    },
    putState(namespace, key, data) { records.set(namespace + '.' + key, Buffer.from(data)); },
  }) };
  async function addRoute(index) {
    const digest = routeId(index + 300);
    const route = { relayId: routeId(index), generationId: id('7'), origin: `https://relay-${index}.pawtalk.net`, tlsFingerprint: id('8') };
    const job = { peerProfileId: routeId(index + 100), localDeviceId, peerDeviceId: routeId(index + 200),
      requestId: routeId(index + 400), requestDigest: id('2'), acceptanceDigest: id('3'), returnBinding: id('4'),
      pairRevision: 1, friendSinceMs: 8000, expiresAtMs: 20_000, direction: 'outgoing', route, selectionRevision: 1 };
    const context = { localProfileId, ...job };
    const binding = acceptedConsentBinding(localProfileId, job);
    assert.equal(await storage.transaction(tx => trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest, routeExpiresAtMs: 22_000,
      nowMs: 10_000, direct: { context, binding, pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url'),
        authority: { grantId: 'test-grant', grantRevision: 1, localRosterHead: id('1'), peerRosterHead: id('9') } } })), true);
    assert.equal(await storage.transaction(tx => noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding, ...active })), true);
    assert.equal(await direct.acceptedConsent.onActiveSnapshot({ snapshot: { status: 'active-snapshot', digest, binding, context, ...active },
      storage, leaseSignal: lease.signal, requireCurrent: () => !lease.signal.aborted }), true);
  }
  for (let index = 1; index <= maxFriendsDirectRoutes; index++) await addRoute(index);
  const first = received.at(-1);
  assert.equal(new Set(first.map(route => route.relayId)).size, maxFriendsDirectRoutes);
  await storage.transaction(tx => queueFriendsConsentRevocationsFromTransaction(tx, {
    localProfileId, peerProfileId: routeId(101), nowMs: 10_000,
  }));
  const [revoked] = await listFriendsConsentRevocations({ storage, localProfileId, nowMs: 10_000 });
  assert.equal(await storage.transaction(tx => settleFriendsConsentRevocationFromTransaction(tx, {
    localProfileId, digest: revoked.digest, requestId: revoked.requestId, nowMs: 10_000,
  })), true);
  await addRoute(maxFriendsDirectRoutes + 1);
  const next = received.at(-1);
  assert.equal(next.length, maxFriendsDirectRoutes);
  assert.ok(next.every(route => route.relayId !== routeId(1)));
  assert.ok(next.some(route => route.relayId === routeId(maxFriendsDirectRoutes + 1)));
  assert.ok(next.every(route => route.relayId === routeId(maxFriendsDirectRoutes + 1) ||
    route.open === first.find(candidate => candidate.id === route.id)?.open));
  assert.ok(received.slice(1).every(routes => routes.length > 0));
  monotonicNow += active.expiresAtMs - active.observedAtMs;
  const afterExpiry = [];
  const unsubscribe = direct.inbox.subscribeRoutes({ profileId: localProfileId, deviceId: localDeviceId,
    signal: subscriber.signal, replaceRoutes(routes) { afterExpiry.push(routes); } });
  assert.deepEqual(afterExpiry, [[]], 'elapsed monotonic time expires the routes even before wall time advances');
  unsubscribe();
  subscriber.abort();
  const total = received.length;
  lease.abort();
  assert.equal(received.length, total);
});

test('native target resolution retains exact sibling consent and rejects stale roster or missing devices', async t => {
  const localProfileId = id('a');
  const peerProfileId = id('b');
  const localDeviceId = id('c');
  const first = id('d');
  const second = id('e');
  const absent = id('f');
  const route = { relayId: id('1'), generationId: id('2'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('3') };
  const now = 10_000;
  const live = () => true;
  const state = new Map();
  const storage = { transaction: work => work({
    readInboxActivityHead() {},
    getState(namespace, key) {
      const bytes = state.get(namespace + key);
      return bytes ? Buffer.from(bytes) : null;
    },
    putState(namespace, key, data) { state.set(namespace + key, Buffer.from(data)); },
  }) };
  const lease = new AbortController();
  t.after(() => lease.abort());
  const compatibilityTargets = [];
  let retiredDevice;
  let roster = { localDeviceId, route, selectionRevision: 1, pairRevision: 1, friendSinceMs: 8_000,
    rosterHead: id('4'), expiresAtMs: 20_000, deviceIds: [first, second, absent],
    authority: { grantId: 'test-grant', grantRevision: 1, localRosterHead: id('8') } };
  const direct = createNativeFriendsDirectMessaging({
    api: { PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 } },
    devices: { get() {} }, textTTL: 10_000, clock: () => now,
    consent: {
      resolveTextRoster: async ({ storage: currentStore, profileId, peerId }) => {
        assert.equal(currentStore, storage);
        return profileId === localProfileId && peerId === peerProfileId ? roster : null;
      },
      authorize: async ({ context, binding, localOnly }) => {
        if (localOnly) compatibilityTargets.push(context.peerDeviceId);
        return {
          binding, mailbox: { async lookupDirectConsent(_query, { withSend }) {
            await withSend(() => {});
            if (context.peerDeviceId === retiredDevice) return { active: false };
            return { active: true, sendRevision: context.peerDeviceId === first ? 7 : 12,
              receiveRevision: 9, expiresAtMs: 19_000 };
          } }, expiresAtMs: 19_000, requireCurrent: live, withCurrent: work => work(),
        };
      },
    },
  });
  async function add(peerDeviceId, digest, requestId, sendRevision) {
    const job = { peerProfileId, localDeviceId, peerDeviceId, requestId,
      requestDigest: id('5'), acceptanceDigest: id('6'), returnBinding: id('7'), pairRevision: 1, friendSinceMs: 8_000,
      expiresAtMs: 20_000, direction: 'outgoing', route, selectionRevision: 1 };
    const context = { localProfileId, ...job };
    const binding = acceptedConsentBinding(localProfileId, job);
    assert.equal(await storage.transaction(tx => trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest,
      routeExpiresAtMs: 19_000, nowMs: now, direct: { context, binding,
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url'),
        authority: { grantId: 'test-grant', grantRevision: 1, localRosterHead: id('8'), peerRosterHead: roster.rosterHead } } })), true);
    const active = { sendRevision, receiveRevision: 9, observedAtMs: now, expiresAtMs: 19_000 };
    assert.equal(await storage.transaction(tx => noteFriendsDirectRouteFromTransaction(tx, {
      localProfileId, digest, binding, ...active,
    })), true);
    await direct.acceptedConsent.onActiveSnapshot({ snapshot: { digest, binding, context, ...active },
      storage, leaseSignal: lease.signal, requireCurrent: live });
    return { peerDeviceId, digest, binding };
  }
  const left = await add(first, id('9'), id('0'), 7);
  const right = await add(second, id('a'), id('b'), 12);
  const inspect = () => direct.outbox.resolveRecipients({ storage, profileId: localProfileId, peerId: peerProfileId,
    signal: lease.signal, requireCurrent: live });
  const targets = [left, right].map(({ peerDeviceId, digest }) => ({ peerDeviceId, digest }));
  assert.deepEqual(await inspect(), { status: 'partial', targets, rosterHead: roster.rosterHead });

  // Both exact stored routes can still hand off their separately staged packets.
  const address = { senderProfileId: localProfileId, senderDeviceId: localDeviceId, recipientProfileId: peerProfileId,
    recipientDeviceId: first, envelopeId: id('7') };
  const resolve = recipientDeviceId => direct.outbox.resolveRoute({ ...address, recipientDeviceId },
    lease.signal, { storage, requireCurrent: live });
  assert.equal((await resolve(first)).routeRevision, 7);
  assert.equal((await resolve(second)).routeRevision, 12);
  assert.equal(await resolve(absent), null);

  roster = { ...roster, deviceIds: [first, second] };
  assert.deepEqual(await inspect(), { status: 'ready', targets, rosterHead: roster.rosterHead });
  const good = roster;
  roster = { ...good, rosterHead: id('f') };
  assert.equal((await inspect()).status, 'unavailable');
  roster = { ...good, selectionRevision: 2 };
  assert.equal((await inspect()).status, 'unavailable');
  roster = { ...good, authority: { ...good.authority, grantRevision: 2 } };
  assert.equal((await inspect()).status, 'unavailable');
  roster = good;
  const attemptCompatibilitySend = () => direct.stage({
    store: { ...storage, delivery() { assert.fail('fixture has no Signal pin'); } },
    profileId: localProfileId, peerId: peerProfileId, expectedPairRevision: 1, friendSinceMs: 8_000,
    messageId: id('f'), text: 'Compatibility text', signal: lease.signal, requireCurrent: live,
  });
  assert.deepEqual(await attemptCompatibilitySend(), { status: 'unavailable' });
  assert.deepEqual(compatibilityTargets, [second]);
  retiredDevice = second;
  assert.equal(await resolve(second), null);
  assert.deepEqual(await attemptCompatibilitySend(), { status: 'unavailable' });
  assert.deepEqual(compatibilityTargets, [second], 'retirement must not fall back to another device');
  assert.deepEqual((await inspect()).targets, [targets[0]]);
  assert.equal((await resolve(first)).routeRevision, 7);
  lease.abort();
  assert.equal((await inspect()).status, 'unavailable');
});

test('native route refresh resumes the protected proposal after restart', async t => {
  await t.test('unchanged successor heads', subtest => exerciseRefreshRestart(subtest, false));
  await t.test('another roster update after lost completion', subtest => exerciseRefreshRestart(subtest, true));
});

async function exerciseRefreshRestart(t, anotherChange) {
  const localProfileId = id('a');
  const localDeviceId = id('b');
  const peerProfileId = id('c');
  const peerDeviceId = id('d');
  const original = id('1');
  const successor = id('f');
  const newest = id('7');
  const now = 10_000;
  const route = { relayId: id('6'), generationId: id('7'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('8') };
  const job = { peerProfileId, localDeviceId, peerDeviceId, requestId: id('2'), requestDigest: id('3'),
    acceptanceDigest: id('4'), returnBinding: id('5'), pairRevision: 1, friendSinceMs: 8_000, expiresAtMs: now - 1,
    direction: 'outgoing', route, selectionRevision: 1 };
  const binding = acceptedConsentBinding(localProfileId, job);
  const oldAuthority = { grantId: 'test-grant', grantRevision: 1, localRosterHead: id('1'), peerRosterHead: id('9') };
  const authority = { ...oldAuthority, peerRosterHead: id('0') };
  const latestAuthority = { ...authority, peerRosterHead: id('a') };
  const memory = new Map();
  const storage = { transaction: async (work, beforeCommit) => {
    const tx = {
      readInboxActivityHead() {},
      getState(namespace, key) { const data = memory.get(namespace + key); return data ? Buffer.from(data) : null; },
      putState(namespace, key, data) { memory.set(namespace + key, Buffer.from(data)); },
    };
    const result = await work(tx);
    await beforeCommit?.();
    return result;
  } };
  await storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest: original,
      routeExpiresAtMs: 20_000, nowMs: now - 2, direct: { context: { localProfileId, ...job }, binding,
        authority: oldAuthority, pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url') } }), true);
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest: original, binding,
      sendRevision: 1, receiveRevision: 2, expiresAtMs: 20_000, observedAtMs: now - 1 }), true);
  });
  for (const suffix of ['2', '3', '4', '5']) {
    const other = { ...job, peerDeviceId: id(suffix), requestId: id(suffix) };
    const otherBinding = acceptedConsentBinding(localProfileId, other);
    const digest = id(suffix);
    await storage.transaction(async tx => {
      assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId, job: other, digest,
        routeExpiresAtMs: 20_000, nowMs: now - 2, direct: { context: { localProfileId, ...other }, binding: otherBinding,
          authority: oldAuthority, pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url') } }), true);
      assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding: otherBinding,
        sendRevision: 1, receiveRevision: 2, expiresAtMs: 20_000, observedAtMs: now - 1 }), true);
    });
  }
  let bilateral = false;
  let friendship = false;
  let refreshRevision = 0;
  let confirms = 0;
  let wrongOfferHeads = false;
  let discovered = 0;
  let issues = 0;
  let historyLookups = 0;
  let advancedAgain = false;
  let openedAfterRestart = false;
  let expectNewest = false;
  const mailbox = {
    supportsDirectConsentRefresh: true,
    async issueDirectConsentRefresh(input, { withSend }) {
      assert.deepEqual(input, { digest: expectNewest ? successor : original });
      await withSend(() => { issues++; });
      const candidate = expectNewest ? latestAuthority : authority;
      return { digest: expectNewest ? newest : successor, peerProfileId, peerDeviceId,
        challengeExpiresAtMs: 13_000, routeExpiresAtMs: expectNewest ? 18_000 : 19_000,
        localRosterHead: candidate.localRosterHead, peerRosterHead: wrongOfferHeads ? oldAuthority.peerRosterHead : candidate.peerRosterHead };
    },
    async confirmDirectConsentRefresh(input, { withSend }) {
      assert.deepEqual(input, expectNewest ? { digest: newest, anchorDigest: successor } : { digest: successor, anchorDigest: original });
      await withSend(() => { confirms++; });
      return { committed: expectNewest };
    },
    async lookupDirectConsent(input, { withSend }) {
      assert.deepEqual(input, { digest: expectNewest ? newest : successor });
      let handedOff = false;
      await withSend(() => { handedOff = true; });
      assert.equal(handedOff, true);
      if (expectNewest && confirms > 1) return { active: true, sendRevision: 3, receiveRevision: 4, expiresAtMs: 18_000 };
      return bilateral ? { active: true, sendRevision: 2, receiveRevision: 3, expiresAtMs: 19_000 } : { active: false };
    },
  };
  const consent = {
    authorize: async () => null,
    refreshRevision: () => refreshRevision,
    async authorizeRosterDiscovery(input) {
      assert.deepEqual(input.previousAuthority, expectNewest ? authority : oldAuthority);
      return {
        binding, requireCurrent: () => true, verifyPair: () => friendship, withCurrent: work => work(),
        mailbox: { supportsDirectConsentRefreshRoster: !openedAfterRestart, supportsDirectConsentRefreshCompletion: true,
          async getDirectConsentRefreshRoster(request, { withSend }) {
          assert.deepEqual(request, { digest: original, knownHead: oldAuthority.peerRosterHead, knownRevision: 2 });
          await withSend(() => { discovered++; });
            return { roster: { current: true }, chain: [{ prior: true }] };
          },
          async getDirectConsentRefreshCompletion(request, { withSend }) {
            assert.deepEqual(request, { digest: successor, anchorDigest: original });
            await withSend(() => { historyLookups++; });
            if (!advancedAgain) throw Object.assign(new Error('B remains active'), { code: 'DM_RELAY_MAILBOX_DENIED' });
            return { sendRevision: 2, receiveRevision: 3, routeExpiresAtMs: 19_000,
              localRosterHead: authority.localRosterHead, peerRosterHead: authority.peerRosterHead };
          },
        },
        rosterDiscovery: { knownRevision: 2, knownHead: oldAuthority.peerRosterHead,
          observe(roster, chain) {
            assert.deepEqual(roster, { current: true });
            assert.deepEqual(chain, [{ prior: true }]);
            return true;
          } },
      };
    },
    async authorizeRefresh(input) {
      if (input.context.peerDeviceId !== peerDeviceId) return null;
      assert.deepEqual(input.previousAuthority, expectNewest ? authority : oldAuthority);
      assert.equal(input.context.expiresAtMs, expectNewest ? 19_000 : 20_000);
      return { mailbox, authority: expectNewest ? latestAuthority : authority, binding, requireCurrent: () => true, withCurrent: work => work(), verifyPair: () => friendship };
    },
  };
  const open = () => createNativeFriendsDirectMessaging({
    api: { PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 } },
    devices: { get() {} }, consent: { ...consent, authorizeRosterDiscovery: openedAfterRestart ? consent.authorizeRosterDiscovery : undefined }, textTTL: 10_000, clock: () => now,
  });
  const lease = new AbortController();
  const resumedLease = new AbortController();
  t.after(() => { lease.abort(); resumedLease.abort(); });
  const run = (client, signal) => client.acceptedConsent.refreshActiveRoutes({
    storage, profileId: localProfileId, leaseSignal: signal, signal, requireCurrent: () => !signal.aborted,
  });
  const first = open();
  assert.deepEqual((await run(first, lease.signal)).activeSnapshots, []);
  assert.equal(issues, 0);
  const record = await storage.transaction(tx => revocations.readFriendsConsentRefreshAnchorFromTransaction(tx, {
    localProfileId, digest: original, nowMs: now,
  }));
  const discovery = { record, consent, storage, signal: lease.signal, leaseSignal: lease.signal, requireCurrent: () => true, clock: () => now };
  assert.equal(await refreshWorker.discoverFriendsConsentRoster(discovery), false);
  assert.equal(discovered, 0);
  friendship = true;
  assert.equal(await refreshWorker.discoverFriendsConsentRoster(discovery), true);
  assert.equal(discovered, 1);
  refreshRevision++;
  wrongOfferHeads = true;
  assert.deepEqual((await run(first, lease.signal)).activeSnapshots, []);
  assert.equal(confirms, 0);
  wrongOfferHeads = false;
  refreshRevision++;
  const half = await run(first, lease.signal);
  assert.deepEqual(half.activeSnapshots, []);
  assert.equal(half.retry, true);
  assert.equal(issues, 2);
  assert.equal(confirms, 1);
  assert.equal(await storage.transaction(tx => revocations.readFriendsDirectRouteFromTransaction(tx, {
    localProfileId, digest: successor, nowMs: now,
  })), null);
  lease.abort();
  openedAfterRestart = true;

  if (anotherChange) {
    advancedAgain = true;
    const reopened = open();
    const restored = await run(reopened, resumedLease.signal);
    assert.equal(historyLookups, 1);
    assert.equal(restored.retry, true);
    assert.deepEqual(restored.activeSnapshots, [], 'historical completion granted data access');
    assert.equal(issues, 2, 'the obsolete anchor must not issue again');
    assert.equal(await storage.transaction(tx => revocations.readFriendsDirectRouteFromTransaction(tx, {
      localProfileId, digest: successor, nowMs: now,
    })), null);
    expectNewest = true;
    const completed = await run(reopened, resumedLease.signal);
    assert.deepEqual(completed.activeSnapshots.map(({ digest, sendRevision, receiveRevision }) =>
      ({ digest, sendRevision, receiveRevision })), [{ digest: newest, sendRevision: 3, receiveRevision: 4 }]);
    assert.equal(issues, 3);
    assert.equal(confirms, 2);
    return;
  }
  bilateral = true;
  const resumed = await run(open(), resumedLease.signal);
  assert.deepEqual(resumed.activeSnapshots.map(({ digest, sendRevision, receiveRevision }) =>
    ({ digest, sendRevision, receiveRevision })), [{ digest: successor, sendRevision: 2, receiveRevision: 3 }]);
  assert.equal(issues, 3);
  assert.equal(historyLookups, 1);
  assert.equal(confirms, 1);
  assert.equal(await storage.transaction(tx => revocations.readFriendsDirectRouteFromTransaction(tx, {
    localProfileId, digest: original, nowMs: now,
  })), null);
}
