import assert from 'node:assert/strict';
import test from 'node:test';
import messaging from '../electron/friends-native-direct-messaging.cjs';
import revocations from '../electron/friends-consent-revocations.cjs';

const { createNativeFriendsDirectMessaging } = messaging;
const { acceptedConsentBinding, noteFriendsDirectRouteFromTransaction, retireFriendsDirectRouteFromTransaction,
  trackFriendsConsentFromTransaction } = revocations;
const id = digit => digit.repeat(64);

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
  await direct.acceptedConsent.onActiveSnapshot({
    snapshot: { status: 'active-snapshot', digest, binding, context, ...active },
    storage, leaseSignal: lease.signal, requireCurrent: () => true,
  });
  assert.deepEqual(unrelated.mock.calls.at(-1).arguments, [[]]);
  const [candidate] = routes.mock.calls.at(-1).arguments[0];
  assert.equal(await storage.transaction(tx => retireFriendsDirectRouteFromTransaction(tx, {
    localProfileId, digest, binding, nowMs: 10_000,
  })), true);
  await assert.rejects(candidate.open(subscriber.signal), /route unavailable/);
  assert.equal(authorize.mock.callCount(), 1);
  assert.equal(sent.mock.callCount(), 0);
  assert.equal(close.mock.callCount(), 1);
  lease.abort();
  assert.deepEqual(routes.mock.calls.at(-1).arguments, [[]]);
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
