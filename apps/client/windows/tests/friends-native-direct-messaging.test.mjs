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
    getState() { return raw && Buffer.from(raw); },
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
