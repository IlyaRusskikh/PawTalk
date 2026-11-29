import assert from 'node:assert/strict';
import test from 'node:test';
import messaging from '../electron/friends-native-direct-messaging.cjs';

const { createNativeFriendsDirectMessaging } = messaging;
const id = digit => digit.repeat(64);

test('a dedicated inbox mailbox closes if the protected peer pin disappeared', async t => {
  const localProfileId = id('a');
  const localDeviceId = id('b');
  const peerProfileId = id('c');
  const pinReads = t.mock.fn(async () => null);
  const close = t.mock.fn();
  const authorize = t.mock.fn(async ({ binding }) => ({
    binding, mailbox: { close }, expiresAtMs: 20_000, requireCurrent: () => true,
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
  direct.acceptedConsent.onActiveSnapshot({
    snapshot: { status: 'active-snapshot', observedAtMs: 9_999, expiresAtMs: 20_000, binding: id('1'),
      context: { direction: 'outgoing', localProfileId, localDeviceId, peerProfileId, peerDeviceId: id('e'), requestId: id('2'),
        route: { origin: 'https://relay.pawtalk.net', relayId: id('3'), generationId: id('4'), tlsFingerprint: id('5') } } },
    storage: { transaction: work => work({ getState: pinReads }) }, leaseSignal: lease.signal, requireCurrent: () => true,
  });
  assert.deepEqual(unrelated.mock.calls.at(-1).arguments, [[]]);
  const [candidate] = routes.mock.calls.at(-1).arguments[0];
  await assert.rejects(candidate.open(subscriber.signal), /route unavailable/);
  assert.equal(authorize.mock.callCount(), 1);
  assert.equal(pinReads.mock.callCount(), 1);
  assert.equal(close.mock.callCount(), 1);
  lease.abort();
  assert.deepEqual(routes.mock.calls.at(-1).arguments, [[]]);
});
