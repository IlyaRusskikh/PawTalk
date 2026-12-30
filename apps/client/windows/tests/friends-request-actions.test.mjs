import assert from 'node:assert/strict';
import test from 'node:test';
import requestActions from '../electron/friends-request-actions.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import roots from '../electron/friends-root-public.cjs';

const { createFriendsRequestActions } = requestActions;
const { saveFirstContactReturnFromTransaction } = returnState;
const { friendsProfileIdForRoot } = roots;
const id = value => value.repeat(64);
const time = 1_800_000_000_000;
const localRoot = Buffer.alloc(32, 1).toString('base64url');
const peerRoot = Buffer.alloc(32, 2).toString('base64url');
const local = { profileId: friendsProfileIdForRoot(localRoot), deviceId: id('a'), registrationId: 15 };
const peerId = friendsProfileIdForRoot(peerRoot);
const requestId = id('b');

async function fixture(t, overrides = {}) {
  const state = new Map();
  const store = { transaction: t.mock.fn(async work => work({
    async getState(namespace, key) {
      const value = state.get(namespace + key);
      return value ? Buffer.from(value) : null;
    },
    async insertState(namespace, key, value) { state.set(namespace + key, Buffer.from(value)); },
  })) };
  const controller = new AbortController();
  const locator = { direction: overrides.direction ?? 'incoming', localProfileId: local.profileId, localDeviceId: local.deviceId,
    peerProfileId: peerId, peerDeviceId: id('c'), requestId, requestDigest: id('d'), expiresAtMs: time + 1000,
    peerRoot, peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]).toString('base64url'),
    ...(overrides.temporaryRoom ? { temporaryRoom: overrides.temporaryRoom } :
      { route: { origin: 'https://relay.pawtalk.net', relayId: id('e'), generationId: id('f'), tlsFingerprint: id('1') } }) };
  assert(await store.transaction(tx => saveFirstContactReturnFromTransaction(tx, locator)));
  const issueResolution = t.mock.fn(() => assert.fail('unauthorized request was signed'));
  const acquireRoute = t.mock.fn(overrides.acquireRoute ?? (() => assert.fail('unauthorized return route was contacted')));
  const getLocalIdentity = t.mock.fn(overrides.getLocalIdentity ?? (() => ({ local, localRoot })));
  const actions = createFriendsRequestActions({ api: {}, policy: 'community-members', maximumRequests: 8,
    getLocalIdentity, issueResolution, acquireRoute, now: () => time });
  const input = { store, profileId: local.profileId, peerId, requestId, expectedPairRevision: 1,
    signal: controller.signal, requireCurrent: () => true, kind: 'accept' };
  return { actions, controller, input, acquireRoute, issueResolution, getLocalIdentity, locator };
}

test('request actions reject stale scope and local sibling without contacting a route', async t => {
  const f = await fixture(t, { getLocalIdentity: () => ({ local: { ...local, deviceId: id('9') }, localRoot }) });
  assert.deepEqual(await f.actions.resolveRequest({ ...f.input, kind: 'block' }), { status: 'invalid-request' });
  assert.deepEqual(await f.actions.resolveRequest({ ...f.input, expectedPairRevision: 0 }), { status: 'invalid-request' });
  assert.equal(f.getLocalIdentity.mock.callCount(), 0);
  assert.deepEqual(await f.actions.resolveRequest(f.input), { status: 'unavailable' });
  assert.deepEqual(await f.actions.submitResolution(f.input), { status: 'unavailable' });
  f.controller.abort();
  assert.deepEqual(await f.actions.resolveRequest(f.input), { status: 'locked' });
  assert.equal(f.getLocalIdentity.mock.callCount(), 2);
  assert.equal(f.acquireRoute.mock.callCount(), 0);
});

test('preaccept stock entry remains closed without its qualified device signer', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.actions.receivePreacceptEvent({ ...f.input, pending: {} }),
    { status: 'unavailable' });
  assert.deepEqual(await f.actions.submitStagedPreacceptEvent({ ...f.input, logicalId: 'invalid' }),
    { status: 'invalid-request' });
  assert.deepEqual(await f.actions.receivePreacceptReceipt({ ...f.input, logicalId: 'invalid', pending: {} }),
    { status: 'invalid-request' });
  assert.equal(f.acquireRoute.mock.callCount(), 0);
});

test('even an exact protected return locator cannot authorize an unauthenticated mailbox', async t => {
  const withCurrent = t.mock.fn(() => assert.fail('invalid mailbox tried to use a write lease'));
  const f = await fixture(t, { acquireRoute: locator => ({
    expiresAtMs: time + 100,
    mailbox: { origin: locator.route.origin, supportsFriendResolution: true },
    requireCurrent: () => true, withCurrent,
  }) });
  assert.deepEqual(await f.actions.resolveRequest(f.input), { status: 'unavailable' });
  assert.deepEqual(await f.actions.submitResolution(f.input), { status: 'unavailable' });
  assert.equal(f.acquireRoute.mock.callCount(), 2);
  assert.deepEqual(f.acquireRoute.mock.calls[0].arguments, [f.locator, f.controller.signal, 'send']);
  assert.equal(f.issueResolution.mock.callCount(), 0);
  assert.equal(withCurrent.mock.callCount(), 0);
});

test('request actions discard an acquired route if authorization was withdrawn during lookup', async t => {
  const pending = Promise.withResolvers();
  const lookedUp = Promise.withResolvers();
  const release = t.mock.fn();
  const f = await fixture(t, { acquireRoute: () => { lookedUp.resolve(); return pending.promise; } });
  const action = f.actions.resolveRequest(f.input);
  await lookedUp.promise;
  f.controller.abort();
  pending.resolve({ release });
  assert.deepEqual(await action, { status: 'locked' });
  assert.equal(f.issueResolution.mock.callCount(), 0);
  assert.equal(release.mock.callCount(), 1);
});

test('this device discovers the exact temporary return, but a replacement generation cannot stage a response', async t => {
  const temporaryRoom = { serverId: '4'.repeat(32), authorityId: id('5'), relayId: id('e'), generationId: id('f') };
  const signal = new AbortController().signal;
  const release = t.mock.fn();
  const f = await fixture(t, { temporaryRoom, acquireRoute: (locator, _signal, operation, allowed) => {
    assert.deepEqual(locator.temporaryRoom, temporaryRoom);
    assert.equal(operation, 'send');
    assert.equal(allowed(), true);
    return { route: { origin: 'https://192.168.10.2:7443', relayId: temporaryRoom.relayId, generationId: id('7'), tlsFingerprint: id('1') },
      expiresAtMs: time + 100, signal, release, requireCurrent: () => true,
      withCurrent: () => assert.fail('replacement route entered protected staging') };
  } });
  assert.deepEqual(await f.actions.resolveRequest(f.input), { status: 'unavailable' });
  assert.equal(f.acquireRoute.mock.callCount(), 1);
  assert.equal(f.issueResolution.mock.callCount(), 0);
  assert.equal(release.mock.callCount(), 1);
});

test('receiving a signed resolution uses only the outbound request locator and an authenticated receive connection', async t => {
  const f = await fixture(t, { direction: 'outgoing', acquireRoute: locator => ({
    expiresAtMs: time + 100,
    mailbox: { origin: locator.route.origin, supportsFriendResolution: true },
    requireCurrent: () => true,
    withCurrent: () => assert.fail('unauthenticated mailbox tried to enter a scoped write'),
  }) });
  assert.deepEqual(await f.actions.resolveRequest(f.input), { status: 'unavailable' });
  assert.deepEqual(await f.actions.submitResolution(f.input), { status: 'unavailable' });
  assert.equal(f.acquireRoute.mock.callCount(), 0);
  assert.deepEqual(await f.actions.receiveResolution(f.input), { status: 'unavailable' });
  assert.deepEqual(f.acquireRoute.mock.calls[0].arguments, [f.locator, f.controller.signal, 'receive']);
  assert.equal(f.issueResolution.mock.callCount(), 0);
});
