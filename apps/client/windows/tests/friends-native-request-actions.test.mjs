import assert from 'node:assert/strict';
import test from 'node:test';
import binding from '../electron/dm-signal-binding.cjs';
import admissionsModule from '../electron/friends-relay-admissions.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import roots from '../electron/friends-root-public.cjs';
import nativeActions from '../electron/friends-native-request-actions.cjs';

const { provisionDMSignalIdentity } = binding;
const { FriendsRelayAdmissions } = admissionsModule;
const { saveFirstContactReturnFromTransaction } = returnState;
const { friendsProfileIdForRoot } = roots;
const { createNativeFriendsRequestActions } = nativeActions;
const id = value => value.repeat(64);
const localRoot = Buffer.alloc(32, 1).toString('base64url');
const peerRoot = Buffer.alloc(32, 2).toString('base64url');
const publicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]);
const profileId = friendsProfileIdForRoot(localRoot);
const peerId = friendsProfileIdForRoot(peerRoot);
const deviceId = id('a');
const peerDeviceId = id('b');
const requestId = id('c');
const route = { origin: 'https://relay.pawtalk.net', relayId: id('d'), generationId: id('e'), tlsFingerprint: id('f') };
const startTime = 1_800_000_000_000;
const leaseEnd = startTime + 1000;

async function fixture(t, { admitted = true, hasSignal = true } = {}) {
  const controller = new AbortController();
  const lockOrder = [];
  const state = new Map();
  let time = startTime;
  let peerState;
  const store = { async transaction(work, beforeCommit) {
    const key = (namespace, name) => namespace + ':' + name;
    const result = await work({
      readInboxActivityHead: () => null,
      getState(namespace, name) {
        const value = state.get(key(namespace, name));
        return value ? Buffer.from(value) : null;
      },
      putState(namespace, name, value) { state.set(key(namespace, name), Buffer.from(value)); },
      insertState(namespace, name, value) {
        assert(!state.has(key(namespace, name)));
        this.putState(namespace, name, value);
      },
    });
    beforeCommit?.();
    return result;
  } };
  const clock = () => time;
  const requireCurrent = () => !controller.signal.aborted;
  const localRoster = { rosterHead: id('1'), deviceKey: 'local-device-key', expiresAtMs: leaseEnd };
  const peerRoster = { rosterHead: id('2'), deviceKey: 'peer-device-key', expiresAtMs: leaseEnd };
  peerState = peerRoster;
  const api = { PrivateKey: { deserialize: raw => {
    const key = Buffer.from(raw);
    return { serialize: () => Buffer.from(key), getPublicKey: () => ({ serialize: () => Buffer.from(publicKey) }) };
  } } };
  await store.transaction(async tx => {
    if (hasSignal) await provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
      { serialize: () => Buffer.alloc(32, 5) });
    for (const direction of ['incoming', 'outgoing']) {
      assert(await saveFirstContactReturnFromTransaction(tx, { direction, localProfileId: profileId, localDeviceId: deviceId,
        peerProfileId: peerId, peerDeviceId, requestId, requestDigest: id('9'), expiresAtMs: leaseEnd + 100,
        peerRoot, peerSignalPublicKey: publicKey.toString('base64url'), route }));
    }
  });
  if (admitted) {
    const admissions = new FriendsRelayAdmissions({ storage: store, profileId, clock });
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
    const result = { origin, relayId, generationId, fingerprint, grantId: id('8'), profileId, deviceId, expiresAtMs: leaseEnd };
    assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  }
  const identity = { get: async () => ({ profileId, profileKey: localRoot }),
    issuePrivateFriendResolution: t.mock.fn(() => assert.fail('unauthenticated mailbox tried to sign')) };
  const devices = { get: async () => ({ profileId, deviceId, deviceKey: localRoster.deviceKey }) };
  const rosters = {
    async readStoredProof({ pinnedRoot }) {
      return pinnedRoot === localRoot ? localRoster : pinnedRoot === peerRoot && peerState === peerRoster ? peerRoster : null;
    },
    async readCurrentDevice({ pinnedRoot, deviceId: requested }) {
      if (pinnedRoot === localRoot && requested === deviceId) return localRoster;
      return pinnedRoot === peerRoot && requested === peerDeviceId ? peerState : null;
    },
    async useCurrentDevice(scope, work) {
      const row = await this.readCurrentDevice(scope);
      if (!row) return null;
      lockOrder.push(scope.pinnedRoot === localRoot ? 'local' : 'peer');
      try { return await work(row); } finally { lockOrder.pop(); }
    },
  };
  const input = { store, profileId, peerId, requestId, kind: 'accept', expectedPairRevision: 1, signal: controller.signal, requireCurrent };
  return { input, controller, lockOrder, retirePeer: () => { peerState = null; }, expire: () => { time = leaseEnd; },
    actions: openMailbox => createNativeFriendsRequestActions({ identity, devices, rosters, api, policy: 'community-members',
      maximumRequests: 8, clock, openMailbox }) };
}

test('resolutions choose the exact pinned return route and hold both rosters at handshake', async t => {
  const f = await fixture(t);
  const close = t.mock.fn();
  const scopes = [];
  const provider = f.actions(async ({ origin, expected, withHandshakeSend }) => {
    assert.equal(origin, route.origin);
    const { relayId, generationId, tlsFingerprint: fingerprint } = route;
    assert.deepEqual(expected, { profileId, deviceId, relayId, generationId, fingerprint, rosterHead: id('1'), scopes: expected.scopes });
    scopes.push(expected.scopes);
    let starts = 0;
    await withHandshakeSend(() => { assert.deepEqual(f.lockOrder, ['local', 'peer']); starts++; });
    assert.equal(starts, 1);
    assert.deepEqual(f.lockOrder, []);
    return { close };
  });
  assert.deepEqual(await provider.resolveRequest(f.input), { status: 'unavailable' });
  assert.deepEqual(await provider.submitResolution(f.input), { status: 'unavailable' });
  assert.deepEqual(await provider.receiveResolution(f.input), { status: 'unavailable' });
  // Fake mailbox objects never gain credentials. Each one is released.
  assert.deepEqual(scopes, [2, 2, 1]);
  assert.equal(close.mock.callCount(), 3);
});

test('a missing local admission, Signal key or exact peer roster prevents opening TLS', async t => {
  for (const options of [{ admitted: false }, { hasSignal: false }, {}]) {
    const f = await fixture(t, options);
    if (Object.keys(options).length === 0) f.retirePeer();
    const provider = f.actions(() => assert.fail('unauthorized return route opened'));
    assert.deepEqual(await provider.resolveRequest(f.input), { status: 'unavailable' });
  }
});

test('peer revocation before handshake and lease expiry before use prevent a handoff', async t => {
  for (const getRevocation of [f => f.retirePeer, f => f.expire]) {
    const f = await fixture(t);
    const close = t.mock.fn();
    const provider = f.actions(async ({ withHandshakeSend }) => {
      getRevocation(f)();
      await withHandshakeSend(() => assert.fail('retired authorization started a handshake'));
      return { close };
    });
    assert.deepEqual(await provider.receiveResolution(f.input), { status: 'unavailable' });
    assert.equal(close.mock.callCount(), 1);
    assert.deepEqual(f.lockOrder, []);
  }
});
