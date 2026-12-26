import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { dispatchFriendsOwnRelationship } from '../electron/friends-own-relationship-dispatch.cjs';
import { createDMOwnDeviceSync } from '../electron/dm-own-device-sync.cjs';
import { issueTemporaryOwnDeviceSyncCapability } from '../electron/friends-own-device-sync-authority.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { signFriendsSignalIdentityProof } from '../electron/friends-signal-identity.cjs';

const id = char => char.repeat(64);
const now = 1_800_000_000_000;

function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}

function fixture({ category = true, owner = 'peer' } = {}) {
  const localRoot = identity().deviceKey;
  const profileId = friendsProfileIdForRoot(localRoot);
  const local = identity();
  const peer = identity();
  const room = { serverId: '4'.repeat(32), authorityId: id('a'), relayId: id('b'), generationId: id('c') };
  const rosterHead = id('d');
  const expiresAtMs = now + 60_000;
  const api = { PublicKey: { deserialize: bytes => ({ serialize: () => Buffer.from(bytes) }) }, CiphertextMessageType: { Whisper: 2 } };
  const peerSignalProof = signFriendsSignalIdentityProof({ profileId, deviceId: peer.deviceId, rosterHead,
    signalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]).toString('base64url'), devicePrivateKey: peer.privateKey });
  const controller = new AbortController();
  const requireCurrent = () => !controller.signal.aborted;
  const capability = role => issueTemporaryOwnDeviceSyncCapability({ api, profileId, deviceId: local.deviceId, role,
    peerDevice: { ...peer, rosterHead, expiresAtMs }, transport: { route: room, preKeyScope: { authorityId: room.authorityId } },
    clock: () => now, requireCurrent,
    permission: { rosterHead, routeRevision: 1, expiresAtMs, peerSignalProof }, withCurrent: work => work(requireCurrent),
    decisionOwnerDeviceId: owner === 'peer' ? peer.deviceId : local.deviceId, friendshipCategoryApproved: category });
  const sender = capability('sender');
  const recipient = capability('recipient');
  assert.ok(sender && recipient);
  // Empty authoritative contact journal. These checks exercise the dispatcher
  // and branded local authority with no ciphertext to decrypt.
  const storage = { transaction: work => work({ getState: async () => null }), delivery() { return this; } };
  return { controller, options: { api, storage, localRoot, sender, recipient, room, requireCurrent,
    signal: controller.signal, progress: {}, clock: () => now, packetTTL: 5_000 } };
}

test('relationship transfer requires the exact friendship category and current roster writer', async () => {
  for (const options of [{ category: false }, { owner: 'local' }]) {
    const { options: scope } = fixture(options);
    assert.throws(() => createDMOwnDeviceSync({ api: scope.api, storage: scope.storage,
      capability: scope.recipient, clock: scope.clock,
      relationship: { localRoot: scope.localRoot, requireCurrent: scope.requireCurrent } }), /Invalid protected/);
    let opened = false;
    await dispatchFriendsOwnRelationship({ ...scope, openTransport: async () => { opened = true; return null; } });
    assert.equal(opened, false);
  }
  const { options: scope } = fixture({ owner: 'local' });
  assert.throws(() => createDMOwnDeviceSync({ api: scope.api, storage: scope.storage,
    capability: scope.sender, clock: scope.clock }), /Invalid protected/);
  let opened = false;
  await dispatchFriendsOwnRelationship({ ...scope, openTransport: async () => { opened = true; return null; } });
  assert.equal(opened, false, 'writer does not consume a packet attributed to the other device');
});

test('relationship dispatch only polls the approved direction and resets cursor on a new authenticated mailbox', async () => {
  const { options } = fixture();
  const calls = [];
  const first = { async pending(cursor) {
    calls.push(['first', cursor]);
    return { items: [], nextCursor: cursor === null ? id('2') : null };
  } };
  const second = { async pending(cursor) {
    calls.push(['second', cursor]);
    return { items: [], nextCursor: null };
  } };
  let transport = first;
  const openTransport = async capability => {
    assert.equal(capability, options.recipient, 'no contact proof can open a sending mailbox without a current room route');
    return transport;
  };
  await dispatchFriendsOwnRelationship({ ...options, openTransport });
  await dispatchFriendsOwnRelationship({ ...options, openTransport });
  await dispatchFriendsOwnRelationship({ ...options, openTransport });
  transport = second;
  await dispatchFriendsOwnRelationship({ ...options, openTransport });
  assert.deepEqual(calls, [['first', null], ['first', id('2')], ['first', null], ['second', null]]);
});

test('relationship dispatch rejects a replaced room generation or retired capability before opening a mailbox', async () => {
  const { controller, options } = fixture();
  const openTransport = () => assert.fail('an unavailable authority reached the mailbox');
  await dispatchFriendsOwnRelationship({ ...options, room: { ...options.room, generationId: id('e') }, openTransport });
  await dispatchFriendsOwnRelationship({ ...options, room: { ...options.room, authorityId: id('f') }, openTransport });
  controller.abort();
  await dispatchFriendsOwnRelationship({ ...options, openTransport });
});
