import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { registerFriendsCommonCommunityHostPinIPC } =
  require('../electron/friends-common-community-host-pin-ipc.cjs');
const id = value => value.repeat(64);
const profileId = id('a'), deviceId = id('b'), peerProfileId = id('c');
const route = { relayId: id('1'), generationId: id('2'), origin: 'https://relay.pawtalk.net',
  tlsFingerprint: id('3') };
const scope = { project: 'pawtalk-123456abcdef', serverId: 'd'.repeat(32),
  cutoverDigest: id('4'), relayId: route.relayId, generationId: route.generationId };
const { publicKey } = generateKeyPairSync('ed25519');
const rawKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
const publicText = rawKey.toString('base64url');
const issuerKeyId = createHash('sha256').update(rawKey).digest('hex');
const bundle = JSON.stringify({ version: 1, scope, publicKey: publicText, issuerKeyId });

function fixture() {
  const handlers = new Map();
  const records = new Map();
  let current = true;
  let selected = route;
  const selectionKey = [profileId, deviceId, peerProfileId].join('.');
  const tx = { async getState(namespace, key) {
    if (namespace === 'friends-relay-selection' && key === selectionKey) {
      return Buffer.from(JSON.stringify({ version: 1, localProfileId: profileId,
        localDeviceId: deviceId, peerProfileId, revision: 1, route: selected }));
    }
    return records.has(namespace + key) ? Buffer.from(records.get(namespace + key)) : null;
  }, async putState(namespace, key, bytes) { records.set(namespace + key, Buffer.from(bytes)); } };
  const storage = { async transaction(work, finalize) {
    const result = await work(tx);
    finalize?.();
    return result;
  } };
  registerFriendsCommonCommunityHostPinIPC({
    ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized() {}, captureForeground: () => () => { if (!current) throw new Error('blur'); },
    captureDocument: () => () => { if (!current) throw new Error('replaced'); },
    withSelectionAccess: work => work({ profileId, localDeviceId: deviceId,
      storage, requireCurrent: () => current }),
    membership: { findFriendsRelayCommunity: async () => ({ serverId: scope.serverId,
      trust: { cutoverDigest: scope.cutoverDigest } }) },
  });
  return { call: (name, ...args) => handlers.get(name)({}, ...args),
    records, revoke() { current = false; }, changeRoute(value) { selected = value; } };
}

test('foreground Client pins a Manager bundle only for its selected trusted Community route', async () => {
  const f = fixture();
  assert.deepEqual(await f.call('friends-common-community-host-pin-read', peerProfileId, bundle),
    { status: 'ready', issuerKeyId: null });
  assert.equal((await f.call('friends-common-community-host-pin-install', peerProfileId,
    bundle, '0'.repeat(64))).status, 'unavailable');
  assert.equal(f.records.size, 0);
  assert.deepEqual(await f.call('friends-common-community-host-pin-install', peerProfileId,
    bundle, issuerKeyId), { status: 'ready', issuerKeyId });
  assert.deepEqual(await f.call('friends-common-community-host-pin-read', peerProfileId, bundle),
    { status: 'ready', issuerKeyId });
  const other = JSON.stringify({ version: 1, scope: { ...scope, generationId: id('5') },
    publicKey: publicText, issuerKeyId });
  assert.equal((await f.call('friends-common-community-host-pin-install', peerProfileId,
    other, issuerKeyId)).status, 'unavailable');
  f.changeRoute({ ...route, generationId: id('6') });
  assert.equal((await f.call('friends-common-community-host-pin-read', peerProfileId, bundle)).status,
    'unavailable');
  f.revoke();
  assert.equal((await f.call('friends-common-community-host-pin-install', peerProfileId,
    bundle, issuerKeyId)).status, 'unavailable');
});
