import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import ipc from '../electron/friends-common-community-stock-ipc.cjs';
import roots from '../electron/friends-root-public.cjs';
import consentStore from '../electron/friends-common-community-consent.cjs';
import ownIndex from '../electron/friends-common-community-own-index.cjs';

const id = digit => digit.repeat(64);
const key = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const scope = { project: 'pawtalk-123456abcdef', serverId: '1'.repeat(32),
  cutoverDigest: id('2'), relayId: id('3'), generationId: id('4') };
const bundle = JSON.stringify({ version: 1, scope, publicKey: key,
  issuerKeyId: createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex') });

test('ordinary Client exposes only an authenticated unavailable status', () => {
  const handlers = new Map();
  const event = {};
  ipc.registerFriendsCommonCommunityUnavailableIPC({
    ipcMain: { handle(name, work) { handlers.set(name, work); } },
    authorized(request) { if (request !== event) throw new Error('Unauthorized'); },
  });
  assert.deepEqual([...handlers.keys()], ['friends-common-community-availability']);
  assert.throws(() => handlers.get('friends-common-community-availability')({}));
  assert.deepEqual(handlers.get('friends-common-community-availability')(event),
    { status: 'unavailable' });
});

test('QA consent IPC refuses unauthenticated and malformed requests before protected access', async () => {
  const handlers = new Map();
  let accessed = 0, confirmed = 0;
  const event = {};
  ipc.registerFriendsCommonCommunityStockIPC({
    ipcMain: { handle(name, work) { handlers.set(name, work); } },
    authorized(request) { if (request !== event) throw new Error('Unauthorized'); },
    captureForeground: () => () => true, captureDocument: () => () => true,
    withSelectionAccess() { accessed++; return null; },
    identity: { get() {} }, devices: { signSharedCommunityConsent() {} }, rosters: {},
    membership: { findFriendsRelayCommunity() {}, openFriendsRelayCommunity() {}, signSharedCommunityConsent() {} },
    direct: { sharedCommunityRoutes: { withRecipients() {}, acquire() {} },
      stageSharedCommunity() {}, submitSharedCommunity() {} },
    confirm() { confirmed++; return false; },
  });
  assert.equal(handlers.size, 4);
  assert.throws(() => handlers.get('friends-common-community-availability')({}));
  assert.deepEqual(handlers.get('friends-common-community-availability')(event), { status: 'ready' });
  assert.deepEqual(handlers.get('friends-common-community-availability')(event, 'extra'),
    { status: 'unavailable' });
  await assert.rejects(handlers.get('friends-common-community-activate')({}, id('a'), bundle));
  assert.deepEqual(await handlers.get('friends-common-community-activate')(event, id('a'), '{bad'),
    { status: 'unavailable' });
  assert.deepEqual(await handlers.get('friends-common-community-activate')(event, id('a'), bundle, 'extra'),
    { status: 'unavailable' });
  assert.deepEqual(await handlers.get('friends-common-community-revoke')(event, id('a'), bundle),
    { status: 'unavailable' });
  assert.deepEqual(await handlers.get('friends-common-community-card')(event, id('a'), '{bad'),
    { status: 'unavailable' });
  assert.equal(confirmed, 1);
  assert.equal(accessed, 0);
});

test('explicit revoke closes protected local consent even when no Relay route can be opened', async () => {
  const handlers = new Map();
  const localRoot = Buffer.alloc(32, 1).toString('base64url');
  const peerRoot = Buffer.alloc(32, 2).toString('base64url');
  const profileId = roots.friendsProfileIdForRoot(localRoot);
  const peerId = roots.friendsProfileIdForRoot(peerRoot);
  const localDeviceId = id('6'), episodeId = id('7');
  const consent = { localProfileId: profileId, localRoot,
    peerProfileId: peerId, peerRoot, serverId: scope.serverId,
    cutoverDigest: scope.cutoverDigest, communityProfileId: id('8') };
  const rows = new Map();
  const tx = { getState(namespace, key) { const value = rows.get(namespace + key); return value ? Buffer.from(value) : null; },
    putState(namespace, key, value) { rows.set(namespace + key, Buffer.from(value)); },
    insertState(namespace, key, value) { assert.ok(!rows.has(namespace + key)); this.putState(namespace, key, value); } };
  await consentStore.stageSharedCommunityConsent(tx, consent,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: async () => episodeId });
  await ownIndex.saveOwnSharedCommunityIndex(tx,
    { localProfileId: profileId, localDeviceId, peerProfileId: peerId, hostScope: scope },
    { consent, episodeId });
  const storage = { transaction: work => work(tx) };
  const selection = { storage, profileId, localDeviceId,
    signal: new AbortController().signal, requireCurrent: () => true };
  let confirmed = 0;
  ipc.registerFriendsCommonCommunityStockIPC({
    ipcMain: { handle(name, work) { handlers.set(name, work); } },
    authorized() {}, captureForeground: () => () => true, captureDocument: () => () => true,
    withSelectionAccess: work => work(selection),
    identity: { get: async () => ({ profileId, profileKey: localRoot }) },
    devices: { signSharedCommunityConsent() {} }, rosters: {},
    membership: { findFriendsRelayCommunity() {}, openFriendsRelayCommunity() {}, signSharedCommunityConsent() {} },
    direct: { sharedCommunityRoutes: { withRecipients() {}, acquire() {} },
      stageSharedCommunity() {}, submitSharedCommunity() {} },
    confirm() { confirmed++; return true; }, clock: () => 200,
  });
  assert.deepEqual(await handlers.get('friends-common-community-revoke')({}, peerId, bundle),
    { status: 'local-revoked' });
  assert.equal(confirmed, 1);
  assert.equal((await consentStore.readSharedCommunityConsent(tx, consent)).state, 'revoked');
});
