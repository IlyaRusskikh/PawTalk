import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import ipc from '../electron/friends-common-community-stock-ipc.cjs';

const id = digit => digit.repeat(64);
const key = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const scope = { project: 'pawtalk-123456abcdef', serverId: '1'.repeat(32),
  cutoverDigest: id('2'), relayId: id('3'), generationId: id('4') };
const bundle = JSON.stringify({ version: 1, scope, publicKey: key,
  issuerKeyId: createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex') });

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
  assert.equal(handlers.size, 3);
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
