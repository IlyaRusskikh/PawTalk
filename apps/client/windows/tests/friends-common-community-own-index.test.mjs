import assert from 'node:assert/strict';
import test from 'node:test';
import roots from '../electron/friends-root-public.cjs';
import consentStore from '../electron/friends-common-community-consent.cjs';
import index from '../electron/friends-common-community-own-index.cjs';

const id = digit => digit.repeat(64);
const localRoot = Buffer.alloc(32, 1).toString('base64url');
const peerRoot = Buffer.alloc(32, 2).toString('base64url');
const localProfileId = roots.friendsProfileIdForRoot(localRoot);
const peerProfileId = roots.friendsProfileIdForRoot(peerRoot);
const hostScope = { project: 'pawtalk-123456abcdef', serverId: '1'.repeat(32),
  cutoverDigest: id('2'), relayId: id('3'), generationId: id('4') };
const scope = { localProfileId, localRoot, peerProfileId, peerRoot,
  serverId: hostScope.serverId, cutoverDigest: hostScope.cutoverDigest,
  communityProfileId: id('5') };
const selector = { localProfileId, localDeviceId: id('6'), peerProfileId, hostScope };
const episodeId = id('7');

function state() {
  const records = new Map();
  return {
    getState(namespace, key) { const value = records.get(namespace + key); return value ? Buffer.from(value) : null; },
    insertState(namespace, key, value) { assert.ok(!records.has(namespace + key)); records.set(namespace + key, Buffer.from(value)); },
    putState(namespace, key, value) { records.set(namespace + key, Buffer.from(value)); },
  };
}

test('protected exact scope index permits local closure after losing route or Community membership', async () => {
  const tx = state();
  assert.equal(await index.readOwnSharedCommunityIndex(tx, selector), null);
  await consentStore.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: async () => episodeId });
  await index.saveOwnSharedCommunityIndex(tx, selector, { consent: scope, episodeId });
  assert.deepEqual(await index.readOwnSharedCommunityIndex(tx, selector), { consent: scope, episodeId });
  await consentStore.stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId, expectedRevision: 1, nowMs: 200,
      currentEpisode: async () => null });
  assert.equal((await consentStore.readSharedCommunityConsent(tx, scope)).state, 'revoked');
  assert.equal(await index.readOwnSharedCommunityIndex(tx,
    { ...selector, localDeviceId: id('8') }), null);
  assert.equal(await index.readOwnSharedCommunityIndex(tx,
    { ...selector, hostScope: { ...hostScope, generationId: id('8') } }), null);
});

test('scope index cannot create an authorization without active matching protected consent', async () => {
  const tx = state();
  await assert.rejects(index.saveOwnSharedCommunityIndex(tx, selector,
    { consent: scope, episodeId }));
  await consentStore.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: async () => episodeId });
  await assert.rejects(index.saveOwnSharedCommunityIndex(tx, selector,
    { consent: { ...scope, communityProfileId: id('9') }, episodeId }));
});
