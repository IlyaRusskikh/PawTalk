import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-common-community-consent.cjs';
import roots from '../electron/friends-root-public.cjs';

const { consentSlot, readSharedCommunityConsent, stageSharedCommunityConsent,
  currentSharedCommunityConsent } = consent;
const root = () => generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const localRoot = root();
const peerRoot = root();
const scope = { localRoot, localProfileId: roots.friendsProfileIdForRoot(localRoot),
  peerRoot, peerProfileId: roots.friendsProfileIdForRoot(peerRoot), serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), communityProfileId: '3'.repeat(64) };
const episode = '4'.repeat(64);
const nextEpisode = '5'.repeat(64);

function store() {
  const records = new Map();
  return { records, tx: {
    async getState(namespace, key) { const value = records.get(`${namespace}.${key}`); return value && Buffer.from(value) || null; },
    async putState(namespace, key, value) { records.set(`${namespace}.${key}`, Buffer.from(value)); },
  } };
}

test('protected consent is exact to Friends roots, Community identity and episode', async () => {
  const { tx } = store();
  const currentEpisode = async () => episode;
  assert.equal(await readSharedCommunityConsent(tx, scope), null);
  const active = await stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId: episode, expectedRevision: 0, nowMs: 100,
      currentEpisode });
  assert.equal(active.revision, 1);
  assert.equal(currentSharedCommunityConsent(await readSharedCommunityConsent(tx, scope), episode), true);
  assert.equal(currentSharedCommunityConsent(active, nextEpisode), false);
  assert.equal(await readSharedCommunityConsent(tx, { ...scope, serverId: '6'.repeat(32) }), null);
  const otherRoot = root();
  assert.equal(await readSharedCommunityConsent(tx, { ...scope, peerRoot: otherRoot,
    peerProfileId: roots.friendsProfileIdForRoot(otherRoot) }), null);
  await assert.rejects(stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId: nextEpisode, expectedRevision: 1, nowMs: 101,
      currentEpisode }), /Invalid protected/);
  const revoked = await stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId: episode, expectedRevision: 1, nowMs: 102,
      currentEpisode: async () => null });
  assert.equal(revoked.revision, 2);
  assert.equal(currentSharedCommunityConsent(revoked, episode), false);
  await assert.rejects(stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId: episode, expectedRevision: 1, nowMs: 103,
      currentEpisode }), /Invalid protected/);
  const reaccepted = await stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId: nextEpisode, expectedRevision: 2, nowMs: 104,
      currentEpisode: async () => nextEpisode });
  assert.equal(reaccepted.revision, 3);
  assert.notEqual(reaccepted.operationId, active.operationId);
  assert.equal(currentSharedCommunityConsent(reaccepted, episode), false);
});

test('corrupt protected consent and stale revision fail closed', async () => {
  const { tx, records } = store();
  await stageSharedCommunityConsent(tx, scope, { state: 'active', episodeId: episode,
    expectedRevision: 0, nowMs: 100, currentEpisode: async () => episode });
  const key = `friends-shared-community-consent-v1.${consentSlot(scope)}`;
  const original = records.get(key);
  records.set(key, Buffer.from(original.toString().replace('"revision":1', '"revision":2')));
  assert.equal((await readSharedCommunityConsent(tx, scope)).revision, 2);
  await assert.rejects(stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId: episode, expectedRevision: 1, nowMs: 101,
      currentEpisode: async () => null }), /Invalid protected/);
  records.set(key, Buffer.from(original.toString() + ' '));
  await assert.rejects(readSharedCommunityConsent(tx, scope), /Invalid protected/);
});
