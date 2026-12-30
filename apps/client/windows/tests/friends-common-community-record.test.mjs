import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-common-community-consent.cjs';
import record from '../electron/friends-common-community-record.cjs';
import local from '../electron/friends-common-community-local-action.cjs';
import roots from '../electron/friends-root-public.cjs';

const root = () => generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const localRoot = root();
const peerRoot = root();
const scope = { localRoot, localProfileId: roots.friendsProfileIdForRoot(localRoot),
  peerRoot, peerProfileId: roots.friendsProfileIdForRoot(peerRoot), serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), communityProfileId: '3'.repeat(64) };
const episodeId = '4'.repeat(64);
const action = { version: 1, serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
  relayId: '5'.repeat(64), generationId: '6'.repeat(64),
  ownerFriendsProfileId: scope.localProfileId, peerFriendsProfileId: scope.peerProfileId,
  friendsDeviceId: '7'.repeat(64), friendsRosterHead: '8'.repeat(64),
  communityProfileId: scope.communityProfileId, communityDeviceId: '9'.repeat(64), grantId: 'grant-1',
  purpose: 'shared-community-card-v1', state: 'active', revision: 1,
  issuedAtMs: 100, expiresAtMs: 10_000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };

function fixture() {
  const records = new Map();
  const storage = { async transaction(work) {
    const tx = {
      async getState(space, key) { const raw = records.get(`${space}.${key}`); return raw ? Buffer.from(raw) : null; },
      async putState(space, key, raw) { records.set(`${space}.${key}`, Buffer.from(raw)); },
      async insertState(space, key, raw) {
        assert.equal(records.has(`${space}.${key}`), false);
        records.set(`${space}.${key}`, Buffer.from(raw));
      },
    };
    return work(tx);
  } };
  return storage;
}

test('recorded action is durable only after exact Relay reply and protected handoff', async () => {
  const storage = fixture();
  await storage.transaction(tx => consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: async () => episodeId }));
  await storage.transaction(tx => local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode: async () => episodeId }));
  let live = true;
  let handoffs = 0;
  const mailbox = { async recordSharedCommunityConsent(sent, guard) {
    assert.deepEqual(sent, action);
    await guard.withSend(() => { handoffs++; });
    return { revision: 1 };
  } };
  const options = { storage, mailbox, consent: scope, action, episodeId,
    currentEpisode: async () => episodeId,
    withCurrent: callback => callback(), requireCurrent: () => live, clock: () => 1000 };
  assert.deepEqual(await record.recordOwnSharedCommunityConsent(options),
    { status: 'recorded', revision: 1 });
  assert.equal(handoffs, 1);
  const read = () => storage.transaction(tx => local.readAcceptedLocalSharedCommunityAction(tx,
    { consent: scope, relayId: action.relayId, generationId: action.generationId,
      friendsDeviceId: action.friendsDeviceId, currentEpisode: async () => episodeId }));
  assert.equal((await read()).action.revision, 1);
  live = false;
  await assert.rejects(record.recordOwnSharedCommunityConsent(options));
  assert.equal(handoffs, 1);
});

test('lost reply and revoked intent never create a fresh local accepted action', async () => {
  const storage = fixture();
  await storage.transaction(tx => consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: async () => episodeId }));
  await storage.transaction(tx => local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode: async () => episodeId }));
  let handoffs = 0;
  const options = { storage, consent: scope, action, episodeId,
    currentEpisode: async () => episodeId,
    withCurrent: callback => callback(), requireCurrent: () => true, clock: () => 1000 };
  await assert.rejects(record.recordOwnSharedCommunityConsent({ ...options,
    mailbox: { async recordSharedCommunityConsent(_action, guard) {
      await guard.withSend(() => { handoffs++; });
      throw new Error('lost-reply');
    } } }), /lost-reply/);
  assert.equal(handoffs, 1);
  await storage.transaction(tx => consent.stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId, expectedRevision: 1, nowMs: 101,
      currentEpisode: async () => null }));
  await assert.rejects(record.recordOwnSharedCommunityConsent({ ...options,
    mailbox: { async recordSharedCommunityConsent() { handoffs++; return { revision: 1 }; } } }));
  assert.equal(handoffs, 1);
});
