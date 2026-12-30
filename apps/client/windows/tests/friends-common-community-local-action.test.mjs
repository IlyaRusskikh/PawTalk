import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-common-community-consent.cjs';
import local from '../electron/friends-common-community-local-action.cjs';
import roots from '../electron/friends-root-public.cjs';
import reader from '../electron/friends-common-community-read.cjs';

const root = () => generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const localRoot = root();
const peerRoot = root();
const scope = { localRoot, localProfileId: roots.friendsProfileIdForRoot(localRoot),
  peerRoot, peerProfileId: roots.friendsProfileIdForRoot(peerRoot), serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), communityProfileId: '3'.repeat(64) };
const route = { relayId: '4'.repeat(64), generationId: '5'.repeat(64) };
const friendsDeviceId = '6'.repeat(64);
const episodeId = '7'.repeat(64);
const action = { version: 1, serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
  ...route, ownerFriendsProfileId: scope.localProfileId, peerFriendsProfileId: scope.peerProfileId,
  friendsDeviceId, friendsRosterHead: '8'.repeat(64),
  communityProfileId: scope.communityProfileId, communityDeviceId: '9'.repeat(64),
  grantId: 'grant-1', purpose: 'shared-community-card-v1', state: 'active', revision: 1,
  issuedAtMs: 100, expiresAtMs: 10000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };

function store() {
  const records = new Map();
  return { records, tx: {
    async getState(space, key) { const raw = records.get(`${space}.${key}`); return raw ? Buffer.from(raw) : null; },
    async putState(space, key, raw) { records.set(`${space}.${key}`, Buffer.from(raw)); },
    async insertState(space, key, raw) {
      assert.equal(records.has(`${space}.${key}`), false);
      records.set(`${space}.${key}`, Buffer.from(raw));
    },
  } };
}

test('only exact acknowledged action follows current protected consent and accepted episode', async () => {
  const { tx } = store();
  const currentEpisode = async () => episodeId;
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100, currentEpisode });
  const read = changes => local.readAcceptedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode, ...changes });
  assert.equal(await read(), null);
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode });
  assert.deepEqual(await local.readPreparedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode }), { action, episodeId });
  await assert.rejects(local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action: { ...action, grantId: 'other-grant' }, episodeId, currentEpisode }));
  await assert.rejects(local.recordAcceptedLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, relayRevision: 2, currentEpisode }));
  await local.recordAcceptedLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, relayRevision: 1, currentEpisode });
  assert.deepEqual(await read(), { action, episodeId });
  assert.equal(await read({ generationId: 'a'.repeat(64) }), null);
  assert.equal(await read({ currentEpisode: async () => 'b'.repeat(64) }), null);
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId, expectedRevision: 1, nowMs: 101,
      currentEpisode: async () => null });
  assert.equal(await read(), null);
  assert.equal(await local.readPreparedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode }), null);
  const revoke = { ...action, state: 'revoked', revision: 2,
    communityDeviceId: '', grantId: '', issuedAtMs: 101,
    friendsSignature: 'C'.repeat(86), communitySignature: '' };
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action: revoke, episodeId, currentEpisode });
  assert.deepEqual(await local.readPreparedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode }),
  { action: revoke, episodeId });
  await assert.rejects(local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action: { ...revoke, friendsSignature: 'D'.repeat(86) },
      episodeId, currentEpisode }));
});

test('an unacknowledged active action cannot be replaced by revoke', async () => {
  const { tx } = store();
  const currentEpisode = async () => episodeId;
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100, currentEpisode });
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode });
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId, expectedRevision: 1, nowMs: 101,
      currentEpisode: async () => null });
  await assert.rejects(local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action: { ...action, state: 'revoked', revision: 2,
      communityDeviceId: '', grantId: '', issuedAtMs: 101,
      friendsSignature: 'C'.repeat(86), communitySignature: '' },
      episodeId, currentEpisode }));
});

test('expired active can be renewed only after verified absence', async () => {
  const { tx } = store(), currentEpisode = async () => episodeId;
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100, currentEpisode });
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode });
  const fresh = { ...action, issuedAtMs: 10001, expiresAtMs: 20001,
    friendsSignature: 'C'.repeat(86), communitySignature: 'D'.repeat(86) };
  const replace = (hostResult, nowMs) => local.replaceExpiredPreparedLocalSharedCommunityAction(tx,
    { consent: scope, previousAction: action, action: fresh, episodeId,
      currentEpisode, hostResult, nowMs });
  await assert.rejects(replace({ status: 'absent' }, 9999));
  await assert.rejects(replace({ status: 'active', revision: 1 }, 10001));
  await replace({ status: 'absent' }, 10002);
  assert.equal((await local.readPreparedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode }))?.action.friendsSignature,
  fresh.friendsSignature);
});

test('expired revoke needs exact accepted Host predecessor', async () => {
  const { tx } = store(), currentEpisode = async () => episodeId;
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100, currentEpisode });
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode });
  await local.recordAcceptedLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, relayRevision: 1, currentEpisode });
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'revoked', episodeId, expectedRevision: 1, nowMs: 101,
      currentEpisode: async () => null });
  const revoke = { ...action, state: 'revoked', revision: 2,
    communityDeviceId: '', grantId: '', issuedAtMs: 101, expiresAtMs: 10000,
    friendsSignature: 'C'.repeat(86), communitySignature: '' };
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action: revoke, episodeId, currentEpisode });
  const fresh = { ...revoke, issuedAtMs: 10001, expiresAtMs: 20001,
    friendsSignature: 'D'.repeat(86) };
  const replace = hostResult => local.replaceExpiredPreparedLocalSharedCommunityAction(tx,
    { consent: scope, previousAction: revoke, action: fresh, episodeId,
      currentEpisode, hostResult, nowMs: 10002 });
  await assert.rejects(replace({ status: 'active', actionDigest: 'e'.repeat(64) }));
  await assert.rejects(replace({ status: 'absent' }));
  await replace({ status: 'active', actionDigest: reader.sharedCommunityActionDigest(action) });
  assert.equal((await local.readPreparedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode }))?.action.friendsSignature,
  fresh.friendsSignature);
});

test('expired active in a new episode needs exact accepted prior active revision', async () => {
  const { tx } = store(), nextEpisode = 'b'.repeat(64);
  const currentEpisode = async () => nextEpisode;
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId, expectedRevision: 0, nowMs: 100,
      currentEpisode: async () => episodeId });
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, currentEpisode: async () => episodeId });
  await local.recordAcceptedLocalSharedCommunityAction(tx,
    { consent: scope, action, episodeId, relayRevision: 1,
      currentEpisode: async () => episodeId });
  await consent.stageSharedCommunityConsent(tx, scope,
    { state: 'active', episodeId: nextEpisode, expectedRevision: 1,
      nowMs: 101, currentEpisode });
  const pending = { ...action, revision: 2, issuedAtMs: 101,
    friendsSignature: 'C'.repeat(86) };
  await local.prepareLocalSharedCommunityAction(tx,
    { consent: scope, action: pending, episodeId: nextEpisode, currentEpisode });
  const fresh = { ...pending, issuedAtMs: 10001, expiresAtMs: 20001,
    friendsSignature: 'D'.repeat(86) };
  const replace = hostResult => local.replaceExpiredPreparedLocalSharedCommunityAction(tx,
    { consent: scope, previousAction: pending, action: fresh,
      episodeId: nextEpisode, currentEpisode, hostResult, nowMs: 10002 });
  await assert.rejects(replace({ status: 'absent' }));
  await assert.rejects(replace({ status: 'active', revision: 1, actionDigest: 'e'.repeat(64) }));
  await replace({ status: 'active', revision: 1,
    actionDigest: reader.sharedCommunityActionDigest(action) });
  assert.equal((await local.readPreparedLocalSharedCommunityAction(tx,
    { consent: scope, ...route, friendsDeviceId, currentEpisode }))?.action.friendsSignature,
  fresh.friendsSignature);
});
