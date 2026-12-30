import assert from 'node:assert/strict';
import test from 'node:test';
import fanout from '../electron/friends-common-community-fanout.cjs';

const id = digit => digit.repeat(64);
class PublicKey {
  constructor(bytes) { this.bytes = bytes; }
  static deserialize(bytes) { return new PublicKey(Buffer.from(bytes)); }
  serialize() { return Buffer.from(this.bytes); }
}
const api = { PublicKey };
const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 1)]).toString('base64url');
const action = { version: 1, serverId: '1'.repeat(32), cutoverDigest: id('2'),
  relayId: id('3'), generationId: id('4'),
  ownerFriendsProfileId: id('5'), peerFriendsProfileId: id('6'),
  friendsDeviceId: id('7'), friendsRosterHead: id('8'),
  communityProfileId: id('9'), communityDeviceId: id('a'), grantId: 'grant-1',
  purpose: 'shared-community-card-v1', state: 'active', revision: 1,
  issuedAtMs: 100, expiresAtMs: 10000,
  friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };
const target = { peerDeviceId: id('b'), pin,
  routeBinding: { digest: id('c'), sendRevision: 1, receiveRevision: 2 },
  expiresAtMs: 8000 };
const scope = { localDeviceId: action.friendsDeviceId, rosterHead: id('e'),
  localRosterHead: action.friendsRosterHead,
  route: { relayId: action.relayId, generationId: action.generationId },
  targets: [target], requireCurrent: () => true, verifyTargets: async () => true };
const base = { api, consent: {}, action, episodeId: id('d'),
  profileId: action.ownerFriendsProfileId, peerId: action.peerFriendsProfileId,
  expectedPairRevision: 1, friendSinceMs: 50, currentEpisode: async () => id('d'),
  requireCurrent: () => true, packetTTL: 1000, clock: () => 200 };

test('fanout refuses partial or bootstrap targets before touching Signal storage', async () => {
  let touched = 0;
  const storage = { transaction: async work => work({}), delivery() { touched++; throw new Error('delivery'); } };
  const work = (selected, selectedAction = action) => fanout.stageSharedCommunityFanout({ ...base, storage, action: selectedAction,
    withTextRecipients: (_request, callback) => callback(selected) });
  assert.deepEqual(await work({ ...scope, targets: [] }), { status: 'unavailable' });
  assert.deepEqual(await work({ ...scope, targets: [{ ...target, bootstrapRole: 'initiator' }] }),
    { status: 'unavailable' });
  assert.deepEqual(await work({ ...scope, localRosterHead: id('f') }), { status: 'unavailable' });
  assert.equal(touched, 0);
  assert.deepEqual(await work(scope), { status: 'unavailable' });
  assert.equal(touched, 1);
  assert.deepEqual(await work(scope, { ...action, expiresAtMs: 150 }), { status: 'unavailable' });
  assert.equal(touched, 2);
});

test('fanout requires exact complete roster provider and active signed action', async () => {
  const storage = { transaction: async work => work({}), delivery: () => assert.fail('invalid fanout wrote storage') };
  assert.deepEqual(await fanout.stageSharedCommunityFanout({ ...base, storage,
    withTextRecipients: () => null, action: { ...action, state: 'revoked' } }),
  { status: 'unavailable' });
  assert.deepEqual(await fanout.stageSharedCommunityFanout({ ...base, storage,
    withTextRecipients: () => null }), { status: 'unavailable' });
});

test('sender cannot emit a control packet without a committed exact cohort', async () => {
  const storage = { transaction: work => work({ getState: async () => null }) };
  let routes = 0;
  const result = await fanout.sendSharedCommunityFanout({ ...base, storage,
    withTextRecipients: (_request, callback) => callback(scope),
    acquireRoute() { routes++; assert.fail('uncommitted batch opened a Relay route'); } });
  assert.deepEqual(result, { status: 'unavailable' });
  assert.equal(routes, 0);
});
