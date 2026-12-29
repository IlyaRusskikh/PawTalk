import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import inbox from '../electron/friends-native-direct-inbox.cjs';
import pairsModule from '../electron/friends-pair-store.cjs';
import roots from '../electron/friends-root-public.cjs';
import episodes from '../electron/friends-accepted-episode.cjs';

const id = digit => digit.repeat(64);

test('stock typing derives an absent route episode from the current protected friendship', async () => {
  const profileId = id('1');
  const peerRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const peerProfileId = roots.friendsProfileIdForRoot(peerRoot);
  const rows = new Map();
  const storage = { transaction: work => work({
    getState(namespace, key) { const saved = rows.get(namespace + '.' + key); return saved ? Buffer.from(saved) : null; },
    putState(namespace, key, bytes) { rows.set(namespace + '.' + key, Buffer.from(bytes)); },
    insertState(namespace, key, bytes) {
      assert.equal(rows.has(namespace + '.' + key), false);
      rows.set(namespace + '.' + key, Buffer.from(bytes));
    },
  }) };
  const pairs = new pairsModule.FriendsPairStore({ storage, localProfileId: profileId });
  const confirmed = { peerRoot, peerTrust: 'tofu', pair: { localProfileId: profileId,
    peerProfileId, blocked: false, friendSinceMs: 100, changedAtMs: 100,
    closedThroughMs: 0, revision: 1, requests: [{ requestId: id('e'), requestDigest: id('d'),
      issuedAtMs: 99, expiresAtMs: 1000, senderProfileId: profileId,
      recipientProfileId: peerProfileId, status: 'accepted' }] } };
  assert.equal(await pairs.compareAndSetPair(profileId, peerProfileId, null, confirmed), true);
  const episodeId = episodes.acceptedFriendsEpisode(confirmed.pair, profileId, peerProfileId);
  const context = { friendSinceMs: 100, pairRevision: 1 };
  let live = true;
  let grant = true;
  const read = next => storage.transaction(tx => inbox.readCurrentTypingEpisodeFromTransaction(tx, {
    pairs, profileId, peerProfileId, context: next ?? context,
    verifyPair: async () => grant, requireCurrent: () => live,
  }));
  assert.equal(await read(), episodeId);
  assert.equal(await read({ ...context, episodeId }), episodeId);
  assert.equal(await read({ ...context, episodeId: id('f') }), null);
  assert.equal(await read({ ...context, pairRevision: 2 }), null);
  grant = false;
  assert.equal(await read(), null);
  grant = true;
  live = false;
  assert.equal(await read(), null);
});
