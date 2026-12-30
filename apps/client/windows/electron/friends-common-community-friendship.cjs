'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { readFriendsRelationshipEvidenceFromTransaction } = require('./friends-relationship-proof.cjs');
const { readLocalFriendsClosedPairFromTransaction } = require('./friends-relationship-closure.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// A pair row is insufficient: this read also requires the original signed
// request/acceptance episode and the independent local closure fence.
async function readCurrentSharedCommunityFriendship(tx, { storage, localProfileId,
  peerProfileId, localRoot, nowMs }) {
  if (!id(localProfileId) || !id(peerProfileId) || localProfileId === peerProfileId ||
      friendsProfileIdForRoot(localRoot) !== localProfileId ||
      !Number.isSafeInteger(nowMs) || nowMs < 1) return null;
  const saved = await new FriendsPairStore({ storage, localProfileId })
    .readPairFromTransaction(tx, localProfileId, peerProfileId);
  const pair = saved?.pair;
  const episodeId = pair && acceptedFriendsEpisode(pair, localProfileId, peerProfileId);
  if (!id(episodeId) || pair.changedAtMs > nowMs ||
      saved.peerRoot === localRoot || friendsProfileIdForRoot(saved.peerRoot) !== peerProfileId) return null;
  const closed = await readLocalFriendsClosedPairFromTransaction(tx, { localProfileId, peerProfileId });
  if (closed?.episodeId === episodeId) return null;
  const evidence = await readFriendsRelationshipEvidenceFromTransaction(tx,
    { localProfileId, peerProfileId, pair, nowMs });
  if (evidence?.episodeId !== episodeId || !evidence.requests.every(({ request, acceptance }) => {
    const senderRoot = request.senderProfileId === localProfileId ? localRoot : saved.peerRoot;
    const actorRoot = request.senderProfileId === localProfileId ? saved.peerRoot : localRoot;
    return request.senderRoot === senderRoot && (!acceptance || acceptance.actorRoot === actorRoot) &&
      [localProfileId, peerProfileId].includes(request.senderProfileId);
  })) return null;
  return Object.freeze({ episodeId, pairRevision: pair.revision,
    friendSinceMs: pair.friendSinceMs, peerRoot: saved.peerRoot });
}

module.exports = { readCurrentSharedCommunityFriendship };
