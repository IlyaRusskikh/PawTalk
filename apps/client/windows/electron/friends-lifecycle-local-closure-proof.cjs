'use strict';

const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readLocalFriendsClosedPairFromTransaction } = require('./friends-relationship-closure.cjs');
const { readSignedLifecycleClosuresFromTransaction, entryDigest } = require('./friends-lifecycle-journal.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// For the sender only. The recipient's imported author ledger must be checked
// separately; a sender cannot manufacture recipient-side authority here.
async function verifyLocalLifecycleClosureFromTransaction(tx, { storage, profileId, peerId, deviceId,
  episodeId, evidence, currentRosterProof, nowMs, requireCurrent }) {
  if (!storage || ![profileId, peerId, deviceId, episodeId].every(hex) || profileId === peerId ||
      !Number.isSafeInteger(nowMs) || nowMs <= 0 || typeof requireCurrent !== 'function' ||
      requireCurrent() !== true || evidence?.kind !== 'closure' || Object.keys(evidence).length !== 2) return null;
  const entry = evidence.entry;
  if (entry?.profileId !== profileId || entry.peerId !== peerId || entry.deviceId !== deviceId ||
      entry.episodeId !== episodeId || !['remove', 'block'].includes(entry.action)) return null;
  let current;
  try {
    if (friendsProfileIdForRoot(currentRosterProof?.root) !== profileId) return null;
    current = readSignedRosterDevice({ pinnedRoot: currentRosterProof.root, proof: currentRosterProof,
      deviceId, nowMs });
  } catch { return null; }
  if (!current || current.rosterHead !== entry.rosterHead || current.deviceKey !== entry.deviceKey ||
      requireCurrent() !== true) return null;
  const journal = await readSignedLifecycleClosuresFromTransaction(tx, { profileId, deviceId, peerId });
  if (!journal?.length || entryDigest(journal.at(-1)) !== entryDigest(entry) || requireCurrent() !== true) return null;
  const closed = await readLocalFriendsClosedPairFromTransaction(tx, { localProfileId: profileId, peerProfileId: peerId });
  const snapshot = await new FriendsPairStore({ storage, localProfileId: profileId })
    .readPairFromTransaction(tx, profileId, peerId);
  if (closed?.episodeId !== episodeId || closed.revision !== entry.pairRevision ||
      snapshot?.pair?.revision !== entry.pairRevision || snapshot.pair.friendSinceMs !== null ||
      snapshot.pair.blocked !== (entry.action === 'block') || requireCurrent() !== true) return null;
  return Object.freeze({ entry, digest: entryDigest(entry) });
}

module.exports = { verifyLocalLifecycleClosureFromTransaction };
