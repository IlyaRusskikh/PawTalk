'use strict';

// The proof provider supplies a candidate record for an already pinned friend.
// This checks Friends roster membership only. Signal key authorization and
// Relay route authorization remain distinct inputs to message delivery. The
// result is a snapshot. Consumers must fence these revisions at use.
async function readTrustedFriendsDevice({
  pairs, rosters, readRosterProof, localProfileId, peerProfileId, deviceId, nowMs = Date.now, signal,
}) {
  signal?.throwIfAborted();
  const pinned = await pairs.readPair(localProfileId, peerProfileId);
  signal?.throwIfAborted();
  if (!pinned || pinned.pair.blocked || pinned.pair.friendSinceMs === null) return null;

  const { peerRoot, pair: { revision, changedAtMs } } = pinned;
  const started = nowMs();
  if (!Number.isSafeInteger(started) || started < changedAtMs) return null;
  const proof = await readRosterProof({ localProfileId, peerProfileId, pinnedRoot: peerRoot, signal });
  signal?.throwIfAborted();
  if (!proof) return null;
  const observed = nowMs();
  if (!Number.isSafeInteger(observed) || observed < started) return null;
  const device = await rosters.readCurrentDevice({ localProfileId, pinnedRoot: peerRoot, proof, deviceId, nowMs: observed });
  signal?.throwIfAborted();
  if (!device) return null;

  const current = await pairs.readPair(localProfileId, peerProfileId);
  signal?.throwIfAborted();
  const confirmed = nowMs();
  if (!Number.isSafeInteger(confirmed) || confirmed < observed) return null;
  if (!current || current.peerRoot !== peerRoot || current.pair.revision !== revision ||
      current.pair.blocked || current.pair.friendSinceMs === null || device.expiresAtMs <= confirmed) return null;
  return Object.freeze({ ...device, peerProfileId, pairRevision: revision });
}

module.exports = { readTrustedFriendsDevice };
