'use strict';

const { captureFriendsHistoryTransferText, friendsHistoryTextSnapshotDigest,
  readFriendsHistoryTextReview } = require('./friends-history-transfer.cjs');
const { splitPersistentOwnTextSegments } = require('./friends-persistent-own-text-segments.cjs');

// Review is a protected source projection, not a transfer authorization.
// Its exact digest and selected row keys are rechecked after native approval
// and on every protected retry of the final content-purpose packets.
async function capturePersistentOwnTextReview({ storage, profileId, peerId, approvalDigest,
  expiresAtMs, requireCurrent, clock = Date.now, selectedKeys }) {
  const captured = await captureFriendsHistoryTransferText({ storage, profileId, peerId,
    requireCurrent, clock, selectedKeys });
  if (captured?.status !== 'captured' || !captured.rows.length) return captured;
  const chosen = captured.rows;
  try { splitPersistentOwnTextSegments(chosen, approvalDigest, '0'.repeat(32)); }
  catch { return { status: 'too-large' }; }
  const review = readFriendsHistoryTextReview({ snapshotDigest: friendsHistoryTextSnapshotDigest(chosen),
    rowCount: chosen.length, expiresAtMs,
    selectedKeys: chosen.map(row => row.direction + '.' + row.messageId) },
  { sender: true, deadline: expiresAtMs });
  return review && requireCurrent() === true ? Object.freeze({ status: 'ready',
    ...review, excluded: captured.excluded }) : { status: 'unavailable' };
}

module.exports = { capturePersistentOwnTextReview };
