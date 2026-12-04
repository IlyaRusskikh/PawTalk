'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { isValidDMFriendshipState } = require('../../../../shared/dm-friendship.mjs');

// Request digests identify the exact signed requests admitted by the private
// friendship reducer. Local receipt times and revisions can differ across
// devices. Crossed requests contribute both exact accepted rows or none.
function acceptedFriendsEpisode(pair, profileId, peerId) {
  if (!isValidDMFriendshipState(pair, profileId, peerId) || pair.blocked || pair.friendSinceMs === null) return null;
  const accepted = pair.requests.filter(request => request.status === 'accepted')
    .sort((left, right) => left.requestId < right.requestId ? -1 : 1);
  return digestAcceptedFriendsRequests(profileId, peerId, accepted);
}

// The caller authenticates the requests and supplies them in request-ID order.
function digestAcceptedFriendsRequests(profileId, peerId, accepted) {
  const participants = [profileId, peerId].sort();
  return createHash('sha256').update(signatureFrame('pawtalk-friends-accepted-episode-v1', ...participants,
    ...accepted.flatMap(({ requestId, requestDigest, senderProfileId, recipientProfileId }) =>
      [requestId, requestDigest, senderProfileId, recipientProfileId]))).digest('hex');
}

module.exports = { acceptedFriendsEpisode, digestAcceptedFriendsRequests };
