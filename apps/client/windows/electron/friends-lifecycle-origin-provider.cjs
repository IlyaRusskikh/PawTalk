'use strict';

const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { stageLocalLifecycleOriginFromTransaction } = require('./friends-lifecycle-freshness.cjs');

// Main-only adapter for the optional acceptance hooks. The caller supplies its
// already selected, unlocked profile and current roster reader; no renderer
// data can create an origin. Failure leaves the friendship intact and later
// sync pending. The signed packet is saved in the acceptance transaction.
function createLocalLifecycleOriginProvider({ storage, rosters, deviceIdentity, readIdentity,
  localDeviceId }) {
  if (!storage || typeof rosters?.readStoredProof !== 'function' ||
      typeof deviceIdentity?.signLifecycleOrigin !== 'function' ||
      typeof readIdentity !== 'function') throw new TypeError('Invalid lifecycle origin provider');
  return async function recordLifecycleOrigin(tx, { localProfileId, peerProfileId, pair,
    nowMs, requireCurrent, rosterProof, expectedRosterHead }) {
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true ||
        !Number.isSafeInteger(nowMs) || nowMs <= 0) return false;
    const episodeId = acceptedFriendsEpisode(pair, localProfileId, peerProfileId);
    if (!episodeId) return false;
    const identity = await readIdentity();
    if (identity?.profileId !== localProfileId || !identity.profileKey || requireCurrent() !== true) return false;
    if (!rosterProof || typeof expectedRosterHead !== 'string') return false;
    const device = readSignedRosterDevice({ pinnedRoot: identity.profileKey, proof: rosterProof,
      deviceId: localDeviceId, nowMs });
    if (!device || device.rosterHead !== expectedRosterHead || requireCurrent() !== true) return false;
    const packet = await stageLocalLifecycleOriginFromTransaction(tx, { storage, localProfileId,
      peerProfileId, episodeId, rosterProof, nowMs, requireCurrent,
      sign: input => deviceIdentity.signLifecycleOrigin(input, { rosters, rosterProof, requireCurrent }) });
    return packet !== null && requireCurrent() === true;
  };
}

module.exports = { createLocalLifecycleOriginProvider };
