'use strict';

const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { readLifecycleOriginFromTransaction, stageLocalLifecycleOriginFromTransaction } = require('./friends-lifecycle-freshness.cjs');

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

// A verified sibling may install the accepted episode after the original
// acceptance transaction. Sign only this device profile's own origin under
// the current roster; the peer's origin still has to arrive from the peer.
async function ensureSiblingLocalLifecycleOrigin({ storage, identity, devices, rosters,
  profileId, deviceId, peerId, episodeId, rosterHead, requireCurrent, clock = Date.now }) {
  if (typeof storage?.transaction !== 'function' || typeof identity?.get !== 'function' ||
      typeof devices?.signLifecycleOrigin !== 'function' ||
      typeof rosters?.readStoredProof !== 'function' || typeof rosters?.readCurrentDevice !== 'function' ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function' || requireCurrent() !== true) return false;
  const nowMs = clock();
  const root = await identity.get();
  if (root?.profileId !== profileId || !root.profileKey || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
      requireCurrent() !== true) return false;
  const rosterProof = await rosters.readStoredProof({ localProfileId: profileId,
    pinnedRoot: root.profileKey, nowMs });
  const currentDevice = rosterProof && await rosters.readCurrentDevice({ localProfileId: profileId,
    pinnedRoot: root.profileKey, deviceId, proof: rosterProof, nowMs });
  if (currentDevice?.rosterHead !== rosterHead || requireCurrent() !== true) return false;
  const record = createLocalLifecycleOriginProvider({ storage, rosters, deviceIdentity: devices,
    readIdentity: () => identity.get(), localDeviceId: deviceId });
  return storage.transaction(async tx => {
    if (requireCurrent() !== true) return false;
    const snapshot = await new FriendsPairStore({ storage, localProfileId: profileId })
      .readPairFromTransaction(tx, profileId, peerId);
    if (!snapshot?.pair || snapshot.pair.blocked ||
        acceptedFriendsEpisode(snapshot.pair, profileId, peerId) !== episodeId) return false;
    const previous = await readLifecycleOriginFromTransaction(tx, { profileId: peerId, peerId: profileId, episodeId });
    if (previous) return true;
    return record(tx, { localProfileId: profileId, peerProfileId: peerId, pair: snapshot.pair,
      nowMs, requireCurrent, rosterProof, expectedRosterHead: rosterHead });
  }, () => { if (requireCurrent() !== true) throw new Error('Sibling lifecycle origin scope expired'); });
}

module.exports = { createLocalLifecycleOriginProvider, ensureSiblingLocalLifecycleOrigin };
