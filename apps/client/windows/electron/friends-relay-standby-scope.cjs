'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { captureFriendsRelayCandidatePolicy, readFriendsRelayCandidatePolicyFromTransaction,
  readFriendsRelayPolicyFromTransaction } = require('./friends-relay-policy.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { readCurrentFriendsRelayAdmissionRecordFromTransaction } = require('./friends-relay-admissions.cjs');
const { sameProposalRoute } = require('./dm-relay-route-proposal.cjs');

async function acquireFriendsRelayStandby({ storage, profileId, deviceId, peerId, peerDeviceId, route, signal, requireCurrent,
  anchor, binding }, { acquireIdentity, clock }) {
  if (!anchor || !sameProposalRoute(anchor.proof.route, route)) return null;
  const policy = captureFriendsRelayCandidatePolicy(profileId);
  const lifetime = AbortSignal.any([signal, policy.signal]);
  const pairStore = new FriendsPairStore({ storage, localProfileId: profileId });
  let observedAt = 0;
  function readTime() {
    if (lifetime.aborted || policy.current() !== true || requireCurrent() !== true) return null;
    const time = clock();
    if (!Number.isSafeInteger(time) || time <= 0 || time < observedAt || time >= anchor.proof.expiresAtMs ||
        time >= anchor.grantExpiresAtMs) return null;
    observedAt = time;
    return time;
  }
  function pairMatches(value, at) {
    const pair = value?.pair;
    return !!pair && !pair.blocked && pair.changedAtMs <= at && pair.revision === anchor.pairRevision &&
      pair.friendSinceMs === anchor.friendSinceMs && acceptedFriendsEpisode(pair, profileId, peerId) === anchor.proof.episodeId;
  }
  const first = await pairStore.readPair(profileId, peerId);
  const at = readTime();
  if (at === null || !pairMatches(first, at)) return null;
  const peerRoot = first.peerRoot;
  const identity = await acquireIdentity({ profileId, deviceId, peerId, peerDeviceId, peerRoot, anchor,
    requireCurrent: () => readTime() !== null });
  if (!identity || readTime() === null) return null;
  const expiresAtMs = Math.min(identity.expiresAtMs, anchor.proof.expiresAtMs, anchor.grantExpiresAtMs);
  function live() {
    const now = readTime();
    return now !== null && now < expiresAtMs;
  }
  async function verify(tx) {
    const now = readTime();
    if (now === null || now >= expiresAtMs) return false;
    const pair = await pairStore.readPairFromTransaction(tx, profileId, peerId);
    const settings = await readFriendsRelayCandidatePolicyFromTransaction(tx, profileId);
    const { deniedRelayIds } = await readFriendsRelayPolicyFromTransaction(tx, profileId);
    const selection = await readFriendsRelaySelectionFromTransaction(tx, { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId });
    const admission = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx, { profileId, deviceId, route, nowMs: now });
    return pairMatches(pair, now) && pair.peerRoot === peerRoot && settings.enabled && settings.revision === anchor.policyRevision &&
      !deniedRelayIds.includes(route.relayId) && selection.revision === anchor.primaryRevision &&
      sameProposalRoute(selection.route, anchor.primary) && admission?.revision === anchor.grantRevision &&
      admission.result.grantId === anchor.grantId && admission.result.expiresAtMs === anchor.grantExpiresAtMs && live();
  }
  if (!live()) return null;
  const withAuthority = work => live() ? identity.withCurrent(work) : null;
  const withCurrent = work => withAuthority(() => storage.transaction(async tx => {
    return await verify(tx) ? work(tx) : null;
  }, () => { if (!live()) throw new Error('Standby authority changed'); }));
  if (await withCurrent(() => true) !== true) return null;
  const context = Object.freeze({ localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId,
    route: anchor.primary, selectionRevision: anchor.primaryRevision, pairRevision: anchor.pairRevision,
    friendSinceMs: anchor.friendSinceMs });
  return Object.freeze({ binding, proof: anchor.proof, anchor, expiresAtMs, signal: lifetime,
    carrier: Object.freeze({ context, pin: anchor.pin, localRosterHead: anchor.localRosterHead,
      peerDevice: identity.peerDevice, peerDeviceCount: identity.peerDeviceCount }),
    withCurrent, withAuthority, verify });
}

module.exports = { acquireFriendsRelayStandby };
