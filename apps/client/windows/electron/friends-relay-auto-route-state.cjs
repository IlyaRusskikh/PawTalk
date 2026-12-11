'use strict';

const { readProposedRelayRoute, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');

const namespace = 'friends-relay-auto-route-state';
const invalid = Object.freeze({ invalid: true });
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const revision = value => Number.isSafeInteger(value) && value > 0;
const key = (profileId, peerId) => profileId + '.' + peerId;

async function readActiveAutoRoute(tx, { profileId, peerId, friendSinceMs, pairRevision }) {
  if (!id(profileId) || !id(peerId) || profileId === peerId || !revision(friendSinceMs) || !revision(pairRevision)) return null;
  const raw = await tx.getState(namespace, key(profileId, peerId));
  if (raw === null) return null;
  let state;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 1024) return invalid;
    state = JSON.parse(raw.toString('utf8'));
  } catch { return invalid; }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
  if (state?.v !== 1 || !id(state.localDeviceId) || !id(state.peerDeviceId) ||
      !id(state.localRosterHead) || !id(state.peerRosterHead) || !revision(state.selectionRevision) ||
      state.friendSinceMs !== friendSinceMs || state.pairRevision !== pairRevision ||
      !readProposedRelayRoute(state.primary) || !readProposedRelayRoute(state.standby) ||
      sameProposalRoute(state.primary, state.standby)) return invalid;
  const selected = await readFriendsRelaySelectionFromTransaction(tx, { localProfileId: profileId,
    localDeviceId: state.localDeviceId, peerProfileId: peerId });
  if (selected.revision !== state.selectionRevision || !sameProposalRoute(selected.route, state.primary)) return invalid;
  return state;
}

async function markActiveAutoRoute(tx, { profileId, peerId, audience, lease }) {
  const primary = readProposedRelayRoute(audience?.route);
  const standby = readProposedRelayRoute(lease?.route);
  const state = { v: 1, localDeviceId: audience?.localDeviceId, peerDeviceId: audience?.targets?.[0]?.peerDeviceId,
    localRosterHead: audience?.localRosterHead, peerRosterHead: audience?.rosterHead,
    selectionRevision: audience?.selectionRevision, friendSinceMs: audience?.friendSinceMs,
    pairRevision: audience?.pairRevision, primary, standby };
  if (![profileId, peerId, state.localDeviceId, state.peerDeviceId, state.localRosterHead, state.peerRosterHead].every(id) ||
      !revision(state.selectionRevision) || !revision(state.friendSinceMs) || !revision(state.pairRevision) ||
      audience.targets.length !== 1 || !primary || !standby || sameProposalRoute(primary, standby)) return false;
  const selected = await readFriendsRelaySelectionFromTransaction(tx, { localProfileId: profileId,
    localDeviceId: state.localDeviceId, peerProfileId: peerId });
  if (selected.revision !== state.selectionRevision || !sameProposalRoute(selected.route, primary)) return false;
  const existing = await tx.getState(namespace, key(profileId, peerId));
  if (existing !== null) {
    if (Buffer.isBuffer(existing)) existing.fill(0);
    return false;
  }
  const bytes = Buffer.from(JSON.stringify(state));
  try { await tx.putState(namespace, key(profileId, peerId), bytes); }
  finally { bytes.fill(0); }
  return true;
}

async function clearActiveAutoRoute(tx, { profileId, peerId, friendSinceMs, pairRevision }, expected) {
  const current = await readActiveAutoRoute(tx, { profileId, peerId, friendSinceMs, pairRevision });
  if (!current || !expected || JSON.stringify(current) !== JSON.stringify(expected)) return false;
  await tx.removeState(namespace, key(profileId, peerId));
  return true;
}

module.exports = { readActiveAutoRoute, markActiveAutoRoute, clearActiveAutoRoute };
