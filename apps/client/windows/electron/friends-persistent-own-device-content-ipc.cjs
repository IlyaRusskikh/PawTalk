'use strict';

const { randomBytes } = require('node:crypto');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { isOwnDeviceCategory } = require('./friends-own-device-categories.cjs');
const { persistentOwnDeviceContentConsentDigest: digest } =
  require('./friends-persistent-own-device-content-consent.cjs');
const { stagePersistentOwnDeviceContentVoteInTransaction: stageVote } =
  require('./friends-persistent-own-device-content-votes.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { readOwnDeviceRelayChoice, readOwnDeviceRelayRoster, acquireOwnDeviceRelayAdmission,
  sameOwnDeviceRelayRoute } = require('./friends-own-device-relay-choice.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });

function parseReview(text) {
  if (typeof text !== 'string' || text.length > 2400 || !text.length) return null;
  try {
    const value = JSON.parse(text);
    return JSON.stringify(value) === text && digest(value) ? value : null;
  } catch { return null; }
}

async function currentSnapshot({ scope, peerDeviceId, peerId, rosterHead, identity, devices, rosters, clock }) {
  if (![scope.profileId, scope.localDeviceId, peerDeviceId, peerId, rosterHead].every(id) ||
      scope.localDeviceId === peerDeviceId || scope.profileId === peerId || !scope.requireCurrent()) return null;
  const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
  if (roster?.rosterHead !== rosterHead || !roster.peers.includes(peerDeviceId)) return null;
  const deviceKeys = roster.proof.record.devices
    .filter(device => device.deviceId === scope.localDeviceId || device.deviceId === peerDeviceId)
    .sort((a, b) => a.deviceId.localeCompare(b.deviceId));
  if (deviceKeys.length !== 2) return null;
  const choice = await readOwnDeviceRelayChoice(scope, peerDeviceId);
  if (!choice.route) return null;
  const admission = await acquireOwnDeviceRelayAdmission(scope, choice.route, clock);
  if (!admission) return null;
  const pairStore = new FriendsPairStore({ storage: scope.storage, localProfileId: scope.profileId });
  const protectedFacts = await scope.storage.transaction(async tx => {
    const transport = await readTransport(tx, { profileId: scope.profileId, deviceId: scope.localDeviceId,
      peerDeviceId, route: choice.route, rosterHead, nowMs: clock() });
    const pair = (await pairStore.readPairFromTransaction(tx, scope.profileId, peerId))?.pair;
    const episodeId = pair && acceptedFriendsEpisode(pair, scope.profileId, peerId);
    return transport && episodeId ? { transport, episodeId } : null;
  });
  return protectedFacts && scope.requireCurrent() ? { roster, deviceKeys, choice, admission, ...protectedFacts } : null;
}

function exactTerms(terms, snapshot, scope, peerId, category) {
  const { transport, episodeId, choice, roster, deviceKeys } = snapshot;
  return terms.profileId === scope.profileId && terms.deviceIds.join('.') === deviceKeys.map(item => item.deviceId).join('.') &&
    terms.relayId === choice.route.relayId && terms.generationId === choice.route.generationId &&
    terms.origin === choice.route.origin && terms.tlsFingerprint === choice.route.tlsFingerprint &&
    terms.rosterHead === roster.rosterHead && terms.transportDigest === transport.approvalDigest &&
    terms.permissionRevisions.join('.') === transport.permissionRevisions.join('.') &&
    terms.category === category && terms.peerId === peerId && terms.episodeId === episodeId &&
    terms.expiresAtMs === transport.expiresAtMs;
}

// First device creates a bounded review code. The other device imports the
// exact terms and signs them independently. Votes travel via the protected
// content lane after both devices have their own Host-authorized transport.
function registerPersistentOwnDeviceContentVoteIPC({ ipcMain, authorized, captureDocument, captureForeground,
  withSelectionAccess, identity, devices, rosters, confirmVote, onChanged,
  enabled = false, clock = Date.now }) {
  let applying = false;
  ipcMain.handle('friends-persistent-own-device-content-vote', async (event, profileId, peerDeviceId,
    rosterHead, peerId, category, reviewText = null, ...extra) => {
    authorized(event);
    if (!enabled || applying || extra.length || ![profileId, peerDeviceId, rosterHead, peerId].every(id) ||
        !isOwnDeviceCategory(category) || !['text-history', 'thumbnail', 'poll', 'checklist'].includes(category) ||
        (reviewText !== null && !parseReview(reviewText)) || typeof confirmVote !== 'function') return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const initial = await withSelectionAccess(scope => currentSnapshot({ scope, peerDeviceId, peerId,
        rosterHead, identity, devices, rosters, clock }));
      authorized(event); document(); foreground();
      if (!initial) return unavailable;
      const terms = reviewText ? parseReview(reviewText) : {
        profileId, deviceIds: initial.deviceKeys.map(item => item.deviceId),
        relayId: initial.choice.route.relayId, generationId: initial.choice.route.generationId,
        origin: initial.choice.route.origin, tlsFingerprint: initial.choice.route.tlsFingerprint,
        rosterHead, transportDigest: initial.transport.approvalDigest,
        permissionRevisions: initial.transport.permissionRevisions,
        category, peerId, episodeId: initial.episodeId,
        nonce: randomBytes(32).toString('hex'), expiresAtMs: initial.transport.expiresAtMs,
      };
      if (!digest(terms) || !exactTerms(terms, initial, { profileId }, peerId, category)) return unavailable;
      const approvalDigest = digest(terms);
      if (await confirmVote({ terms, approvalDigest, peerDeviceId, localDeviceId: initial.roster.local.deviceId }) !== true) {
        return { status: 'cancelled' };
      }
      authorized(event); document();
      const focused = captureForeground();
      const stored = await withSelectionAccess(async lease => {
        const current = () => {
          try { document(); focused(); return lease.requireCurrent(); } catch { return false; }
        };
        const scope = { ...lease, requireCurrent: current };
        const latest = await currentSnapshot({ scope, peerDeviceId, peerId, rosterHead, identity, devices, rosters, clock });
        if (!latest || !exactTerms(terms, latest, scope, peerId, category) ||
            latest.choice.revision !== initial.choice.revision ||
            !sameOwnDeviceRelayRoute(latest.choice.route, initial.choice.route) ||
            latest.admission.revision !== initial.admission.revision) return null;
        const vote = await devices.signPersistentOwnDeviceContentVote({ terms,
          localDeviceId: scope.localDeviceId, reviewedDigest: approvalDigest,
          clock, signal: scope.signal, withCurrent: work => work(current) });
        if (!vote || !current()) return null;
        return scope.storage.transaction(async tx => {
          const held = await readTransport(tx, { profileId, deviceId: scope.localDeviceId,
            peerDeviceId, route: latest.choice.route, rosterHead, nowMs: clock() });
          const pair = (await new FriendsPairStore({ storage: scope.storage, localProfileId: profileId })
            .readPairFromTransaction(tx, profileId, peerId))?.pair;
          if (!held || held.approvalDigest !== terms.transportDigest ||
              acceptedFriendsEpisode(pair, profileId, peerId) !== terms.episodeId || !current()) return null;
          return stageVote(tx, { terms, localDeviceId: scope.localDeviceId,
            deviceKeys: latest.deviceKeys, requireCurrent: () => current() &&
              clock() < terms.expiresAtMs, nowMs: clock() }, vote);
        }, current);
      });
      authorized(event); document(); focused();
      if (!stored) return unavailable;
      onChanged?.(peerDeviceId);
      return { status: 'signed', code: JSON.stringify(terms), approvalDigest };
    } catch { return locked; }
    finally { applying = false; }
  });
}

module.exports = { registerPersistentOwnDeviceContentVoteIPC, parsePersistentOwnDeviceContentReview: parseReview,
  readCurrentPersistentOwnDeviceContentSnapshot: currentSnapshot,
  matchesCurrentPersistentOwnDeviceContentTerms: exactTerms };
