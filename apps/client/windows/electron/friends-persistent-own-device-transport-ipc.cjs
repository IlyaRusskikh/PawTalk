'use strict';

const { permanentOwnDevicePairDigest } = require('./friends-permanent-own-device-pair.cjs');
const { isFriendsDeviceId, sameOwnDeviceRelayRoute, readOwnDeviceRelayChoice, readOwnDeviceRelayRoster,
  retainOwnDeviceRelayChoice, withOwnDeviceRelayRoster, acquireOwnDeviceRelayAdmission } =
  require('./friends-own-device-relay-choice.cjs');

const revisionFloor = 2 ** 50;
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });

function parseReview(text) {
  if (typeof text !== 'string' || text.length > 1800) return null;
  let value;
  try { value = JSON.parse(text); } catch { return null; }
  // Canonical input also rejects duplicate JSON keys and hidden appended data.
  if (JSON.stringify(value) !== text || !permanentOwnDevicePairDigest(value) ||
      value.category !== 'content-transfer-v2' || value.permissionRevisions?.[0] !== revisionFloor ||
      value.permissionRevisions?.[1] !== revisionFloor) return null;
  return value;
}

async function reviewCurrentPair({ scope, peerDeviceId, rosterHead, terms, identity, devices, rosters, clock }) {
  if (scope.localDeviceId === peerDeviceId || scope.profileId !== terms.profileId || !scope.requireCurrent()) return null;
  const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
  if (roster?.rosterHead !== rosterHead || !roster.peers.includes(peerDeviceId) ||
      terms.rosterHead !== rosterHead || terms.deviceIds.join('.') !==
        [scope.localDeviceId, peerDeviceId].sort().join('.')) return null;
  const selected = await readOwnDeviceRelayChoice(scope, peerDeviceId);
  const route = selected.route;
  if (!route || ['relayId', 'generationId'].some(field =>
    terms[field] !== route[field])) return null;
  const admission = await acquireOwnDeviceRelayAdmission(scope, route, clock);
  if (!admission) return null;
  const expiresAtMs = Math.min(roster.expiresAtMs, admission.expiresAtMs);
  if (admission.grant.grantId !== terms.grantIds[terms.deviceIds.indexOf(scope.localDeviceId)] ||
      terms.expiresAtMs > expiresAtMs ||
      terms.confirmUntilMs <= clock()) return null;
  return admission.lease.withCurrentGrant(admission.grant, isGrantCurrent =>
    retainOwnDeviceRelayChoice(scope, peerDeviceId, selected, () =>
      withOwnDeviceRelayRoster({ scope, rosters, roster, peerDeviceId, clock }, requireRoster =>
        isGrantCurrent() && requireRoster() && scope.requireCurrent() ?
          { selected, roster, admission, expiresAtMs } : null)));
}

function registerPersistentOwnDeviceTransportVoteIPC({ ipcMain, authorized, captureDocument, captureForeground,
  withSelectionAccess, identity, devices, rosters, confirmVote, enabled = false, clock = Date.now }) {
  let applying = false;
  ipcMain.handle('friends-persistent-own-device-transport-vote', async (event, profileId, peerDeviceId,
    rosterHead, reviewText, ...extra) => {
    authorized(event);
    if (!enabled || applying || extra.length || ![profileId, peerDeviceId, rosterHead].every(isFriendsDeviceId) ||
        typeof confirmVote !== 'function') return unavailable;
    const terms = parseReview(reviewText);
    if (!terms || terms.profileId !== profileId) return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const review = await withSelectionAccess(scope => reviewCurrentPair({ scope, peerDeviceId,
        rosterHead, terms, identity, devices, rosters, clock }));
      authorized(event);
      document();
      foreground();
      if (!review) return unavailable;
      const digest = permanentOwnDevicePairDigest(terms);
      if (await confirmVote({ terms, digest, route: review.selected.route,
        peerDeviceId, localDeviceId: review.roster.local.deviceId }) !== true) {
        return { status: 'cancelled' };
      }
      authorized(event);
      document();
      const focused = captureForeground();
      const signed = await withSelectionAccess(async lease => {
        const current = () => {
          try { document(); focused(); return lease.requireCurrent(); } catch { return false; }
        };
        if (lease.profileId !== profileId || lease.localDeviceId !== review.roster.local.deviceId || !current()) return null;
        const scope = { ...lease, requireCurrent: current };
        const latest = await reviewCurrentPair({ scope, peerDeviceId, rosterHead, terms, identity, devices, rosters, clock });
        if (!latest || latest.selected.revision !== review.selected.revision ||
            !sameOwnDeviceRelayRoute(latest.selected.route, review.selected.route) ||
            latest.admission.revision !== review.admission.revision || latest.roster.rosterHead !== review.roster.rosterHead) return null;
        const admission = await acquireOwnDeviceRelayAdmission(scope, latest.selected.route, clock);
        if (!admission) return null;
        return admission.lease.withCurrentGrant(admission.grant, isGrantCurrent =>
            retainOwnDeviceRelayChoice(scope, peerDeviceId, latest.selected, () =>
              withOwnDeviceRelayRoster({ scope, rosters, roster: latest.roster, peerDeviceId, clock }, requireRoster =>
                devices.signPermanentOwnDeviceConfirmation({ terms, reviewedDigest: digest, clock, signal: scope.signal,
                  expected: { relayId: terms.relayId, generationId: terms.generationId, profileId,
                    rosterHead, grantId: admission.grant.grantId, expiresAtMs: latest.expiresAtMs,
                    deviceId: scope.localDeviceId, peerDeviceId, permissionRevisions: [revisionFloor, revisionFloor] },
                  withCurrent: work => work(() => current() && isGrantCurrent() && requireRoster()),
                }))));
      });
      authorized(event);
      document();
      focused();
      return signed?.digest === digest && signed.deviceId === review.roster.local.deviceId
        ? { status: 'signed', code: JSON.stringify({ version: 1, terms, vote: signed }) } : unavailable;
    } catch { return locked; }
    finally { applying = false; }
  });
}

module.exports = { registerPersistentOwnDeviceTransportVoteIPC, parsePersistentOwnDeviceTransportReview: parseReview };
