'use strict';

const { randomBytes } = require('node:crypto');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { isFriendsDeviceId, sameOwnDeviceRelayRoute, readOwnDeviceRelayChoice, readOwnDeviceRelayRoster, withOwnDeviceRelayRoster,
  acquireOwnDeviceRelayAdmission, changeOwnDeviceRelayChoice } = require('./friends-own-device-relay-choice.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const validToken = value => typeof value === 'string' && value.length === 32 && !/[^0-9a-f]/.test(value);
const token = () => randomBytes(16).toString('hex');
const previewLifetimeMs = 30_000;

function registerFriendsOwnDeviceRelayIPC({ ipcMain, authorized, captureDocument, captureForeground, captureAccess,
  withSelectionAccess, identity, devices, rosters, confirmChoice, onChanged, readStatus,
  contentVoteEnabled = false, clock = Date.now }) {
  let epoch = 0;
  let active;
  let applying = false;
  const clear = () => { epoch++; active = undefined; };

  ipcMain.handle('friends-own-device-relay-list', async (event, profileId, peerDeviceId, rosterHead, cursor = null, ...extra) => {
    authorized(event);
    if (applying || extra.length || ![profileId, peerDeviceId, rosterHead].every(isFriendsDeviceId) ||
        (cursor !== null && !validToken(cursor))) return unavailable;
    const previous = active;
    const now = clock();
    if (cursor !== null && (previous?.cursor !== cursor || previous.profileId !== profileId ||
        previous.peerDeviceId !== peerDeviceId || previous.rosterHead !== rosterHead || !Number.isSafeInteger(now) ||
        now < previous.issuedAtMs || now >= previous.expiresAtMs)) return unavailable;
    clear();
    const turn = epoch;
    let access;
    let document;
    let foreground;
    function current() {
      try { foreground(); access(); document(); return true; } catch { return false; }
    }
    try {
      access = captureAccess();
      document = captureDocument(event);
      foreground = captureForeground();
      if (cursor !== null) {
        previous.access();
        previous.document();
        previous.foreground();
      }
      const data = await withSelectionAccess(async scope => {
        if (scope.profileId !== profileId || scope.localDeviceId === peerDeviceId || !scope.requireCurrent()) return null;
        const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
        if (roster?.rosterHead !== rosterHead || !roster.peers.includes(peerDeviceId) ||
            (previous && cursor !== null && previous.localDeviceId !== scope.localDeviceId)) return null;
        const expected = await readOwnDeviceRelayChoice(scope, peerDeviceId);
        const admissions = new FriendsRelayAdmissions({ storage: scope.storage, profileId, clock });
        const page = await admissions.listCurrentRoutes({ deviceId: scope.localDeviceId,
          cursor: cursor === null ? null : previous.nextPage, requireCurrent: () => current() && scope.requireCurrent(), signal: scope.signal });
        if (!page) return null;
        const choices = [];
        for (const route of page.routes) {
          if (!current() || !scope.requireCurrent()) return null;
          const admitted = await acquireOwnDeviceRelayAdmission(scope, route, clock);
          if (admitted) choices.push({ route, revision: admitted.revision, expiresAtMs: admitted.expiresAtMs });
        }
        const selected = expected.route && await acquireOwnDeviceRelayAdmission(scope, expected.route, clock);
        return withOwnDeviceRelayRoster({ scope, rosters, roster, peerDeviceId, clock }, () => ({
          expected, choices, selected: selected ? expected.route : null,
          nextPage: page.nextCursor, localDeviceId: scope.localDeviceId, rosterExpiresAtMs: roster.expiresAtMs,
        }));
      });
      authorized(event);
      if (!current()) return locked;
      if (!data || turn !== epoch) return unavailable;
      const { choices, expected, selected, nextPage, localDeviceId, rosterExpiresAtMs } = data;
      const started = clock();
      const expiresAtMs = Math.min(started + previewLifetimeMs, rosterExpiresAtMs);
      if (!Number.isSafeInteger(started) || !Number.isSafeInteger(expiresAtMs) || started < now || started >= expiresAtMs) return unavailable;
      const candidates = new Map(choices.filter(choice => choice.expiresAtMs > started)
        .map(choice => [token(), choice]));
      const clearToken = expected.route ? token() : null;
      if (clearToken) candidates.set(clearToken, { route: null, expiresAtMs });
      const nextCursor = nextPage === null ? null : token();
      active = { profileId, localDeviceId, peerDeviceId, rosterHead, expected, issuedAtMs: started, expiresAtMs, access, document,
        foreground, candidates, cursor: nextCursor, nextPage };
      return { status: 'ready', canReviewContentTransport: contentVoteEnabled === true && !!selected,
        choices: [...candidates].filter(([, choice]) => choice.route).map(([choiceToken, choice]) => ({
        token: choiceToken, route: choice.route, selected: sameOwnDeviceRelayRoute(selected, choice.route),
      })), nextCursor, clearToken, selected,
      phase: selected ? readStatus?.({ profileId, localDeviceId, peerDeviceId, revision: expected.revision }) ?? 'unavailable'
        : expected.route ? 'unavailable' : 'off' };
    } catch {
      authorized(event);
      return current() ? unavailable : locked;
    }
  });

  ipcMain.handle('friends-own-device-relay-apply', async (event, choiceToken, ...extra) => {
    authorized(event);
    const preview = active;
    const choice = validToken(choiceToken) && preview?.candidates.get(choiceToken);
    if (applying || extra.length || !choice) return unavailable;
    applying = true;
    clear();
    try {
      const { profileId, localDeviceId, peerDeviceId, rosterHead, expected, expiresAtMs } = preview;
      const verifyTimeAndAccess = () => {
        preview.access();
        preview.document();
        const now = clock();
        return Number.isSafeInteger(now) && now >= preview.issuedAtMs && now < expiresAtMs && now < choice.expiresAtMs;
      };
      preview.foreground();
      const document = captureDocument(event);
      if (!verifyTimeAndAccess()) return unavailable;
      if (choice.route && !sameOwnDeviceRelayRoute(expected.route, choice.route) &&
          await confirmChoice({ route: choice.route, peerDeviceId }) !== true) return { status: 'cancelled' };
      authorized(event);
      document();
      const foreground = captureForeground();
      if (!verifyTimeAndAccess()) return unavailable;
      const result = await withSelectionAccess(async lease => {
        function requireCurrent() {
          try { foreground(); document(); return lease.requireCurrent() && verifyTimeAndAccess(); } catch { return false; }
        }
        if (lease.profileId !== profileId || lease.localDeviceId !== localDeviceId || !requireCurrent()) return unavailable;
        const scope = { ...lease, requireCurrent };
        const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
        if (roster?.rosterHead !== rosterHead) return unavailable;
        return changeOwnDeviceRelayChoice({ scope, peerDeviceId, expected, route: choice.route,
          expectedAdmissionRevision: choice.revision, rosters, roster, clock });
      });
      if (result?.status === 'selected' || result?.status === 'cleared') onChanged?.(peerDeviceId);
      authorized(event);
      document();
      foreground();
      return result ?? unavailable;
    } catch {
      authorized(event);
      try { preview.access(); captureForeground(); } catch { return locked; }
      return unavailable;
    } finally {
      applying = false;
    }
  });
  return clear;
}

module.exports = { registerFriendsOwnDeviceRelayIPC };
