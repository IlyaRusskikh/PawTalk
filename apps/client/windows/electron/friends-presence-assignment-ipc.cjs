'use strict';

const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const cancelled = Object.freeze({ status: 'cancelled' });
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;

function registerFriendsPresenceAssignmentIPC({ ipcMain, authorized, captureDocument, captureForeground,
  captureAccess, issuer, confirmAssignment, clock = Date.now }) {
  let busy = false;

  function capture(event) {
    const checkDocument = captureDocument(event);
    const checkAccess = captureAccess();
    const currentForeground = () => {
      const checkForeground = captureForeground();
      return () => {
        try { checkDocument(); checkAccess(); checkForeground(); return true; } catch { return false; }
      };
    };
    return currentForeground;
  }

  ipcMain.handle('friends-presence-assignment-available', async (event, profileId, ...extra) => {
    authorized(event);
    if (!id(profileId) || extra.length || typeof issuer?.canIssue !== 'function') return false;
    try {
      const requireCurrent = capture(event)();
      const available = requireCurrent() && await issuer.canIssue({ profileId, requireCurrent });
      authorized(event);
      return available === true && requireCurrent();
    } catch { return false; }
  });

  ipcMain.handle('friends-presence-assignment-set', async (event, profileId, targetDeviceId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (![profileId, targetDeviceId, expectedRosterHead].every(id) || extra.length || busy ||
        typeof issuer?.preview !== 'function' || typeof issuer.apply !== 'function' ||
        typeof confirmAssignment !== 'function') return unavailable;

    busy = true;
    let current = () => false;
    try {
      const freshForeground = capture(event);
      current = freshForeground();
      const started = clock();
      const input = { profileId, targetDeviceId, expectedRosterHead };
      if (!current() || !timestamp(started)) return locked;
      const offer = await issuer.preview({ ...input, requireCurrent: current });
      if (!current()) return locked;
      const shownAt = clock();
      if (!offer || !timestamp(shownAt) || shownAt < started || !timestamp(offer.startsAtMs) ||
          !timestamp(offer.expiresAtMs) || offer.expiresAtMs <= Math.max(shownAt, offer.startsAtMs) ||
          offer.expectedOffer == null) return unavailable;
      const { startsAtMs, expiresAtMs, expectedOffer } = offer;
      if (!await confirmAssignment({ targetDeviceId, startsAtMs, expiresAtMs })) return cancelled;

      authorized(event);
      current = freshForeground();
      const requireCurrent = () => {
        const at = clock();
        return current() && timestamp(at) && at >= shownAt && at < expiresAtMs;
      };
      if (!current()) return locked;
      if (!requireCurrent()) return unavailable;
      const result = await issuer.apply({ ...input, expectedOffer, requireCurrent });
      authorized(event);
      if (!current()) return locked;
      return result?.status === 'assigned' && requireCurrent() ? { status: 'assigned', startsAtMs, expiresAtMs } : unavailable;
    } catch {
      return current() ? unavailable : locked;
    } finally { busy = false; }
  });
}

module.exports = { registerFriendsPresenceAssignmentIPC };
