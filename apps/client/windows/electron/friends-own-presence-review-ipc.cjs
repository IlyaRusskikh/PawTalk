'use strict';

const { randomBytes } = require('node:crypto');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const modes = new Set(['available', 'away', 'dnd', 'invisible']);
const hex = (value, size) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const previewLifetimeMs = 30_000;

function registerFriendsOwnPresenceReviewIPC({ ipcMain, authorized, captureDocument, captureForeground, captureAccess,
  identity, devices, rosters, provider, clock = Date.now }) {
  let epoch = 0;
  let preview;
  const clear = () => { epoch++; preview = undefined; };

  function capture(event) {
    const verifyDocument = captureDocument(event);
    const verifyForeground = captureForeground();
    const verifyAccess = captureAccess();
    return () => {
      try { verifyDocument(); verifyForeground(); verifyAccess(); return true; } catch { return false; }
    };
  }

  async function selected(profileId, requesterId, expectedRosterHead, current, nowMs) {
    const root = await identity.get();
    const local = await devices.get(profileId);
    if (!current() || root?.profileId !== profileId || root.recoveryRequired || local?.profileId !== profileId ||
        local.deviceId === requesterId) return null;
    const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
    const proof = await rosters.readStoredProof({ ...scope, nowMs });
    if (!current() || !proof) return null;
    const requester = readSignedRosterDevice({ pinnedRoot: root.profileKey, proof, deviceId: requesterId, nowMs });
    if (requester?.rosterHead !== expectedRosterHead) return null;
    return rosters.useCurrentDevice({ ...scope, proof, deviceId: local.deviceId, nowMs }, owner =>
      current() && owner.rosterHead === expectedRosterHead && owner.deviceKey === local.deviceKey
        ? { localDeviceId: local.deviceId, expiresAtMs: Math.min(owner.expiresAtMs, requester.expiresAtMs) } : null);
  }

  ipcMain.handle('friends-own-presence-available', async (event, profileId, ...extra) => {
    authorized(event);
    if (extra.length || !hex(profileId, 64) || typeof provider?.canReview !== 'function') return false;
    try {
      const current = capture(event);
      if (!current()) return false;
      const available = await provider.canReview({ profileId, current });
      authorized(event);
      return current() && available === true;
    } catch { return false; }
  });

  ipcMain.handle('friends-own-presence-review', async (event, profileId, requesterId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (extra.length || ![profileId, requesterId, expectedRosterHead].every(value => hex(value, 64)) ||
        !provider || preview?.applying) return unavailable;
    clear();
    const turn = epoch;
    let access;
    try { access = capture(event); } catch { return locked; }
    const start = clock();
    const current = () => {
      const now = clock();
      return turn === epoch && access() && Number.isSafeInteger(now) && now >= start;
    };
    try {
      const owner = await selected(profileId, requesterId, expectedRosterHead, current, start);
      if (!owner || !current()) return access() ? unavailable : locked;
      const result = await provider.readRequest({ profileId, requesterId, expectedRosterHead, current });
      const checked = await selected(profileId, requesterId, expectedRosterHead, current, clock());
      authorized(event);
      if (!current()) return access() ? unavailable : locked;
      const request = result?.request;
      const now = clock();
      const expiresAtMs = Math.min(owner.expiresAtMs, result?.expiresAtMs ?? 0, start + previewLifetimeMs);
      if (checked?.localDeviceId !== owner.localDeviceId || result?.status !== 'pending' ||
          !Number.isSafeInteger(result.expiresAtMs) || !Number.isSafeInteger(expiresAtMs) || now >= expiresAtMs ||
          !hex(request?.requestId, 32) || !Number.isSafeInteger(request.expectedRevision) || request.expectedRevision < 0 ||
          !modes.has(request.mode) || typeof request.shareLastActivity !== 'boolean') return unavailable;
      const token = randomBytes(16).toString('hex');
      const { requestId, expectedRevision, mode, shareLastActivity } = request;
      preview = { token, turn, access, profileId, requesterId, expectedRosterHead, localDeviceId: owner.localDeviceId,
        requestId, expectedRevision, mode, shareLastActivity, requestExpiresAtMs: result.expiresAtMs, start, expiresAtMs, applying: false };
      return { status: 'ready', token, expiresAtMs, mode, shareLastActivity };
    } catch { return access() ? unavailable : locked; }
  });

  ipcMain.handle('friends-own-presence-confirm', async (event, token, ...extra) => {
    authorized(event);
    const shown = preview;
    if (extra.length || !hex(token, 32) || shown?.token !== token || shown.applying) return unavailable;
    let access;
    try { access = capture(event); } catch { clear(); return locked; }
    shown.applying = true;
    const { turn, profileId, requesterId, expectedRosterHead, localDeviceId, requestId, expectedRevision, mode, shareLastActivity } = shown;
    const current = () => {
      const now = clock();
      return preview === shown && epoch === turn && access() && shown.access() &&
        Number.isSafeInteger(now) && now >= shown.start && now < shown.expiresAtMs;
    };
    try {
      if (!current()) return access() && shown.access() ? unavailable : locked;
      const owner = await selected(profileId, requesterId, expectedRosterHead, current, clock());
      if (!owner || owner.localDeviceId !== localDeviceId || !current()) return unavailable;
      const args = { profileId, requesterId, expectedRosterHead, current };
      const latest = await provider.readRequest(args);
      if (!current() || latest?.status !== 'pending' || latest.expiresAtMs !== shown.requestExpiresAtMs ||
          latest.request?.requestId !== requestId || latest.request.expectedRevision !== expectedRevision || latest.request.mode !== mode ||
          latest.request.shareLastActivity !== shareLastActivity) return unavailable;
      const result = await provider.confirmRequest({ ...args, requestId });
      authorized(event);
      if (!current()) return access() && shown.access() ? unavailable : locked;
      return result?.status === 'confirmed' ? { status: 'confirmed' } : unavailable;
    } catch {
      return access() && shown.access() ? unavailable : locked;
    } finally { if (preview === shown) clear(); }
  });

  ipcMain.handle('friends-own-presence-cancel', (event, token, ...extra) => {
    authorized(event);
    if (extra.length === 0 && hex(token, 32) && preview?.token === token) clear();
  });
  return clear;
}

module.exports = { registerFriendsOwnPresenceReviewIPC };
