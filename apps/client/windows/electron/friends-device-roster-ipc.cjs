'use strict';

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function registerFriendsDeviceRosterIPC({ ipcMain, authorized, captureDocument, captureForeground,
  identity, devices, rosters, confirmRevocation, clock = Date.now }) {
  ipcMain.handle('friends-device-roster-list', async (event, profileId, ...extra) => {
    authorized(event);
    if (extra.length !== 0 || !isId(profileId)) {
      return { status: 'unavailable' };
    }
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch {
      return { status: 'locked' };
    }
    function current() {
      try { document(); foreground(); return true; } catch { return false; }
    }
    try {
      const root = await identity.get();
      if (!current()) return { status: 'locked' };
      if (root?.profileId !== profileId) return { status: 'unavailable' };
      const local = await devices.get(profileId);
      if (!current()) return { status: 'locked' };
      if (!local) return { status: 'unavailable' };

      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
      const started = clock();
      const proof = await rosters.readStoredProof({ ...scope, nowMs: started, allowExpired: true });
      if (!current()) return { status: 'locked' };
      if (!proof) return { status: 'unavailable' };
      const snapshot = await rosters.useCurrentDevice({ ...scope, proof, deviceId: local.deviceId, nowMs: started,
        allowExpired: true }, checked => {
        const now = clock();
        if (!current()) return { status: 'locked' };
        if (checked.deviceKey !== local.deviceKey || !Number.isSafeInteger(now) || now < started) return { status: 'unavailable' };
        if (now >= checked.expiresAtMs) return { status: 'roster-expired' };
        return {
          status: 'ready', expiresAtMs: checked.expiresAtMs, rosterHead: checked.rosterHead,
          canRevoke: typeof confirmRevocation === 'function' && proof.approval.writerDevice === local.deviceId &&
            proof.approval.writerKey === local.deviceKey && now < proof.approval.validUntilMs,
          devices: proof.record.devices.map(({ deviceId }) => ({ deviceId, current: deviceId === local.deviceId })),
        };
      });
      authorized(event);
      if (!current()) return { status: 'locked' };
      if (snapshot?.status === 'ready') {
        const now = clock();
        if (!Number.isSafeInteger(now) || now < started) return { status: 'unavailable' };
        if (now >= snapshot.expiresAtMs) return { status: 'roster-expired' };
      }
      return snapshot ?? { status: 'unavailable' };
    } catch {
      authorized(event);
      return { status: current() ? 'unavailable' : 'locked' };
    }
  });
  if (typeof confirmRevocation !== 'function') return;

  let confirming = false;
  ipcMain.handle('friends-device-roster-revoke', async (event, profileId, targetDeviceId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (extra.length || confirming || ![profileId, targetDeviceId, expectedRosterHead].every(isId)) return { status: 'unavailable' };
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return { status: 'locked' }; }
    function requireCurrent() {
      try { document(); foreground(); return true; } catch { return false; }
    }
    confirming = true;
    try {
      const root = await identity.get();
      const local = await devices.get(profileId);
      if (!requireCurrent()) return { status: 'locked' };
      if (root?.profileId !== profileId || !local || local.deviceId === targetDeviceId) return { status: 'unavailable' };
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
      const nowMs = clock();
      const proof = await rosters.readStoredProof({ ...scope, nowMs });
      if (!requireCurrent()) return { status: 'locked' };
      if (!proof || proof.approval.writerDevice !== local.deviceId || proof.approval.writerKey !== local.deviceKey ||
          nowMs >= proof.approval.validUntilMs || !proof.record.devices.some(entry => entry.deviceId === targetDeviceId)) {
        return { status: 'unavailable' };
      }
      const matches = await rosters.useCurrentDevice({ ...scope, proof, deviceId: local.deviceId, nowMs },
        checked => requireCurrent() && checked.rosterHead === expectedRosterHead && checked.deviceKey === local.deviceKey);
      if (!requireCurrent()) return { status: 'locked' };
      if (matches !== true) return { status: 'unavailable' };
      const consent = await confirmRevocation({ profileId, targetDeviceId });
      authorized(event);
      document();
      if (consent !== true) return { status: 'cancelled' };
      foreground = captureForeground();
      if (!requireCurrent()) return { status: 'locked' };
      const result = await devices.revokeRosterDevice({ profileId, targetDeviceId, expectedRosterHead, rosters, clock,
        requireCurrent: approved => approved.profileId === profileId && approved.targetDeviceId === targetDeviceId &&
          approved.expectedRosterHead === expectedRosterHead && requireCurrent() });
      if (!requireCurrent()) return { status: 'locked' };
      return isId(result?.rosterHead) ? { status: 'revoked' } : { status: 'unavailable' };
    } catch {
      authorized(event);
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    } finally { confirming = false; }
  });
}

module.exports = { registerFriendsDeviceRosterIPC };
