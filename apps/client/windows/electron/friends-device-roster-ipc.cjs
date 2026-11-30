'use strict';

function registerFriendsDeviceRosterIPC({ ipcMain, authorized, captureDocument, captureForeground,
  identity, devices, rosters, clock = Date.now }) {
  ipcMain.handle('friends-device-roster-list', async (event, profileId, ...extra) => {
    authorized(event);
    if (extra.length !== 0 || typeof profileId !== 'string' || profileId.length !== 64 || /[^a-f0-9]/.test(profileId)) {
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
        return { status: 'ready', expiresAtMs: checked.expiresAtMs, devices: proof.record.devices.map(({ deviceId }) => ({
          deviceId, current: deviceId === local.deviceId,
        })) };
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
}

module.exports = { registerFriendsDeviceRosterIPC };
