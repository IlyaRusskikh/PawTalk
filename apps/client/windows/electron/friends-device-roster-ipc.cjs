'use strict';

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function registerFriendsDeviceRosterIPC({ ipcMain, authorized, captureDocument, captureForeground,
  identity, devices, rosters, confirmRevocation, publishRoster, refreshRoster, clock = Date.now }) {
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
  let busy = false;
  if (typeof publishRoster === 'function') ipcMain.handle('friends-device-roster-publish', async (event, profileId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (extra.length || busy || !isId(profileId) || !isId(expectedRosterHead)) return { status: 'unavailable' };
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return { status: 'locked' }; }
    const requireCurrent = () => {
      try { document(); foreground(); return true; } catch { return false; }
    };
    busy = true;
    try {
      const root = await identity.get();
      const local = await devices.get(profileId);
      if (!requireCurrent()) return { status: 'locked' };
      if (root?.profileId !== profileId || !local) return { status: 'unavailable' };
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
      const nowMs = clock();
      const proof = await rosters.readStoredProof({ ...scope, nowMs });
      if (!requireCurrent()) return { status: 'locked' };
      if (!proof || proof.approval.writerDevice !== local.deviceId || proof.approval.writerKey !== local.deviceKey) {
        return { status: 'unavailable' };
      }
      const selected = await rosters.useCurrentDevice({ ...scope, proof, nowMs },
        checked => checked.rosterHead === expectedRosterHead && checked.deviceKey === local.deviceKey && requireCurrent());
      if (!requireCurrent()) return { status: 'locked' };
      if (selected !== true) return { status: 'unavailable' };
      const totals = await publishRoster({ profileId, localDeviceId: local.deviceId, expectedRosterHead, requireCurrent });
      authorized(event);
      if (!requireCurrent()) return { status: 'locked' };
      if (!totals) return { status: 'unavailable' };
      const { accepted, pending, quarantined } = totals;
      return { status: 'checked', accepted, pending, quarantined };
    } catch {
      authorized(event);
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    } finally { busy = false; }
  });
  if (typeof refreshRoster === 'function') ipcMain.handle('friends-device-roster-refresh', async (event, profileId, ...extra) => {
    authorized(event);
    if (extra.length || busy || !isId(profileId)) return { status: 'unavailable' };
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return { status: 'locked' }; }
    const requireCurrent = () => {
      try { document(); foreground(); return true; } catch { return false; }
    };
    busy = true;
    try {
      const status = await refreshRoster({ profileId, requireCurrent });
      authorized(event);
      if (!requireCurrent()) return { status: 'locked' };
      return { status: status === 'updated' || status === 'unchanged' ? status : 'unavailable' };
    } catch {
      authorized(event);
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    } finally { busy = false; }
  });
  if (typeof confirmRevocation !== 'function') return;

  ipcMain.handle('friends-device-roster-revoke', async (event, profileId, targetDeviceId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (extra.length || busy || ![profileId, targetDeviceId, expectedRosterHead].every(isId)) return { status: 'unavailable' };
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return { status: 'locked' }; }
    function requireCurrent() {
      try { document(); foreground(); return true; } catch { return false; }
    }
    busy = true;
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
    } finally { busy = false; }
  });
}

module.exports = { registerFriendsDeviceRosterIPC };
