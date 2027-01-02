'use strict';

const { readRosterWriterTransferFence } = require('./friends-roster-writer-transfer.cjs');
const { registerFriendsRosterWriterTransferIPC } = require('./friends-roster-writer-transfer-ipc.cjs');
const { readFriendsDeviceName, loadFriendsDeviceName, saveFriendsDeviceName } = require('./friends-device-names.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function registerFriendsDeviceRosterIPC({ ipcMain, authorized, captureDocument, captureForeground,
  identity, devices, rosters, lifecycleArchive, confirmRevocation, publishRoster, refreshRoster, renewRoster, writerTransfer, deviceNames, clock = Date.now }) {
  let busy = false;
  if (writerTransfer) registerFriendsRosterWriterTransferIPC({ ipcMain, authorized, captureDocument, captureForeground,
    identity, devices, rosters, lifecycleArchive, clock, ...writerTransfer,
    begin() {
      if (busy) return null;
      busy = true;
      return () => { busy = false; };
    },
  });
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
      let latest = started;
      const proof = await rosters.readStoredProof({ ...scope, nowMs: started, allowExpired: true });
      if (!current()) return { status: 'locked' };
      if (!proof) return { status: 'unavailable' };
      const snapshot = await rosters.useCurrentDevice({ ...scope, proof, deviceId: local.deviceId, nowMs: started,
        allowExpired: true }, async checked => {
        const now = clock();
        if (!current()) return { status: 'locked' };
        if (checked.deviceKey !== local.deviceKey || !Number.isSafeInteger(now) || now < started) return { status: 'unavailable' };
        latest = now;
        if (now >= checked.expiresAtMs) return { status: 'roster-expired' };
        const isWriter = proof.approval.writerDevice === local.deviceId && proof.approval.writerKey === local.deviceKey;
        let transfer;
        if (writerTransfer) {
          const fence = isWriter ? await readRosterWriterTransferFence(writerTransfer.credentials, profileId, proof, checked.rosterHead, now)
            : { fenced: false, retryTargetDeviceId: null };
          const canIssue = isWriter && !fence.fenced && await identity.canIssueRosterWriterTransfer(profileId);
          if (!current()) return { status: 'locked' };
          transfer = { canIssue, canAccept: !isWriter, ...fence };
        }
        const entries = await Promise.all(proof.record.devices.map(async ({ deviceId }) => {
          const currentDevice = deviceId === local.deviceId;
          return { deviceId, current: currentDevice, ...(deviceNames && {
            name: await loadFriendsDeviceName(deviceNames, profileId, deviceId),
            activity: currentDevice ? 'foreground-local' : 'unknown',
          }) };
        }));
        if (!current()) return { status: 'locked' };
        const loadedAt = clock();
        if (!Number.isSafeInteger(loadedAt) || loadedAt < latest) return { status: 'unavailable' };
        if (loadedAt >= checked.expiresAtMs) return { status: 'roster-expired' };
        latest = loadedAt;
        const writerApprovalCurrent = loadedAt < proof.approval.validUntilMs;
        return {
          status: 'ready', expiresAtMs: checked.expiresAtMs, rosterHead: checked.rosterHead,
          canRevoke: typeof confirmRevocation === 'function' && isWriter && !transfer?.fenced && writerApprovalCurrent,
          ...(typeof renewRoster === 'function' && { canRenew: isWriter && !transfer?.fenced && writerApprovalCurrent &&
            await identity.canIssueRosterWriterTransfer(profileId) }),
          ...(transfer && { transfer: { ...transfer, canIssue: transfer.canIssue && writerApprovalCurrent } }),
          devices: entries,
        };
      });
      authorized(event);
      if (!current()) return { status: 'locked' };
      if (snapshot?.status === 'ready') {
        const now = clock();
        if (!Number.isSafeInteger(now) || now < latest) return { status: 'unavailable' };
        if (now >= snapshot.expiresAtMs) return { status: 'roster-expired' };
      }
      return snapshot ?? { status: 'unavailable' };
    } catch {
      authorized(event);
      return { status: current() ? 'unavailable' : 'locked' };
    }
  });
  if (typeof renewRoster === 'function') ipcMain.handle('friends-device-roster-renew', async (event, profileId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (extra.length || busy || !isId(profileId) || !isId(expectedRosterHead)) return { status: 'unavailable' };
    let document, foreground;
    try { document = captureDocument(event); foreground = captureForeground(); }
    catch { return { status: 'locked' }; }
    const current = () => { try { document(); foreground(); return true; } catch { return false; } };
    busy = true;
    try {
      const result = await renewRoster({ profileId, expectedRosterHead, requireCurrent: current });
      authorized(event);
      return current() ? result ?? { status: 'unavailable' } : { status: 'locked' };
    } catch { return { status: current() ? 'unavailable' : 'locked' }; }
    finally { busy = false; }
  });
  if (deviceNames) ipcMain.handle('friends-device-roster-rename', async (event, profileId, targetDeviceId, expectedRosterHead, input, ...extra) => {
    authorized(event);
    if (extra.length || busy || ![profileId, targetDeviceId, expectedRosterHead].every(isId)) return { status: 'unavailable' };
    const name = readFriendsDeviceName(input);
    if (name === null) return { status: 'invalid' };
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return { status: 'locked' }; }
    function current() {
      try { document(); foreground(); return true; } catch { return false; }
    }
    busy = true;
    try {
      const root = await identity.get();
      if (!current()) return { status: 'locked' };
      if (root?.profileId !== profileId || root.recoveryRequired) return { status: 'unavailable' };
      const local = await devices.get(profileId);
      if (!current()) return { status: 'locked' };
      if (!local) return { status: 'unavailable' };
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
      const nowMs = clock();
      const proof = await rosters.readStoredProof({ ...scope, nowMs });
      if (!current()) return { status: 'locked' };
      if (!proof?.record.devices.some(device => device.deviceId === targetDeviceId)) return { status: 'unavailable' };
      const saved = await rosters.useCurrentDevice({ ...scope, proof, nowMs }, checked => {
        if (checked.rosterHead !== expectedRosterHead || checked.deviceKey !== local.deviceKey) return false;
        return saveFriendsDeviceName(deviceNames, profileId, targetDeviceId, name, () => {
          const now = clock();
          return current() && Number.isSafeInteger(now) && now >= nowMs && now < checked.expiresAtMs;
        });
      });
      authorized(event);
      if (!current()) return { status: 'locked' };
      return { status: saved === true ? 'saved' : 'unavailable' };
    } catch {
      authorized(event);
      return { status: current() ? 'unavailable' : 'locked' };
    } finally { busy = false; }
  });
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
      const result = await devices.revokeRosterDevice({ profileId, targetDeviceId, expectedRosterHead, rosters,
        lifecycleArchive, clock,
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
