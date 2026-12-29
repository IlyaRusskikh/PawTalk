'use strict';

const { inspectRosterWriterTransfer, readRosterWriterTransferFence } = require('./friends-roster-writer-transfer.cjs');

const prefix = 'pawtalk-friends-writer-transfer-v1.';
const maximumCodeLength = 12_288;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const locked = Object.freeze({ status: 'locked' });
const unavailable = Object.freeze({ status: 'unavailable' });

function decodeWriterTransfer(code, nowMs) {
  if (typeof code !== 'string' || code.length > maximumCodeLength || !code.startsWith(prefix)) return null;
  const encoded = code.slice(prefix.length);
  if (!encoded || /[^A-Za-z0-9_-]/.test(encoded)) return null;
  const decoded = Buffer.from(encoded, 'base64url');
  if (decoded.toString('base64url') !== encoded) return null;
  try {
    const inspected = inspectRosterWriterTransfer(JSON.parse(decoded.toString('utf8')), nowMs);
    return inspected && Buffer.from(inspected.serialized).equals(decoded) ? inspected : null;
  } catch { return null; }
}

function registerFriendsRosterWriterTransferIPC({ ipcMain, authorized, captureDocument, captureForeground, begin,
  credentials, identity, devices, rosters, lifecycleArchive, confirm, onAccepted, clock }) {
  async function underForeground(event, work) {
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return locked; }
    const release = begin();
    if (!release) return unavailable;
    function current() {
      try { document(); foreground(); return true; } catch { return false; }
    }
    async function confirmCurrent(details) {
      if (!current()) return locked;
      const approved = await confirm(details);
      authorized(event);
      document();
      // A native dialog may blur the renderer. Keep its document binding and
      // require a new foreground lease before a protected write or reply.
      foreground = captureForeground();
      if (!current()) return locked;
      return approved === true ? null : { status: 'cancelled' };
    }
    try {
      const outcome = await work(current, confirmCurrent);
      authorized(event);
      return current() ? outcome : locked;
    } catch {
      authorized(event);
      return current() ? unavailable : locked;
    } finally { release(); }
  }

  async function readScope(profileId, current) {
    const root = await identity.get();
    if (!current() || root?.profileId !== profileId || root.recoveryRequired) return null;
    const local = await devices.get(profileId);
    if (!local || !current()) return null;
    return { root, local, scope: { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId } };
  }

  ipcMain.handle('friends-device-roster-transfer-issue', async (event, profileId, targetDeviceId, expectedRosterHead, ...extra) => {
    authorized(event);
    if (extra.length !== 0 || ![profileId, targetDeviceId, expectedRosterHead].every(isId)) return unavailable;
    return underForeground(event, async (current, confirmCurrent) => {
      const target = await readScope(profileId, current);
      if (!target) return unavailable;
      const { root, local, scope } = target;
      if (local.deviceId === targetDeviceId || !await identity.canIssueRosterWriterTransfer(profileId) || !current()) return unavailable;
      const nowMs = clock();
      const proof = await rosters.readStoredProof({ ...scope, nowMs });
      if (!proof || proof.approval.writerDevice !== local.deviceId || proof.approval.writerKey !== local.deviceKey ||
          !proof.record.devices.some(device => device.deviceId === targetDeviceId)) return unavailable;
      const fence = await rosters.useCurrentDevice({ ...scope, proof, nowMs }, checked =>
        checked.rosterHead === expectedRosterHead && checked.deviceKey === local.deviceKey && current()
          ? readRosterWriterTransferFence(credentials, profileId, proof, expectedRosterHead, clock()) : null);
      if (!fence || (fence.fenced && fence.retryTargetDeviceId !== targetDeviceId)) return unavailable;
      const details = { role: 'writer', profileId, profileKey: root.profileKey, targetDeviceId, expectedRosterHead, retry: fence.fenced };
      const denied = await confirmCurrent(details);
      if (denied) return denied;
      const handoff = await identity.issueRosterWriterTransfer({ profileId, targetDeviceId, expectedRosterHead, devices, rosters, clock,
        requireCurrent: selected => selected.profileId === profileId && selected.targetDeviceId === targetDeviceId &&
          selected.expectedRosterHead === expectedRosterHead && current() });
      const inspected = inspectRosterWriterTransfer(handoff, clock());
      if (!inspected || !current()) return unavailable;
      const code = prefix + Buffer.from(inspected.serialized).toString('base64url');
      return code.length <= maximumCodeLength ? { status: 'issued', code, fingerprint: inspected.selection.transferFingerprint,
        expiresAtMs: inspected.writer.expiresAtMs } : unavailable;
    });
  });

  ipcMain.handle('friends-device-roster-transfer-accept', async (event, profileId, code, ...extra) => {
    authorized(event);
    if (extra.length !== 0 || !isId(profileId)) return unavailable;
    return underForeground(event, async (current, confirmCurrent) => {
      const transfer = decodeWriterTransfer(code, clock());
      if (!transfer || transfer.selection.profileId !== profileId) return unavailable;
      const target = await readScope(profileId, current);
      if (!target) return unavailable;
      const { root, local, scope } = target;
      const { handoff, selection } = transfer;
      if (root.profileKey !== handoff.headProof.root || local.deviceId !== selection.targetDeviceId ||
          local.deviceKey !== transfer.recipient.deviceKey) return unavailable;
      const matched = await rosters.useCurrentDevice({ ...scope, proof: handoff.headProof, nowMs: clock() }, checked =>
        checked.rosterHead === selection.expectedRosterHead && checked.deviceKey === local.deviceKey && current());
      if (matched !== true) return unavailable;
      const denied = await confirmCurrent({ role: 'recipient', profileKey: root.profileKey, ...selection });
      if (denied) return denied;
      const result = await devices.acceptRosterWriterTransfer({ profileId, handoff, confirmedFingerprint: selection.transferFingerprint,
        rosters, lifecycleArchive, clock, requireCurrent: approved => approved.profileId === profileId && approved.targetDeviceId === local.deviceId &&
          approved.expectedRosterHead === selection.expectedRosterHead && approved.transferFingerprint === selection.transferFingerprint && current() });
      if (!isId(result?.rosterHead) || !current()) return unavailable;
      onAccepted?.();
      return { status: 'accepted' };
    });
  });
}

module.exports = { registerFriendsRosterWriterTransferIPC };
