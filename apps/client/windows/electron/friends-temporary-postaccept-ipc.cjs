'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');

const hex = (value, size) => typeof value === 'string' && value.length === size && !/[^a-f0-9]/.test(value);
const unavailable = () => ({ status: 'unavailable' });

function registerTemporaryPostAcceptIPC({ ipcMain, authorized, captureDocument, captureForeground,
  withSelectionAccess, identity, devices, rosters, membership, choice, issuer, candidate,
  confirmChoice, onChanged, openTLS, clock = Date.now, acquireRoom = acquireTemporaryRoomRoute }) {
  let applying = false;
  function withAccess(document, foreground, work) {
    return withSelectionAccess(scope => {
      const current = () => {
        try { document(); foreground(); return scope.requireCurrent() === true; }
        catch { return false; }
      };
      return current() ? work({ ...scope, requireCurrent: current }) : null;
    });
  }

  async function roomScope(scope, serverId) {
    const lease = await acquireRoom({ serverId, profileId: scope.profileId, deviceId: scope.localDeviceId,
      storage: scope.storage, signal: scope.signal, requireCurrent: scope.requireCurrent,
      identity, devices, rosters, membership, clock, openTLS });
    if (!lease || !lease.requireCurrent() || !scope.requireCurrent()) {
      lease?.release();
      return null;
    }
    try {
      return { serverId, expected: { authorityId: lease.authorityId,
        relayId: lease.route.relayId, generationId: lease.route.generationId } };
    } finally { lease.release(); }
  }

  ipcMain.handle('friends-temporary-postaccept-list', async (event, serverId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !choice) return unavailable();
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const result = await withAccess(document, foreground, async scope => {
        const room = await roomScope(scope, serverId);
        if (!room) return null;
        const pairs = new FriendsPairStore({ storage: scope.storage, localProfileId: scope.profileId });
        const peers = await scope.storage.transaction(tx => tx.listFriendsPairPeers(scope.profileId, '', 21));
        if (peers.length > 20 || !scope.requireCurrent()) return null;
        const items = [];
        for (const peerId of peers) {
          const pair = await pairs.readPair(scope.profileId, peerId);
          if (!pair?.peerRoot || !pair.pair?.friendSinceMs || pair.pair.blocked) continue;
          const proof = await rosters.readStoredProof({ localProfileId: scope.profileId,
            pinnedRoot: pair.peerRoot, nowMs: clock() });
          if (!proof || !scope.requireCurrent()) continue;
          const peerDevices = [];
          for (const { deviceId: peerDeviceId } of proof.record.devices) {
            const checked = await rosters.readCurrentDevice({ localProfileId: scope.profileId,
              pinnedRoot: pair.peerRoot, proof, deviceId: peerDeviceId, nowMs: clock() });
            if (!checked || !scope.requireCurrent()) continue;
            const input = { storage: scope.storage, profileId: scope.profileId,
              deviceId: scope.localDeviceId, peerId, peerDeviceId, ...room,
              signal: scope.signal, requireCurrent: scope.requireCurrent };
            const selected = await choice.readCurrent(input);
            peerDevices.push({ deviceId: peerDeviceId, selected: Boolean(selected) });
          }
          if (peerDevices.length) {
            const alias = await scope.storage.transaction(tx => pairs.readAliasFromTransaction(tx, scope.profileId, peerId));
            items.push({ peerId, alias, devices: peerDevices });
          }
        }
        return scope.requireCurrent() ? items : null;
      });
      authorized(event); document(); foreground();
      return Array.isArray(result) ? { status: 'ready', items: result } : unavailable();
    } catch { return unavailable(); }
  });

  ipcMain.handle('friends-temporary-postaccept-choose', async (event, serverId, peerId, peerDeviceId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !hex(peerId, 64) || !hex(peerDeviceId, 64) ||
        !choice || !issuer || !candidate) return unavailable();
    applying = true;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const before = await withAccess(document, foreground, async scope => {
        const room = await roomScope(scope, serverId);
        return room && { profileId: scope.profileId, deviceId: scope.localDeviceId, room };
      });
      if (!before) return unavailable();
      const approved = await confirmChoice({ serverId, peerId, peerDeviceId });
      authorized(event); document(); foreground();
      if (approved !== true) return { status: 'cancelled' };
      const result = await withAccess(document, foreground, async scope => {
        const room = await roomScope(scope, serverId);
        if (!room || scope.profileId !== before.profileId || scope.localDeviceId !== before.deviceId ||
            JSON.stringify(room) !== JSON.stringify(before.room)) return null;
        const input = { storage: scope.storage, profileId: scope.profileId,
          deviceId: scope.localDeviceId, peerId, peerDeviceId, ...room,
          signal: scope.signal, requireCurrent: scope.requireCurrent };
        const previous = await choice.readCurrent(input);
        const selected = previous ?? await choice.select({ ...input, expectedRevision: 0 });
        if (!selected || !scope.requireCurrent()) return null;
        let advanced = await candidate.advance(input);
        if (advanced.status === 'unavailable') {
          const staged = await issuer.stage(input);
          if (staged.status !== 'queued' && staged.status !== 'submitted') return null;
          if (staged.status === 'queued') {
            const submitted = await issuer.submit(input);
            if (submitted.status !== 'submitted') return null;
          }
          advanced = await candidate.advance(input);
        }
        return advanced.status === 'active' ? { status: 'active' } :
          advanced.status === 'waiting' ? { status: 'waiting' } : null;
      });
      authorized(event); document(); foreground();
      if (result?.status === 'active') onChanged?.();
      return result ?? unavailable();
    } catch { return unavailable(); }
    finally { applying = false; }
  });
}

module.exports = { registerTemporaryPostAcceptIPC };
