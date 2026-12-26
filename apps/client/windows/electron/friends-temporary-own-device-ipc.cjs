'use strict';

const { createHash } = require('node:crypto');
const { loadFriendsDeviceName } = require('./friends-device-names.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { createNativeTemporaryOwnDeviceConsentControl } = require('./friends-native-temporary-own-device-consent.cjs');
const { readOwnDeviceRelayRoster } = require('./friends-own-device-relay-choice.cjs');
const { readTemporaryOwnDeviceChoice, beginTemporaryOwnDeviceChoice, settleTemporaryOwnDeviceChoice,
  closeTemporaryOwnDeviceChoice, readTemporaryOwnDeviceSelection, acknowledgeTemporaryOwnDeviceRevocation } =
  require('./friends-temporary-own-device-choice.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });
const hex = (value, size) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);

function registerTemporaryFriendsOwnDeviceSyncIPC({ ipcMain, authorized, captureDocument, captureForeground,
  withSelectionAccess, identity, devices, rosters, membership, deviceNames, confirmChoice, onChanged,
  clock = Date.now, acquireRoom = acquireTemporaryRoomRoute, createControl = createNativeTemporaryOwnDeviceConsentControl }) {
  let applying = false;
  const deps = { identity, devices, rosters, membership, clock };

  function withAccess(document, foreground, work) {
    return withSelectionAccess(scope => {
      function current() {
        try {
          document();
          foreground();
          return scope.requireCurrent();
        } catch { return false; }
      }
      return current() ? work({ ...scope, requireCurrent: current }) : null;
    });
  }

  async function inspect(scope, serverId, peerDeviceId) {
    const roster = await readOwnDeviceRelayRoster({ ...deps, scope });
    if (!roster || !scope.requireCurrent() || (peerDeviceId && !roster.peers.includes(peerDeviceId))) return null;
    const community = await membership.findJoinedFriendsLocalRelayCommunity(serverId);
    if (community?.serverId !== serverId || !scope.requireCurrent()) return null;
    const nameFor = deviceId => deviceNames ? loadFriendsDeviceName(deviceNames, scope.profileId, deviceId) : null;
    return { roster, community, nameFor };
  }

  const baseScope = (access, peerDeviceId) => ({ storage: access.storage, profileId: access.profileId,
    deviceId: access.localDeviceId, peerDeviceId, signal: access.signal, requireCurrent: access.requireCurrent });
  function controlInput(access, serverId, peerDeviceId, expected, rosterHead) {
    return { ...baseScope(access, peerDeviceId), serverId, expected, expectedRosterHead: rosterHead };
  }
  const control = access => createControl({ ...deps, storage: access.storage });

  ipcMain.handle('friends-temporary-own-device-sync-list', async (event, serverId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32)) return unavailable;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const rows = await withAccess(document, foreground, async scope => {
        const info = await inspect(scope, serverId);
        if (!info) return null;
        const rows = [];
        for (const deviceId of info.roster.peers) {
          const selection = await readTemporaryOwnDeviceSelection(baseScope(scope, deviceId));
          const choice = selection?.temporaryRoom.serverId === serverId ? selection.choice : null;
          let status = 'off';
          if (choice?.status === 'closed' && choice.revocationPending) status = 'closing';
          if (choice?.approval?.rosterHead === info.roster.rosterHead && clock() < choice.approval.permissionExpiresAtMs) {
            if (choice.status === 'active') status = 'approved';
            if (choice.status === 'waiting') status = 'waiting';
          }
          rows.push({ deviceId, name: await info.nameFor(deviceId), status,
            category: choice?.approval?.category ?? null });
        }
        return scope.requireCurrent() ? rows : null;
      });
      document();
      foreground();
      return Array.isArray(rows) ? { status: 'ready', devices: rows } : rows?.status === 'locked' ? locked : unavailable;
    } catch { return locked; }
  });

  async function prepare(scope, serverId, peerDeviceId, action) {
    const info = await inspect(scope, serverId, peerDeviceId);
    if (!info) return null;
    const rosterHead = info.roster.rosterHead;
    const name = await info.nameFor(peerDeviceId);
    if (action === 'revoke') {
      const selected = await readTemporaryOwnDeviceSelection(baseScope(scope, peerDeviceId));
      if (selected?.temporaryRoom.serverId !== serverId || !selected.choice.digest ||
          (selected.choice.status === 'closed' && !selected.choice.revocationPending)) return null;
      return { profileId: scope.profileId, deviceId: scope.localDeviceId, room: selected.temporaryRoom,
        rosterHead, name, choice: selected.choice };
    }

    const roomLease = await acquireRoom({ ...deps, storage: scope.storage, profileId: scope.profileId, deviceId: scope.localDeviceId,
      serverId, expectedRosterHead: rosterHead, signal: scope.signal, requireCurrent: scope.requireCurrent });
    if (!roomLease) return null;
    const { authorityId, route } = roomLease;
    const room = Object.freeze({ serverId, authorityId, relayId: route.relayId, generationId: route.generationId });
    roomLease.release();
    const choice = await readTemporaryOwnDeviceChoice({ ...baseScope(scope, peerDeviceId), temporaryRoom: room });
    const offer = choice ? await control(scope).prepareOffer(controlInput(scope, serverId, peerDeviceId, room, rosterHead)) : null;
    return offer && scope.requireCurrent() ? { profileId: scope.profileId, deviceId: scope.localDeviceId, room,
      rosterHead, name, choice, offer } : null;
  }

  function commit(scope, { room, rosterHead, choice, profileId, deviceId, offer }, peerDeviceId, action) {
    if (!scope.requireCurrent() || scope.profileId !== profileId || scope.localDeviceId !== deviceId) return unavailable;
    const savedScope = { ...baseScope(scope, peerDeviceId), temporaryRoom: room };
    const input = controlInput(scope, room.serverId, peerDeviceId, room, rosterHead);
    return action === 'approve' || action === 'approve-friendship' || action === 'approve-text-history' || action === 'approve-thumbnail'
      ? approve(scope, savedScope, input, choice, offer,
        action === 'approve' ? 'nickname' : action === 'approve-friendship' ? 'friendship'
          : action === 'approve-text-history' ? 'text-history' : 'thumbnail')
      : revoke(scope, savedScope, input, choice);
  }

  async function approve(scope, savedScope, input, choice, offer, category) {
    let waiting;
    const result = await control(scope).confirmPrepared(input, offer, async approval => {
      waiting = await beginTemporaryOwnDeviceChoice(savedScope, { expectedRevision: choice.revision, digest: approval.digest, approval });
      if (waiting) onChanged?.(savedScope.peerDeviceId);
      return Boolean(waiting);
    }, category);
    if (!waiting || !scope.requireCurrent()) return unavailable;
    if (!result) return { status: 'waiting' };
    const settled = await settleTemporaryOwnDeviceChoice(savedScope, { expectedRevision: waiting.revision, result });
    if (!settled) return unavailable;
    onChanged?.(savedScope.peerDeviceId);
    return { status: settled.status === 'active' ? 'approved' : 'waiting' };
  }

  async function revoke(scope, savedScope, input, choice) {
    const { digest } = choice;
    const closed = await closeTemporaryOwnDeviceChoice(savedScope, { expectedRevision: choice.revision, digest });
    if (!closed || !scope.requireCurrent()) return unavailable;
    onChanged?.(savedScope.peerDeviceId);
    const requestId = createHash('sha256').update('pawtalk-temporary-own-device-revoke-v1\0').update(digest).digest('hex');
    const result = await control(scope).revoke({ ...input, digest, requestId }, () => scope.requireCurrent());
    if (result?.status !== 'revoked') return { status: 'closing' };
    const acknowledged = await acknowledgeTemporaryOwnDeviceRevocation(savedScope, { expectedRevision: closed.revision, digest });
    return { status: acknowledged ? 'closed' : 'closing' };
  }

  ipcMain.handle('friends-temporary-own-device-sync-change', async (event, serverId, peerDeviceId, action, ...extra) => {
    authorized(event);
    if (applying || extra.length || !hex(serverId, 32) || !hex(peerDeviceId, 64) ||
        !['approve', 'approve-friendship', 'approve-text-history', 'approve-thumbnail', 'revoke'].includes(action)) {
      return unavailable;
    }
    applying = true;
    try {
      const document = captureDocument(event);
      const prepared = await withAccess(document, captureForeground(), scope => prepare(scope, serverId, peerDeviceId, action));
      if (!prepared?.room) return prepared?.status === 'locked' ? locked : unavailable;
      document();
      if (await confirmChoice({ action, deviceId: peerDeviceId, name: prepared.name,
        expiresAtMs: prepared.offer?.permissionExpiresAtMs }) !== true) return { status: 'cancelled' };
      document();
      // The native window can take focus. Use a fresh foreground lease only
      // after the exact original document and system access are verified.
      const foreground = captureForeground();
      const result = await withAccess(document, foreground, scope => commit(scope, prepared, peerDeviceId, action));
      document();
      foreground();
      return result ?? unavailable;
    } catch { return locked; }
    finally { applying = false; }
  });
}

module.exports = { registerTemporaryFriendsOwnDeviceSyncIPC };
