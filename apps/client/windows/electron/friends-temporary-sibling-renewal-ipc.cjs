'use strict';

const { listTemporarySiblingRenewalsFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');

const id = (value, size) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

function registerTemporarySiblingRenewalIPC({ ipcMain, authorized, captureDocument, captureForeground, withAccess,
  renewal, confirm, onInstalled, clock = Date.now }) {
  let busy = false;

  function withForeground(document, work) {
    const foreground = captureForeground();
    return withAccess(scope => {
      const requireCurrent = () => {
        try { document(); foreground(); return scope.requireCurrent() === true; }
        catch { return false; }
      };
      return requireCurrent() ? work({ ...scope, requireCurrent }) : null;
    });
  }

  function list(scope, serverId) {
    return scope.storage.transaction(tx => listTemporarySiblingRenewalsFromTransaction(tx, {
      ...scope, localProfileId: scope.profileId, serverId, nowMs: clock(),
    }));
  }

  ipcMain.handle('friends-temporary-delivery-renewals', async (event, serverId, ...extra) => {
    authorized(event);
    if (busy || extra.length || !id(serverId, 32)) return unavailable;
    try {
      const document = captureDocument(event);
      const routes = await withForeground(document, async scope => {
        const rows = await list(scope, serverId);
        return scope.requireCurrent() ? rows.map(({ route, pending }) =>
          ({ peerId: route.peerProfileId, peerDeviceId: route.peerDeviceId, pending })) : null;
      });
      document();
      return Array.isArray(routes) ? { status: 'ready', routes } : unavailable;
    } catch { return unavailable; }
  });

  ipcMain.handle('friends-temporary-delivery-renew', async (event, serverId, peerId, peerDeviceId, ...extra) => {
    authorized(event);
    if (busy || extra.length || !id(serverId, 32) || !id(peerId, 64) || !id(peerDeviceId, 64)) return unavailable;
    busy = true;
    try {
      const document = captureDocument(event);
      const selected = async scope => (await list(scope, serverId)).find(({ route }) =>
        route.peerProfileId === peerId && route.peerDeviceId === peerDeviceId);
      const input = (scope, route) => ({ ...scope, ...route, predecessor: route.digest });
      const checked = await withForeground(document, async scope => {
        const candidate = await selected(scope);
        if (!candidate || !scope.requireCurrent()) return null;
        const exact = input(scope, candidate.route);
        if (candidate.pending) {
          const previous = await renewal.resume(exact);
          if (!scope.requireCurrent()) return null;
          if (previous?.status === 'waiting' || previous?.status === 'committed') return { status: previous.status };
        }
        if (!await renewal.eligible(exact) || !scope.requireCurrent()) return null;
        return { status: 'eligible', route: candidate.route };
      });
      document();
      if (checked?.status === 'committed') {
        onInstalled?.();
        return checked;
      }
      if (checked?.status === 'waiting') return checked;
      if (checked?.status !== 'eligible') return unavailable;
      // The exact room, peer and predecessor stay bound across the dialog.
      // Start the short-lived network challenge after the user acts.
      if (await confirm({ peerId, peerDeviceId }) !== true) return { status: 'cancelled' };
      document();
      const result = await withForeground(document, async scope => {
        const candidate = await selected(scope);
        if (!same(candidate?.route, checked.route) || !scope.requireCurrent()) return null;
        const prepared = await renewal.prepare(input(scope, checked.route));
        if (!prepared || prepared.predecessor !== checked.route.digest || !scope.requireCurrent()) return null;
        const confirmed = await renewal.confirm(prepared, current => current === prepared && scope.requireCurrent());
        return scope.requireCurrent() ? confirmed : null;
      });
      document();
      if (result?.status === 'committed') onInstalled?.();
      return result?.status === 'waiting' || result?.status === 'committed' ? { status: result.status } : unavailable;
    } catch { return unavailable; }
    finally { busy = false; }
  });
}

module.exports = { registerTemporarySiblingRenewalIPC };
