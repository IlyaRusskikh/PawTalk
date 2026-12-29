'use strict';

const { parseCommonCommunityHostBundle, readCommonCommunityHostPin,
  installManuallyConfirmedCommonCommunityHostPin } = require('./friends-common-community-host-pin.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });

function matchesCommunity(bundle, route, community) {
  return bundle.scope.serverId === community.serverId &&
    bundle.scope.cutoverDigest === community.trust.cutoverDigest &&
    bundle.scope.relayId === route.relayId && bundle.scope.generationId === route.generationId &&
    (!community.trust.project || bundle.scope.project === community.trust.project);
}

function registerFriendsCommonCommunityHostPinIPC({ ipcMain, authorized, captureForeground,
  captureDocument, withSelectionAccess, membership }) {
  if (typeof ipcMain?.handle !== 'function' || typeof authorized !== 'function' ||
      typeof captureForeground !== 'function' || typeof captureDocument !== 'function' ||
      typeof withSelectionAccess !== 'function' ||
      typeof membership?.findFriendsRelayCommunity !== 'function') {
    throw new TypeError('Trusted Community Host pin inputs required');
  }
  async function currentSelection(scope, peerProfileId) {
    if (!id(peerProfileId) || peerProfileId === scope.profileId || !scope.requireCurrent()) return null;
    const saved = await scope.storage.transaction(tx => readFriendsRelaySelectionFromTransaction(tx,
      { localProfileId: scope.profileId, localDeviceId: scope.localDeviceId, peerProfileId }));
    return scope.requireCurrent() ? saved?.route ?? null : null;
  }
  async function work(event, peerProfileId, action) {
    authorized(event);
    if (!id(peerProfileId)) return unavailable;
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const result = await withSelectionAccess(async scope => {
        const route = await currentSelection(scope, peerProfileId);
        if (!route) return unavailable;
        const community = await membership.findFriendsRelayCommunity(route);
        if (!community || !scope.requireCurrent()) return unavailable;
        function requireCurrent() {
          foreground();
          document();
          if (!scope.requireCurrent()) throw new Error('Community Host pin authority expired');
        }
        requireCurrent();
        return action({ scope, route, community, requireCurrent });
      });
      authorized(event);
      foreground();
      document();
      return result ?? unavailable;
    } catch { authorized(event); return unavailable; }
  }
  ipcMain.handle('friends-common-community-host-pin-read',
    (event, peerProfileId, bundleText, ...extra) => extra.length ? unavailable : work(event, peerProfileId,
      async ({ scope, route, community, requireCurrent }) => {
        const bundle = parseCommonCommunityHostBundle(bundleText);
        if (!matchesCommunity(bundle, route, community)) return unavailable;
        const pinned = await scope.storage.transaction(tx => readCommonCommunityHostPin(tx,
          scope.profileId, bundle.scope));
        requireCurrent();
        return { status: 'ready', issuerKeyId: pinned?.issuerKeyId ?? null };
      }));
  ipcMain.handle('friends-common-community-host-pin-install',
    (event, peerProfileId, bundleText, confirmedIssuerKeyId, ...extra) =>
      extra.length ? unavailable : work(event, peerProfileId,
        async ({ scope, route, community, requireCurrent }) => {
          const bundle = parseCommonCommunityHostBundle(bundleText);
          if (!matchesCommunity(bundle, route, community)) return unavailable;
          const pinned = await scope.storage.transaction(async tx => {
            requireCurrent();
            const current = await readFriendsRelaySelectionFromTransaction(tx,
              { localProfileId: scope.profileId, localDeviceId: scope.localDeviceId, peerProfileId });
            if (!current?.route || ['origin', 'relayId', 'generationId', 'tlsFingerprint']
              .some(field => current.route[field] !== route[field])) return null;
            const result = await installManuallyConfirmedCommonCommunityHostPin(tx,
              { localProfileId: scope.profileId, ...bundle, confirmedIssuerKeyId });
            requireCurrent();
            return result;
          }, requireCurrent);
          requireCurrent();
          return pinned ? { status: 'ready', issuerKeyId: pinned.issuerKeyId } : unavailable;
        }));
}

module.exports = { registerFriendsCommonCommunityHostPinIPC };
