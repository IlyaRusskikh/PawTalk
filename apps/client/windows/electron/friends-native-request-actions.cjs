'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { createFriendsRequestActions } = require('./friends-request-actions.cjs');
const { listIncomingFriendResolutions } = require('./friends-resolution-inbox-worker.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { createLocalLifecycleOriginProvider } = require('./friends-lifecycle-origin-provider.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

const emptyPage = () => ({ items: [], nextCursor: null });

function createNativeFriendsRequestActions({ identity, devices, rosters, membership, api, policy, maximumRequests,
  requireSelectedConsentRoute = true, clock = Date.now, openTLS, openMailbox = openRelayMailbox, acquireTemporaryRoute = acquireTemporaryRoomRoute }) {
  async function readLocal(input) {
    const { store, profileId, signal, requireCurrent } = input;
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    const root = await identity.get();
    if (root?.profileId !== profileId || !live()) return null;
    const device = await devices.get(profileId);
    if (device?.profileId !== profileId || !live()) return null;
    const address = { profileId, deviceId: device.deviceId };
    const localSignal = await store.transaction(tx => readFriendsSignalIdentity(api, tx, address));
    if (!localSignal || !live()) return null;
    return { localRoot: root.profileKey, local: { ...address, registrationId: localSignal.registrationId } };
  }

  async function acquire(input, locator, signal, operation, requireCurrent = input.requireCurrent) {
    const { store, profileId } = input;
    const { localDeviceId: deviceId, peerDeviceId, peerRoot, temporaryRoom } = locator;
    const peerScope = { localProfileId: profileId, pinnedRoot: peerRoot, deviceId: peerDeviceId };
    const encodedLocator = JSON.stringify(locator);
    const sameStoredLocator = async (tx, nowMs) =>
      JSON.stringify(await readFirstContactReturnFromTransaction(tx, locator, nowMs)) === encodedLocator;
    let observedAt = 0;
    function readTemporaryTime() {
      if (signal?.aborted || requireCurrent() !== true) return null;
      const nowMs = clock();
      if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || nowMs < observedAt || nowMs >= locator.expiresAtMs) return null;
      observedAt = nowMs;
      return nowMs;
    }
    let proof;
    if (temporaryRoom) {
      const at = readTemporaryTime();
      if (!membership || at === null || !await store.transaction(tx => sameStoredLocator(tx, at))) return null;
      proof = await rosters.readStoredProof({ ...peerScope, nowMs: at });
      if (!proof || !await rosters.readCurrentDevice({ ...peerScope, proof, nowMs: at }) || readTemporaryTime() === null) return null;
    }
    // The exact protected return locator chooses a route. Current own
    // admission and both device rosters independently authorize its use.
    const lease = temporaryRoom ? await acquireTemporaryRoute({ serverId: temporaryRoom.serverId, expected: {
      authorityId: temporaryRoom.authorityId, relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId,
    }, identity, devices, rosters, storage: store, profileId, deviceId, membership,
    requireCurrent: () => readTemporaryTime() !== null, signal, clock, openTLS }) :
      await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage: store, route: locator.route,
        profileId, localDeviceId: deviceId, receive: true, requireCurrent, signal, clock });
    if (!lease) return null;
    let mailbox;
    let transferred = false;
    function release() {
      try { mailbox?.close(); } finally { lease.release(); }
    }
    try {
      const route = temporaryRoom ? lease.route : locator.route;
      if (temporaryRoom && (lease.authorityId !== temporaryRoom.authorityId || route?.relayId !== temporaryRoom.relayId ||
          route.generationId !== temporaryRoom.generationId || lease.scope?.profileId !== profileId || lease.scope.deviceId !== deviceId ||
          lease.scope.origin !== route.origin || lease.scope.fingerprint !== route.tlsFingerprint || typeof lease.withAuthority !== 'function' ||
          typeof lease.openTLS !== 'function' || !(lease.signal instanceof AbortSignal))) return null;
      const readTime = temporaryRoom ? () => lease.requireCurrent() ? readTemporaryTime() : null : lease.readTime;
      const withLocal = temporaryRoom ? lease.withAuthority : lease.withCurrent;
      const nowMs = readTime();
      if (nowMs === null || nowMs >= locator.expiresAtMs) return null;
      proof ??= await rosters.readStoredProof({ ...peerScope, nowMs });
      if (!proof || !lease.requireCurrent()) return null;
      const peer = await rosters.readCurrentDevice({ ...peerScope, proof, nowMs });
      if (!peer) return null;
      const expiresAtMs = Math.min(lease.expiresAtMs, locator.expiresAtMs, peer.expiresAtMs);
      const live = () => {
        const at = readTime();
        return at !== null && at < expiresAtMs;
      };
      if (!live()) return null;
      const withPeer = work => withLocal(requireLocal => {
        const at = readTime();
        if (at === null || at >= expiresAtMs || !requireLocal()) return null;
        return rosters.useCurrentDevice({ ...peerScope, proof, nowMs: at }, current => {
          if (current.rosterHead !== peer.rosterHead || current.deviceKey !== peer.deviceKey) return null;
          const currentAuthority = () => requireLocal() && live();
          return currentAuthority() ? work(currentAuthority) : null;
        });
      });
      const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
      const relaySignal = temporaryRoom ? lease.signal : lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal;
      const relayTLS = temporaryRoom ? lease.openTLS : openTLS;
      mailbox = await openMailbox({ origin, signal: relaySignal,
        ...(relayTLS && { openTLS: relayTLS }),
        expected: { profileId, deviceId, relayId, generationId, fingerprint, rosterHead: lease.rosterHead,
          scopes: operation === 'send' ? 2 : 1 },
        signChallenge: lease.signChallenge,
        withHandshakeSend: start => withPeer(current => store.transaction(async tx => {
          const at = readTime();
          if (at === null) return;
          if (await sameStoredLocator(tx, at) && current()) start();
        })),
      });
      if (!live()) return null;
      const withCurrent = temporaryRoom ? (candidate, work) => withPeer(async current => {
        const at = readTime();
        if (JSON.stringify(candidate) !== encodedLocator || at === null ||
            !await store.transaction(tx => sameStoredLocator(tx, at)) || !current()) return null;
        return work(current);
      }) : (_locator, work) => withPeer(current => work(current));
      transferred = true;
      return { mailbox, expiresAtMs, requireCurrent: live, withCurrent, release,
        peerDeviceKey: peer.deviceKey, peerRosterHead: peer.rosterHead,
        localRosterHead: lease.rosterHead, ...(temporaryRoom && { route, signal: relaySignal }) };
    } finally {
      if (!transferred) release();
    }
  }

  function actions(input) {
    // The local accept holds both verified device rosters and the exact
    // authenticated return mailbox lease while staging the first selection.
    return createFriendsRequestActions({ api, policy, maximumRequests, requireSelectedConsentRoute,
      deviceIdentity: devices,
      allowInitialReturnSelection: requireSelectedConsentRoute, now: clock,
      async lifecycleOrigin(storage, localDeviceId, localRoot, expectedRosterHead, nowMs) {
        const proof = await rosters.readStoredProof({ localProfileId: input.profileId, pinnedRoot: localRoot, nowMs });
        const current = readSignedRosterDevice({ pinnedRoot: localRoot, proof, deviceId: localDeviceId, nowMs });
        if (current?.rosterHead !== expectedRosterHead) return null;
        const capture = createLocalLifecycleOriginProvider({ storage, rosters, deviceIdentity: devices,
          readIdentity: () => identity.get(), localDeviceId });
        return (tx, input) => capture(tx, { ...input, rosterProof: proof, expectedRosterHead });
      },
      getLocalIdentity: () => readLocal(input),
      issueResolution: request => identity.issuePrivateFriendResolution(request),
      acquireRoute: (locator, signal, operation, live) => acquire(input, locator, signal, operation, live),
    });
  }

  return Object.freeze({
    resolveRequest: input => actions(input).resolveRequest(input),
    submitResolution: input => actions(input).submitResolution(input),
    receiveResolution: input => actions(input).receiveResolution(input),
    receivePreacceptEvent: input => actions(input).receivePreacceptEvent(input),
    submitStagedPreacceptEvent: input => actions(input).submitStagedPreacceptEvent(input),
    receivePreacceptReceipt: input => actions(input).receivePreacceptReceipt(input),
    pollPreacceptEventsPage: input => actions(input).pollPreacceptEventsPage(input),
    pollPreacceptReceiptsPage: input => actions(input).pollPreacceptReceiptsPage(input),
    listPendingResolutions: input => actions(input).listPendingResolutions(input),
    async listIncomingResolutions(input) {
      const local = await readLocal(input);
      if (!local) {
        try { input.diagnose?.('scan', 'no-local'); } catch {}
      }
      return local ? listIncomingFriendResolutions({ ...input, localDeviceId: local.local.deviceId, now: clock }) : emptyPage();
    },
  });
}

module.exports = { createNativeFriendsRequestActions };
