'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { createFriendsRequestActions } = require('./friends-request-actions.cjs');
const { listIncomingFriendResolutions } = require('./friends-resolution-inbox-worker.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');

const emptyPage = () => ({ items: [], nextCursor: null });

function createNativeFriendsRequestActions({ identity, devices, rosters, api, policy, maximumRequests,
  requireSelectedConsentRoute = true, clock = Date.now, openTLS, openMailbox = openRelayMailbox }) {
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

  async function acquire(input, locator, signal, operation) {
    const { store, profileId, requireCurrent } = input;
    const { localDeviceId: deviceId, peerDeviceId, peerRoot, route } = locator;
    // The exact protected return locator chooses a route. Current own
    // admission and both device rosters independently authorize its use.
    const lease = await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage: store, route,
      profileId, localDeviceId: deviceId, receive: true, requireCurrent, signal, clock });
    if (!lease) return null;
    let mailbox;
    let transferred = false;
    function release() {
      try { mailbox?.close(); } finally { lease.release(); }
    }
    try {
      const nowMs = lease.readTime();
      if (nowMs === null || nowMs >= locator.expiresAtMs) return null;
      const peerScope = { localProfileId: profileId, pinnedRoot: peerRoot, deviceId: peerDeviceId };
      const proof = await rosters.readStoredProof({ ...peerScope, nowMs });
      if (!proof || !lease.requireCurrent()) return null;
      const peer = await rosters.readCurrentDevice({ ...peerScope, proof, nowMs });
      if (!peer) return null;
      const expiresAtMs = Math.min(lease.expiresAtMs, locator.expiresAtMs, peer.expiresAtMs);
      const live = () => {
        const at = lease.readTime();
        return at !== null && at < expiresAtMs;
      };
      if (!live()) return null;
      const withPeer = work => lease.withCurrent(requireLocal => {
        const at = lease.readTime();
        if (at === null || at >= expiresAtMs || !requireLocal()) return null;
        return rosters.useCurrentDevice({ ...peerScope, proof, nowMs: at }, current => {
          if (current.rosterHead !== peer.rosterHead || current.deviceKey !== peer.deviceKey) return null;
          const currentAuthority = () => requireLocal() && live();
          return currentAuthority() ? work(currentAuthority) : null;
        });
      });
      const expectedLocator = JSON.stringify(locator);
      const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
      mailbox = await openMailbox({ origin, signal: lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal,
        ...(openTLS && { openTLS }),
        expected: { profileId, deviceId, relayId, generationId, fingerprint, rosterHead: lease.rosterHead,
          scopes: operation === 'send' ? 2 : 1 },
        signChallenge: lease.signChallenge,
        withHandshakeSend: start => withPeer(current => store.transaction(async tx => {
          const at = lease.readTime();
          if (at === null) return;
          const stored = await readFirstContactReturnFromTransaction(tx, locator, at);
          if (JSON.stringify(stored) === expectedLocator && current()) start();
        })),
      });
      if (!live()) return null;
      transferred = true;
      return { mailbox, expiresAtMs, requireCurrent: live, withCurrent: (_locator, work) => withPeer(() => work()), release };
    } finally {
      if (!transferred) release();
    }
  }

  function actions(input) {
    // The local accept holds both verified device rosters and the exact
    // authenticated return mailbox lease while staging the first selection.
    return createFriendsRequestActions({ api, policy, maximumRequests, requireSelectedConsentRoute,
      allowInitialReturnSelection: requireSelectedConsentRoute, now: clock,
      getLocalIdentity: () => readLocal(input),
      issueResolution: request => identity.issuePrivateFriendResolution(request),
      acquireRoute: (locator, signal, operation) => acquire(input, locator, signal, operation),
    });
  }

  return Object.freeze({
    resolveRequest: input => actions(input).resolveRequest(input),
    submitResolution: input => actions(input).submitResolution(input),
    receiveResolution: input => actions(input).receiveResolution(input),
    listPendingResolutions: input => actions(input).listPendingResolutions(input),
    async listIncomingResolutions(input) {
      const local = await readLocal(input);
      return local ? listIncomingFriendResolutions({ ...input, localDeviceId: local.local.deviceId, now: clock }) : emptyPage();
    },
  });
}

module.exports = { createNativeFriendsRequestActions };
