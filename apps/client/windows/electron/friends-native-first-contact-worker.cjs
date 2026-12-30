'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { createFirstContactRequestWorker } = require('./friends-first-contact-request.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { readFriendsTarget } = require('./friends-native-target-lookup.cjs');
const { createLocalLifecycleOriginProvider } = require('./friends-lifecycle-origin-provider.cjs');

async function createNativeFriendsFirstContactWorker({ identity, devices, rosters, membership, api, storage, profileId, signal,
  requireCurrent, policy, maximumRequests, verifyPending, clock = Date.now, openTLS }) {
  const live = () => !signal?.aborted && requireCurrent() === true;
  if (!live()) return null;
  const root = await identity.get();
  if (root?.profileId !== profileId || !live()) return null;
  const device = await devices.get(profileId);
  if (device?.profileId !== profileId || !live()) return null;
  const scope = { profileId, deviceId: device.deviceId };
  const registrationId = await storage.transaction(tx => readDMLocalSignalRegistration(tx, scope));
  if (!live()) return null;
  const local = { ...scope, registrationId };

  return createFirstContactRequestWorker({ api, local, storage, rosters, policy, maximumRequests, verifyPending, now: clock,
    issueRequestV2: input => devices.useFirstContactRequestSigner({ profileId,
      deviceId: device.deviceId, requireCurrent: input.requireCurrent, signal,
      work: ({ localDeviceKey, signDeviceFrame }) => localDeviceKey === input.senderDeviceKey ?
        identity.issuePrivateFriendRequestV2({ ...input, expectedProfileId: profileId,
          signDeviceFrame }) : { status: 'device-authority-required' } }),
    issueRequestCommitment: input => identity.issueFriendRequestCommitment({ ...input,
      expectedProfileId: profileId }),
    recordLifecycleOrigin: createLocalLifecycleOriginProvider({ storage, rosters, deviceIdentity: devices,
      readIdentity: () => identity.get(), localDeviceId: device.deviceId }),
    openMailbox: options => openRelayMailbox({ openTLS, ...options }),
    acquireRoute: ({ route, peerProfileId, signal: requestSignal }) => acquireNativeFriendsRequestRoute({
      identity, devices, rosters, storage, route, profileId, localDeviceId: device.deviceId, peerProfileId,
      requireCurrent: live, signal: requestSignal ?? signal, clock,
    }),
    ...(membership && { acquireTemporaryRoute: ({ serverId, expected, signal: requestSignal }) => acquireTemporaryRoomRoute({
      serverId, expected, identity, devices, rosters, membership, storage, profileId, deviceId: device.deviceId,
      requireCurrent: live, signal: signal && requestSignal && signal !== requestSignal
        ? AbortSignal.any([signal, requestSignal]) : requestSignal ?? signal,
      clock,
    }) }),
    async readRosterProof(input) {
      const target = await readFriendsTarget({ ...input, rosters });
      if (!live() || !target || target.peerDeviceId !== input.peerDeviceId ||
          target.issuedNotBeforeMs !== input.issuedNotBeforeMs) return null;
      return { proof: target.roster, headProof: target.roster, chain: target.chain, expiresAtMs: target.expiresAtMs };
    },
    async readSenderCard() {
      if (!live()) return null;
      const card = await identity.issuePrivateContactCard({ expectedProfileId: profileId, purpose: 'identity-only',
        selectedRoutes: [], expiresAtMs: clock() + contactCardLifetimeMs, maxLifetimeMs: contactCardLifetimeMs, clock });
      return live() && card.status === 'issued-card' ? card.card : null;
    },
    async readSenderSignalProof({ rosterHead, signal: requestSignal }) {
      if (!live()) return null;
      const rosterProof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: clock() });
      if (!rosterProof || !live()) return null;
      const proof = await devices.issueSignalIdentityProof({ profileId, deviceId: device.deviceId, rosterProof,
        rosters, storage, api, clock, signal: requestSignal ?? signal });
      return live() && proof?.rosterHead === rosterHead ? proof : null;
    },
  });
}

module.exports = { createNativeFriendsFirstContactWorker };
